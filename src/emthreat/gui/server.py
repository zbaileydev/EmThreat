'''
The EmThreat GUI: a local web app served on 127.0.0.1.

Start it with ``emthreat gui``. The JSON API under /api is what the page in
``static/`` uses; it can also be scripted.
'''
import getpass
import ipaddress
import threading
from pathlib import Path
from urllib.parse import urlsplit

from ..analysis import CHART_WEEKS, WINDOW_DAYS, Analysis
from ..auth import COOKIE, ROLES, SESSION_HOURS, AuthError, Users, load_secret, role_at_least
from ..briefs import BriefError, software_brief, week_brief
from ..exports import FORMATS as EXPORT_FORMATS, TLP, ExportError, render as render_export
from ..triage import STATUSES as TRIAGE_STATUSES, TriageError
from ..catalog import KINDS, Catalog, CatalogError, add_user_label, data_home
from ..exploits import KevError, cve_links, download_kev, earliest_reference, kev_path, load_kev
from ..feeds import BY_NAME
from ..hunt import FORMAT_TITLES, FORMATS as HUNT_FORMATS, HOT, build_pack
from ..ingest import feed_health, feed_overview, run_feeds
from ..keys import KeyStore
from ..records import THREAT_TYPES
from ..search import SearchError, search
from ..stacks import find_stack, load_stacks, save_stacks
from ..suggest import suggest
from ..views import load_views, save_views
from .. import dashboard as dash
from ..detections import PLATFORMS as DETECTION_PLATFORMS, DetectionError, Detections
from ..detections import coverage as detection_coverage
from ..kits import KitError, KitFiles, clusters as kit_clusters, file_hashes
from ..lag import lags as lag_rows, software_lag, summary as lag_summary
from ..share import DEFAULT_K as SHARE_K, Community, ShareError, build_pack as build_share_pack
from ..store import FORMATS, Store, decode_bytes, guess_format

try:
    from fastapi import Body, FastAPI, File, Form, HTTPException, Query, Request, UploadFile
    from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse
    from fastapi.staticfiles import StaticFiles
except ImportError as error:  # pragma: no cover
    raise ImportError("The GUI needs extra packages: pip install 'emthreat[gui]'") from error

STATIC = Path(__file__).parent / "static"
MAX_UPLOAD_BYTES = 200 * 1024 * 1024


class State:
    '''Holds the store, the catalog and a cache of the last analyses.'''

    def __init__(self, home=None, auth=False, secure_cookies=False):
        self.home = Path(home) if home else data_home()
        self.store = Store(self.home / "history.db")
        self.auth = auth
        self.secure_cookies = secure_cookies
        self.users = Users(self.store.db, load_secret(self.home) if auth else b"")
        self.keys = KeyStore(self.home)
        self.ingest_lock = threading.Lock()
        self.user_catalog = self.home / "user_catalog.toml"
        self.lock = threading.Lock()
        self._catalog = None
        self._catalog_key = None
        self._cache = {}
        self._kev = None
        self._kev_key = None
        self.detections = Detections(self.store.db)
        self.kit_files = KitFiles(self.store.db)
        self.community = Community(self.store.db)
        self._kits = (None, None)

    def kev(self):
        '''The saved KEV catalog (reloaded when the file changes), or None.'''
        path = kev_path(self.home)
        key = path.stat().st_mtime_ns if path.exists() else None
        if key != self._kev_key:
            self._kev = load_kev(self.home) if key else None
            self._kev_key = key
        return self._kev

    def exploit_summary(self, software_id):
        catalog = self.catalog()
        sw = catalog.get(software_id)
        kev = self.kev()
        return {"kev": kev.summary(sw, catalog) if kev and sw else None,
                "disclosed": earliest_reference(sw)}

    def catalog(self):
        key = self.user_catalog.stat().st_mtime_ns if self.user_catalog.exists() else None
        if self._catalog is None or key != self._catalog_key:
            self._catalog = Catalog.load(user_file=self.user_catalog)
            self._catalog_key = key
            self._cache.clear()
        return self._catalog

    def analysis(self, source=None, window=WINDOW_DAYS, threat=None):
        if threat and threat not in THREAT_TYPES:
            raise HTTPException(400, f"threat must be one of {THREAT_TYPES}")
        with self.lock:
            catalog = self.catalog()
            key = (self.store.version(), self._catalog_key, source or "", window, threat or "")
            if key not in self._cache:
                self._cache.clear()
                records = self.store.records(source=source or None, threat=threat or None,
                                             merge=True)
                self._cache[key] = Analysis(records, catalog, window_days=window)
            return self._cache[key]

    def kits(self, analysis):
        '''Kit clusters for an analysis, cached until the data or kit files change.'''
        files = self.kit_files.list()
        key = (id(analysis), len(files), files[0]["id"] if files else None)
        if self._kits[0] != key:
            self._kits = (key, kit_clusters(analysis, files))
        return self._kits[1]

    # ---- stacks --------------------------------------------------------

    def stacks(self):
        return load_stacks(self.home)

    def save_stacks(self, stacks):
        save_stacks(self.home, stacks)


# Who may call what in team mode. Reads need a viewer; writes an analyst;
# keys and users an admin. Without --auth there is one local user.
OPEN = {("GET", "/api/session"), ("POST", "/api/login"), ("POST", "/api/logout")}
ADMIN_PREFIXES = ("/api/keys", "/api/users")
LOCAL_USER = {"name": getpass.getuser() if hasattr(getpass, "getuser") else "local", "role": "admin"}


def needed_role(method, path):
    if path.startswith(ADMIN_PREFIXES):
        return "admin"
    if method in ("POST", "PUT", "DELETE", "PATCH"):
        return "analyst"
    return "viewer"


def create_app(home=None, auth=False, secure_cookies=False):
    state = State(home, auth=auth, secure_cookies=secure_cookies)
    app = FastAPI(title="EmThreat", docs_url="/api/docs", redoc_url=None,
                  openapi_url="/api/openapi.json",
                  description="The EmThreat API. Every page of the GUI uses it; SOAR tools can too. "
                              "In team mode send the session cookie or an API token "
                              "(`emthreat users token NAME`) as `Authorization: Bearer <token>`.")
    app.state.emthreat = state

    @app.middleware("http")
    async def authenticate(request: Request, call_next):
        path = request.url.path
        if not state.auth:
            request.state.user = LOCAL_USER
            return await call_next(request)
        token = request.cookies.get(COOKIE)
        header = request.headers.get("authorization", "")
        if header.lower().startswith("bearer "):
            token = header[7:].strip()
        user = state.users.session(token)
        request.state.user = user
        if not path.startswith("/api") or (request.method, path) in OPEN:
            return await call_next(request)
        if user is None:
            return JSONResponse({"detail": "sign in first"}, status_code=401)
        if request.method in ("POST", "PUT", "DELETE", "PATCH") and not header:
            origin = request.headers.get("origin")
            if origin and urlsplit(origin).netloc != request.headers.get("host", ""):
                return JSONResponse({"detail": "cross-site request refused"}, status_code=403)
        role = needed_role(request.method, path)
        if not role_at_least(user["role"], role):
            return JSONResponse({"detail": f"needs the {role} role; you are {user['role']}"},
                                status_code=403)
        return await call_next(request)

    def who(request):
        user = getattr(request.state, "user", None) or LOCAL_USER
        return user["name"]

    # ---- sessions and users ------------------------------------------------

    @app.get("/api/session")
    def session(request: Request):
        return {"auth": state.auth, "user": getattr(request.state, "user", None),
                "roles": list(ROLES)}

    @app.post("/api/login")
    def login(request: Request, body: dict = Body(...)):
        if not state.auth:
            return {"auth": False, "user": LOCAL_USER}
        client = request.client.host if request.client else ""
        try:
            token = state.users.login(str(body.get("name", "")), str(body.get("password", "")), client)
        except AuthError as error:
            raise HTTPException(401, str(error))
        response = JSONResponse({"auth": True, "user": state.users.session(token)})
        response.set_cookie(COOKIE, token, max_age=SESSION_HOURS * 3600, httponly=True,
                            samesite="strict", secure=state.secure_cookies, path="/")
        return response

    @app.post("/api/logout")
    def logout():
        response = JSONResponse({"ok": True})
        response.delete_cookie(COOKIE, path="/")
        return response

    @app.get("/api/users")
    def list_users():
        return {"users": state.users.list(), "roles": list(ROLES)}

    @app.post("/api/users")
    def add_user(body: dict = Body(...)):
        try:
            state.users.add(str(body.get("name", "")), str(body.get("password", "")),
                            str(body.get("role", "analyst")))
        except AuthError as error:
            raise HTTPException(400, str(error))
        return {"users": state.users.list()}

    @app.put("/api/users/{name}")
    def update_user(name: str, body: dict = Body(...)):
        try:
            if body.get("password"):
                state.users.set_password(name, str(body["password"]))
            if body.get("role"):
                state.users.set_role(name, str(body["role"]))
        except AuthError as error:
            raise HTTPException(400, str(error))
        return {"users": state.users.list()}

    @app.delete("/api/users/{name}")
    def delete_user(name: str, request: Request):
        if name == who(request):
            raise HTTPException(400, "you cannot remove yourself")
        try:
            state.users.remove(name)
        except AuthError as error:
            raise HTTPException(400, str(error))
        return {"users": state.users.list()}

    # ---- triage ------------------------------------------------------------

    @app.get("/api/triage")
    def list_triage(kind: str = "", status: str = "", owner: str = "", tag: str = "",
                    limit: int = 500):
        try:
            items = state.store.triage.list(kind or None, status or None, owner or None, tag or None,
                                            min(max(1, limit), 5000))
        except TriageError as error:
            raise HTTPException(400, str(error))
        return {"items": items, "counts": state.store.triage.counts(),
                "coverage": state.store.triage.alert_coverage(), "statuses": list(TRIAGE_STATUSES)}

    @app.get("/api/triage/{kind}/{key:path}")
    def get_triage(kind: str, key: str):
        try:
            item = state.store.triage.get(kind, key)
            history = state.store.triage.history(kind, key)
        except TriageError as error:
            raise HTTPException(400, str(error))
        return {"item": item, "history": history, "statuses": list(TRIAGE_STATUSES)}

    @app.put("/api/triage/{kind}/{key:path}")
    def put_triage(kind: str, key: str, request: Request, body: dict = Body(...)):
        changes = {k: body[k] for k in ("status", "owner", "notes", "tags") if k in body}
        try:
            item = state.store.triage.update(kind, key, by=who(request), **changes)
        except TriageError as error:
            raise HTTPException(400, str(error))
        return {"item": item, "history": state.store.triage.history(kind, key)}

    # ---- exports and briefs -------------------------------------------------

    @app.get("/api/export/{fmt}")
    def export_findings(fmt: str, software: list = Query(default=[]), source: str = "",
                        window: int = WINDOW_DAYS, threat: str = "", all_time: bool = False,
                        tlp: str = "amber"):
        name = fmt.rsplit(".", 1)[0]
        analysis = state.analysis(source, window, threat)
        try:
            text, media, filename = render_export(name, analysis, ids=software or None,
                                                  all_time=all_time, triage=state.store.triage,
                                                  kev=state.kev(), tlp=tlp)
        except ExportError as error:
            raise HTTPException(400, str(error))
        return Response(text, media_type=media, headers={
            "Content-Disposition": f'attachment; filename="{filename}"'})

    def make_brief(software, source, window, threat):
        analysis = state.analysis(source, window, threat)
        feeds = feed_health(state.store, state.home, state.keys)
        try:
            if software:
                return software_brief(analysis, software, state.kev(), state.store.triage, feeds)
            return week_brief(analysis, state.stacks(), state.kev(), state.store.triage, feeds)
        except BriefError as error:
            raise HTTPException(404, str(error))

    @app.get("/api/brief.md")
    def brief_markdown(software: str = "", source: str = "", window: int = WINDOW_DAYS, threat: str = ""):
        brief = make_brief(software, source, window, threat)
        return PlainTextResponse(brief.markdown(), media_type="text/markdown", headers={
            "Content-Disposition": f'attachment; filename="{_brief_name(software)}.md"'})

    @app.get("/api/brief.pdf")
    def brief_pdf(software: str = "", source: str = "", window: int = WINDOW_DAYS, threat: str = ""):
        brief = make_brief(software, source, window, threat)
        return Response(brief.pdf(), media_type="application/pdf", headers={
            "Content-Disposition": f'attachment; filename="{_brief_name(software)}.pdf"'})

    @app.get("/api/state")
    def get_state(source: str = "", window: int = WINDOW_DAYS, threat: str = ""):
        analysis = state.analysis(source, window, threat)
        catalog = state.catalog()
        families = sorted((s.as_dict() for s in catalog.software.values()),
                          key=lambda s: (s["kind"] in ("noise", "kit"), s["family"],
                                         s["parent"] != "", s["name"].lower()))
        return {
            "summary": analysis.summary(),
            "sources": state.store.sources(),
            "total": state.store.count(),
            "stacks": state.stacks(),
            "catalog": families,
            "kinds": list(KINDS),
            "threats": list(THREAT_TYPES),
            "home": str(state.home),
            "views": load_views(state.home),
            "health": feed_health(state.store, state.home, state.keys),
            "kev": state.kev().info() if state.kev() else None,
            "triage": {"statuses": list(TRIAGE_STATUSES), "counts": state.store.triage.counts()},
            "export_formats": list(EXPORT_FORMATS),
            "tlp": list(TLP),
        }

    @app.get("/api/software")
    def list_software(source: str = "", window: int = WINDOW_DAYS, threat: str = "",
                      weeks: int = CHART_WEEKS, hidden: bool = False):
        analysis = state.analysis(source, window, threat)
        rows = analysis.software_rows(include_hidden=hidden, chart_weeks=weeks)
        triaged = state.store.triage.statuses("software")
        for row in rows:
            row.update(state.exploit_summary(row["id"]))
            status = triaged.get(row["id"])
            row["triage"] = {"status": status[0], "owner": status[1]} if status else None
        return {"weeks": [w.isoformat() for w in analysis.weeks(weeks)], "software": rows}

    @app.get("/api/software/{software_id:path}")
    def software_detail(software_id: str, source: str = "", window: int = WINDOW_DAYS,
                        threat: str = "", weeks: int = CHART_WEEKS):
        analysis = state.analysis(source, window, threat)
        detail = analysis.detail(software_id, chart_weeks=weeks)
        if detail is None:
            raise HTTPException(404, f"{software_id} was not seen in the data")
        catalog = state.catalog()
        sw = catalog.get(software_id)
        kev = state.kev()
        detail["exploits"] = {
            "kev": kev.match(sw, catalog) if kev and sw else [],
            "cves": cve_links(sw),
            "disclosed": earliest_reference(sw),
            "kev_info": kev.info() if kev else None,
            "lag": software_lag(analysis, software_id, kev),
        }
        detail["detections"] = state.detections.list(software_id)
        if sw is not None and not sw.is_family:
            detail["detections"] += [d for d in state.detections.list(sw.family) if d["covers_children"]]
        return detail

    @app.get("/api/unmapped")
    def unmapped(source: str = "", window: int = WINDOW_DAYS, threat: str = "",
                 min_domains: int = 2, min_urls: int = 2):
        analysis = state.analysis(source, window, threat)
        patterns = analysis.unmapped(min_urls=max(1, min_urls), min_domains=max(1, min_domains))
        triaged = state.store.triage.statuses("path")
        for p in patterns:
            status = triaged.get(p["pattern"])
            p["triage"] = {"status": status[0], "owner": status[1]} if status else None
        return {"patterns": suggest(analysis, patterns, state.kev(), community=state.community)}

    @app.get("/api/search")
    def run_search(q: str = "", source: str = "", window: int = WINDOW_DAYS, threat: str = "",
                   limit: int = 200):
        analysis = state.analysis(source, window, threat)
        try:
            return search(analysis, q, limit=limit)
        except SearchError as error:
            raise HTTPException(400, str(error))

    def hunt_pack(software, stack, source, window, threat, include_active, web_root,
                  splunk_index, elastic_index):
        analysis = state.analysis(source, window, threat)
        statuses = HOT + (("active",) if include_active else ())
        stack_def = None
        if stack and not software:
            stack_def = find_stack(state.stacks(), stack)
            if stack_def is None:
                raise HTTPException(404, f"no stack named {stack}")
        options = {k: v for k, v in (("web_root", web_root), ("splunk_index", splunk_index),
                                     ("elastic_index", elastic_index)) if v}
        for key, value in options.items():
            if not all(c.isalnum() or c in "/._-*" for c in value) or value.startswith("-"):
                raise HTTPException(400, f"{key} may only contain letters, digits and / . _ - *")
        return build_pack(analysis, ids=software or None, stack=stack_def, statuses=statuses,
                          **options)

    @app.get("/api/hunt")
    def hunt(software: list = Query(default=[]), stack: str = "", source: str = "",
             window: int = WINDOW_DAYS, threat: str = "", active: bool = False,
             web_root: str = "", splunk_index: str = "", elastic_index: str = ""):
        pack = hunt_pack(software, stack, source, window, threat, active, web_root,
                         splunk_index, elastic_index)
        return {"title": pack.title, "targets": [t.as_dict() for t in pack.targets],
                "formats": [{"id": f, "title": FORMAT_TITLES[f]} for f in HUNT_FORMATS],
                "outputs": pack.render_all()}

    @app.get("/api/hunt.md")
    def hunt_markdown(software: list = Query(default=[]), stack: str = "", source: str = "",
                      window: int = WINDOW_DAYS, threat: str = "", active: bool = False,
                      web_root: str = "", splunk_index: str = "", elastic_index: str = ""):
        pack = hunt_pack(software, stack, source, window, threat, active, web_root,
                         splunk_index, elastic_index)
        return PlainTextResponse(pack.markdown(), media_type="text/markdown", headers={
            "Content-Disposition": 'attachment; filename="emthreat-hunt.md"'})

    @app.post("/api/import")
    async def import_feed(file: UploadFile = File(...), format: str = Form(""),
                          source: str = Form("phishtank")):
        fmt = format or guess_format(file.filename or "")
        if fmt not in FORMATS:
            raise HTTPException(400, f"format must be one of {FORMATS}")
        raw = await file.read(MAX_UPLOAD_BYTES + 1)
        if len(raw) > MAX_UPLOAD_BYTES:
            raise HTTPException(413, "file is larger than 200 MB")
        try:
            text = decode_bytes(raw)
            read, added = state.store.import_text(text, fmt, source=source.strip() or "phishtank")
        except (ValueError, OSError, EOFError) as error:
            raise HTTPException(400, f"could not read the file as {fmt}: {error}")
        return {"read": read, "added": added, "total": state.store.count()}

    # ---- feeds -----------------------------------------------------------
    # Keys are write-only through the API: responses show only where a value
    # is set ("env" or "file"), never the value.

    @app.get("/api/feeds")
    def list_feeds():
        return {"feeds": feed_overview(state.store, state.home, state.keys)}

    @app.get("/api/health")
    def health():
        kev = state.kev()
        return {**feed_health(state.store, state.home, state.keys),
                "kev": kev.info() if kev else None}

    @app.post("/api/kev/update")
    def update_kev():
        try:
            kev = download_kev(state.home)
        except KevError as error:
            raise HTTPException(502, str(error))
        state._kev_key = None
        return {"kev": kev.info()}

    @app.put("/api/keys/{feed}")
    def put_keys(feed: str, body: dict = Body(...)):
        if feed not in BY_NAME and feed != "ipinfo":
            raise HTTPException(404, f"unknown feed {feed}")
        allowed = {"token"} if feed == "ipinfo" else {f.name for f in BY_NAME[feed].fields}
        values = {k: str(v) for k, v in body.items() if k in allowed}
        if not values:
            raise HTTPException(400, f"expected one of: {', '.join(sorted(allowed))}")
        try:
            state.keys.set(feed, values)
        except ValueError as error:
            raise HTTPException(400, str(error))
        return {"feeds": feed_overview(state.store, state.home, state.keys)}

    @app.delete("/api/keys/{feed}")
    def delete_keys(feed: str):
        state.keys.remove(feed)
        return {"feeds": feed_overview(state.store, state.home, state.keys)}

    @app.post("/api/ingest")
    def ingest(body: dict = Body(default={})):
        names = [str(n) for n in body.get("feeds") or []]
        unknown = [n for n in names if n not in BY_NAME]
        if unknown:
            raise HTTPException(400, f"unknown feed(s): {', '.join(unknown)}")
        if not state.ingest_lock.acquire(blocking=False):
            raise HTTPException(409, "a fetch is already running")
        try:
            results = run_feeds(state.store, state.home, names=names or None,
                                force=bool(body.get("force")), resolve=bool(body.get("resolve")),
                                keys=state.keys)
        finally:
            state.ingest_lock.release()
        return {"results": results, "total": state.store.count(),
                "feeds": feed_overview(state.store, state.home, state.keys)}

    @app.get("/api/export.jsonl")
    def export(source: str = "", threat: str = ""):
        records = state.store.records(source=source or None, threat=threat or None)
        lines = (r.to_json() + "\n" for r in records)
        return StreamingResponse(lines, media_type="application/x-ndjson", headers={
            "Content-Disposition": 'attachment; filename="emthreat-records.jsonl"'})

    @app.put("/api/stacks/{name}")
    def put_stack(name: str, body: dict = Body(...)):
        software = [str(s) for s in body.get("software", [])]
        new_name = str(body.get("name") or name).strip()
        if not new_name:
            raise HTTPException(400, "stack name is empty")
        stacks = [s for s in state.stacks() if s["name"] not in (name, new_name)]
        stacks.append({"name": new_name, "software": software})
        state.save_stacks(stacks)
        return {"stacks": state.stacks()}

    @app.delete("/api/stacks/{name}")
    def delete_stack(name: str):
        state.save_stacks([s for s in state.stacks() if s["name"] != name])
        return {"stacks": state.stacks()}

    @app.put("/api/views/{name}")
    def put_view(name: str, body: dict = Body(...)):
        new_name = str(body.get("name") or name).strip()[:60]
        if not new_name:
            raise HTTPException(400, "view name is empty")
        view = {"name": new_name}
        for key in ("window", "source", "threat", "stack", "route"):
            view[key] = str(body.get(key) or "")[:200]
        views = [v for v in load_views(state.home) if v["name"] not in (name, new_name)]
        views.append(view)
        save_views(state.home, views)
        return {"views": load_views(state.home)}

    @app.delete("/api/views/{name}")
    def delete_view(name: str):
        save_views(state.home, [v for v in load_views(state.home) if v["name"] != name])
        return {"views": load_views(state.home)}

    @app.post("/api/labels")
    def add_label(body: dict = Body(...)):
        pattern = str(body.get("pattern", ""))
        software_id = str(body.get("software_id", "")).strip()
        name = (body.get("name") or "").strip() or None
        kind = (body.get("kind") or "").strip() or None
        catalog = state.catalog()
        family = software_id.split(":", 1)[0]
        if family not in catalog.software and not (name and kind):
            raise HTTPException(400, "a new software needs a name and a kind")
        try:
            saved = add_user_label(state.user_catalog, family, pattern,
                                   name=None if family in catalog.software else name,
                                   kind=None if family in catalog.software else kind,
                                   confidence=body.get("confidence") or "high",
                                   note=str(body.get("note") or ""))
            state.catalog()      # reload now so a broken file is reported here
        except CatalogError as error:
            raise HTTPException(400, str(error))
        return {"software_id": saved}

    # ---- phase 3: dashboard, report, kits, detections, lag, sharing -------------------

    def board(start, end, stack, source="", threat=""):
        analysis = state.analysis(source, WINDOW_DAYS, threat)
        picked = find_stack(state.stacks(), stack) if stack else None
        if stack and picked is None:
            raise HTTPException(404, f"no stack named {stack}")
        try:
            return dash.build(analysis, start or None, end or None, picked, state.store.triage,
                              state.detections, state.kev())
        except dash.DashboardError as error:
            raise HTTPException(400, str(error))

    @app.get("/api/dashboard")
    def get_dashboard(start: str = Query("", alias="from"), end: str = Query("", alias="to"),
                      stack: str = "", source: str = "", threat: str = ""):
        return board(start, end, stack, source, threat)

    @app.get("/api/dashboard/{key}.png")
    def dashboard_png(key: str, start: str = Query("", alias="from"), end: str = Query("", alias="to"),
                      stack: str = "", source: str = "", threat: str = "", scale: int = 1):
        try:
            c = dash.chart(board(start, end, stack, source, threat), key)
        except dash.DashboardError as error:
            raise HTTPException(404, str(error))
        return Response(dash.png(c, dpi=110 * max(1, min(scale, 3))), media_type="image/png",
                        headers={"Content-Disposition": f'inline; filename="emthreat-{key}.png"'})

    @app.get("/api/dashboard.pdf")
    def dashboard_pdf(start: str = Query("", alias="from"), end: str = Query("", alias="to"),
                      stack: str = "", source: str = "", threat: str = ""):
        b = dash.brief(board(start, end, stack, source, threat))
        return Response(b.pdf(), media_type="application/pdf",
                        headers={"Content-Disposition": 'attachment; filename="emthreat-dashboard.pdf"'})

    @app.get("/api/dashboard.md")
    def dashboard_md(start: str = Query("", alias="from"), end: str = Query("", alias="to"),
                     stack: str = "", source: str = "", threat: str = ""):
        b = dash.brief(board(start, end, stack, source, threat))
        return PlainTextResponse(b.markdown(), media_type="text/markdown", headers={
            "Content-Disposition": 'attachment; filename="emthreat-dashboard.md"'})

    @app.get("/api/report")
    def report_settings():
        import os
        from ..alerts import AlertError, AlertPolicy
        from ..report import ReportError, Schedule
        try:
            policy = AlertPolicy.load(state.home)
            schedule = Schedule.from_values(policy.report, policy.tz)
        except (AlertError, ReportError) as error:
            return {"schedule": None, "error": str(error), "smtp": bool(os.environ.get("EMTHREAT_SMTP"))}
        return {"schedule": schedule.describe() if schedule else None,
                "to": schedule.to if schedule else [], "error": None,
                "smtp": bool(os.environ.get("EMTHREAT_SMTP"))}

    @app.post("/api/report/send")
    def report_send(body: dict = Body(...)):
        from ..report import ReportError, default_sender, message, send, smtp_settings
        to = [str(t).strip() for t in (body.get("to") or []) if str(t).strip()]
        if not to or any("@" not in t for t in to) or len(to) > 50:
            raise HTTPException(400, "give one or more email addresses")
        try:
            settings = smtp_settings()
            msg = message(board(body.get("from") or "", body.get("to_date") or "", body.get("stack") or ""),
                          to, default_sender(settings))
            send(msg, settings)
        except ReportError as error:
            raise HTTPException(400, str(error))
        except Exception as error:      # smtplib, socket and ssl errors
            raise HTTPException(502, f"could not send: {error}")
        return {"sent": to}

    @app.get("/api/kits")
    def list_kits(source: str = "", window: int = WINDOW_DAYS, threat: str = ""):
        analysis = state.analysis(source, window, threat)
        found = state.kits(analysis)
        statuses = state.store.triage.statuses("kit")
        out = []
        for c in found:
            status = statuses.get(c["id"])
            out.append(dict(c, triage={"status": status[0], "owner": status[1]} if status else None))
        return {"kits": out, "files": len(state.kit_files.list())}

    @app.get("/api/kits/{kit_id}")
    def get_kit(kit_id: str, source: str = "", window: int = WINDOW_DAYS, threat: str = ""):
        for c in state.kits(state.analysis(source, window, threat)):
            if c["id"] == kit_id:
                return c
        raise HTTPException(404, f"no kit cluster {kit_id}")

    @app.post("/api/kits/files")
    async def add_kit_file(url: str = Form(...), file: UploadFile = File(None), md5: str = Form(""),
                           sha256: str = Form(""), request: Request = None):
        try:
            if file is not None:
                data = await file.read(MAX_UPLOAD_BYTES + 1)
                if len(data) > MAX_UPLOAD_BYTES:
                    raise HTTPException(413, "file too large")
                md5, sha256 = file_hashes(data)
                state.kit_files.add(url, md5, sha256, file.filename or "", len(data), "upload", who(request))
            else:
                state.kit_files.add(url, md5, sha256, "", None, "manual", who(request))
        except KitError as error:
            raise HTTPException(400, str(error))
        return {"md5": md5, "sha256": sha256}

    @app.get("/api/detections")
    def list_detections(software: str = ""):
        return {"detections": state.detections.list(software or None), "platforms": list(DETECTION_PLATFORMS)}

    @app.post("/api/detections")
    def add_detection(request: Request, body: dict = Body(...)):
        try:
            item = state.detections.add(body.get("software_id"), body.get("name"), body.get("platform"),
                                        body.get("reference") or "", bool(body.get("covers_children")),
                                        body.get("deployed_at") or None, who(request), body.get("notes") or "")
        except DetectionError as error:
            raise HTTPException(400, str(error))
        return {"detection": item}

    @app.delete("/api/detections/{detection_id}")
    def remove_detection(detection_id: int):
        try:
            state.detections.remove(detection_id)
        except DetectionError as error:
            raise HTTPException(404, str(error))
        return {"ok": True}

    @app.get("/api/coverage")
    def get_coverage(stack: str = "", source: str = "", window: int = WINDOW_DAYS, threat: str = ""):
        picked = find_stack(state.stacks(), stack) if stack else None
        return detection_coverage(state.analysis(source, window, threat), state.detections,
                                  picked["software"] if picked else None)

    @app.get("/api/lag")
    def get_lag(software: list = Query(default=[]), source: str = "", threat: str = ""):
        rows = lag_rows(state.analysis(source, WINDOW_DAYS, threat), state.kev(), ids=software or None)
        return {"rows": rows, "summary": lag_summary(rows)}

    @app.get("/api/share/packs")
    def share_packs():
        return {"packs": state.community.packs(), "default_k": SHARE_K}

    @app.get("/api/share/export")
    def share_export(k: int = SHARE_K, days: int = 90, producer: str = "", labels: bool = True,
                     kits: bool = True):
        from datetime import timedelta
        analysis = state.analysis("", WINDOW_DAYS, "")
        since = analysis.as_of - timedelta(days=max(1, days)) if analysis.as_of else None
        user = [{"path": fp.path, "software_id": fp.family, "confidence": fp.confidence}
                for fp in analysis.catalog.fingerprints if fp.user_defined] if labels else []
        try:
            pack = build_share_pack(analysis, since=since, k=k, producer=producer, labels=user, kits=kits)
        except ShareError as error:
            raise HTTPException(400, str(error))
        import json as _json
        return Response(_json.dumps(pack, indent=1), media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{pack["id"]}.json"'})

    @app.post("/api/share/import")
    async def share_import(file: UploadFile = File(...)):
        import json as _json
        data = await file.read(20 * 1024 * 1024 + 1)
        if len(data) > 20 * 1024 * 1024:
            raise HTTPException(413, "pack too large")
        try:
            pack = state.community.add(_json.loads(data.decode("utf-8")))
        except (ShareError, ValueError, UnicodeDecodeError) as error:
            raise HTTPException(400, f"not a valid pack: {error}")
        return {"pack": {"id": pack["id"], "patterns": len(pack["patterns"]), "labels": len(pack["labels"])},
                "packs": state.community.packs()}

    @app.delete("/api/share/packs/{pack_id}")
    def share_remove(pack_id: str):
        try:
            state.community.remove(pack_id)
        except ShareError as error:
            raise HTTPException(404, str(error))
        return {"packs": state.community.packs()}

    @app.get("/")
    def index():
        return FileResponse(STATIC / "index.html")

    app.mount("/static", StaticFiles(directory=STATIC), name="static")
    return app


def _brief_name(software):
    safe = "".join(c if c.isalnum() or c in "-_" else "-" for c in software)[:60]
    return f"emthreat-brief-{safe}" if software else "emthreat-weekly-brief"


def is_loopback(host):
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def run(host="127.0.0.1", port=8765, open_browser=True, home=None, auth=None, secure_cookies=False):
    '''
    Serves the GUI. Sign-in is required whenever it listens beyond this
    machine (or with auth=True), and refuses to start without an admin.
    '''
    import uvicorn
    auth = (not is_loopback(host)) if auth is None else auth
    app = create_app(home, auth=auth, secure_cookies=secure_cookies)
    if auth and app.state.emthreat.users.count() == 0:
        raise SystemExit("emthreat: error: team mode needs a user first: "
                         "emthreat users add NAME --role admin")
    if not auth and not is_loopback(host):
        raise SystemExit("emthreat: error: refusing to serve without sign-in on " + host)
    url = f"http://{'127.0.0.1' if host in ('0.0.0.0', '::') else host}:{port}/"
    if open_browser:
        import webbrowser
        threading.Timer(1.0, webbrowser.open, args=(url,)).start()
    print(f"EmThreat {'team server' if auth else 'GUI'} running at {url} (Ctrl+C to stop)")
    uvicorn.run(app, host=host, port=port, log_level="warning", proxy_headers=True)

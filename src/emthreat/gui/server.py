'''
The EmThreat GUI: a local web app served on 127.0.0.1.

Start it with ``emthreat gui``. The JSON API under /api is what the page in
``static/`` uses; it can also be scripted.
'''
import threading
from pathlib import Path

from ..analysis import CHART_WEEKS, WINDOW_DAYS, Analysis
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
from ..store import FORMATS, Store, decode_bytes, guess_format

try:
    from fastapi import Body, FastAPI, File, Form, HTTPException, Query, UploadFile
    from fastapi.responses import FileResponse, PlainTextResponse, StreamingResponse
    from fastapi.staticfiles import StaticFiles
except ImportError as error:  # pragma: no cover
    raise ImportError("The GUI needs extra packages: pip install 'emthreat[gui]'") from error

STATIC = Path(__file__).parent / "static"
MAX_UPLOAD_BYTES = 200 * 1024 * 1024


class State:
    '''Holds the store, the catalog and a cache of the last analyses.'''

    def __init__(self, home=None):
        self.home = Path(home) if home else data_home()
        self.store = Store(self.home / "history.db")
        self.keys = KeyStore(self.home)
        self.ingest_lock = threading.Lock()
        self.user_catalog = self.home / "user_catalog.toml"
        self.lock = threading.Lock()
        self._catalog = None
        self._catalog_key = None
        self._cache = {}
        self._kev = None
        self._kev_key = None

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

    # ---- stacks --------------------------------------------------------

    def stacks(self):
        return load_stacks(self.home)

    def save_stacks(self, stacks):
        save_stacks(self.home, stacks)


def create_app(home=None):
    state = State(home)
    app = FastAPI(title="EmThreat", docs_url="/api/docs", redoc_url=None)
    app.state.emthreat = state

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
        }

    @app.get("/api/software")
    def list_software(source: str = "", window: int = WINDOW_DAYS, threat: str = "",
                      weeks: int = CHART_WEEKS, hidden: bool = False):
        analysis = state.analysis(source, window, threat)
        rows = analysis.software_rows(include_hidden=hidden, chart_weeks=weeks)
        for row in rows:
            row.update(state.exploit_summary(row["id"]))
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
        }
        return detail

    @app.get("/api/unmapped")
    def unmapped(source: str = "", window: int = WINDOW_DAYS, threat: str = "",
                 min_domains: int = 2, min_urls: int = 2):
        analysis = state.analysis(source, window, threat)
        patterns = analysis.unmapped(min_urls=max(1, min_urls), min_domains=max(1, min_domains))
        return {"patterns": suggest(analysis, patterns, state.kev())}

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

    @app.get("/")
    def index():
        return FileResponse(STATIC / "index.html")

    app.mount("/static", StaticFiles(directory=STATIC), name="static")
    return app


def run(host="127.0.0.1", port=8765, open_browser=True, home=None):
    import uvicorn
    url = f"http://{host}:{port}/"
    if open_browser:
        import webbrowser
        threading.Timer(1.0, webbrowser.open, args=(url,)).start()
    print(f"EmThreat GUI running at {url} (Ctrl+C to stop)")
    uvicorn.run(create_app(home), host=host, port=port, log_level="warning")

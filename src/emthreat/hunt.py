'''
hunt.py

Turns what is trending in phishing URLs into hunts on your own
infrastructure. A phishing URL such as

    http://victim.example/vendor/phpunit/phpunit/src/Util/login.php

says that sites running an exposed PHPUnit are being compromised to host
phishing pages. The same paths are what an attacker requests when probing
your servers, and what a phishing kit dropped on your servers would be
served from. A hunt pack gives, for the software you pick:

- web server log queries for Splunk (SPL), Microsoft Sentinel (KQL, ASIM or
  IIS) and Elastic (ES|QL) that group requests to those paths per server and
  rank them: a 2xx answer to a POST first (exploited, or a kit receiving
  credentials), then any 2xx (the path exists on your server), then probes
  that are rising against your own baseline, then plain probing,
- Sigma rules for the same, for any SIEM a Sigma backend supports,
- YARA rules: one per software for log archives, and one for web roots that
  looks for phishing kit pages imitating the brands this software's
  compromised sites were used against,
- find commands that list those folders under a web root, and files in them
  changed since the trend began,
- a plain regex for grep or any other log search.

Everything that ends up in a rule comes from phishing feeds, which attackers
write, so paths, file names and brands are reduced to a small safe character
set before they are used, and dropped if they do not fit.
'''
import re
import uuid
from collections import Counter
from dataclasses import dataclass, field
from datetime import timedelta
from urllib.parse import urlsplit

from .catalog import HIGH, KIT, NOISE, split_path

FORMATS = ("splunk", "sentinel", "sentinel-iis", "elastic", "sigma", "yara", "find", "regex")
FORMAT_TITLES = {
    "splunk": "Splunk (SPL)",
    "sentinel": "Microsoft Sentinel (KQL, ASIM web sessions)",
    "sentinel-iis": "Microsoft Sentinel (KQL, IIS logs)",
    "elastic": "Elastic (ES|QL)",
    "sigma": "Sigma rules",
    "yara": "YARA rules",
    "find": "Web root check (find)",
    "regex": "Regex for grep or log search",
}
HOT = ("new", "emerging")
BASELINE_WEEKS = 4
MAX_NEEDLES = 40
NAMESPACE = uuid.UUID("6f1d3c52-6a0e-4c63-9a4e-6b8f4a1f2e10")   # Sigma rule ids

_NEEDLE = re.compile(r"[a-z0-9._~-]+(/[a-z0-9._~-]+)*/")
_FILE = re.compile(r"[A-Za-z0-9._-]{1,64}\.[A-Za-z0-9]{1,8}")
_BRAND = re.compile(r"[A-Za-z0-9][A-Za-z0-9 .&'-]{1,38}[A-Za-z0-9.]")
_UNSAFE_TEXT = re.compile(r"[\x00-\x1f\x7f\"'`\\$|;]+")
GENERIC_TARGETS = {"other", "unknown", "generic", "none", "n/a", "-"}


@dataclass
class Target:
    '''One software to hunt for.'''
    id: str
    name: str
    kind: str = ""
    status: str = ""
    recent_domains: int = 0
    baseline_avg: float = 0.0
    first_seen: object = None
    needles: list = field(default_factory=list)     # "vendor/phpunit/", lower case
    files: list = field(default_factory=list)       # kit file names seen beneath them
    brands: list = field(default_factory=list)
    references: list = field(default_factory=list)  # (title, url)

    def as_dict(self):
        return {"id": self.id, "name": self.name, "kind": self.kind, "status": self.status,
                "recent_domains": self.recent_domains, "baseline_avg": self.baseline_avg,
                "first_seen": self.first_seen.isoformat() if self.first_seen else None,
                "needles": ["/" + n for n in self.needles], "files": self.files,
                "brands": self.brands,
                "references": [{"title": t, "url": u} for t, u in self.references]}


# ---- choosing what to hunt for --------------------------------------------

def expand(analysis, ids, statuses=HOT):
    '''
    Software ids to hunt for. A platform (a family with plugins, themes or
    components) stands for those of its children whose status is in
    `statuses`, because the platform's own paths (wp-content/, wp-admin/)
    are on every site that runs it and would only find normal traffic. A
    family without children seen in the data is kept as it is.
    '''
    catalog = analysis.catalog
    out = []
    for sid in ids:
        sw = catalog.get(sid)
        if sw is not None and sw.is_family:
            children = [c for c in analysis.stats
                        if c != sid and c.startswith(sid + ":")
                        and analysis.status(analysis.stats[c]) in statuses]
            if children:
                children.sort(key=lambda c: -len(analysis.stats[c].recent_domains))
                out.extend(children)
                continue
            if any(c.startswith(sid + ":") for c in analysis.stats):
                continue        # has children, but none of them is hot
        out.append(sid)
    seen = set()
    return [s for s in out if not (s in seen or seen.add(s))]


def hot_software(analysis, statuses=HOT):
    '''Every software (not noise or kit folders) whose status is in `statuses`.'''
    return [r["id"] for r in analysis.software_rows() if r["status"] in statuses]


def stack_software(analysis, software_ids, statuses=HOT):
    '''
    The items of a stack worth hunting for: those in `statuses`, a platform's
    hot children included, most domains in the window first.
    '''
    picked = set(software_ids)
    rows = [r for r in analysis.software_rows()
            if (r["id"] in picked or r["family"] in picked) and r["status"] in statuses]
    return [r["id"] for r in rows]


def build_targets(analysis, ids, expand_families=True, statuses=HOT):
    ids = expand(analysis, ids, statuses) if expand_families else list(ids)
    targets = []
    for sid in ids:
        target = _target(analysis, sid)
        if target is not None and target.needles:
            targets.append(target)
    return targets


def _target(analysis, sid):
    catalog = analysis.catalog
    sw = catalog.get(sid)
    if sw is not None and sw.kind in (NOISE, KIT):
        return None
    stat = analysis.stats.get(sid)
    target = Target(id=sid, name=safe_text(sw.name if sw else sid) or sid,
                    kind=sw.kind if sw else "")
    if sw is not None:
        target.references = [(safe_text(r.title), r.url) for r in sw.references
                             if r.url.startswith("https://")]
    needles = Counter()
    files = Counter()
    brands = Counter()
    if stat is not None:
        row = analysis.software_row(sid, [])
        target.status = row["status"]
        target.recent_domains = row["recent_domains"]
        target.baseline_avg = row["baseline_avg"]
        target.first_seen = stat.first_seen
        for index in stat.urls:
            parsed = analysis.parsed[index]
            for m in parsed.matches:
                if m.software != sid and m.family != sid:
                    continue
                if m.software != sid and m.fingerprint.child:
                    continue    # a child's path; the child is hunted for on its own
                if m.fingerprint.confidence != HIGH:
                    continue
                needle = m.fingerprint.path.lower().replace("{name}", m.captured.lower())
                if safe_needle(needle):
                    needles[needle] += 1
                    name = _file_name(parsed.url)
                    if name:
                        files[name] += 1
            if parsed.target and safe_brand(parsed.target):
                brands[parsed.target.strip()] += 1
    if stat is None and sw is not None:
        # Not seen in the data (a stack item that is quiet everywhere): hunt
        # with the catalog's own fixed paths, so a stack can be checked ahead.
        for fp in catalog.fingerprints_for(sid):
            if fp.confidence == HIGH and "{name}" not in fp.path and safe_needle(fp.path.lower()):
                needles[fp.path.lower()] += 1
    target.needles = minimal_needles([n for n, _ in needles.most_common()])[:MAX_NEEDLES]
    target.files = [f for f, _ in files.most_common(10)]
    target.brands = [b for b, _ in brands.most_common(12) if b.lower() not in GENERIC_TARGETS]
    return target


def _file_name(url):
    try:
        last = urlsplit(url if "://" in url else "http://" + url).path.rsplit("/", 1)[-1]
    except ValueError:
        return None
    return last if _FILE.fullmatch(last) else None


def minimal_needles(needles):
    '''Drops a needle when a shorter one in the list is inside it.'''
    ordered = sorted(set(needles), key=lambda n: (len(n), n))
    kept = []
    for n in ordered:
        if not any(("/" + k) in ("/" + n) for k in kept):
            kept.append(n)
    rank = {n: i for i, n in enumerate(needles)}
    return sorted(kept, key=lambda n: rank.get(n, 0))


def safe_needle(needle):
    return bool(_NEEDLE.fullmatch(needle)) and len(needle) <= 200


def safe_brand(brand):
    return bool(_BRAND.fullmatch(brand.strip()))


def safe_text(text):
    return _UNSAFE_TEXT.sub(" ", str(text)).strip()[:120]


# ---- the pack ------------------------------------------------------------

@dataclass
class HuntPack:
    targets: list
    title: str = "EmThreat hunt"
    window_days: int = 7
    baseline_weeks: int = BASELINE_WEEKS
    as_of: object = None          # date the trend data runs to
    splunk_index: str = "*"
    elastic_index: str = "logs-*"
    web_root: str = "/var/www"

    @property
    def lookback_days(self):
        return self.window_days + 7 * self.baseline_weeks

    @property
    def date(self):
        return (self.as_of.date() if hasattr(self.as_of, "date") else self.as_of).isoformat() \
            if self.as_of else ""

    def labelled(self):
        '''(needle, software name) for every needle, most important first.'''
        out = []
        for t in self.targets:
            out.extend((n, t.name) for n in t.needles)
        return out

    def brands(self):
        counts = Counter()
        for t in self.targets:
            for b in t.brands:
                counts[b] += 1
        return [b for b, _ in counts.most_common(20)]

    def render(self, fmt):
        if fmt not in FORMATS:
            raise ValueError(f"format must be one of {', '.join(FORMATS)}")
        if not self.targets:
            return ""
        return {
            "splunk": self.splunk, "sentinel": self.sentinel,
            "sentinel-iis": lambda: self.sentinel(iis=True), "elastic": self.elastic,
            "sigma": self.sigma, "yara": self.yara, "find": self.find, "regex": self.regex,
        }[fmt]()

    def render_all(self):
        return {fmt: self.render(fmt) for fmt in FORMATS}

    def markdown(self):
        lines = [f"# {self.title}", ""]
        if self.as_of:
            lines += [f"Trend data up to {self.date}; window {self.window_days} days.", ""]
        for t in self.targets:
            status = f" ({t.status}, {t.recent_domains} domains in the window)" if t.status else ""
            lines.append(f"- {t.name}{status}: " + ", ".join("/" + n for n in t.needles))
        fences = {"splunk": "spl", "sentinel": "kql", "sentinel-iis": "kql", "elastic": "esql",
                  "sigma": "yaml", "yara": "yara", "find": "sh", "regex": ""}
        for fmt in FORMATS:
            lines += ["", f"## {FORMAT_TITLES[fmt]}", "", "````" + fences[fmt],
                      self.render(fmt).rstrip(), "````"]
        return "\n".join(lines) + "\n"

    # ---- regex -----------------------------------------------------------

    def regex(self):
        parts = [("/" + n).replace(".", "\\.") for n, _ in self.labelled()]
        return "(?i)(" + "|".join(parts) + ")\n"

    # ---- Splunk ------------------------------------------------------------

    def splunk(self):
        needles = self.labelled()
        search = " OR ".join(f'uri_path="*/{n}*"' for n, _ in needles)
        case = ", ".join(f'match(path, "{_bracket_regex("/" + n)}"), "{name}"'
                         for n, name in needles)
        w, b = self.window_days, self.baseline_weeks
        return "\n".join([
            f"```{self.title}. Generated by EmThreat"
            f"{' on trend data up to ' + self.date if self.date else ''}.",
            "Fields are CIM Web names (uri_path, src, dest, status, http_method); raw",
            "access_combined fields (clientip, method, host) are used when those are missing.",
            "Ranked: critical, high, medium, low.```",
            f"index={self.splunk_index} earliest=-{self.lookback_days}d ({search})",
            "| eval path=lower(uri_path), dest=coalesce(dest, host), src=coalesce(src, clientip), "
            "http_method=coalesce(http_method, method)",
            f"| eval emthreat_software=case({case}, true(), \"other\")",
            f"| eval status=tonumber(status), method=upper(http_method), "
            f"recent=if(_time>=relative_time(now(), \"-{w}d\"), 1, 0)",
            "| stats count AS requests, sum(recent) AS recent_requests, dc(src) AS sources, "
            "values(status) AS statuses, "
            "sum(eval(if(status>=200 AND status<300, 1, 0))) AS ok_2xx, "
            "sum(eval(if(status>=200 AND status<300 AND method=\"POST\", 1, 0))) AS ok_post, "
            "min(_time) AS first_seen, max(_time) AS last_seen BY dest, emthreat_software",
            f"| eval baseline_per_week=round((requests-recent_requests)/{b}, 2), "
            f"recent_per_week=round(recent_requests*7/{w}, 2), "
            "change=round((recent_per_week+1)/(baseline_per_week+1), 1)",
            "| eval finding=case("
            "ok_post>0, \"critical: 2xx answer to a POST (exploited, or a kit receiving credentials)\", "
            "ok_2xx>0, \"high: the path exists on this server and answers 2xx\", "
            "recent_requests>=5 AND change>=2, \"medium: probes rising against your own baseline\", "
            "true(), \"low: probing, nothing served\")",
            "| convert ctime(first_seen) ctime(last_seen)",
            "| sort - ok_post - ok_2xx - change",
            "| table finding, dest, emthreat_software, requests, recent_requests, "
            "baseline_per_week, change, sources, ok_2xx, ok_post, statuses, first_seen, last_seen",
        ]) + "\n"

    # ---- Sentinel ----------------------------------------------------------

    def sentinel(self, iis=False):
        needles = self.labelled()
        w, b = self.window_days, self.baseline_weeks
        header = [f"// {self.title}. Generated by EmThreat"
                  + (f" on trend data up to {self.date}." if self.date else ".")]
        if iis:
            source = [
                f"let lookback = {self.lookback_days}d;",
                f"let window = {w}d;",
                "W3CIISLog",
                "| where TimeGenerated >= ago(lookback)",
                "| extend Path = tolower(csUriStem), SrcIpAddr = cIP, Status = toint(scStatus),",
                "         Method = toupper(csMethod), Server = strcat(Computer, \" \", sSiteName)",
            ]
        else:
            header.append("// Uses the ASIM web session parser, which covers most web server, "
                          "proxy and WAF sources.")
            source = [
                f"let lookback = {self.lookback_days}d;",
                f"let window = {w}d;",
                "_Im_WebSession(starttime = ago(lookback))",
                "| extend Path = tolower(Url), Status = toint(EventResultDetails),",
                "         Method = toupper(HttpRequestMethod), Server = coalesce(DstHostname, "
                "tostring(DstIpAddr), Dvc)",
            ]
        where = " or ".join(f'Path contains "/{n}"' for n, _ in needles)
        case = ", ".join(f'Path contains "/{n}", "{name}"' for n, name in needles)
        return "\n".join(header + source + [
            f"| where {where}",
            f"| extend Software = case({case}, \"other\"), Recent = TimeGenerated >= ago(window)",
            "| summarize Requests = count(), RecentRequests = countif(Recent), "
            "Sources = dcount(SrcIpAddr), Statuses = make_set(Status, 20),",
            "    Ok2xx = countif(Status between (200 .. 299)), "
            "OkPost = countif(Status between (200 .. 299) and Method == \"POST\"),",
            "    FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by Server, Software",
            f"| extend BaselinePerWeek = round(todouble(Requests - RecentRequests) / {b}, 2),",
            f"         RecentPerWeek = round(todouble(RecentRequests) * 7 / {w}, 2)",
            "| extend Change = round((RecentPerWeek + 1) / (BaselinePerWeek + 1), 1)",
            "| extend Finding = case(",
            "    OkPost > 0, \"critical: 2xx answer to a POST (exploited, or a kit receiving credentials)\",",
            "    Ok2xx > 0, \"high: the path exists on this server and answers 2xx\",",
            "    RecentRequests >= 5 and Change >= 2, \"medium: probes rising against your own baseline\",",
            "    \"low: probing, nothing served\")",
            "| sort by OkPost desc, Ok2xx desc, Change desc",
            "| project Finding, Server, Software, Requests, RecentRequests, BaselinePerWeek, Change, "
            "Sources, Ok2xx, OkPost, Statuses, FirstSeen, LastSeen",
        ]) + "\n"

    # ---- Elastic -----------------------------------------------------------

    def elastic(self):
        needles = self.labelled()
        w, b = self.window_days, self.baseline_weeks
        where = " OR ".join(f'path LIKE "*/{n}*"' for n, _ in needles)
        case = ", ".join(f'path LIKE "*/{n}*", "{name}"' for n, name in needles)
        ok = "http.response.status_code >= 200 AND http.response.status_code < 300"
        return "\n".join([
            f"// {self.title}. Generated by EmThreat"
            + (f" on trend data up to {self.date}." if self.date else ".")
            + " ECS field names.",
            f"FROM {self.elastic_index}",
            f"| WHERE @timestamp >= NOW() - {self.lookback_days} days",
            "| EVAL path = TO_LOWER(url.path)",
            f"| WHERE {where}",
            f"| EVAL software = CASE({case}, \"other\"),",
            f"       recent = CASE(@timestamp >= NOW() - {w} days, 1, 0),",
            f"       ok = CASE({ok}, 1, 0),",
            f"       ok_post = CASE({ok} AND TO_UPPER(http.request.method) == \"POST\", 1, 0)",
            "| STATS requests = COUNT(*), recent_requests = SUM(recent), "
            "sources = COUNT_DISTINCT(source.ip), ok_2xx = SUM(ok), ok_post = SUM(ok_post),",
            "        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, software",
            f"| EVAL baseline_per_week = (requests - recent_requests) / {b}.0,",
            f"       recent_per_week = recent_requests * 7.0 / {w}",
            "| EVAL change = (recent_per_week + 1) / (baseline_per_week + 1)",
            "| EVAL finding = CASE(",
            "    ok_post > 0, \"critical: 2xx answer to a POST (exploited, or a kit receiving credentials)\",",
            "    ok_2xx > 0, \"high: the path exists on this server and answers 2xx\",",
            "    recent_requests >= 5 AND change >= 2, \"medium: probes rising against your own baseline\",",
            "    \"low: probing, nothing served\")",
            "| SORT ok_post DESC, ok_2xx DESC, change DESC",
            "| KEEP finding, host.name, software, requests, recent_requests, baseline_per_week, "
            "change, sources, ok_2xx, ok_post, first_seen, last_seen",
        ]) + "\n"

    # ---- Sigma -------------------------------------------------------------

    def sigma(self):
        paths = ["/" + n for n, _ in self.labelled()]
        refs = []
        for t in self.targets:
            refs.extend(u for _, u in t.references if u not in refs)
        names = ", ".join(t.name for t in self.targets)
        hot = any(t.status in HOT for t in self.targets)
        key = "|".join(sorted(t.id for t in self.targets))
        docs = []
        for suffix, title, extra, level, description in (
            ("probe", "requests to", None, "medium" if hot else "low",
             "Requests for paths of software that phishing feeds show being compromised to host "
             "phishing pages. Probing is expected on the internet; compare against your baseline."),
            ("served", "2xx answers for", ("sc-status", [200, 201, 204, 206]),
             "high" if hot else "medium",
             "Your server answered 2xx for a path of software that phishing feeds show being "
             "compromised. The path exists here: check whether it should, and whether a phishing "
             "kit was dropped in it."),
        ):
            lines = [
                f"title: 'EmThreat: {title} software trending in phishing ({_yaml_text(names)})'",
                f"id: {uuid.uuid5(NAMESPACE, key + '|' + suffix)}",
                "status: experimental",
                f"description: '{_yaml_text(description)}'",
            ]
            if refs:
                lines.append("references:")
                lines += [f"    - '{_yaml_text(u)}'" for u in refs]
            lines += ["author: EmThreat"]
            if self.date:
                lines.append(f"date: {self.date}")
            lines += [
                "tags:",
                "    - attack.initial-access",
                "    - attack.t1190",
                "    - attack.resource-development",
                "    - attack.t1584.004",
                "logsource:",
                "    category: webserver",
                "detection:",
                "    selection:",
                "        cs-uri-stem|contains:",
            ]
            lines += [f"            - '{p}'" for p in paths]
            if extra:
                lines.append(f"        {extra[0]}:")
                lines += [f"            - {v}" for v in extra[1]]
            lines += [
                "    condition: selection",
                "falsepositives:",
                "    - The software is legitimately installed and used on this server",
                f"level: {level}",
            ]
            docs.append("\n".join(lines))
        return "\n---\n".join(docs) + "\n"

    # ---- YARA --------------------------------------------------------------

    def yara(self):
        rules = [f"// {self.title}. Generated by EmThreat"
                 + (f" on trend data up to {self.date}." if self.date else ".")]
        used = set()
        for t in self.targets:
            name = _rule_name("EmThreat_Logs_", t.id, used)
            meta = [("description", f"Web server log lines requesting {t.name} paths seen on "
                                    "phishing URLs. Scan access logs: yara -r rules.yar /var/log/nginx/"),
                    ("author", "EmThreat")]
            if self.date:
                meta.append(("date", self.date))
            if t.status:
                meta.append(("emthreat_status", t.status))
            meta += [("reference", u) for _, u in t.references[:3]]
            strings = [f'$p{i} = "/{n}" ascii wide nocase' for i, n in enumerate(t.needles)]
            rules.append(_yara_rule(name, meta, strings, "any of ($p*)"))
        brands = self.brands()
        if brands:
            name = _rule_name("EmThreat_PhishKit_", "trending_brands", used)
            meta = [("description", "Page or script in a web root that names a brand phished from "
                                    "these compromised sites and collects or sends credentials. "
                                    "Scan web roots: yara -r rules.yar /var/www/"),
                    ("author", "EmThreat"),
                    ("brands", ", ".join(brands))]
            if self.date:
                meta.append(("date", self.date))
            strings = [f'$b{i} = "{_yara_str(b)}" ascii wide nocase' for i, b in enumerate(brands)]
            strings += [
                '$cred0 = "type=\\"password\\"" ascii wide nocase',
                '$cred1 = "type=password" ascii wide nocase',
                "$cred2 = \"$_POST\" ascii",
                "$cred3 = \"$_REQUEST\" ascii",
                '$exfil0 = "api.telegram.org/bot" ascii wide nocase',
                '$exfil1 = "mail(" ascii',
                '$exfil2 = "file_put_contents(" ascii',
                '$exfil3 = "fwrite(" ascii',
                '$exfil4 = "REMOTE_ADDR" ascii',
                '$exfil5 = "discord.com/api/webhooks" ascii wide nocase',
            ]
            condition = ("filesize < 2MB and any of ($b*) and any of ($cred*) and any of ($exfil*)")
            rules.append(_yara_rule(name, meta, strings, condition))
        return "\n\n".join(rules) + "\n"

    # ---- find ----------------------------------------------------------------

    def find(self):
        root = self.web_root
        dirs = [n.rstrip("/") for n, _ in self.labelled()]
        match = " -o ".join(f"-ipath '*/{d}'" for d in dirs)
        inside = " -o ".join(f"-ipath '*/{d}/*'" for d in dirs)
        lines = [
            f"# {self.title}. Generated by EmThreat"
            + (f" on trend data up to {self.date}." if self.date else "."),
            "# Folders of the trending software under your web root. Any hit means the software",
            "# (or a copy of its path) is on this server: check that it should be and is patched.",
            f"find {root} \\( {match} \\) -prune -print",
        ]
        since = min((t.first_seen for t in self.targets if t.first_seen), default=None)
        if since is not None:
            start = (since - timedelta(days=7)).date().isoformat()
            lines += [
                "",
                f"# Files inside them changed since a week before the trend began ({start}):",
                "# new .php or .html files here are how phishing kits arrive.",
                f"find {root} -type f -newermt {start} \\( {inside} \\) -print",
            ]
        files = []
        for t in self.targets:
            files.extend(f for f in t.files if f not in files and not f.lower().startswith("index."))
        if files:
            names = " -o ".join(f"-name '{f}'" for f in files[:10])
            lines += [
                "",
                "# File names the phishing pages on compromised sites used, anywhere under the root:",
                f"find {root} -type f \\( {names} \\) -newermt "
                f"{(since - timedelta(days=7)).date().isoformat() if since else '2000-01-01'} -print",
            ]
        return "\n".join(lines) + "\n"


def _bracket_regex(text):
    # A regex with no backslashes, so it survives SPL string quoting unchanged:
    # the only special characters a safe needle can contain are "." and "~".
    return text.replace(".", "[.]").replace("~", "[~]")


def _yaml_text(text):
    return str(text).replace("'", "''")


def _yara_str(text):
    return str(text).replace("\\", "\\\\").replace('"', '\\"')


def _rule_name(prefix, text, used):
    base = prefix + re.sub(r"[^A-Za-z0-9_]+", "_", text).strip("_")[:100]
    name, i = base, 2
    while name in used:
        name = f"{base}_{i}"
        i += 1
    used.add(name)
    return name


def _yara_rule(name, meta, strings, condition):
    lines = [f"rule {name}", "{", "    meta:"]
    lines += [f'        {k} = "{_yara_str(v)}"' for k, v in meta]
    lines += ["    strings:"] + [f"        {s}" for s in strings]
    lines += ["    condition:", f"        {condition}", "}"]
    return "\n".join(lines)


def build_pack(analysis, ids=None, stack=None, title=None, statuses=HOT, **options):
    '''
    Builds a HuntPack. With `ids`, hunts for those software (platforms stand
    for their hot children). With `stack` ({"name", "software"}), hunts for
    the stack's hot items. With neither, for everything new or emerging.
    '''
    if ids:
        targets = build_targets(analysis, ids, statuses=statuses)
        default_title = "EmThreat hunt: " + ", ".join(t.name for t in targets[:3]) \
            + (f" and {len(targets) - 3} more" if len(targets) > 3 else "")
    elif stack is not None:
        targets = build_targets(analysis, stack_software(analysis, stack["software"], statuses),
                                expand_families=False)
        default_title = f"EmThreat hunt: stack {safe_text(stack['name'])}"
    else:
        targets = build_targets(analysis, hot_software(analysis, statuses), expand_families=False)
        default_title = "EmThreat hunt: software new or emerging in phishing"
    return HuntPack(targets=targets, title=safe_text(title) if title else default_title,
                    window_days=analysis.window_days, as_of=analysis.as_of, **options)

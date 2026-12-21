'''
kits.py

Phishing-kit clustering. The UAB paper's authors proposed grouping
phishing sites by the MD5 of the kit they run, to reveal common actors.
Feeds do not carry kit files, so EmThreat clusters on two signals:

1. Kit path signature. The part of a URL's path after the compromised
   software's folder (after wp-content/plugins/<name>/, for example) is the
   kit's own folder tree and file name. Segments that look random or
   victim-specific (hex runs, long numbers, tokens, email addresses) become
   "*", so "/wp-content/plugins/x/ourtime/0d3f9a12/login.php" and
   "/components/com_y/ourtime/77ab01ce/login.php" share the signature
   "ourtime/*/login.php". A signature seen on at least MIN_DOMAINS domains is
   a candidate kit.
2. Kit file hashes. When an analyst downloads a kit archive or page from a
   site (``emthreat kits hash``) or imports hashes from elsewhere (a
   URLhaus payload list, a sandbox report), sites with the same MD5 or
   SHA-256 are the same kit.

Signatures that share most of their domains (Jaccard >= MERGE_OVERLAP), or
that share a domain with a hashed file, are merged into one cluster: the
same kit deployed under slightly different paths. Each cluster gets a
stable id from its main signature, so the team can confirm it by hand
(triage kind "kit").
'''
import csv
import hashlib
import io
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from urllib.parse import urlsplit

from .analysis import week_start
from .catalog import KIT, NOISE

MIN_DOMAINS = 3
MIN_SEGMENTS = 2
MAX_SEGMENTS = 5
MERGE_OVERLAP = 0.5

_HEX = re.compile(r"[0-9a-f]{8,}")
_NUM = re.compile(r"\d{3,}")
_MIXED = re.compile(r"(?=(?:.*\d){4})(?=.*[a-z])[a-z0-9]{12,}")
_TRANSITION = re.compile(r"(?<=\d)(?=[a-z])|(?<=[a-z])(?=\d)")
_HASH = {"md5": re.compile(r"[0-9a-f]{32}"), "sha256": re.compile(r"[0-9a-f]{64}")}

# File and folder names too common to identify a kit on their own.
GENERIC = {
    "index.php", "index.html", "index.htm", "login.php", "login.html", "home.php", "default.aspx",
    "admin", "login", "images", "img", "css", "js", "files", "file", "uploads", "upload", "tmp",
    "temp", "cache", "assets", "static", "includes", "include", "lib", "data", "public", "wp-login.php",
    "secure", "account", "verify", "update", "*",
}

SCHEMA = '''
CREATE TABLE IF NOT EXISTS kit_files (
    id         INTEGER PRIMARY KEY,
    md5        TEXT NOT NULL DEFAULT '',
    sha256     TEXT NOT NULL DEFAULT '',
    url        TEXT NOT NULL,
    domain     TEXT NOT NULL,
    file_name  TEXT NOT NULL DEFAULT '',
    size       INTEGER,
    source     TEXT NOT NULL DEFAULT '',
    added_at   TEXT NOT NULL,
    added_by   TEXT NOT NULL DEFAULT '',
    UNIQUE (url, md5, sha256)
);
CREATE INDEX IF NOT EXISTS kit_files_md5 ON kit_files (md5);
'''


class KitError(ValueError):
    pass


# ---- signatures ------------------------------------------------------------------

def _random(s):
    # Hex runs, long numbers, long tokens with digits, and short tokens where
    # digits and letters alternate ("c2zkh5xfg"; not "office365").
    return bool(_HEX.fullmatch(s) or _NUM.fullmatch(s) or _MIXED.fullmatch(s)
                or (len(s) >= 6 and s.isalnum() and len(_TRANSITION.findall(s)) >= 3))


def normalize_segment(segment):
    s = segment.lower()
    if "@" in s or len(s) > 40 or _random(s):
        return "*"
    stem, dot, ext = s.rpartition(".")
    if dot and _random(stem):
        return "*." + ext
    return s


def _segments(url):
    try:
        path = urlsplit(url if "://" in url else "http://" + url).path
    except ValueError:
        return []
    return [s for s in path.split("/") if s]


def _software_end(row, segments):
    '''Index just past the deepest catalog fingerprint in the path.'''
    lowered = [s.lower() for s in segments]
    end = 0
    for m in row.matches:
        regexes = m.fingerprint.segments
        n = len(regexes)
        starts = [0] if m.fingerprint.anchored else range(len(lowered) - n + 1)
        for start in starts:
            if all(start + i < len(lowered) and regexes[i].fullmatch(lowered[start + i])
                   for i in range(n)):
                end = max(end, start + n)
                break
    return end


def signature(row, kit_families=()):
    '''The kit signature of a parsed row, or "" when it has none worth clustering.'''
    segments = _segments(row.url)
    if any(m.family in kit_families for m in row.matches):
        tail = segments          # a catalogued kit: its whole tree is the signature
    else:
        end = _software_end(row, segments)
        prefix = {s.lower() for s in segments[:end]}
        tail = segments[end:]
        # vendor/phpunit/phpunit/...: a repeat of the software's own folder
        # names is still the software, not a kit.
        while tail and tail[0].lower() in prefix:
            tail = tail[1:]
    tail = [normalize_segment(s) for s in tail][:MAX_SEGMENTS]
    while tail and tail[-1] == "*":
        tail.pop()
    if len(tail) < MIN_SEGMENTS or all(s in GENERIC or s.startswith("*.") for s in tail):
        return ""
    return "/".join(tail)


# ---- clustering ------------------------------------------------------------------

def cluster_id(main_signature):
    return "kit-" + hashlib.sha1(main_signature.encode("utf-8")).hexdigest()[:10]


def clusters(analysis, files=(), min_domains=MIN_DOMAINS, since=None, until=None, samples=8):
    '''
    Returns kit clusters, biggest first. `files` are kit file records
    (KitFiles.list()). `since`/`until` (datetimes) limit the rows used.
    '''
    kit_families = {sid for sid, sw in analysis.catalog.software.items() if sw.kind == KIT}
    by_sig = defaultdict(list)
    for index, row in enumerate(analysis.parsed):
        if since and row.submitted_at < since or until and row.submitted_at > until:
            continue
        sig = signature(row, kit_families)
        if sig:
            by_sig[sig].append(index)
    domains_of = {}
    for sig, indexes in by_sig.items():
        domains = {analysis.parsed[i].domain for i in indexes}
        if len(domains) >= min_domains:
            domains_of[sig] = domains

    # Hash groups: domains that served the same file.
    hash_domains = defaultdict(set)
    hash_info = {}
    for f in files:
        key = f["sha256"] or f["md5"]
        if not key:
            continue
        hash_domains[key].add(f["domain"])
        hash_info.setdefault(key, {"md5": f["md5"], "sha256": f["sha256"],
                                   "file_name": f["file_name"], "sites": 0})

    # Union-find over signatures and hashes.
    parent = {}

    def find(x):
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a, b):
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[max(ra, rb)] = min(ra, rb)

    by_domain = defaultdict(set)
    for sig, domains in domains_of.items():
        find(("s", sig))
        for d in domains:
            by_domain[d].add(sig)
    for sig, domains in domains_of.items():
        seen = Counter(other for d in domains for other in by_domain[d] if other != sig)
        for other, shared in seen.items():
            if shared / len(domains | domains_of[other]) >= MERGE_OVERLAP:
                union(("s", sig), ("s", other))
    for key, domains in hash_domains.items():
        node = ("h", key)
        find(node)
        for d in domains:
            for sig in by_domain.get(d, ()):
                union(node, ("s", sig))

    groups = defaultdict(lambda: {"sigs": [], "hashes": []})
    for node in list(parent):
        kind, value = node
        groups[find(node)]["sigs" if kind == "s" else "hashes"].append(value)

    result = []
    for group in groups.values():
        indexes = sorted({i for sig in group["sigs"] for i in by_sig[sig]})
        domains = {analysis.parsed[i].domain for i in indexes}
        for key in group["hashes"]:
            domains |= hash_domains[key]
        if len(domains) < min_domains and not group["hashes"]:
            continue
        if not group["sigs"] and len(hash_domains[group["hashes"][0]]) < 2:
            continue      # one file on one site is not a cluster
        rows = [analysis.parsed[i] for i in indexes]
        sig_counts = sorted(((len(domains_of[s]), s) for s in group["sigs"]), key=lambda x: (-x[0], x[1]))
        main = sig_counts[0][1] if sig_counts else (hash_info[group["hashes"][0]]["file_name"]
                                                     or group["hashes"][0])
        hosting = Counter()
        for r in rows:
            for m in r.matches:
                sw = analysis.catalog.get(m.software)
                if sw is not None and sw.kind not in (NOISE, KIT):
                    hosting[m.software] += 1
        times = [r.submitted_at for r in rows]
        weekly = Counter()
        seen_week = defaultdict(set)
        for r in rows:
            w = week_start(r.submitted_at)
            if r.domain not in seen_week[w]:
                seen_week[w].add(r.domain)
                weekly[w] += 1
        first = min(times) if times else None
        recent = len({r.domain for r in rows
                      if analysis.window_start and r.submitted_at > analysis.window_start})
        hashes = []
        for key in group["hashes"]:
            info = dict(hash_info[key])
            info["sites"] = len(hash_domains[key])
            hashes.append(info)
        # When nearly every URL sits on one software, the "kit" may be that
        # software's own files (an exploit target), not a kit dropped on it.
        top_share = hosting.most_common(1)[0][1] / len(rows) if hosting and rows else 0
        one = hosting.most_common(1)[0][0] if hosting else None
        result.append({
            "id": cluster_id(main),
            "single_software": one if top_share >= 0.9 and analysis.catalog.get(one) is not None
            and not analysis.catalog.get(one).is_family else None,
            "signature": main,
            "signatures": [{"signature": s, "domains": n} for n, s in sig_counts[:10]],
            "domains": len(domains),
            "urls": len(rows),
            "recent_domains": recent,
            "first_seen": first.isoformat() if first else None,
            "last_seen": max(times).isoformat() if times else None,
            "new": bool(first and analysis.window_start and first > analysis.window_start),
            "targets": [{"target": t, "urls": c} for t, c in
                        Counter(r.target for r in rows if r.target).most_common(5)],
            "hosting": [{"id": sid, "name": analysis.catalog.get(sid).name, "urls": c}
                        for sid, c in hosting.most_common(5)],
            "networks": [{"asn": a, "domains": c} for a, c in
                         Counter(r.asn for r in {r.domain: r for r in rows}.values()
                                 if r.asn is not None).most_common(5)],
            "countries": [{"country": a, "domains": c} for a, c in
                          Counter(r.country for r in {r.domain: r for r in rows}.values()
                                  if r.country).most_common(5)],
            "sources": sorted({s for r in rows for s in r.sources}),
            "weekly": {w.isoformat(): n for w, n in sorted(weekly.items())},
            "hashes": hashes,
            "samples": [r.url for r in sorted(rows, key=lambda r: r.submitted_at, reverse=True)[:samples]],
        })
    result.sort(key=lambda c: (-c["domains"], c["signature"]))
    return result


# ---- kit files ------------------------------------------------------------------

def file_hashes(data):
    return hashlib.md5(data).hexdigest(), hashlib.sha256(data).hexdigest()


class KitFiles:
    def __init__(self, db):
        self.db = db
        self.db.executescript(SCHEMA)
        self.db.commit()

    def add(self, url, md5="", sha256="", file_name="", size=None, source="", by=""):
        from .patterns import parse_url
        md5, sha256 = (md5 or "").strip().lower(), (sha256 or "").strip().lower()
        if md5 and not _HASH["md5"].fullmatch(md5):
            raise KitError(f"not an MD5: {md5}")
        if sha256 and not _HASH["sha256"].fullmatch(sha256):
            raise KitError(f"not a SHA-256: {sha256}")
        if not md5 and not sha256:
            raise KitError("give an MD5 or SHA-256")
        parsed = parse_url(str(url or ""))
        if parsed is None:
            raise KitError(f"not a URL: {url}")
        now = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
        cur = self.db.execute(
            "INSERT OR IGNORE INTO kit_files (md5, sha256, url, domain, file_name, size, source, "
            "added_at, added_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (md5, sha256, str(url), parsed[0], file_name or "", size, source, now, by))
        self.db.commit()
        return cur.rowcount

    def add_file(self, url, path, by=""):
        with open(path, "rb") as fh:
            data = fh.read()
        md5, sha256 = file_hashes(data)
        from pathlib import Path
        self.add(url, md5, sha256, Path(path).name, len(data), "file", by)
        return md5, sha256

    def import_csv(self, text, source="csv", by=""):
        '''Rows with a url column and md5 and/or sha256 (md5_hash, sha256_hash accepted).'''
        lines = [l for l in text.splitlines() if l.strip() and not l.startswith("#")]
        reader = csv.DictReader(io.StringIO("\n".join(lines)))
        added = read = 0
        errors = []
        for row in reader:
            row = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
            url = row.get("url") or row.get("payload_url") or ""
            if not url:
                continue
            read += 1
            try:
                added += self.add(url, row.get("md5") or row.get("md5_hash", ""),
                                  row.get("sha256") or row.get("sha256_hash", ""),
                                  row.get("file_name") or row.get("filename", ""), None, source, by)
            except KitError as error:
                errors.append(f"line {reader.line_num}: {error}")
        return read, added, errors

    def list(self):
        cols = ("id", "md5", "sha256", "url", "domain", "file_name", "size", "source", "added_at", "added_by")
        return [dict(zip(cols, r)) for r in
                self.db.execute(f"SELECT {', '.join(cols)} FROM kit_files ORDER BY added_at DESC")]

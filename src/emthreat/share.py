'''
share.py

Optional community sharing: the shared attack-trace site the UAB paper
envisioned, as files a team exchanges by hand. Nothing is uploaded; a team
exports a pack, reads it (``--preview``), and passes it on however it
likes. Another team imports it and gets other teams' counts beside its own
and their labels as suggestions for its unmapped paths.

A pack holds only:

- path patterns (directories, no host, no query, no file name) that were
  seen on at least K distinct domains (default 5) in the period, with their
  software mapping, distinct domains per week, and first and last week,
- kit signatures from the kit clusters, also only with K or more domains,
- the team's own path labels (user catalog fingerprints), so labelling done
  once helps everyone.

It never holds a URL, host, IP, AS number, country, phishing target, feed
name or anything the team triaged. Segments that look random or personal
(hex runs, long numbers, tokens, anything with "@") are replaced by "*",
and a pattern that is only such segments is dropped. Requiring K domains
means no pattern points at one victim site.
'''
import hashlib
import json
from collections import defaultdict
from datetime import datetime, timezone

from .analysis import week_start
from .catalog import KIT, NOISE, split_path
from .kits import clusters as kit_clusters
from .kits import normalize_segment
from .patterns import PREFIX, count_patterns

FORMAT = "emthreat-share"
VERSION = 1
DEFAULT_K = 5
MAX_PATTERNS = 2000

SCHEMA = '''
CREATE TABLE IF NOT EXISTS community_packs (
    id          TEXT PRIMARY KEY,
    producer    TEXT NOT NULL DEFAULT '',
    created     TEXT NOT NULL,
    period_from TEXT,
    period_to   TEXT,
    k           INTEGER NOT NULL,
    imported_at TEXT NOT NULL,
    body        TEXT NOT NULL
);
'''


class ShareError(ValueError):
    pass


def _clean_pattern(pattern):
    segments = [normalize_segment(s) for s in split_path(pattern)]
    if not segments or all(s == "*" or s.startswith("*.") for s in segments):
        return ""
    return "/".join(segments) + "/"


def build_pack(analysis, since=None, until=None, k=DEFAULT_K, producer="", labels=(), kits=True):
    '''
    Builds a pack from the analysis rows between since and until (datetimes,
    default: all). `labels` are user fingerprints ({"path", "software_id",
    "confidence"}). Returns the pack dict.
    '''
    if k < 3:
        raise ShareError("k must be at least 3 so no pattern points at one site")
    rows = [r for r in analysis.parsed
            if (since is None or r.submitted_at >= since) and (until is None or r.submitted_at <= until)]
    patterns = count_patterns([r.url for r in rows], min_urls=k, min_domains=k, kinds=(PREFIX,))
    by_pattern = {}
    needles = {}
    for p in patterns:
        clean = _clean_pattern(p.pattern)
        if not clean or clean in by_pattern:
            continue
        by_pattern[clean] = {"path": clean, "software": None, "domains": 0, "weeks": {}}
        needles[clean] = [s.lower() for s in split_path(p.pattern)]
        if len(by_pattern) >= MAX_PATTERNS:
            break
    weekly = defaultdict(lambda: defaultdict(set))
    domains = defaultdict(set)
    software = defaultdict(lambda: defaultdict(int))
    for r in rows:
        dirs = [d.lower() for d in r.directories]
        for clean, needle in needles.items():
            if dirs[:len(needle)] == needle:
                domains[clean].add(r.domain)
                weekly[clean][week_start(r.submitted_at)].add(r.domain)
                for m in r.matches:
                    sw = analysis.catalog.get(m.software)
                    if sw is not None and sw.kind not in (NOISE, KIT):
                        software[clean][m.software] += 1
    out = []
    for clean, item in by_pattern.items():
        if len(domains[clean]) < k:
            continue
        item["domains"] = len(domains[clean])
        item["weeks"] = {w.isoformat(): len(d) for w, d in sorted(weekly[clean].items())}
        if software[clean]:
            item["software"] = max(software[clean].items(), key=lambda kv: (kv[1], kv[0]))[0]
        out.append(item)
    out.sort(key=lambda i: (-i["domains"], i["path"]))
    kit_rows = []
    if kits:
        for c in kit_clusters(analysis, min_domains=k, since=since, until=until):
            sigs = [s for s in c["signatures"] if s["domains"] >= k]
            if not sigs:
                continue
            kit_rows.append({"signature": c["signature"], "domains": c["domains"],
                             "signatures": sigs, "weeks": c["weekly"],
                             "first_week": min(c["weekly"]) if c["weekly"] else None,
                             "last_week": max(c["weekly"]) if c["weekly"] else None})
    clean_labels = []
    for label in labels:
        path = _clean_pattern(label.get("path", ""))
        if path and label.get("software_id"):
            clean_labels.append({"path": path, "software_id": str(label["software_id"]),
                                 "confidence": label.get("confidence", "high")})
    created = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    first = min((r.submitted_at for r in rows), default=None)
    last = max((r.submitted_at for r in rows), default=None)
    pack = {
        "format": FORMAT, "version": VERSION, "created": created,
        "producer": str(producer or "")[:80],
        "period": {"from": first.date().isoformat() if first else None,
                   "to": last.date().isoformat() if last else None},
        "k": k, "patterns": out, "kits": kit_rows, "labels": clean_labels,
    }
    pack["id"] = pack_id(pack)
    return pack


def pack_id(pack):
    body = json.dumps({k: v for k, v in pack.items() if k != "id"}, sort_keys=True)
    return "pack-" + hashlib.sha256(body.encode("utf-8")).hexdigest()[:12]


def validate(pack):
    '''Checks a pack read from someone else before it is stored. Returns it cleaned.'''
    if not isinstance(pack, dict) or pack.get("format") != FORMAT:
        raise ShareError("not an EmThreat share pack")
    if pack.get("version") != VERSION:
        raise ShareError(f"unsupported pack version {pack.get('version')!r}")
    k = pack.get("k")
    if not isinstance(k, int) or k < 3:
        raise ShareError("pack k must be a whole number of at least 3")
    patterns = []
    for item in pack.get("patterns") or []:
        if not isinstance(item, dict):
            raise ShareError("bad pattern entry")
        path = _clean_pattern(str(item.get("path", "")))
        n = item.get("domains")
        if not path or not isinstance(n, int) or n < k:
            continue
        weeks = {str(w)[:10]: int(c) for w, c in (item.get("weeks") or {}).items()
                 if isinstance(c, int) and c >= 0}
        sw = item.get("software")
        patterns.append({"path": path, "software": str(sw)[:200] if sw else None,
                         "domains": n, "weeks": weeks})
    labels = []
    for label in pack.get("labels") or []:
        if isinstance(label, dict):
            path = _clean_pattern(str(label.get("path", "")))
            if path and label.get("software_id"):
                labels.append({"path": path, "software_id": str(label["software_id"])[:200],
                               "confidence": "low" if label.get("confidence") == "low" else "high"})
    kits = []
    for kit in pack.get("kits") or []:
        if isinstance(kit, dict) and isinstance(kit.get("domains"), int) and kit["domains"] >= k:
            kits.append({"signature": str(kit.get("signature", ""))[:300], "domains": kit["domains"],
                         "first_week": kit.get("first_week"), "last_week": kit.get("last_week")})
    period = pack.get("period") or {}
    return {"format": FORMAT, "version": VERSION, "id": str(pack.get("id") or pack_id(pack))[:40],
            "created": str(pack.get("created", ""))[:40], "producer": str(pack.get("producer", ""))[:80],
            "period": {"from": period.get("from"), "to": period.get("to")}, "k": k,
            "patterns": patterns, "kits": kits, "labels": labels}


class Community:
    def __init__(self, db):
        self.db = db
        self.db.executescript(SCHEMA)
        self.db.commit()

    def add(self, pack):
        pack = validate(pack)
        now = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
        self.db.execute(
            "INSERT OR REPLACE INTO community_packs (id, producer, created, period_from, period_to, k, "
            "imported_at, body) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (pack["id"], pack["producer"], pack["created"], pack["period"]["from"],
             pack["period"]["to"], pack["k"], now, json.dumps(pack)))
        self.db.commit()
        self._index = None
        return pack

    def remove(self, pack_id):
        cur = self.db.execute("DELETE FROM community_packs WHERE id = ?", (pack_id,))
        self.db.commit()
        self._index = None
        if not cur.rowcount:
            raise ShareError(f"no pack {pack_id}")

    def packs(self):
        out = []
        for pid, producer, created, pf, pt, k, imported, body in self.db.execute(
                "SELECT id, producer, created, period_from, period_to, k, imported_at, body "
                "FROM community_packs ORDER BY imported_at DESC"):
            data = json.loads(body)
            out.append({"id": pid, "producer": producer, "created": created, "from": pf, "to": pt,
                        "k": k, "imported_at": imported, "patterns": len(data["patterns"]),
                        "kits": len(data["kits"]), "labels": len(data["labels"])})
        return out

    def index(self):
        '''{path: {"packs", "domains", "software": {id: packs}}} and {path: [labels]}.'''
        if getattr(self, "_index", None) is not None:
            return self._index
        paths = {}
        labels = defaultdict(list)
        for (body,) in self.db.execute("SELECT body FROM community_packs"):
            pack = json.loads(body)
            for item in pack["patterns"]:
                entry = paths.setdefault(item["path"], {"packs": 0, "domains": 0, "software": defaultdict(int)})
                entry["packs"] += 1
                entry["domains"] += item["domains"]
                if item["software"]:
                    entry["software"][item["software"]] += 1
            for label in pack["labels"]:
                labels[label["path"]].append(dict(label, pack=pack["id"], producer=pack["producer"]))
        self._index = (paths, dict(labels))
        return self._index

    def lookup(self, pattern):
        '''
        Community counts and labels for an unmapped pattern: packs whose
        patterns contain it, and labels whose path it contains (or that
        contain it). None when the packs know nothing about it.
        '''
        paths, labels = self.index()
        clean = _clean_pattern(pattern)
        if not clean:
            return None
        needle = clean.strip("/").split("/")
        packs = domains = 0
        software = defaultdict(int)
        for path, entry in paths.items():
            if _contains(path.strip("/").split("/"), needle):
                packs = max(packs, entry["packs"])
                domains += entry["domains"]
                for sid, n in entry["software"].items():
                    software[sid] += n
        found = []
        for path, items in labels.items():
            segments = path.strip("/").split("/")
            if _contains(needle, segments) or _contains(segments, needle):
                found += items
        if not packs and not found:
            return None
        return {"packs": packs, "domains": domains, "software": dict(software), "labels": found}


def _contains(haystack, needle):
    n = len(needle)
    return n > 0 and any(haystack[i:i + n] == needle for i in range(len(haystack) - n + 1))

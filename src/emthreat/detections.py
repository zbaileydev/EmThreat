'''
detections.py

Detection coverage. The UAB paper found Snort rules caught only 83% of a
real mass-exploit tool's attacks; the question for a team is which of the
software attackers are using right now already has a detection deployed
(a SIEM search, a Sigma or YARA rule, a WAF rule) and where the gaps are.

A detection is recorded against one software id. It covers that software
only: a rule for WordPress core says nothing about a plugin, so plugins show
as gaps until they get their own (or a rule recorded with covers_children,
for rules that match a whole plugin folder).
'''
from datetime import datetime, timezone

from .catalog import KIT, NOISE

PLATFORMS = ("splunk", "sentinel", "elastic", "sigma", "yara", "waf", "ids", "other")
HOT = ("new", "emerging", "active")

SCHEMA = '''
CREATE TABLE IF NOT EXISTS detections (
    id              INTEGER PRIMARY KEY,
    software_id     TEXT NOT NULL,
    name            TEXT NOT NULL,
    platform        TEXT NOT NULL,
    reference       TEXT NOT NULL DEFAULT '',
    covers_children INTEGER NOT NULL DEFAULT 0,
    deployed_at     TEXT NOT NULL,
    added_by        TEXT NOT NULL DEFAULT '',
    notes           TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS detections_software ON detections (software_id);
'''


class DetectionError(ValueError):
    pass


class Detections:
    def __init__(self, db):
        self.db = db
        self.db.executescript(SCHEMA)
        self.db.commit()

    def add(self, software_id, name, platform, reference="", covers_children=False,
            deployed_at=None, by="", notes=""):
        software_id = str(software_id or "").strip()
        name = str(name or "").strip()
        if not software_id or not name:
            raise DetectionError("a detection needs a software id and a name")
        if len(name) > 200 or len(str(reference)) > 500 or len(str(notes)) > 2000:
            raise DetectionError("name, reference or notes too long")
        if platform not in PLATFORMS:
            raise DetectionError(f"platform must be one of {', '.join(PLATFORMS)}")
        when = deployed_at or datetime.now(timezone.utc).date().isoformat()
        try:
            datetime.fromisoformat(str(when))
        except ValueError:
            raise DetectionError("deployed_at must be a date like 2026-12-21") from None
        cur = self.db.execute(
            "INSERT INTO detections (software_id, name, platform, reference, covers_children, "
            "deployed_at, added_by, notes) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (software_id, name, platform, str(reference or ""), int(bool(covers_children)),
             str(when)[:10], by, str(notes or "")))
        self.db.commit()
        return self.get(cur.lastrowid)

    def get(self, detection_id):
        rows = self._select("WHERE id = ?", (int(detection_id),))
        return rows[0] if rows else None

    def list(self, software_id=None):
        if software_id:
            return self._select("WHERE software_id = ? ORDER BY deployed_at DESC", (software_id,))
        return self._select("ORDER BY software_id, deployed_at DESC", ())

    def remove(self, detection_id):
        if self.get(detection_id) is None:
            raise DetectionError(f"no detection {detection_id}")
        self.db.execute("DELETE FROM detections WHERE id = ?", (int(detection_id),))
        self.db.commit()

    def _select(self, where, args):
        cols = ("id", "software_id", "name", "platform", "reference", "covers_children",
                "deployed_at", "added_by", "notes")
        rows = self.db.execute(f"SELECT {', '.join(cols)} FROM detections {where}", args)
        return [dict(zip(cols, r), covers_children=bool(r[5])) for r in rows]

    def covered_ids(self, catalog=None, ids=()):
        '''{software id: [detections]} for the ids given, counting family rules that cover children.'''
        everything = self.list()
        by_id = {}
        for d in everything:
            by_id.setdefault(d["software_id"], []).append(d)
        result = {}
        for sid in ids:
            found = list(by_id.get(sid, []))
            sw = catalog.get(sid) if catalog else None
            if sw is not None and not sw.is_family:
                found += [d for d in by_id.get(sw.family, []) if d["covers_children"]]
            if found:
                result[sid] = found
        return result


def coverage(analysis, detections, ids=None):
    '''
    Trending software (new, emerging or active in the window) with and without
    a deployed detection. `ids` limits it to a stack.
    '''
    rows = [r for r in analysis.software_rows() if r["status"] in HOT
            and analysis.kind_of(r["id"]) not in (NOISE, KIT)]
    if ids:
        picked = set(ids)
        rows = [r for r in rows if r["id"] in picked or r["family"] in picked]
    covered = detections.covered_ids(analysis.catalog, [r["id"] for r in rows])
    out = []
    for r in rows:
        found = covered.get(r["id"], [])
        out.append({"id": r["id"], "name": r["name"], "status": r["status"],
                    "recent_domains": r["recent_domains"], "covered": bool(found),
                    "detections": [{"name": d["name"], "platform": d["platform"]} for d in found]})
    out.sort(key=lambda r: (r["covered"], -r["recent_domains"], r["name"]))
    total = len(out)
    n_covered = sum(1 for r in out if r["covered"])
    gap_domains = sum(r["recent_domains"] for r in out if not r["covered"])
    return {"rows": out, "trending": total, "covered": n_covered,
            "share": round(n_covered / total, 3) if total else None,
            "gap_domains": gap_domains}

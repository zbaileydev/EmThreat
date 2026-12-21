'''
triage.py

What the team decided about a finding. Each software row, unmapped path and
indicator (an IP, network, host or URL search) can carry a status, an owner,
notes and tags. Every change is kept as an event with who made it and when,
so the team can see the history of a finding, and so later reports can
measure how quickly alerts were triaged.

Statuses:

- new: nobody has looked at it yet (the default, and what an alert creates),
- investigating: someone owns it and is checking,
- benign: checked and not a threat to us,
- actioned: checked and something was done (blocked, patched, hunted).

Triage lives in the history database (history.db), next to the URLs, so a
team server shares one triage history.
'''
import json
import re
from datetime import datetime, timezone

STATUSES = ("new", "investigating", "benign", "actioned")
KINDS = ("software", "path", "indicator", "kit")
MAX_NOTES = 10000
MAX_TAGS = 20
_TAG = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._:/-]{0,39}")

SCHEMA = '''
CREATE TABLE IF NOT EXISTS triage (
    kind           TEXT NOT NULL,
    key            TEXT NOT NULL,
    status         TEXT NOT NULL DEFAULT 'new',
    owner          TEXT NOT NULL DEFAULT '',
    notes          TEXT NOT NULL DEFAULT '',
    tags           TEXT NOT NULL DEFAULT '[]',
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL,
    updated_by     TEXT NOT NULL DEFAULT '',
    first_alert_at TEXT,
    triaged_at     TEXT,
    PRIMARY KEY (kind, key)
);
CREATE TABLE IF NOT EXISTS triage_events (
    id     INTEGER PRIMARY KEY,
    kind   TEXT NOT NULL,
    key    TEXT NOT NULL,
    at     TEXT NOT NULL,
    by     TEXT NOT NULL DEFAULT '',
    field  TEXT NOT NULL,
    old    TEXT,
    new    TEXT
);
CREATE INDEX IF NOT EXISTS triage_events_item ON triage_events (kind, key, at);
'''

FIELDS = ("status", "owner", "notes", "tags")


class TriageError(ValueError):
    pass


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def clean_tags(tags):
    if isinstance(tags, str):
        tags = [t for t in re.split(r"[,\n]", tags)]
    out = []
    for tag in tags or []:
        tag = str(tag).strip()
        if not tag:
            continue
        if not _TAG.fullmatch(tag):
            raise TriageError(f"tag {tag[:40]!r} may only use letters, digits, spaces and . _ : / -"
                              " (40 characters at most)")
        if tag.lower() not in [t.lower() for t in out]:
            out.append(tag)
    if len(out) > MAX_TAGS:
        raise TriageError(f"at most {MAX_TAGS} tags")
    return out


class Triage:
    def __init__(self, db):
        self.db = db
        self.db.executescript(SCHEMA)
        self.db.commit()

    # ---- reading ---------------------------------------------------------

    def get(self, kind, key):
        _check_kind(kind)
        row = self.db.execute(
            "SELECT kind, key, status, owner, notes, tags, created_at, updated_at, updated_by, "
            "first_alert_at, triaged_at FROM triage WHERE kind = ? AND key = ?",
            (kind, key)).fetchone()
        return _as_dict(row) if row else None

    def list(self, kind=None, status=None, owner=None, tag=None, limit=1000):
        sql = ("SELECT kind, key, status, owner, notes, tags, created_at, updated_at, updated_by, "
               "first_alert_at, triaged_at FROM triage WHERE 1=1")
        args = []
        if kind:
            _check_kind(kind)
            sql += " AND kind = ?"
            args.append(kind)
        if status:
            _check_status(status)
            sql += " AND status = ?"
            args.append(status)
        if owner:
            sql += " AND owner = ?"
            args.append(owner)
        sql += " ORDER BY updated_at DESC LIMIT ?"
        args.append(int(limit))
        rows = [_as_dict(r) for r in self.db.execute(sql, args)]
        if tag:
            rows = [r for r in rows if tag.lower() in (t.lower() for t in r["tags"])]
        return rows

    def statuses(self, kind):
        '''{key: status} for every triaged item of a kind; cheap enough for table rows.'''
        _check_kind(kind)
        return {k: (s, o) for k, s, o in self.db.execute(
            "SELECT key, status, owner FROM triage WHERE kind = ?", (kind,))}

    def history(self, kind, key, limit=200):
        _check_kind(kind)
        return [{"at": at, "by": by, "field": field, "old": _load(field, old), "new": _load(field, new)}
                for at, by, field, old, new in self.db.execute(
                    "SELECT at, by, field, old, new FROM triage_events WHERE kind = ? AND key = ? "
                    "ORDER BY at DESC, id DESC LIMIT ?", (kind, key, int(limit)))]

    def counts(self):
        out = {s: 0 for s in STATUSES}
        for status, n in self.db.execute("SELECT status, COUNT(*) FROM triage GROUP BY status"):
            out[status] = n
        return out

    def alert_coverage(self, since=None):
        '''Alerted items and how many got a status other than new (the phase 2 gate).'''
        sql = "SELECT COUNT(*), SUM(CASE WHEN triaged_at IS NOT NULL THEN 1 ELSE 0 END) FROM triage " \
              "WHERE first_alert_at IS NOT NULL"
        args = []
        if since is not None:
            sql += " AND first_alert_at >= ?"
            args.append(since.isoformat())
        alerted, triaged = self.db.execute(sql, args).fetchone()
        alerted, triaged = alerted or 0, triaged or 0
        return {"alerted": alerted, "triaged": triaged,
                "share": round(triaged / alerted, 3) if alerted else None}

    # ---- writing ---------------------------------------------------------

    def update(self, kind, key, by="", now=None, **changes):
        '''
        Sets any of status, owner, notes and tags, recording one event per
        changed field. Returns the item. Creates it when it does not exist.
        '''
        _check_kind(kind)
        key = str(key).strip()
        if not key or len(key) > 500:
            raise TriageError("key must be 1 to 500 characters")
        unknown = set(changes) - set(FIELDS)
        if unknown:
            raise TriageError(f"unknown field(s): {', '.join(sorted(unknown))}")
        if "status" in changes:
            _check_status(changes["status"])
        if "owner" in changes:
            changes["owner"] = str(changes["owner"] or "").strip()[:80]
        if "notes" in changes:
            notes = str(changes["notes"] or "")
            if len(notes) > MAX_NOTES:
                raise TriageError(f"notes are limited to {MAX_NOTES} characters")
            changes["notes"] = notes
        if "tags" in changes:
            changes["tags"] = clean_tags(changes["tags"])
        now = (now or _now()).isoformat()
        current = self.get(kind, key)
        if current is None:
            self.db.execute(
                "INSERT INTO triage (kind, key, created_at, updated_at, updated_by) VALUES (?, ?, ?, ?, ?)",
                (kind, key, now, now, by))
            current = self.get(kind, key)
        events = []
        for field, value in changes.items():
            if current[field] == value:
                continue
            events.append((kind, key, now, by, field, _dump(field, current[field]), _dump(field, value)))
            self.db.execute(f"UPDATE triage SET {field} = ? WHERE kind = ? AND key = ?",
                            (_dump(field, value), kind, key))
        if events:
            self.db.executemany(
                "INSERT INTO triage_events (kind, key, at, by, field, old, new) VALUES (?, ?, ?, ?, ?, ?, ?)",
                events)
            self.db.execute("UPDATE triage SET updated_at = ?, updated_by = ? WHERE kind = ? AND key = ?",
                            (now, by, kind, key))
            if changes.get("status", "new") != "new":
                self.db.execute("UPDATE triage SET triaged_at = COALESCE(triaged_at, ?) "
                                "WHERE kind = ? AND key = ?", (now, kind, key))
        self.db.commit()
        return self.get(kind, key)

    def record_alert(self, kind, key, now=None, by="emthreat watch"):
        '''Marks that an alert went out; creates the item as new if needed.'''
        now = (now or _now()).isoformat()
        if self.get(kind, key) is None:
            self.db.execute(
                "INSERT INTO triage (kind, key, created_at, updated_at, updated_by) VALUES (?, ?, ?, ?, ?)",
                (kind, key, now, now, by))
        self.db.execute("UPDATE triage SET first_alert_at = COALESCE(first_alert_at, ?) "
                        "WHERE kind = ? AND key = ?", (now, kind, key))
        self.db.execute("INSERT INTO triage_events (kind, key, at, by, field, old, new) "
                        "VALUES (?, ?, ?, ?, 'alert', NULL, NULL)", (kind, key, now, by))
        self.db.commit()


def _check_kind(kind):
    if kind not in KINDS:
        raise TriageError(f"kind must be one of {', '.join(KINDS)}")


def _check_status(status):
    if status not in STATUSES:
        raise TriageError(f"status must be one of {', '.join(STATUSES)}")


def _dump(field, value):
    return json.dumps(value) if field == "tags" else value


def _load(field, value):
    if field == "tags" and value is not None:
        try:
            return json.loads(value)
        except ValueError:
            return []
    return value


def _as_dict(row):
    keys = ("kind", "key", "status", "owner", "notes", "tags", "created_at", "updated_at",
            "updated_by", "first_alert_at", "triaged_at")
    out = dict(zip(keys, row))
    out["tags"] = _load("tags", out["tags"]) or []
    return out

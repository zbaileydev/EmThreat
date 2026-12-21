'''
store.py

Keeps every imported phishing URL in a local SQLite file, so feeds imported
on different days build up the history that trends need. A PhishTank feed is
a snapshot of what is online today; importing it daily keeps the older URLs
and their submission times.

Rows are keyed by (source, source_id), where source_id is the feed's own id
(PhishTank's phish_id, URLhaus' id) or the URL itself, so re-importing a feed
only adds URLs that are new. The same URL reported by two feeds is two rows,
one per feed, so provenance is kept; ``records(merge=True)`` collapses them.

Each row keeps the hosting details a feed or enrichment gave: host, IP, ASN,
AS name and country, plus the threat type (phishing or malware download).
JSONL export (``export_jsonl``) writes the same fields, one record per line.
'''
import json
import sqlite3
from datetime import datetime
from pathlib import Path

from .feeds.formats import FORMATS, check_text, decode_bytes, guess_format, read_records
from .records import PHISHING, TIME_FEED, UrlRecord, parse_time, utcnow

__all__ = ["Store", "FORMATS", "check_text", "decode_bytes", "guess_format", "read_records",
           "parse_time", "utcnow"]

SCHEMA = '''
CREATE TABLE IF NOT EXISTS observations (
    id           INTEGER PRIMARY KEY,
    source       TEXT NOT NULL,
    source_id    TEXT NOT NULL,
    url          TEXT NOT NULL,
    submitted_at TEXT NOT NULL,
    target       TEXT NOT NULL DEFAULT '',
    imported_at  TEXT NOT NULL,
    UNIQUE (source, source_id)
);
CREATE INDEX IF NOT EXISTS observations_submitted ON observations (submitted_at);
'''

# Columns added after the first release; added to older history files on open.
EXTRA_COLUMNS = [
    ("host", "TEXT NOT NULL DEFAULT ''"),
    ("ip", "TEXT"),
    ("asn", "INTEGER"),
    ("as_name", "TEXT"),
    ("country", "TEXT"),
    ("threat_type", f"TEXT NOT NULL DEFAULT '{PHISHING}'"),
    ("time_source", f"TEXT NOT NULL DEFAULT '{TIME_FEED}'"),
    ("provenance", "TEXT NOT NULL DEFAULT '{}'"),
]

RECORD_COLUMNS = ("url", "submitted_at", "target", "source", "source_id", "host", "ip", "asn",
                  "as_name", "country", "threat_type", "time_source", "provenance")


class Store:
    def __init__(self, path):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.path, check_same_thread=False, timeout=30)
        if self.path != ":memory:":
            # A team server and 'emthreat watch' can share one file.
            self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        have = {row[1] for row in self.db.execute("PRAGMA table_info(observations)")}
        for name, kind in EXTRA_COLUMNS:
            if name not in have:
                self.db.execute(f"ALTER TABLE observations ADD COLUMN {name} {kind}")
        self.db.execute("CREATE INDEX IF NOT EXISTS observations_url ON observations (url)")
        self.db.commit()

    def close(self):
        self.db.close()

    @property
    def triage(self):
        if getattr(self, "_triage", None) is None:
            from .triage import Triage
            self._triage = Triage(self.db)
        return self._triage

    # ---- writing -------------------------------------------------------

    def add_records(self, records, now=None):
        '''
        Adds records. Returns (records given, rows added). A record already
        stored for the same feed is not duplicated, but hosting details it
        lacked are filled in from the new copy.
        '''
        now = now or utcnow()
        records = [r.stamp(now) for r in records]
        before = self.count()
        self.db.executemany(
            "INSERT INTO observations (source, source_id, url, submitted_at, target, imported_at, "
            "host, ip, asn, as_name, country, threat_type, time_source, provenance) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT (source, source_id) DO UPDATE SET "
            "ip = COALESCE(observations.ip, excluded.ip), "
            "asn = COALESCE(observations.asn, excluded.asn), "
            "as_name = COALESCE(observations.as_name, excluded.as_name), "
            "country = COALESCE(observations.country, excluded.country), "
            "host = CASE WHEN observations.host = '' THEN excluded.host ELSE observations.host END",
            [(r.source, r.source_id, r.url, r.submitted_at.isoformat(), r.target, now.isoformat(),
              r.host, r.ip, r.asn, r.as_name, r.country, r.threat_type, r.time_source,
              json.dumps(r.provenance, sort_keys=True)) for r in records])
        self.db.commit()
        return len(records), self.count() - before

    def import_text(self, text, fmt, source="phishtank", now=None):
        '''Imports a feed file's text. Returns (rows read, rows added).'''
        now = now or utcnow()
        return self.add_records(read_records(text, fmt, now, source=source), now)

    def import_file(self, path, fmt=None, source=None, now=None):
        fmt = fmt or guess_format(path)
        with open(path, "rb") as fh:
            text = decode_bytes(fh.read())
        return self.import_text(text, fmt, source or "phishtank", now)

    def update_hosting(self, updates):
        '''Fills missing ip/asn/as_name/country. `updates` is [(row id, dict)].'''
        for row_id, values in updates:
            current = self.db.execute("SELECT provenance FROM observations WHERE id = ?",
                                      (row_id,)).fetchone()
            if current is None:
                continue
            provenance = json.loads(current[0] or "{}")
            provenance.update(values.pop("provenance", {}))
            self.db.execute(
                "UPDATE observations SET ip = COALESCE(ip, ?), asn = COALESCE(asn, ?), "
                "as_name = COALESCE(as_name, ?), country = COALESCE(country, ?), provenance = ? "
                "WHERE id = ?",
                (values.get("ip"), values.get("asn"), values.get("as_name"),
                 values.get("country"), json.dumps(provenance, sort_keys=True), row_id))
        self.db.commit()

    # ---- reading -------------------------------------------------------

    def count(self):
        return self.db.execute("SELECT COUNT(*) FROM observations").fetchone()[0]

    def version(self):
        '''Changes whenever rows are added or enriched; used to cache analysis results.'''
        return self.db.execute(
            "SELECT COUNT(*), MAX(id), COUNT(asn), COUNT(country) FROM observations").fetchone()

    def sources(self):
        return [r[0] for r in self.db.execute(
            "SELECT DISTINCT source FROM observations ORDER BY source")]

    def source_counts(self):
        return {source: (count, last) for source, count, last in self.db.execute(
            "SELECT source, COUNT(*), MAX(imported_at) FROM observations GROUP BY source")}

    def source_health(self, since):
        '''
        Per source: rows stored, the last import time, rows imported since
        `since` and rows submitted since `since` (the feed's recent volume).
        '''
        stamp = since.isoformat()
        out = {}
        for source, count, last, added, submitted in self.db.execute(
                "SELECT source, COUNT(*), MAX(imported_at), "
                "SUM(CASE WHEN imported_at >= ? THEN 1 ELSE 0 END), "
                "SUM(CASE WHEN submitted_at >= ? THEN 1 ELSE 0 END) "
                "FROM observations GROUP BY source", (stamp, stamp)):
            out[source] = {"stored": count, "last_import": last, "recent_imported": added or 0,
                           "recent_submitted": submitted or 0}
        return out

    def _where(self, since=None, until=None, source=None, threat=None):
        sql, args = " WHERE 1=1", []
        if since is not None:
            sql += " AND submitted_at >= ?"
            args.append(since.isoformat())
        if until is not None:
            sql += " AND submitted_at <= ?"
            args.append(until.isoformat())
        if source:
            sql += " AND source = ?"
            args.append(source)
        if threat:
            sql += " AND threat_type = ?"
            args.append(threat)
        return sql, args

    def observations(self, since=None, until=None, source=None, threat=None):
        '''Returns (url, submitted_at datetime, target) tuples, oldest first.'''
        where, args = self._where(since, until, source, threat)
        sql = "SELECT url, submitted_at, target FROM observations" + where + " ORDER BY submitted_at"
        return [(url, datetime.fromisoformat(ts), target)
                for url, ts, target in self.db.execute(sql, args)]

    def records(self, since=None, until=None, source=None, threat=None, merge=False):
        '''
        Returns UrlRecords, oldest first. With merge=True the same URL from
        several feeds becomes one record: the earliest time, details from
        whichever feed had them, and `sources` listing every feed.
        '''
        where, args = self._where(since, until, source, threat)
        sql = ("SELECT " + ", ".join(RECORD_COLUMNS) + " FROM observations" + where
               + " ORDER BY submitted_at, id")
        out = []
        for row in self.db.execute(sql, args):
            values = dict(zip(RECORD_COLUMNS, row))
            values["submitted_at"] = datetime.fromisoformat(values["submitted_at"])
            values["provenance"] = json.loads(values["provenance"] or "{}")
            out.append(UrlRecord(**values))
        return merge_records(out) if merge else out

    def rows_missing_hosting(self, limit=None):
        '''(row id, url, host, ip) for rows without an ASN or country.'''
        sql = ("SELECT id, url, host, ip FROM observations "
               "WHERE asn IS NULL OR country IS NULL ORDER BY id DESC")
        if limit:
            sql += f" LIMIT {int(limit)}"
        return list(self.db.execute(sql))

    def time_range(self):
        lo, hi = self.db.execute(
            "SELECT MIN(submitted_at), MAX(submitted_at) FROM observations").fetchone()
        if lo is None:
            return None, None
        return datetime.fromisoformat(lo), datetime.fromisoformat(hi)

    def export_jsonl(self, fh, **filters):
        '''Writes records as JSONL to an open text file. Returns the count.'''
        count = 0
        for record in self.records(**filters):
            fh.write(record.to_json() + "\n")
            count += 1
        return count


def merge_records(records):
    '''Collapses records with the same URL; input must be oldest first.'''
    merged = {}
    for record in records:
        seen = merged.get(record.url)
        if seen is None:
            record.provenance.setdefault("sources", [record.source])
            merged[record.url] = record
            continue
        sources = seen.provenance.setdefault("sources", [seen.source])
        if record.source not in sources:
            sources.append(record.source)
        for name in ("ip", "asn", "as_name", "country"):
            if getattr(seen, name) is None and getattr(record, name) is not None:
                setattr(seen, name, getattr(record, name))
                seen.provenance[name] = record.provenance.get(name, record.source)
        if not seen.target and record.target:
            seen.target = record.target
    return list(merged.values())

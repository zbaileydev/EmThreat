'''
store.py

Keeps every imported phishing URL in a local SQLite file, so feeds imported
on different days build up the history that trends need. A PhishTank feed is
a snapshot of what is online today; importing it daily keeps the older URLs
and their submission times.

Rows are keyed by (source, source_id), where source_id is the feed's own id
(PhishTank's phish_id) or the URL itself, so re-importing a feed only adds
URLs that are new.
'''
import bz2
import csv
import gzip
import io
import json
import zipfile
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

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

FORMATS = ("json", "csv", "txt")


def utcnow():
    return datetime.now(timezone.utc).replace(microsecond=0)


def parse_time(value, default):
    '''Parses an ISO 8601 time (PhishTank's format) to an aware UTC datetime.'''
    if not value:
        return default
    text = str(value).strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return default
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).replace(microsecond=0)


def guess_format(name):
    path = Path(name)
    suffix = path.suffix.lower().lstrip(".")
    if suffix in ("gz", "bz2", "zip"):        # e.g. online-valid.json.bz2
        suffix = Path(path.stem).suffix.lower().lstrip(".")
    return suffix if suffix in FORMATS else "txt"


def decode_bytes(raw):
    '''
    Turns a downloaded feed into text. Handles the gzip, bz2 and zip files
    PhishTank serves, and UTF-8 with a BOM or UTF-16 text (what Windows
    PowerShell writes when output is redirected to a file).
    '''
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    elif raw[:3] == b"BZh":
        raw = bz2.decompress(raw)
    elif raw[:4] == b"PK\x03\x04":
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            names = [n for n in archive.namelist() if not n.endswith("/")]
            if not names:
                raise ValueError("the zip file is empty")
            raw = archive.read(names[0])
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16")
    text = raw.decode("utf-8-sig", errors="replace")
    return text


def check_text(text, fmt):
    '''Explains the usual reasons a feed is not what its name says.'''
    head = text.lstrip()[:200].lower()
    if not head:
        raise ValueError("the file is empty")
    if head.startswith(("<!doctype", "<html", "<?xml")):
        raise ValueError("the file is a web page, not a feed. The download probably failed "
                         "or needs a PhishTank app key; open the file to see the message")
    if fmt == "json" and head[0] not in "[{":
        raise ValueError(f"the file does not look like JSON; it starts with {text.lstrip()[:40]!r}")


def read_records(text, fmt, now=None):
    '''
    Yields dicts with url, source_id, submitted_at and target from a feed.

    json: PhishTank's list of objects (url, phish_id, submission_time, target).
    csv:  a header row with at least a "url" column (PhishTank's CSV has
          phish_id, url, ..., submission_time, ..., target); without a header
          the second column is the URL, as the CLI assumes.
    txt:  one URL per line; the import time is used as the submission time.
    '''
    now = now or utcnow()
    check_text(text, fmt)
    if fmt == "json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError as error:
            raise ValueError(f"invalid JSON: {error}") from None
        if isinstance(data, dict):
            data = data.get("data") or data.get("results") or []
        rows = data
    elif fmt == "csv":
        sample = text.lstrip("\ufeff")
        first = sample.split("\n", 1)[0].lower()
        if "url" in [c.strip() for c in first.split(",")]:
            rows = csv.DictReader(io.StringIO(sample))
        else:
            rows = ({"url": r[1]} for r in csv.reader(io.StringIO(sample)) if len(r) > 1)
    elif fmt == "txt":
        rows = ({"url": line} for line in text.splitlines())
    else:
        raise ValueError(f"unknown format {fmt!r}, expected one of {FORMATS}")

    for row in rows:
        if not isinstance(row, dict):
            continue
        url = str(row.get("url") or "").strip()
        if not url:
            continue
        yield {
            "url": url,
            "source_id": str(row.get("phish_id") or url),
            "submitted_at": parse_time(row.get("submission_time"), now),
            "target": str(row.get("target") or "").strip(),
        }


class Store:
    def __init__(self, path):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        self.db.executescript(SCHEMA)
        self.db.commit()

    def close(self):
        self.db.close()

    def import_text(self, text, fmt, source="phishtank", now=None):
        '''Imports a feed. Returns (rows read, rows added).'''
        now = now or utcnow()
        records = list(read_records(text, fmt, now))
        before = self.count()
        self.db.executemany(
            "INSERT OR IGNORE INTO observations "
            "(source, source_id, url, submitted_at, target, imported_at) VALUES (?, ?, ?, ?, ?, ?)",
            [(source, r["source_id"], r["url"], r["submitted_at"].isoformat(), r["target"],
              now.isoformat()) for r in records])
        self.db.commit()
        return len(records), self.count() - before

    def import_file(self, path, fmt=None, source=None, now=None):
        fmt = fmt or guess_format(path)
        with open(path, "rb") as fh:
            text = decode_bytes(fh.read())
        return self.import_text(text, fmt, source or "phishtank", now)

    def count(self):
        return self.db.execute("SELECT COUNT(*) FROM observations").fetchone()[0]

    def version(self):
        '''Changes whenever rows are added; used to cache analysis results.'''
        return self.db.execute("SELECT COUNT(*), MAX(id) FROM observations").fetchone()

    def sources(self):
        return [r[0] for r in self.db.execute(
            "SELECT DISTINCT source FROM observations ORDER BY source")]

    def observations(self, since=None, until=None, source=None):
        '''Returns (url, submitted_at datetime, target) tuples, oldest first.'''
        sql = "SELECT url, submitted_at, target FROM observations WHERE 1=1"
        args = []
        if since is not None:
            sql += " AND submitted_at >= ?"
            args.append(since.isoformat())
        if until is not None:
            sql += " AND submitted_at <= ?"
            args.append(until.isoformat())
        if source:
            sql += " AND source = ?"
            args.append(source)
        sql += " ORDER BY submitted_at"
        return [(url, datetime.fromisoformat(ts), target)
                for url, ts, target in self.db.execute(sql, args)]

    def time_range(self):
        lo, hi = self.db.execute(
            "SELECT MIN(submitted_at), MAX(submitted_at) FROM observations").fetchone()
        if lo is None:
            return None, None
        return datetime.fromisoformat(lo), datetime.fromisoformat(hi)

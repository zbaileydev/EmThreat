'''
Reading feed files: decompression, text decoding, format detection, and
turning rows into UrlRecords.

These are shared by ``emthreat import``, the GUI's Import dialog and the
feed adapters, so a file downloaded by hand imports the same way as one the
adapter fetched.
'''
import bz2
import csv
import gzip
import io
import json
import zipfile
from pathlib import Path

from ..records import UrlRecord, utcnow

FORMATS = ("json", "jsonl", "csv", "txt")


def guess_format(name):
    path = Path(name)
    suffix = path.suffix.lower().lstrip(".")
    if suffix in ("gz", "bz2", "zip"):        # e.g. online-valid.json.bz2
        suffix = Path(path.stem).suffix.lower().lstrip(".")
    if suffix == "ndjson":
        suffix = "jsonl"
    return suffix if suffix in FORMATS else "txt"


def decode_bytes(raw):
    '''
    Turns a downloaded feed into text. Handles the gzip, bz2 and zip files
    feeds serve, and UTF-8 with a BOM or UTF-16 text (what Windows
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
    return raw.decode("utf-8-sig", errors="replace")


def check_text(text, fmt):
    '''Explains the usual reasons a feed is not what its name says.'''
    head = text.lstrip()[:200].lower()
    if not head:
        raise ValueError("the file is empty")
    if head.startswith(("<!doctype", "<html", "<?xml")):
        raise ValueError("the file is a web page, not a feed. The download probably failed "
                         "or needs an API key; open the file to see the message")
    if fmt in ("json", "jsonl") and head[0] not in "[{":
        raise ValueError(f"the file does not look like JSON; it starts with {text.lstrip()[:40]!r}")


def flatten_phishtank(row):
    '''
    PhishTank puts hosting data in a "details" list (one entry per time it
    was resolved). The first entry is the one current when it was verified.
    '''
    details = row.get("details")
    if not isinstance(details, list) or not details or not isinstance(details[0], dict):
        return row
    first = details[0]
    flat = dict(row)
    flat.setdefault("ip", first.get("ip_address"))
    flat.setdefault("asn", first.get("announcing_network"))
    flat.setdefault("country", first.get("country"))
    return flat


def csv_rows(text):
    '''
    Rows of a CSV as dicts. Leading "#" comment lines are skipped; when the
    last of them looks like a header (URLhaus writes "# id,dateadded,url,...")
    it is used as one. Without any header the second column is the URL, as
    PhishTank's headerless CSV and the CLI assume.
    '''
    lines = text.lstrip("\ufeff").splitlines()
    header = None
    start = 0
    while start < len(lines) and lines[start].lstrip().startswith("#"):
        candidate = lines[start].lstrip()[1:].strip()
        if "url" in [c.strip().strip('"').lower() for c in candidate.split(",")]:
            header = [c.strip().strip('"') for c in next(csv.reader([candidate]))]
        start += 1
    body = lines[start:]
    if header is None and body:
        first = [c.strip().strip('"').lower() for c in body[0].split(",")]
        if "url" in first:
            return csv.DictReader(io.StringIO("\n".join(body)))
    if header is not None:
        return csv.DictReader(io.StringIO("\n".join(body)), fieldnames=header)
    return ({"url": r[1]} for r in csv.reader(io.StringIO("\n".join(body))) if len(r) > 1)


def raw_rows(text, fmt):
    check_text(text, fmt)
    if fmt == "json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError as error:
            raise ValueError(f"invalid JSON: {error}") from None
        if isinstance(data, dict):
            data = data.get("data") or data.get("results") or data.get("urls") or []
        return data
    if fmt == "jsonl":
        return _jsonl_rows(text)
    if fmt == "csv":
        return csv_rows(text)
    if fmt == "txt":
        return ({"url": line} for line in text.splitlines()
                if line.strip() and not line.lstrip().startswith("#"))
    raise ValueError(f"unknown format {fmt!r}, expected one of {FORMATS}")


def _jsonl_rows(text):
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            yield json.loads(line)
        except json.JSONDecodeError as error:
            raise ValueError(f"invalid JSON on line {number}: {error}") from None


def read_records(text, fmt, now=None, source="file"):
    '''
    Yields UrlRecords from a feed file.

    json:  a list of objects (PhishTank's feed, an API response, or exported
           records); a dict with a "data", "results" or "urls" list also works.
    jsonl: one object per line, as written by ``emthreat export``.
    csv:   a header row with at least a "url" column (PhishTank's and
           URLhaus' CSVs both work); without a header the second column.
    txt:   one URL per line.

    Records without a time of their own get `now`, marked as import time.
    '''
    now = now or utcnow()
    for row in raw_rows(text, fmt):
        if not isinstance(row, dict):
            continue
        record = UrlRecord.from_dict(flatten_phishtank(row), source=source)
        if record is None or not record.url:
            continue
        yield record.stamp(now)

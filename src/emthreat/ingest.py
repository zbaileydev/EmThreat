'''
ingest.py

Runs feed adapters: fetch, cache the raw download, parse, enrich, store.

Used by ``emthreat ingest`` and the GUI's Feeds dialog. Each feed's last
fetch time and ETag are kept in feeds_state.json in the home folder, so a feed
is not fetched more often than its provider allows (``force`` overrides it).
Raw downloads are kept under raw/<feed>/ (the last few per feed) so a run can
be re-parsed or audited offline.
'''
import json
from datetime import timedelta
from pathlib import Path

from .enrich import EnrichError, Enricher, database_paths, ip_from_host, resolve_hosts
from .feeds import FeedError, feeds, get_feed
from .feeds.formats import decode_bytes
from .keys import KeyStore
from .records import UrlRecord, parse_time, utcnow

KEEP_RAW = 5


class FeedState:
    def __init__(self, home):
        self.path = Path(home) / "feeds_state.json"
        try:
            self.data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self.data = {}

    def get(self, feed):
        return dict(self.data.get(feed, {}))

    def update(self, feed, **values):
        self.data.setdefault(feed, {}).update(values)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, indent=2, sort_keys=True), encoding="utf-8")
        tmp.replace(self.path)


def save_raw(home, feed, fetched, now):
    folder = Path(home) / "raw" / feed
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{now.strftime('%Y%m%dT%H%M%SZ')}.{fetched.ext}"
    path.write_bytes(fetched.raw)
    old = sorted(folder.iterdir())[:-KEEP_RAW]
    for stale in old:
        try:
            stale.unlink()
        except OSError:
            pass
    return path


def open_enricher(home, keys):
    '''Returns (Enricher or None, a note for the analyst or "").'''
    paths = database_paths(home, keys)
    if not paths:
        return None, ("No IP database found, so ASN and country come only from feeds. "
                      "Run 'emthreat enrich --download' with an IPinfo Lite token to add them.")
    try:
        return Enricher(paths), ""
    except EnrichError as error:
        return None, f"Enrichment skipped: {error}"


def enrich_records(records, enricher, resolve=False):
    for record in records:
        ip_from_host(record)
    if resolve:
        resolve_hosts(records)
    if enricher is not None:
        for record in records:
            enricher.fill(record)
    return records


def default_feeds(keys):
    '''Feeds that run when none are named: every feed whose required keys are set.'''
    return [feed for feed in feeds(keys) if feed.configured()]


def run_feeds(store, home, names=None, force=False, resolve=False, now=None, keys=None):
    '''
    Fetches and imports feeds. Returns one result dict per feed with
    feed, status ("ok", "unchanged", "skipped" or "error"), read, added and
    message.
    '''
    keys = keys or KeyStore(home)
    now = now or utcnow()
    state = FeedState(home)
    selected = [get_feed(n, keys) for n in names] if names else default_feeds(keys)
    enricher, enrich_note = open_enricher(home, keys)
    results = []
    try:
        for feed in selected:
            result = {"feed": feed.name, "title": feed.title, "status": "ok", "read": 0,
                      "added": 0, "message": ""}
            results.append(result)
            if not feed.configured():
                result.update(status="skipped",
                              message=f"needs {', '.join(feed.missing())}; add it in Feeds "
                                      f"or with 'emthreat keys set {feed.name}'")
                continue
            saved = state.get(feed.name)
            last = parse_time(saved.get("last_fetch"))
            if last and not force and now - last < feed.min_interval:
                wait = feed.min_interval - (now - last)
                result.update(status="skipped",
                              message=f"fetched {_ago(now - last)} ago; {feed.title} is fetched at "
                                      f"most every {_ago(feed.min_interval)} to respect its update "
                                      f"cycle (next in {_ago(wait)}). Use --force to fetch anyway.")
                continue
            try:
                fetched = feed.fetch(saved)
            except FeedError as error:
                result.update(status="error", message=str(error))
                state.update(feed.name, last_error=str(error), last_error_at=now.isoformat())
                continue
            if not fetched.raw:
                result.update(status="unchanged", message=fetched.note)
                state.update(feed.name, last_fetch=now.isoformat())
                continue
            raw_path = save_raw(home, feed.name, fetched, now)
            try:
                records = list(feed.parse(decode_bytes(fetched.raw)))
            except (ValueError, OSError, EOFError) as error:
                result.update(status="error",
                              message=f"could not read the download ({error}); it is saved at {raw_path}")
                state.update(feed.name, last_error=result["message"], last_error_at=now.isoformat())
                continue
            enrich_records(records, enricher, resolve)
            read, added = store.add_records(records, now)
            result.update(read=read, added=added,
                          message=f"{read} URLs, {added} new")
            state.update(feed.name, last_fetch=now.isoformat(), etag=fetched.etag,
                         last_read=read, last_added=added, last_error="")
    finally:
        if enricher is not None:
            enricher.close()
    if enrich_note and any(r["status"] == "ok" for r in results):
        results.append({"feed": "", "title": "Enrichment", "status": "note", "read": 0,
                        "added": 0, "message": enrich_note})
    return results


def enrich_store(store, home, resolve=False, keys=None, limit=None):
    '''Fills missing ASN and country for rows already in the history. Returns rows updated.'''
    keys = keys or KeyStore(home)
    enricher, note = open_enricher(home, keys)
    if enricher is None and not resolve:
        raise EnrichError(note)
    rows = store.rows_missing_hosting(limit)
    records = []
    for row_id, url, host, ip in rows:
        record = UrlRecord(url=url, source="", host=host, ip=ip)
        record.provenance = {}
        record.row_id = row_id
        records.append(record)
    try:
        enrich_records(records, enricher, resolve)
    finally:
        if enricher is not None:
            enricher.close()
    updates = []
    for record in records:
        if record.provenance:
            updates.append((record.row_id, {"ip": record.ip, "asn": record.asn,
                                            "as_name": record.as_name, "country": record.country,
                                            "provenance": dict(record.provenance)}))
    store.update_hosting(updates)
    return len(updates)


def feed_overview(store, home, keys=None):
    '''What the Feeds dialog and 'emthreat feeds' show for each feed.'''
    keys = keys or KeyStore(home)
    state = FeedState(home)
    counts = store.source_counts()
    rows = []
    for feed in feeds(keys):
        info = feed.status()
        saved = state.get(feed.name)
        info.update({
            "last_fetch": saved.get("last_fetch"),
            "last_added": saved.get("last_added"),
            "last_error": saved.get("last_error") or "",
            "stored": counts.get(feed.name, (0, None))[0],
        })
        rows.append(info)
    return rows


HEALTH_DAYS = 7
STALE_AFTER = timedelta(hours=36)
HEALTH_ORDER = ("error", "stale", "never", "ok")


def feed_health(store, home, keys=None, now=None, days=HEALTH_DAYS):
    '''
    One row per feed that is set up or has data, for the GUI header and
    'emthreat feeds --health': status (ok, stale, error or never), the last
    fetch or import, the last error, rows stored and the last `days` days'
    volume. Sources imported from files appear too, without a fetch.

    A feed is stale when nothing arrived for three of its update cycles, or
    36 hours, whichever is longer; a stale or broken feed makes the trend
    counts look quieter than they are, which is what analysts need to know.
    '''
    keys = keys or KeyStore(home)
    now = now or utcnow()
    state = FeedState(home)
    stats = store.source_health(now - timedelta(days=days))
    rows = []
    seen = set()
    for feed in feeds(keys):
        saved = state.get(feed.name)
        stat = stats.get(feed.name)
        if not feed.configured() and not stat and not saved:
            continue
        seen.add(feed.name)
        rows.append(_health_row(feed.name, feed.title, feed.min_interval, saved, stat, now,
                                configured=feed.configured(), missing=feed.missing()))
    for source, stat in sorted(stats.items()):
        if source not in seen:
            rows.append(_health_row(source, source, None, {}, stat, now, configured=True,
                                    missing=[], imported=True))
    overall = min((r["status"] for r in rows), key=HEALTH_ORDER.index) if rows else "never"
    return {"feeds": rows, "overall": overall, "days": days, "as_of": now.isoformat()}


def _health_row(name, title, interval, saved, stat, now, configured, missing, imported=False):
    stat = stat or {}
    last_fetch = parse_time(saved.get("last_fetch"))
    last_import = parse_time(stat.get("last_import"))
    last_error_at = parse_time(saved.get("last_error_at"))
    last_error = saved.get("last_error") or ""
    last = max((t for t in (last_fetch, last_import) if t), default=None)
    limit = max(STALE_AFTER, 3 * interval) if interval else STALE_AFTER
    if not configured:
        status, reason = "error", f"needs {', '.join(missing)}"
    elif last_error and (last_fetch is None or (last_error_at and last_error_at >= last_fetch)):
        status, reason = "error", last_error
    elif last is None:
        status, reason = "never", "not fetched yet"
    elif now - last > limit:
        status, reason = "stale", f"nothing new for {_ago(now - last)}"
    else:
        status, reason = "ok", ""
    return {
        "name": name, "title": title, "status": status, "reason": reason,
        "imported": imported, "configured": configured,
        "last_fetch": last_fetch.isoformat() if last_fetch else None,
        "last_import": last_import.isoformat() if last_import else None,
        "last_activity": last.isoformat() if last else None,
        "ago": _ago(now - last) if last else "",
        "last_error": last_error,
        "stored": stat.get("stored", 0),
        "recent_imported": stat.get("recent_imported", 0),
        "recent_submitted": stat.get("recent_submitted", 0),
    }


def _ago(delta):
    minutes = int(delta.total_seconds() // 60)
    if minutes < 60:
        return f"{max(minutes, 1)} min"
    hours, minutes = divmod(minutes, 60)
    if hours < 48:
        return f"{hours} h" + (f" {minutes} min" if minutes else "")
    return f"{hours // 24} days"

'''
lag.py

Disclosure-to-attack tracking. The UAB paper saw com_virtuemart go from
almost nothing to 63 URLs a month after its exploit was published; this
measures the same lag for every software with a known disclosure date, and
how far ahead of CISA KEV the feeds showed the wave.

For each software:

- disclosure: the catalog's earliest dated reference (an advisory or exploit
  write-up),
- kev_added: the date a KEV entry matched through the catalog
  (vendor/product or a listed CVE; name-only matches are leads, not facts,
  so they are left out): the newest listing the history can measure a
  wave around, else the earliest,
- first wave: the first week whose distinct domains reach at least
  MIN_WAVE_DOMAINS and at least WAVE_RATIO times the average of the 8 weeks
  before it (the same rule as "emerging"), on or after the disclosure when
  there is one,
- lag_days: first wave minus disclosure, only when the history reaches back
  to the disclosure (otherwise the wave may have started before the data),
- lead_days: KEV date minus the first wave found within 180 days either
  side of it (only when the history has 8 weeks before the listing); positive means
  the feeds showed the wave that many days before KEV listed it (the
  roadmap's "days ahead of public reporting").
'''
from datetime import date, timedelta

from .analysis import BASELINE_WEEKS, EMERGING_RATIO, MIN_EMERGING_DOMAINS, week_start
from .catalog import KIT, NOISE
from .exploits import earliest_reference

MIN_WAVE_DOMAINS = MIN_EMERGING_DOMAINS
WAVE_RATIO = EMERGING_RATIO
MAX_LAG_DAYS = 365        # a wave more than a year after disclosure is not "the" wave
KEV_WINDOW_DAYS = 180     # look for the wave this far either side of the KEV listing


def _date(text):
    try:
        return date.fromisoformat(str(text)[:10]) if text else None
    except ValueError:
        return None


def first_wave(weekly, after=None, min_domains=MIN_WAVE_DOMAINS, ratio=WAVE_RATIO, history_start=None):
    '''
    weekly: {week start (date): distinct domains}. Returns the first week
    start on or after `after` (a date) that is a wave, or None. Weeks less
    than 8 weeks after `history_start` have no baseline yet and are skipped:
    the start of the data always looks like a wave.
    '''
    if not weekly:
        return None
    first, last = min(weekly), max(weekly)
    if history_start is not None:
        first = max(first, week_start_date(history_start) + timedelta(days=7 * BASELINE_WEEKS))
    start = week_start_date(after) if after and after > first else first
    week = start
    while week <= last:
        count = weekly.get(week, 0)
        before = [weekly.get(week - timedelta(days=7 * i), 0) for i in range(1, BASELINE_WEEKS + 1)]
        baseline = sum(before) / len(before)
        if count >= min_domains and (count + 1) / (baseline + 1) >= ratio:
            return week
        week += timedelta(days=7)
    return None


def week_start_date(day):
    return day - timedelta(days=day.weekday())


def software_lag(analysis, sid, kev=None):
    '''One software's disclosure, KEV date, first wave and the lags, or None if unseen.'''
    stat = analysis.stats.get(sid)
    if stat is None:
        return None
    sw = analysis.catalog.get(sid)
    weekly = {w: len(d) for w, d in stat.weekly.items()}
    disclosure = _date(earliest_reference(sw))
    entries = [e for e in (kev.match(sw, analysis.catalog) if kev is not None and sw else [])
               if e.get("match") == "catalog"]
    kev_entries = sorted((_date(e["date_added"]), e["cve"]) for e in entries if _date(e["date_added"]))
    kev_added, kev_cve = kev_entries[0] if kev_entries else (None, "")
    history_start = analysis.first.date() if analysis.first else None
    # The wave that follows the disclosure, within a year of it.
    wave = first_wave(weekly, after=disclosure, history_start=history_start) if disclosure else None
    if wave and (wave - disclosure).days > MAX_LAG_DAYS:
        wave = None
    covered = bool(disclosure and history_start and history_start <= disclosure)
    lag = (wave - disclosure).days if wave and disclosure and covered else None
    if lag is not None and lag < 0:
        lag = 0               # the wave started in the disclosure week
    # The wave around a KEV listing, to see whether the feeds showed it first.
    # Software with several KEV entries is measured against the newest one
    # the history reaches.
    kev_wave = None
    for when, cve in sorted(kev_entries, reverse=True):
        if not history_start or history_start + timedelta(days=7 * BASELINE_WEEKS) > when:
            continue     # no baseline before the listing
        found = first_wave(weekly, after=when - timedelta(days=KEV_WINDOW_DAYS), history_start=history_start)
        if found and found <= when + timedelta(days=KEV_WINDOW_DAYS):
            kev_wave, kev_added, kev_cve = found, when, cve
            break
    lead = (kev_added - kev_wave).days if kev_wave else None
    return {
        "id": sid,
        "name": sw.name if sw else sid,
        "disclosure": disclosure.isoformat() if disclosure else None,
        "kev_added": kev_added.isoformat() if kev_added else None,
        "kev_cve": kev_cve,
        "first_seen": stat.first_seen.date().isoformat() if stat.first_seen else None,
        "first_wave": wave.isoformat() if wave else None,
        "wave_domains": weekly.get(wave, 0) if wave else 0,
        "kev_wave": kev_wave.isoformat() if kev_wave else None,
        "lag_days": lag,
        "lead_days": lead,
        "history_covers_disclosure": covered,
    }


def lags(analysis, kev=None, ids=None):
    '''Rows for every software with a disclosure date or a KEV entry (or just `ids`).'''
    rows = []
    for sid in (ids or analysis.stats):
        sw = analysis.catalog.get(sid)
        if sw is None or sw.kind in (NOISE, KIT):
            continue
        row = software_lag(analysis, sid, kev)
        if row and (row["disclosure"] or row["kev_added"]):
            rows.append(row)
    rows.sort(key=lambda r: (r["lag_days"] is None, r["lag_days"] or 0, r["name"]))
    return rows


def summary(rows):
    '''Median lag and lead over the rows that have them.'''
    def median(values):
        values = sorted(values)
        if not values:
            return None
        mid = len(values) // 2
        return values[mid] if len(values) % 2 else (values[mid - 1] + values[mid]) / 2
    lag_values = [r["lag_days"] for r in rows if r["lag_days"] is not None]
    lead_values = [r["lead_days"] for r in rows if r["lead_days"] is not None]
    return {"measured": len(lag_values), "median_lag_days": median(lag_values),
            "with_kev": len(lead_values), "median_lead_days": median(lead_values),
            "ahead_of_kev": sum(1 for v in lead_values if v > 0)}

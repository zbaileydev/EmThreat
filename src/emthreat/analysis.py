'''
analysis.py

Turns stored phishing URLs into per-software statistics and trends.

Every URL is parsed with the core's ``parse_url`` and matched against the
fingerprint catalog. Each software then gets:

- distinct URLs and distinct domains (the domain count is what matters:
  many URLs on one compromised site is still one site),
- a weekly series of distinct domains,
- an emerging score: distinct domains in the latest window (default 7 days)
  against the weekly average of the weeks before it (default 8).

URLs that match no software (noise does not count as a match) feed the
"unmapped" list: the core's ``count_patterns`` over just those URLs, so the
analyst's remaining manual work is only the genuinely new paths.
'''
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import timedelta

from .catalog import HIGH, KIT, NOISE, split_path
from .patterns import PREFIX, count_patterns, parse_url

WINDOW_DAYS = 7
BASELINE_WEEKS = 8
MIN_EMERGING_DOMAINS = 3
EMERGING_RATIO = 2.0
CHART_WEEKS = 26


@dataclass
class Parsed:
    url: str
    domain: str
    directories: list
    submitted_at: object
    target: str
    matches: list = field(default_factory=list)
    ip: object = None
    asn: object = None
    as_name: object = None
    country: object = None
    sources: list = field(default_factory=list)
    threat_type: str = "phishing"


@dataclass
class SoftwareStat:
    id: str
    urls: set = field(default_factory=set)        # indexes into Analysis.parsed
    domains: set = field(default_factory=set)
    recent_domains: set = field(default_factory=set)
    baseline_domains: list = field(default_factory=lambda: [set() for _ in range(BASELINE_WEEKS)])
    weekly: dict = field(default_factory=lambda: defaultdict(set))   # week start -> domains
    first_seen: object = None
    last_seen: object = None
    captured: Counter = field(default_factory=Counter)

    def add(self, index, row, week, recent, baseline_index):
        self.urls.add(index)
        self.domains.add(row.domain)
        self.weekly[week].add(row.domain)
        if recent:
            self.recent_domains.add(row.domain)
        if baseline_index is not None:
            self.baseline_domains[baseline_index].add(row.domain)
        if self.first_seen is None or row.submitted_at < self.first_seen:
            self.first_seen = row.submitted_at
        if self.last_seen is None or row.submitted_at > self.last_seen:
            self.last_seen = row.submitted_at

    @property
    def baseline_avg(self):
        return sum(len(s) for s in self.baseline_domains) / len(self.baseline_domains)

    @property
    def score(self):
        return (len(self.recent_domains) + 1) / (self.baseline_avg + 1)


def week_start(moment):
    day = moment.date()
    return day - timedelta(days=day.weekday())


class Analysis:
    def __init__(self, observations, catalog, as_of=None, window_days=WINDOW_DAYS,
                 min_emerging_domains=MIN_EMERGING_DOMAINS):
        self.catalog = catalog
        self.window_days = window_days
        self.min_emerging_domains = min_emerging_domains
        self.parsed = []
        for item in observations:
            row = _to_parsed(item)
            if row is not None:
                self.parsed.append(row)

        times = [p.submitted_at for p in self.parsed]
        self.first = min(times) if times else None
        self.last = max(times) if times else None
        self.as_of = as_of or self.last
        self.window_start = self.as_of - timedelta(days=window_days) if self.as_of else None

        self._match_all()
        self._collect()

    # ---- matching ------------------------------------------------------

    def _match_all(self):
        high_by_domain = defaultdict(set)
        for row in self.parsed:
            row.matches = self.catalog.match(row.directories)
            for m in row.matches:
                if m.confidence == HIGH:
                    high_by_domain[row.domain].add(m.family)
        # A low-confidence path (e.g. "class/") only counts for a software
        # when a high-confidence path of it was seen on the same domain.
        for row in self.parsed:
            row.matches = [m for m in row.matches
                           if m.confidence == HIGH or m.family in high_by_domain[row.domain]]

    def kind_of(self, software_id):
        sw = self.catalog.get(software_id)
        return sw.kind if sw else ""

    def is_software_match(self, match):
        return self.catalog.software[match.family].kind != NOISE

    # ---- statistics ----------------------------------------------------

    def _collect(self):
        self.stats = {}
        self.unmatched = []
        for index, row in enumerate(self.parsed):
            week = week_start(row.submitted_at)
            recent = row.submitted_at > self.window_start
            baseline_index = None
            if not recent:
                weeks_back = int((self.window_start - row.submitted_at) / timedelta(days=7))
                if weeks_back < BASELINE_WEEKS:
                    baseline_index = weeks_back
            credited = set()
            for m in row.matches:
                credited.add(m.software)
                credited.add(m.family)
            for sid in credited:
                stat = self.stats.get(sid)
                if stat is None:
                    stat = self.stats[sid] = SoftwareStat(sid)
                stat.add(index, row, week, recent, baseline_index)
            for m in row.matches:
                if m.captured:
                    self.stats[m.family].captured[m.software] += 1
            if not any(self.is_software_match(m) for m in row.matches):
                self.unmatched.append(index)

    def weeks(self, count=CHART_WEEKS):
        '''The last `count` week starts up to as_of, oldest first.'''
        if self.as_of is None:
            return []
        last = week_start(self.as_of)
        return [last - timedelta(days=7 * i) for i in range(count - 1, -1, -1)]

    def status(self, stat):
        if stat.first_seen is not None and stat.first_seen > self.window_start:
            return "new"
        if (len(stat.recent_domains) >= self.min_emerging_domains
                and stat.score >= EMERGING_RATIO):
            return "emerging"
        if stat.recent_domains:
            return "active"
        return "quiet"

    def software_row(self, sid, weeks):
        stat = self.stats[sid]
        sw = self.catalog.get(sid)
        return {
            "id": sid,
            "name": sw.name if sw else sid,
            "kind": sw.kind if sw else "",
            "family": sw.family if sw else sid,
            "parent": sw.parent if sw else "",
            "platform": sw.platform if sw else "",
            "known": sid in self.catalog.software,
            "urls": len(stat.urls),
            "domains": len(stat.domains),
            "recent_domains": len(stat.recent_domains),
            "baseline_avg": round(stat.baseline_avg, 2),
            "score": round(stat.score, 2),
            "status": self.status(stat),
            "first_seen": stat.first_seen.isoformat() if stat.first_seen else None,
            "last_seen": stat.last_seen.isoformat() if stat.last_seen else None,
            "weekly": [len(stat.weekly.get(w, ())) for w in weeks],
            "children": len(stat.captured),
        }

    def software_rows(self, include_hidden=False, chart_weeks=CHART_WEEKS):
        weeks = self.weeks(chart_weeks)
        rows = []
        for sid in self.stats:
            kind = self.kind_of(sid)
            if not include_hidden and kind in (NOISE, KIT):
                continue
            rows.append(self.software_row(sid, weeks))
        order = {"new": 0, "emerging": 1, "active": 2, "quiet": 3}
        rows.sort(key=lambda r: (order[r["status"]], -r["score"], -r["domains"], r["name"]))
        return rows

    def detail(self, sid, chart_weeks=CHART_WEEKS, samples=25):
        if sid not in self.stats:
            return None
        stat = self.stats[sid]
        weeks = self.weeks(chart_weeks)
        row = self.software_row(sid, weeks)
        sw = self.catalog.get(sid)
        rows = [self.parsed[i] for i in stat.urls]
        rows.sort(key=lambda r: r.submitted_at, reverse=True)
        # Full paths from the web root: what an admin would search their logs for.
        patterns = count_patterns([r.url for r in rows], min_urls=1, min_domains=1,
                                  kinds=(PREFIX,))
        domains = Counter()
        targets = Counter()
        networks = defaultdict(set)
        countries = defaultdict(set)
        as_names = {}
        for r in rows:
            domains[r.domain] += 1
            if r.target:
                targets[r.target] += 1
            if r.asn is not None:
                networks[r.asn].add(r.domain)
                if r.as_name:
                    as_names[r.asn] = r.as_name
            if r.country:
                countries[r.country].add(r.domain)
        children = []
        for child_id, count in stat.captured.most_common():
            if child_id in self.stats:
                children.append(self.software_row(child_id, weeks))
        row.update({
            "description": sw.description if sw else "",
            "references": [r.__dict__ for r in sw.references] if sw else [],
            "fingerprints": [f.as_dict() for f in self.catalog.fingerprints_for(sid)],
            "weeks": [w.isoformat() for w in weeks],
            "paths": [{"pattern": p.pattern, "urls": p.url_count, "domains": p.domain_count}
                      for p in patterns[:50]],
            "samples": [{"url": r.url, "domain": r.domain, "target": r.target,
                         "submitted_at": r.submitted_at.isoformat(), "ip": r.ip,
                         "asn": r.asn, "country": r.country, "sources": r.sources}
                        for r in rows[:samples]],
            "top_domains": [{"domain": d, "urls": c} for d, c in domains.most_common(15)],
            "targets": [{"target": t, "urls": c} for t, c in targets.most_common(10)],
            "networks": [{"asn": a, "as_name": as_names.get(a, ""), "domains": len(d)}
                         for a, d in sorted(networks.items(), key=lambda kv: -len(kv[1]))[:10]],
            "countries": [{"country": c, "domains": len(d)}
                          for c, d in sorted(countries.items(), key=lambda kv: -len(kv[1]))[:10]],
            "children_rows": children,
        })
        return row

    def unmapped(self, min_urls=2, min_domains=2, limit=200, samples=5):
        rows = [self.parsed[i] for i in self.unmatched]
        patterns = count_patterns([r.url for r in rows], min_urls=min_urls,
                                  min_domains=min_domains)
        result = []
        for p in patterns:
            if self.catalog.covers_pattern(p.pattern):
                continue
            result.append(p)
            if len(result) >= limit:
                break
        needles = {p.pattern: [d.lower() for d in split_path(p.pattern)] for p in result}
        found = defaultdict(list)
        recent = Counter()
        for r in sorted(rows, key=lambda r: r.submitted_at, reverse=True):
            dirs = [d.lower() for d in r.directories]
            for pattern, needle in needles.items():
                if _contains(dirs, needle):
                    if len(found[pattern]) < samples:
                        found[pattern].append(r.url)
                    if r.submitted_at > self.window_start:
                        recent[pattern] += 1
        return [{"pattern": p.pattern, "urls": p.url_count, "domains": p.domain_count,
                 "depth": p.depth, "recent_urls": recent[p.pattern],
                 "samples": found[p.pattern]} for p in result]

    def summary(self):
        matched = len(self.parsed) - len(self.unmatched)
        return {
            "urls": len(self.parsed),
            "domains": len({p.domain for p in self.parsed}),
            "matched_urls": matched,
            "unmatched_urls": len(self.unmatched),
            "first": self.first.isoformat() if self.first else None,
            "last": self.last.isoformat() if self.last else None,
            "as_of": self.as_of.isoformat() if self.as_of else None,
            "window_days": self.window_days,
        }


def _to_parsed(item):
    '''
    Accepts a UrlRecord (from Store.records) or a (url, submitted_at, target)
    tuple, so callers with only URLs and times still work.
    '''
    if isinstance(item, tuple):
        url, submitted_at, target = item[:3]
        extra = {}
    else:
        url, submitted_at, target = item.url, item.submitted_at, item.target
        extra = {"ip": item.ip, "asn": item.asn, "as_name": item.as_name,
                 "country": item.country, "threat_type": item.threat_type,
                 "sources": list(item.provenance.get("sources") or [item.source])}
    result = parse_url(url)
    if result is None:
        return None
    domain, directories = result
    return Parsed(url, domain, directories, submitted_at, target, **extra)


def _contains(haystack, needle):
    n = len(needle)
    return any(haystack[i:i + n] == needle for i in range(len(haystack) - n + 1))

'''
search.py

Search and pivots over the stored history: start from an indicator (a
domain, IP, network, ASN, URL, country or brand) and see every phishing URL
that matches it, the software those URLs indicate, and the hosts, IPs,
networks, countries and brands they share, each of which is a further pivot.

A query is either free text or ``field:value``:

    203.0.113.7          an IP (or ip:203.0.113.7)
    203.0.113.0/24       every IP in a network
    AS64500              an ASN (or asn:64500)
    bad.example          hosts containing this text
    host:bad.example     this host and its subdomains
    url:/wp-content/x/   URLs containing this text (also any text with a "/")
    country:US
    brand:PayPal         the targeted brand (target: works too)
    software:phpunit     URLs credited to this software id

Defanged input (hxxp, [.], [:]) is read as the original.
'''
import ipaddress
import re
from collections import Counter, defaultdict

from .analysis import CHART_WEEKS, week_start
from .catalog import NOISE

FIELDS = ("ip", "asn", "host", "url", "country", "brand", "software", "text")
ALIASES = {"target": "brand", "domain": "host", "as": "asn", "cc": "country", "net": "ip",
           "cidr": "ip"}
MAX_RESULTS = 500


class SearchError(ValueError):
    pass


def refang(text):
    text = text.strip()
    text = re.sub(r"^hxxp", "http", text, flags=re.I)
    text = re.sub(r"\[(\.|dot)\]|\((\.|dot)\)|\{\.\}", ".", text, flags=re.I)
    return text.replace("[:]", ":").replace("[://]", "://")


def parse_query(query):
    '''Returns (field, value) for a query string; raises SearchError.'''
    text = refang(query or "")
    if not text:
        raise SearchError("type something to search for")
    m = re.match(r"^([a-z]+):(?!//)(.*)$", text, flags=re.I)
    if m and (m.group(1).lower() in FIELDS or m.group(1).lower() in ALIASES):
        field = ALIASES.get(m.group(1).lower(), m.group(1).lower())
        value = m.group(2).strip()
        if not value:
            raise SearchError(f"{field}: needs a value")
        return field, value
    if re.fullmatch(r"(?i)as\d+", text):
        return "asn", text[2:]
    try:
        ipaddress.ip_network(text, strict=False)
        return "ip", text
    except ValueError:
        pass
    if "/" in text or "://" in text:
        return "url", text
    return "text", text


def _matcher(field, value, catalog):
    low = value.lower()
    if field == "ip":
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError:
            raise SearchError(f"{value} is not an IP address or network")

        def by_ip(row):
            if not row.ip:
                return False
            try:
                return ipaddress.ip_address(row.ip) in net
            except ValueError:
                return False
        return by_ip
    if field == "asn":
        digits = re.sub(r"(?i)^as", "", value)
        if not digits.isdigit():
            raise SearchError(f"{value} is not an AS number")
        asn = int(digits)
        return lambda row: row.asn == asn
    if field == "host":
        host = low.rstrip(".")
        return lambda row: row.domain == host or row.domain.endswith("." + host)
    if field == "url":
        return lambda row: low in row.url.lower()
    if field == "country":
        return lambda row: (row.country or "").lower() == low
    if field == "brand":
        return lambda row: row.target.lower() == low
    if field == "software":
        sid = low
        return lambda row: any(m.software == sid or m.family == sid for m in row.matches)
    return lambda row: low in row.domain or low in row.url.lower()


def search(analysis, query, limit=200):
    '''
    Runs a query over an Analysis. Returns a dict with the parsed field and
    value, totals, facets (each entry with the query that pivots to it), a
    weekly series of distinct domains, and the most recent matching URLs.
    '''
    field, value = parse_query(query)
    match = _matcher(field, value, analysis.catalog)
    rows = [r for r in analysis.parsed if match(r)]
    rows.sort(key=lambda r: r.submitted_at, reverse=True)
    catalog = analysis.catalog

    domains = Counter()
    ips = Counter()
    networks = defaultdict(set)
    as_names = {}
    countries = defaultdict(set)
    brands = Counter()
    software = defaultdict(set)
    sources = Counter()
    weekly = defaultdict(set)
    for r in rows:
        domains[r.domain] += 1
        if r.ip:
            ips[r.ip] += 1
        if r.asn is not None:
            networks[r.asn].add(r.domain)
            if r.as_name:
                as_names[r.asn] = r.as_name
        if r.country:
            countries[r.country].add(r.domain)
        if r.target:
            brands[r.target] += 1
        for s in r.sources:
            sources[s] += 1
        for sid in _software_ids(r, catalog):
            software[sid].add(r.domain)
        weekly[week_start(r.submitted_at)].add(r.domain)

    weeks = analysis.weeks(CHART_WEEKS)

    def name(sid):
        sw = catalog.get(sid)
        return sw.name if sw else sid

    limit = max(1, min(int(limit), MAX_RESULTS))
    return {
        "query": query,
        "field": field,
        "value": value,
        "urls": len(rows),
        "domains": len(domains),
        "first_seen": rows[-1].submitted_at.isoformat() if rows else None,
        "last_seen": rows[0].submitted_at.isoformat() if rows else None,
        "weeks": [w.isoformat() for w in weeks],
        "weekly": [len(weekly.get(w, ())) for w in weeks],
        "facets": {
            "hosts": [{"value": d, "count": c, "query": f"host:{d}"}
                      for d, c in domains.most_common(15)],
            "ips": [{"value": ip, "count": c, "query": f"ip:{ip}"} for ip, c in ips.most_common(15)],
            "networks": [{"value": f"AS{a}", "label": as_names.get(a, ""), "count": len(d),
                          "query": f"asn:{a}"}
                         for a, d in sorted(networks.items(), key=lambda kv: -len(kv[1]))[:15]],
            "countries": [{"value": c, "count": len(d), "query": f"country:{c}"}
                          for c, d in sorted(countries.items(), key=lambda kv: -len(kv[1]))[:15]],
            "brands": [{"value": b, "count": c, "query": f"brand:{b}"}
                       for b, c in brands.most_common(15)],
            "software": [{"value": name(s), "id": s, "count": len(d), "query": f"software:{s}"}
                         for s, d in sorted(software.items(), key=lambda kv: -len(kv[1]))[:15]],
            "sources": [{"value": s, "count": c} for s, c in sources.most_common()],
        },
        "results": [{
            "url": r.url, "domain": r.domain, "ip": r.ip, "asn": r.asn, "as_name": r.as_name,
            "country": r.country, "target": r.target, "submitted_at": r.submitted_at.isoformat(),
            "sources": r.sources, "threat_type": r.threat_type,
            "software": [{"id": s, "name": name(s)} for s in _software_ids(r, catalog)],
        } for r in rows[:limit]],
        "truncated": len(rows) > limit,
    }


def _software_ids(row, catalog):
    out = []
    for m in row.matches:
        sw = catalog.software.get(m.family)
        if sw is not None and sw.kind == NOISE:
            continue
        if m.software not in out:
            out.append(m.software)
    return out

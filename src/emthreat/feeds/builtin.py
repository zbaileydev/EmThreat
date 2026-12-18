'''
The feeds EmThreat ships with.

Endpoints and field names follow each provider's documentation as of
December 2026. Every feed also accepts a "url" value in its keys.toml section
(or EMTHREAT_<FEED>_URL) that replaces the default endpoint, so a moved or
personal feed URL does not need a code change.
'''
import html
import json
from datetime import timedelta

from ..records import MALWARE, UrlRecord, parse_time, utcnow
from .base import Feed, FeedError, Fetched, KeyField
from .formats import guess_format, read_records

URL_FIELD = KeyField("url", "Feed URL override", required=False, secret=False,
                     help="Leave empty to use the default endpoint.")


class PhishTank(Feed):
    name = "phishtank"
    title = "PhishTank"
    description = ("Community-verified phishing URLs with submission time, target brand, IP and "
                   "announcing network. Hourly. New sign-ups have been closed since 2020, so an "
                   "existing application key is needed for regular downloads.")
    homepage = "https://phishtank.org/developer_info.php"
    min_interval = timedelta(hours=1)
    fields = (
        KeyField("key", "Application key", required=False,
                 help="Without a key PhishTank allows only a few downloads a day."),
        KeyField("user", "PhishTank username", required=False, secret=False,
                 help="Sent as the User-Agent (phishtank/<username>), as PhishTank asks."),
        URL_FIELD,
    )

    def endpoint(self):
        key = self.value("key")
        if self.value("url"):
            return self.value("url")
        if key:
            return f"https://data.phishtank.com/data/{key}/online-valid.json.bz2"
        return "https://data.phishtank.com/data/online-valid.json.bz2"

    def fetch(self, state):
        session = self.session()
        session.headers["User-Agent"] = f"phishtank/{self.value('user') or 'emthreat'}"
        url = self.endpoint()
        # With a key, HEAD requests are free and the ETag says whether the hourly
        # file changed, so an unchanged file is not downloaded again.
        if self.value("key") and state.get("etag"):
            import requests
            try:
                head = session.head(url, timeout=30, allow_redirects=True)
                if head.ok and head.headers.get("ETag") == state["etag"]:
                    return Fetched(b"", "json", etag=state["etag"], note="unchanged since last fetch")
            except requests.RequestException:
                pass
        response = self.get(session, url)
        return Fetched(response.content, "json.bz2", etag=response.headers.get("ETag", ""))

    def parse(self, text):
        return read_records(text, "json", source=self.name)


class URLhaus(Feed):
    name = "urlhaus"
    title = "URLhaus (abuse.ch)"
    description = ("Malware-distribution URLs from abuse.ch, refreshed every 5 minutes. Compromised "
                   "sites show up here as well as in phishing feeds. Needs a free abuse.ch Auth-Key.")
    homepage = "https://urlhaus.abuse.ch/api/"
    threat_type = MALWARE
    min_interval = timedelta(minutes=5)
    fields = (
        KeyField("key", "Auth-Key", help="Free from https://auth.abuse.ch/"),
        URL_FIELD,
    )

    def fetch(self, state):
        url = self.value("url") or (
            f"https://urlhaus-api.abuse.ch/v2/files/exports/{self.value('key')}/recent.csv")
        response = self.get(self.session(), url, headers={"Auth-Key": self.value("key")})
        return Fetched(response.content, "csv")

    def parse(self, text):
        fmt = "json" if text.lstrip()[:1] in "[{" else "csv"
        for record in read_records(text, fmt, source=self.name):
            # Every URLhaus entry is a malware download unless it says otherwise.
            if record.threat_type == "phishing":
                record.threat_type = MALWARE
            yield record


class OpenPhish(Feed):
    name = "openphish"
    title = "OpenPhish Community"
    description = ("Free list of phishing URLs, updated about every 12 hours. URLs only: EmThreat "
                   "records when it first saw each one, and enrichment adds IP, ASN and country.")
    homepage = "https://openphish.com/phishing_feeds.html"
    min_interval = timedelta(hours=1)
    fields = (URL_FIELD,)
    DEFAULT = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"

    def fetch(self, state):
        response = self.get(self.session(), self.value("url") or self.DEFAULT)
        return Fetched(response.content, "txt")

    def parse(self, text):
        return read_records(text, "txt", source=self.name)


class PhishStats(Feed):
    name = "phishstats"
    title = "PhishStats"
    description = ("Phishing URLs with IP, ASN, country and a score, refreshed every 90 minutes. "
                   "Works without a key (50 requests a day); a free key raises that to 150.")
    homepage = "https://phishstats.info/api-docs"
    min_interval = timedelta(minutes=90)
    fields = (
        KeyField("key", "API key", required=False, help="Optional; starts with psk_."),
        URL_FIELD,
    )
    PAGE_SIZE = 100
    MAX_PAGES = 10            # per run, to stay well inside the daily quota
    FIRST_RUN_DAYS = 2

    def fetch(self, state):
        session = self.session()
        if self.value("key"):
            session.headers["X-API-Key"] = self.value("key")
        base = self.value("url") or "https://api.phishstats.info/api/phishing"
        since = parse_time(state.get("last_fetch")) or (utcnow() - timedelta(days=self.FIRST_RUN_DAYS))
        since -= timedelta(days=1)       # the API filters by day; overlap is de-duplicated
        rows = []
        for page in range(self.MAX_PAGES):
            response = self.get(session, base, params={
                "_where": f"(date,gt,{since.date().isoformat()})",
                "_sort": "-date", "_size": self.PAGE_SIZE, "_p": page})
            try:
                batch = response.json()
            except ValueError:
                raise FeedError("PhishStats answered with something that is not JSON.") from None
            if isinstance(batch, dict):
                batch = batch.get("data") or batch.get("results") or []
            rows.extend(batch)
            if len(batch) < self.PAGE_SIZE:
                break
        return Fetched(json.dumps(rows).encode(), "json")

    def parse(self, text):
        for record in read_records(text, "json", source=self.name):
            # PhishStats returns some URLs HTML-escaped ("&amp;" in queries).
            if "&amp;" in record.url:
                record.url = html.unescape(record.url)
            yield record


class OpenPhishPremium(Feed):
    name = "openphish_premium"
    title = "OpenPhish Premium"
    description = ("Paid OpenPhish feed (5-minute refresh) with brand, IP, ASN and GeoIP per URL. "
                   "Paste the personal feed URL OpenPhish gives subscribers.")
    homepage = "https://openphish.com/phishing_feeds.html"
    paid = True
    min_interval = timedelta(minutes=5)
    fields = (
        KeyField("url", "Personal feed URL", secret=True),
        KeyField("user", "Username", required=False, secret=False,
                 help="Only if your feed uses a username and password."),
        KeyField("key", "Password or token", required=False),
    )

    def fetch(self, state):
        session = self.session()
        if self.value("user") and self.value("key"):
            session.auth = (self.value("user"), self.value("key"))
        elif self.value("key"):
            session.headers["Authorization"] = f"Bearer {self.value('key')}"
        url = self.value("url")
        response = self.get(session, url)
        ext = guess_format(url.split("?", 1)[0])
        return Fetched(response.content, ext if ext != "txt" else "json")

    def parse(self, text):
        fmt = "jsonl" if _looks_jsonl(text) else ("json" if text.lstrip()[:1] in "[{" else "csv")
        if fmt == "csv" and "," not in text.splitlines()[0]:
            fmt = "txt"
        return read_records(text, fmt, source=self.name)


class Urlscan(Feed):
    name = "urlscan"
    title = "urlscan.io Pro phishing feed"
    description = ("Paid (urlscan Pro) feed of phishing pages with IP, ASN, country and targeted "
                   "brand, close to real time.")
    homepage = "https://urlscan.io/pricing/phishingfeed"
    paid = True
    min_interval = timedelta(minutes=10)
    fields = (KeyField("key", "API key"), URL_FIELD)

    def fetch(self, state):
        url = self.value("url") or "https://urlscan.io/api/v1/pro/phishfeed?format=json"
        response = self.get(self.session(), url, headers={"API-Key": self.value("key")})
        return Fetched(response.content, "json")

    def parse(self, text):
        data = json.loads(text)
        if isinstance(data, dict):
            data = data.get("results") or data.get("data") or []
        for row in data:
            if not isinstance(row, dict):
                continue
            record = UrlRecord.from_dict(_flatten_urlscan(row), source=self.name)
            if record is not None and record.url:
                yield record


def _looks_jsonl(text):
    lines = [l for l in text.splitlines()[:2] if l.strip()]
    return len(lines) > 1 and all(l.lstrip().startswith("{") for l in lines)


def _flatten_urlscan(row):
    '''urlscan nests page details under "page" and timing under "task".'''
    page = row.get("page") if isinstance(row.get("page"), dict) else {}
    task = row.get("task") if isinstance(row.get("task"), dict) else {}
    brand = row.get("brand") or row.get("brands") or ""
    if isinstance(brand, list):
        brand = brand[0] if brand else ""
    if isinstance(brand, dict):
        brand = brand.get("name") or brand.get("key") or ""
    return {
        "url": row.get("url") or page.get("url") or task.get("url"),
        "source_id": row.get("uuid") or task.get("uuid") or row.get("_id"),
        "submitted_at": row.get("time") or task.get("time") or row.get("date"),
        "ip": row.get("ip") or page.get("ip"),
        "asn": row.get("asn") or page.get("asn"),
        "as_name": row.get("asnname") or page.get("asnname"),
        "country": row.get("country") or page.get("country"),
        "target": brand,
    }

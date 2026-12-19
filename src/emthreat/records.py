'''
records.py

The one shape every feed is turned into. A feed adapter fills what its feed
provides, enrichment fills IP, ASN and country where the feed did not, and the
store, the analysis and JSONL export all read the same fields.

JSONL (one record per line, as written by ``UrlRecord.to_json``) is also the
interchange format: any dataset that can be reduced to at least a ``url``
column imports with ``emthreat import file.jsonl``.
'''
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlsplit, urlunsplit

PHISHING = "phishing"
MALWARE = "malware_download"
THREAT_TYPES = (PHISHING, MALWARE)

# Where a record's submitted_at came from: the feed's own report time, or the
# time EmThreat first saw it (URL-only feeds such as OpenPhish Community).
TIME_FEED = "feed"
TIME_IMPORT = "import"

DEFAULT_PORTS = {"http": 80, "https": 443}


def utcnow():
    return datetime.now(timezone.utc).replace(microsecond=0)


def parse_time(value, default=None):
    '''
    Parses a feed timestamp to an aware UTC datetime. Accepts ISO 8601
    (PhishTank, PhishStats), "YYYY-MM-DD HH:MM:SS" (URLhaus, assumed UTC) and
    Unix seconds. Returns `default` when the value is missing or unreadable.
    '''
    if value is None or value == "":
        return default
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, (int, float)) or (isinstance(value, str) and value.strip().isdigit()):
        try:
            parsed = datetime.fromtimestamp(float(value), timezone.utc)
        except (OverflowError, OSError, ValueError):
            return default
    else:
        text = str(value).strip().replace("Z", "+00:00")
        if " " in text and "T" not in text:
            text = text.replace(" ", "T", 1)
        # Python < 3.11 only accepts up to 6 fractional digits and no "+0000".
        text = re.sub(r"(\.\d{6})\d+", r"\1", text)
        text = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", text)
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return default
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).replace(microsecond=0)


def parse_asn(value):
    '''"AS13335", "13335", 13335 or "13335 CLOUDFLARENET" -> 13335; else None.'''
    if value is None or value == "":
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    match = re.match(r"\s*(?:AS)?(\d+)", str(value), re.IGNORECASE)
    if not match:
        return None
    number = int(match.group(1))
    return number if number > 0 else None


def parse_country(value):
    '''Two-letter ISO country code in upper case, or None.'''
    text = str(value or "").strip().upper()
    return text if re.fullmatch(r"[A-Z]{2}", text) else None


def clean_ip(value):
    text = str(value or "").strip()
    if not text or text in ("0.0.0.0", "::"):
        return None
    return text


def normalize_url(url):
    '''
    Canonical form used to recognise the same URL from different feeds:
    lower-case scheme and host, IDNA host, no default port, no fragment.
    The path and query are kept as reported. Returns (url, host), or
    (url as given, "") when it cannot be parsed.
    '''
    text = str(url or "").strip()
    if not text:
        return "", ""
    if "://" not in text:
        text = "http://" + text
    try:
        parts = urlsplit(text)
        host = parts.hostname or ""
        port = parts.port
    except ValueError:
        return str(url).strip(), ""
    if not host:
        return str(url).strip(), ""
    scheme = parts.scheme.lower()
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        pass
    host = host.rstrip(".")
    netloc = host if ":" not in host else f"[{host}]"
    if port is not None and DEFAULT_PORTS.get(scheme) != port:
        netloc += f":{port}"
    if parts.username:
        netloc = parts.username + (":" + parts.password if parts.password else "") + "@" + netloc
    return urlunsplit((scheme, netloc, parts.path, parts.query, "")), host


@dataclass
class UrlRecord:
    url: str
    source: str
    source_id: str = ""
    submitted_at: Optional[datetime] = None
    time_source: str = TIME_FEED
    host: str = ""
    ip: Optional[str] = None
    asn: Optional[int] = None
    as_name: Optional[str] = None
    country: Optional[str] = None
    threat_type: str = PHISHING
    target: str = ""
    # field name -> where the value came from: a feed name, "ipinfo" or "dns".
    provenance: dict = field(default_factory=dict)

    def __post_init__(self):
        self.url, host = normalize_url(self.url)
        self.host = self.host or host
        self.source_id = str(self.source_id or self.url)
        self.ip = clean_ip(self.ip)
        self.asn = parse_asn(self.asn)
        self.country = parse_country(self.country)
        self.as_name = (str(self.as_name).strip() or None) if self.as_name else None
        self.target = str(self.target or "").strip()
        if self.threat_type not in THREAT_TYPES:
            self.threat_type = PHISHING
        for name in ("ip", "asn", "as_name", "country"):
            if getattr(self, name) is not None:
                self.provenance.setdefault(name, self.source)

    def stamp(self, now):
        '''Uses `now` as the time when the feed gave none.'''
        if self.submitted_at is None:
            self.submitted_at = now
            self.time_source = TIME_IMPORT
        return self

    def as_dict(self):
        return {
            "url": self.url,
            "host": self.host,
            "ip": self.ip,
            "asn": self.asn,
            "as_name": self.as_name,
            "country": self.country,
            "submitted_at": self.submitted_at.isoformat() if self.submitted_at else None,
            "time_source": self.time_source,
            "source": self.source,
            "source_id": self.source_id,
            "threat_type": self.threat_type,
            "target": self.target,
            "provenance": dict(self.provenance),
        }

    def to_json(self):
        return json.dumps(self.as_dict(), ensure_ascii=False, sort_keys=False)

    @classmethod
    def from_dict(cls, row, source="file"):
        '''
        Builds a record from a JSONL line or any dict with a "url" key. Common
        alternative column names are accepted so other datasets import as is.
        '''
        def pick(*names):
            for name in names:
                value = row.get(name)
                if value not in (None, ""):
                    return value
            return None

        url = pick("url", "URL", "link")
        if not url:
            return None
        time_source = row.get("time_source")
        submitted = parse_time(pick("submitted_at", "submission_time", "date", "dateadded",
                                    "date_added", "first_seen", "discover_time", "isotime",
                                    "time", "timestamp"))
        provenance = row.get("provenance") if isinstance(row.get("provenance"), dict) else {}
        return cls(
            url=str(url),
            source=str(pick("source", "feed") or source),
            source_id=str(pick("source_id", "phish_id", "id") or ""),
            submitted_at=submitted,
            time_source=time_source if time_source in (TIME_FEED, TIME_IMPORT) else TIME_FEED,
            host=str(pick("host") or ""),
            ip=pick("ip", "ip_address"),
            asn=pick("asn", "announcing_network"),
            as_name=pick("as_name", "asname", "as_org", "isp"),
            country=pick("country", "countrycode", "country_code", "cc"),
            threat_type=str(pick("threat_type", "threat") or PHISHING),
            target=str(pick("target", "brand") or ""),
            provenance=dict(provenance),
        )

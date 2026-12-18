'''
enrich.py

Fills IP, ASN, AS name and country for records whose feed did not provide
them. Values a feed gave are never overwritten, and each filled value is
tagged in the record's provenance ("ipinfo", "geolite2" or "dns").

- ASN and country come from a local MMDB database, so enrichment needs no
  API calls and works offline. The default is the free IPinfo Lite database
  (country and ASN in one file, CC BY-SA 4.0: "IP address data is powered by
  IPinfo"). MaxMind GeoLite2 Country and ASN files work too. Reading MMDB
  files needs the optional package: pip install 'emthreat[enrich]'.
- IP addresses for URL-only feeds come from DNS, but only when asked
  (--resolve): resolution is slow, changes over time and touches attacker
  infrastructure.
'''
import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .records import parse_asn, parse_country

IPINFO_FILE = "ipinfo_lite.mmdb"
IPINFO_DOWNLOAD = "https://ipinfo.io/data/ipinfo_lite.mmdb?token={token}"
ATTRIBUTION = "IP address data is powered by IPinfo (https://ipinfo.io)"


class EnrichError(Exception):
    pass


def _open_reader(path):
    try:
        import maxminddb
    except ImportError:
        raise EnrichError("reading MMDB files needs an extra package: "
                          "pip install 'emthreat[enrich]'") from None
    try:
        return maxminddb.open_database(str(path))
    except (OSError, ValueError) as error:
        raise EnrichError(f"could not open {path}: {error}") from None


def database_paths(home, keys):
    '''MMDB files to use, from keys/env or the home folder, existing ones only.'''
    candidates = [keys.get("ipinfo", "mmdb"), keys.get("geolite2", "asn_mmdb"),
                  keys.get("geolite2", "country_mmdb"), str(Path(home) / IPINFO_FILE),
                  str(Path(home) / "GeoLite2-ASN.mmdb"), str(Path(home) / "GeoLite2-Country.mmdb")]
    seen, paths = set(), []
    for path in candidates:
        if path and path not in seen and Path(path).is_file():
            seen.add(path)
            paths.append(Path(path))
    return paths


class Enricher:
    '''Looks up ASN, AS name and country for IP addresses in MMDB files.'''

    def __init__(self, paths):
        self.readers = [(Path(p), _open_reader(p)) for p in paths]
        self.cache = {}

    def close(self):
        for _, reader in self.readers:
            reader.close()

    def lookup(self, ip):
        if ip in self.cache:
            return self.cache[ip]
        result = {}
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            self.cache[ip] = result
            return result
        for path, reader in self.readers:
            try:
                data = reader.get(ip)
            except ValueError:
                data = None
            if not data:
                continue
            label = "geolite2" if "geolite" in path.name.lower() else "ipinfo"
            values = _read_mmdb_row(data)
            for name, value in values.items():
                if value is not None and name not in result:
                    result[name] = (value, label)
        self.cache[ip] = result
        return result

    def fill(self, record):
        '''Fills missing asn/as_name/country on a record. Returns True if anything changed.'''
        if not record.ip:
            return False
        changed = False
        for name, (value, label) in self.lookup(record.ip).items():
            if getattr(record, name) is None:
                setattr(record, name, value)
                record.provenance[name] = label
                changed = True
        return changed


def _read_mmdb_row(data):
    '''Handles both IPinfo Lite's flat rows and GeoLite2's nested ones.'''
    country = data.get("country_code")
    if country is None and isinstance(data.get("country"), dict):
        country = data["country"].get("iso_code")
    asn = data.get("asn") or data.get("autonomous_system_number")
    as_name = data.get("as_name") or data.get("autonomous_system_organization")
    return {"country": parse_country(country), "asn": parse_asn(asn),
            "as_name": str(as_name).strip() if as_name else None}


def resolve_hosts(records, workers=16, timeout=3.0):
    '''Sets record.ip from DNS for records that have a host but no IP.'''
    hosts = sorted({r.host for r in records if r.host and not r.ip})
    if not hosts:
        return 0
    previous = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)

    def resolve(host):
        try:
            ipaddress.ip_address(host)
            return host, host
        except ValueError:
            pass
        try:
            return host, socket.gethostbyname(host)
        except (OSError, UnicodeError):
            return host, None

    try:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            found = dict(pool.map(resolve, hosts))
    finally:
        socket.setdefaulttimeout(previous)
    count = 0
    for record in records:
        if not record.ip and found.get(record.host):
            record.ip = found[record.host]
            record.provenance["ip"] = "dns"
            count += 1
    return count


def ip_from_host(record):
    '''A URL whose host is an IP address already tells us the IP.'''
    if record.ip or not record.host:
        return
    try:
        ipaddress.ip_address(record.host)
    except ValueError:
        return
    record.ip = record.host
    record.provenance["ip"] = "url"


def download_ipinfo(home, token):
    '''Downloads the IPinfo Lite MMDB into the home folder. Returns its path.'''
    import requests
    target = Path(home) / IPINFO_FILE
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        response = requests.get(IPINFO_DOWNLOAD.format(token=token), timeout=300, stream=True)
    except requests.RequestException as error:
        raise EnrichError(f"could not reach ipinfo.io: {error.__class__.__name__}") from None
    if response.status_code in (401, 403):
        raise EnrichError("ipinfo.io refused the token. Copy it again from your IPinfo account.")
    if response.status_code >= 400:
        raise EnrichError(f"ipinfo.io answered HTTP {response.status_code}.")
    tmp = target.with_suffix(".part")
    with open(tmp, "wb") as fh:
        for chunk in response.iter_content(1 << 20):
            fh.write(chunk)
    tmp.replace(target)
    return target

import io
import json
import os
import sqlite3
import stat
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from emthreat import ingest
from emthreat.enrich import Enricher, resolve_hosts
from emthreat.feeds import BY_NAME, FeedError, Fetched, get_feed
from emthreat.feeds.builtin import PhishStats, Urlscan
from emthreat.feeds.formats import read_records
from emthreat.keys import KeyStore, mask
from emthreat.records import (MALWARE, PHISHING, TIME_FEED, TIME_IMPORT, UrlRecord,
                              normalize_url, parse_asn, parse_time)
from emthreat.store import Store

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)

PHISHTANK = json.dumps([{
    "phish_id": "9001", "url": "http://Bad.EXAMPLE:80/wp-content/plugins/x/login.php#frag",
    "phish_detail_url": "http://www.phishtank.com/phish_detail.php?phish_id=9001",
    "submission_time": "2026-12-17T08:00:00+00:00", "verified": "yes", "online": "yes",
    "target": "PayPal",
    "details": [{"ip_address": "203.0.113.7", "cidr_block": "203.0.113.0/24",
                 "announcing_network": "64500", "rir": "arin", "country": "US",
                 "detail_time": "2026-12-17T08:05:00+00:00"}],
}])

URLHAUS = (
    "################################################################\n"
    "# abuse.ch URLhaus Database Dump (CSV - recent URLs only)      #\n"
    "################################################################\n"
    "#\n"
    "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n"
    '"3100001","2026-12-18 10:15:02","http://198.51.100.9/wp-includes/js/a.sh","online",'
    '"2026-12-18 10:15:02","malware_download","elf,mirai","https://urlhaus.abuse.ch/url/3100001/","r1"\n'
    '"3100002","2026-12-18 10:16:40","https://shop.example.org/components/com_x/b.exe","online",'
    '"","malware_download","exe","https://urlhaus.abuse.ch/url/3100002/","r2"\n'
)

PHISHSTATS = json.dumps([
    {"id": 77, "url": "https://login.example.net/joomla/administrator/x/?a=1&amp;b=2", "ip": "192.0.2.10",
     "countrycode": "DE", "countryname": "Germany", "asn": "AS64501", "bgp": "192.0.2.0/24",
     "isp": "EXAMPLE-DE GmbH", "date": "2026-12-18T09:00:00.000Z", "score": 7.1,
     "title": "Sign in", "tld": "net"},
])


class RecordTests(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(normalize_url("HTTP://Bad.EXAMPLE:80/A/b?q=1#x"),
                         ("http://bad.example/A/b?q=1", "bad.example"))
        self.assertEqual(normalize_url("https://bücher.example:8443/x")[0],
                         "https://xn--bcher-kva.example:8443/x")
        self.assertEqual(normalize_url("example.com/x")[1], "example.com")

    def test_parse_helpers(self):
        self.assertEqual([parse_asn(v) for v in ("AS13335", "13335", 13335, "13335 CF", "", None, "x")],
                         [13335, 13335, 13335, 13335, None, None, None])
        self.assertEqual(parse_time("2026-12-18 10:15:02"), datetime(2026, 12, 18, 10, 15, 2, tzinfo=timezone.utc))
        self.assertEqual(parse_time("2026-12-18T09:00:00.000Z").hour, 9)
        self.assertEqual(parse_time("2026-12-18T09:00:00+0100").hour, 8)
        self.assertEqual(parse_time(1766052000).year, 2025)
        self.assertIsNone(parse_time("not a date"))

    def test_jsonl_round_trip(self):
        record = UrlRecord(url="http://a.example/x/", source="phishtank", ip="192.0.2.1", asn="AS1",
                           country="us", submitted_at=NOW)
        again = UrlRecord.from_dict(json.loads(record.to_json()))
        self.assertEqual(again.as_dict(), record.as_dict())
        self.assertEqual(again.provenance["asn"], "phishtank")


class FormatTests(unittest.TestCase):
    def test_phishtank_details(self):
        (r,) = read_records(PHISHTANK, "json", NOW, source="phishtank")
        self.assertEqual(r.url, "http://bad.example/wp-content/plugins/x/login.php")
        self.assertEqual((r.host, r.ip, r.asn, r.country), ("bad.example", "203.0.113.7", 64500, "US"))
        self.assertEqual((r.source_id, r.target, r.time_source), ("9001", "PayPal", TIME_FEED))
        self.assertEqual(r.submitted_at, datetime(2026, 12, 17, 8, tzinfo=timezone.utc))

    def test_urlhaus_csv(self):
        records = list(get_feed("urlhaus", KeyStore(tempfile.gettempdir())).parse(URLHAUS))
        self.assertEqual(len(records), 2)
        first = records[0]
        self.assertEqual((first.source, first.source_id, first.threat_type), ("urlhaus", "3100001", MALWARE))
        self.assertEqual(first.submitted_at, datetime(2026, 12, 18, 10, 15, 2, tzinfo=timezone.utc))
        self.assertEqual(first.host, "198.51.100.9")

    def test_phishstats(self):
        (r,) = PhishStats(KeyStore(tempfile.gettempdir())).parse(PHISHSTATS)
        self.assertEqual((r.ip, r.asn, r.as_name, r.country, r.source_id),
                         ("192.0.2.10", 64501, "EXAMPLE-DE GmbH", "DE", "77"))
        self.assertTrue(r.url.endswith("?a=1&b=2"))

    def test_txt_and_comments(self):
        records = list(read_records("# header\nhttp://a.example/x/\n\nhttps://b.example/y\n", "txt", NOW,
                                    source="openphish"))
        self.assertEqual([r.host for r in records], ["a.example", "b.example"])
        self.assertTrue(all(r.time_source == TIME_IMPORT and r.submitted_at == NOW for r in records))

    def test_jsonl_errors_name_the_line(self):
        with self.assertRaisesRegex(ValueError, "line 2"):
            list(read_records('{"url": "http://a.example/"}\n{oops\n', "jsonl", NOW))

    def test_urlscan_nested(self):
        text = json.dumps({"results": [{"task": {"time": "2026-12-18T11:00:00Z", "uuid": "u1"},
                                        "page": {"url": "https://x.example/a/", "ip": "192.0.2.5",
                                                 "asn": "AS64502", "asnname": "EXAMPLE-NET", "country": "NL"},
                                        "brand": [{"name": "Microsoft"}]}]})
        (r,) = Urlscan(KeyStore(tempfile.gettempdir())).parse(text)
        self.assertEqual((r.source_id, r.asn, r.as_name, r.country, r.target),
                         ("u1", 64502, "EXAMPLE-NET", "NL", "Microsoft"))


class StoreTests(unittest.TestCase):
    def test_old_history_files_are_upgraded(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "history.db")
            db = sqlite3.connect(path)
            db.executescript('''CREATE TABLE observations (id INTEGER PRIMARY KEY, source TEXT NOT NULL,
                source_id TEXT NOT NULL, url TEXT NOT NULL, submitted_at TEXT NOT NULL,
                target TEXT NOT NULL DEFAULT '', imported_at TEXT NOT NULL, UNIQUE (source, source_id));
                INSERT INTO observations (source, source_id, url, submitted_at, imported_at)
                VALUES ('phishtank', '1', 'http://old.example/a/b/', '2026-01-01T00:00:00+00:00',
                        '2026-01-01T00:00:00+00:00');''')
            db.commit(); db.close()
            store = Store(path)
            (r,) = store.records()
            self.assertEqual((r.url, r.threat_type, r.ip), ("http://old.example/a/b/", PHISHING, None))
            store.add_records(read_records(PHISHTANK, "json", NOW, source="phishtank"), NOW)
            self.assertEqual(store.count(), 2)
            store.close()

    def test_merge_and_backfill(self):
        store = Store(":memory:")
        self.addCleanup(store.close)
        store.import_text("http://bad.example/wp-content/plugins/x/login.php\n", "txt",
                          source="openphish", now=NOW - timedelta(days=2))
        store.import_text(PHISHTANK, "json", source="phishtank", now=NOW)
        self.assertEqual(len(store.records()), 2)
        (merged,) = store.records(merge=True)
        self.assertEqual(merged.provenance["sources"], ["openphish", "phishtank"])
        self.assertEqual((merged.asn, merged.provenance["asn"]), (64500, "phishtank"))
        self.assertEqual(merged.submitted_at, NOW - timedelta(days=2))
        # Re-importing the same feed with more detail fills gaps without a new row.
        store.add_records([UrlRecord(url="http://bad.example/wp-content/plugins/x/login.php",
                                     source="openphish", ip="203.0.113.7", country="US")], NOW)
        self.assertEqual(store.count(), 2)
        self.assertEqual(store.records(source="openphish")[0].country, "US")

    def test_threat_filter_and_export(self):
        store = Store(":memory:")
        self.addCleanup(store.close)
        store.add_records(get_feed("urlhaus", KeyStore(tempfile.gettempdir())).parse(URLHAUS), NOW)
        store.import_text(PHISHTANK, "json", source="phishtank", now=NOW)
        self.assertEqual(len(store.records(threat=MALWARE)), 2)
        out = io.StringIO()
        self.assertEqual(store.export_jsonl(out, threat=PHISHING), 1)
        other = Store(":memory:")
        self.addCleanup(other.close)
        self.assertEqual(other.import_text(out.getvalue(), "jsonl", source="file", now=NOW), (1, 1))
        (r,) = other.records()
        self.assertEqual((r.source, r.asn, r.country), ("phishtank", 64500, "US"))


class KeyTests(unittest.TestCase):
    def test_file_and_env(self):
        with tempfile.TemporaryDirectory() as d:
            keys = KeyStore(d)
            keys.set("urlhaus", {"key": "abcdef1234567890"})
            self.assertEqual(keys.get("urlhaus", "key"), "abcdef1234567890")
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(os.stat(keys.path).st_mode), 0o600)
            with mock.patch.dict(os.environ, {"EMTHREAT_URLHAUS_KEY": "fromenv"}):
                self.assertEqual(keys.get("urlhaus", "key"), "fromenv")
                self.assertEqual(keys.where("urlhaus", "key"), "env")
            keys.set("urlhaus", {"key": ""})
            self.assertIsNone(keys.get("urlhaus", "key"))
            keys.set("phishtank", {"key": 'quote"and\\slash'})
            self.assertEqual(KeyStore(d).get("phishtank", "key"), 'quote"and\\slash')
            with self.assertRaises(ValueError):
                keys.set("bad name", {"key": "x"})
        self.assertEqual(mask("abcdef1234567890"), "••••••••7890")


class FakeReader:
    def __init__(self, rows):
        self.rows = rows

    def get(self, ip):
        return self.rows.get(ip)

    def close(self):
        pass


def fake_enricher(rows, name="ipinfo_lite.mmdb"):
    from pathlib import Path
    enricher = Enricher.__new__(Enricher)
    enricher.readers = [(Path(name), FakeReader(rows))]
    enricher.cache = {}
    return enricher


class EnrichTests(unittest.TestCase):
    def test_ipinfo_and_geolite_rows(self):
        e = fake_enricher({"192.0.2.1": {"country_code": "FR", "asn": "AS64496", "as_name": "Ex"}})
        r = UrlRecord(url="http://a.example/", source="openphish", ip="192.0.2.1")
        self.assertTrue(e.fill(r))
        self.assertEqual((r.country, r.asn, r.as_name, r.provenance["asn"]), ("FR", 64496, "Ex", "ipinfo"))
        g = fake_enricher({"192.0.2.2": {"country": {"iso_code": "JP"}, "autonomous_system_number": 64497}},
                          name="GeoLite2-ASN.mmdb")
        r2 = UrlRecord(url="http://b.example/", source="x", ip="192.0.2.2", country="KR")
        g.fill(r2)
        self.assertEqual((r2.country, r2.asn, r2.provenance["country"]), ("KR", 64497, "x"))

    def test_resolve(self):
        records = [UrlRecord(url="http://a.example/", source="x"), UrlRecord(url="http://b.example/", source="x")]
        with mock.patch("socket.gethostbyname", side_effect=lambda h: "192.0.2.9" if h == "a.example" else (_ for _ in ()).throw(OSError())):
            self.assertEqual(resolve_hosts(records), 1)
        self.assertEqual((records[0].ip, records[0].provenance["ip"], records[1].ip), ("192.0.2.9", "dns", None))


class IngestTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.home = self.dir.name
        self.store = Store(os.path.join(self.home, "history.db"))
        self.addCleanup(self.store.close)

    def fetch(self, payload):
        return mock.patch.object(BY_NAME["openphish"], "fetch",
                                 lambda self, state: Fetched(payload, "txt"))

    def test_run_skip_force_and_errors(self):
        with self.fetch(b"http://a.example/x/y/\nhttp://b.example/x/y/\n"):
            (result, note) = ingest.run_feeds(self.store, self.home, ["openphish"], now=NOW)
            self.assertEqual((result["status"], result["added"]), ("ok", 2))
            self.assertEqual(note["status"], "note")         # no IP database installed
            again = ingest.run_feeds(self.store, self.home, ["openphish"], now=NOW + timedelta(minutes=5))
            self.assertEqual(again[0]["status"], "skipped")
            forced = ingest.run_feeds(self.store, self.home, ["openphish"], force=True,
                                      now=NOW + timedelta(minutes=5))
            self.assertEqual((forced[0]["status"], forced[0]["added"]), ("ok", 0))
        self.assertEqual(len(os.listdir(os.path.join(self.home, "raw", "openphish"))), 2)
        with mock.patch.object(BY_NAME["openphish"], "fetch",
                               side_effect=FeedError("OpenPhish answered HTTP 503.")):
            (err,) = ingest.run_feeds(self.store, self.home, ["openphish"], force=True, now=NOW)
            self.assertEqual((err["status"], err["message"]), ("error", "OpenPhish answered HTTP 503."))
        overview = {f["name"]: f for f in ingest.feed_overview(self.store, self.home)}
        self.assertEqual(overview["openphish"]["stored"], 2)
        self.assertIn("503", overview["openphish"]["last_error"])

    def test_keyed_feeds_wait_for_keys(self):
        keys = KeyStore(self.home)
        names = [f.name for f in ingest.default_feeds(keys)]
        self.assertIn("openphish", names)
        self.assertNotIn("urlhaus", names)
        self.assertNotIn("urlscan", names)
        (skipped,) = ingest.run_feeds(self.store, self.home, ["urlhaus"], now=NOW)
        self.assertEqual(skipped["status"], "skipped")
        keys.set("urlhaus", {"key": "k"})
        self.assertIn("urlhaus", [f.name for f in ingest.default_feeds(keys)])

    def test_enrich_during_ingest_and_backfill(self):
        rows = {"192.0.2.44": {"country_code": "BR", "asn": "AS64511", "as_name": "Ex BR"}}
        with mock.patch.object(ingest, "open_enricher", lambda home, keys: (fake_enricher(rows), "")):
            with self.fetch(b"http://192.0.2.44/a/b/\n"):
                ingest.run_feeds(self.store, self.home, ["openphish"], now=NOW)
            (r,) = self.store.records()
            self.assertEqual((r.ip, r.asn, r.country, r.provenance["ip"]), ("192.0.2.44", 64511, "BR", "url"))
            self.store.import_text("http://192.0.2.44/c/d/\n", "txt", source="file", now=NOW)
            self.assertEqual(ingest.enrich_store(self.store, self.home), 1)
            self.assertEqual(self.store.records(source="file")[0].country, "BR")


if __name__ == "__main__":
    unittest.main()

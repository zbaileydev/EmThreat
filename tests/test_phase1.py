'''Exploit context (KEV), feed health, unmapped suggestions, saved views.'''
import contextlib
import io
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from emthreat import cli
from emthreat.analysis import Analysis
from emthreat.catalog import Catalog, CatalogError
from emthreat.exploits import KevCatalog, KevError, child_name, download_kev, load_kev, norm
from emthreat.hunt import build_pack
from emthreat.ingest import FeedState, feed_health
from emthreat.keys import KeyStore
from emthreat.records import UrlRecord
from emthreat.store import Store
from emthreat.suggest import suggest
from emthreat.views import load_views, save_views

END = datetime(2026, 12, 18, tzinfo=timezone.utc)


def kev_data():
    def v(cve, vendor, product, name, added, ransomware="Unknown"):
        return {"cveID": cve, "vendorProject": vendor, "product": product,
                "vulnerabilityName": name, "dateAdded": added, "dueDate": added,
                "knownRansomwareCampaignUse": ransomware, "shortDescription": name}
    return {"catalogVersion": "2026.12.18", "dateReleased": "2026-12-18T19:46:51Z", "vulnerabilities": [
        v("CVE-2026-1001", "WordPress", "WordPress Core", "WordPress Core SQL Injection", "2026-11-03"),
        v("CVE-2026-1002", "WordPress", "File Manager Plugin", "WordPress File Manager Plugin RCE", "2021-11-03"),
        v("CVE-2018-7602", "Drupal", "Core", "Drupal Core RCE", "2022-04-13", "Known"),
        v("CVE-2017-9841", "PHPUnit", "PHPUnit", "PHPUnit Command Injection", "2022-02-15"),
        v("CVE-2026-2001", "Roundcube", "Roundcube Webmail", "Roundcube Webmail XSS", "2026-06-01"),
        v("CVE-2026-2002", "Justice AV Solutions", "Viewer", "JAVS Viewer backdoor", "2026-05-01"),
        v("CVE-2026-3001", "Microsoft", "Office", "Office RCE", "2026-01-01"),
        v("CVE-2026-3002", "Microsoft", "Exchange Server", "Exchange RCE", "2026-01-02"),
        v("CVE-2026-3003", "Microsoft", "Windows", "Windows EoP", "2026-01-03"),
        {"cveID": "not-a-cve"},
    ]}


def rec(url, days_ago, target="", source="test"):
    return UrlRecord(url=url, submitted_at=END - timedelta(days=days_ago), target=target, source=source)


class KevTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog = Catalog.load()
        cls.kev = KevCatalog(kev_data())

    def test_bad_entries_are_skipped_and_bad_files_rejected(self):
        self.assertEqual(len(self.kev), 9)
        with self.assertRaises(KevError):
            KevCatalog({"nope": 1})

    def test_catalog_match_uses_vendor_and_product(self):
        wp = [e["cve"] for e in self.kev.match(self.catalog.get("wordpress"), self.catalog)]
        self.assertEqual(wp, ["CVE-2026-1001"])          # core only, not the plugin
        drupal = self.kev.match(self.catalog.get("drupal"), self.catalog)
        self.assertTrue(drupal[0]["ransomware"])
        self.assertEqual(drupal[0]["url"], "https://nvd.nist.gov/vuln/detail/CVE-2018-7602")
        self.assertEqual(drupal[0]["match"], "catalog")

    def test_child_matches_by_name_and_is_flagged(self):
        fm = self.kev.match(self.catalog.get("wordpress:plugin-wp-file-manager"), self.catalog)
        self.assertEqual([(e["cve"], e["match"]) for e in fm], [("CVE-2026-1002", "name")])
        self.assertEqual(self.kev.match(self.catalog.get("wordpress:plugin-contact"), self.catalog), [])
        summary = self.kev.summary(self.catalog.get("wordpress:plugin-wp-file-manager"), self.catalog)
        self.assertTrue(summary["name_only"])

    def test_child_name(self):
        self.assertEqual(child_name("wordpress:plugin-wp-file-manager"), "file manager")
        self.assertEqual(child_name("joomla:com_virtuemart"), "virtuemart")
        self.assertEqual(child_name("joomla:com_user"), "")       # too generic
        self.assertEqual(child_name("wordpress"), "")
        self.assertEqual(norm("Commerce and\u202fMagento"), "commerce and magento")

    def test_info_and_staleness(self):
        info = self.kev.info(now=datetime(2026, 12, 20, tzinfo=timezone.utc))
        self.assertEqual((info["count"], info["age_days"], info["stale"]), (9, 1, False))
        self.assertTrue(self.kev.info(now=datetime(2027, 1, 30, tzinfo=timezone.utc))["stale"])

    def test_catalog_validates_kev_and_cves(self):
        catalog = Catalog()
        with self.assertRaises(CatalogError):
            catalog.add_family({"id": "x", "name": "X", "kind": "cms", "cves": ["CVE-12"]})
        with self.assertRaises(CatalogError):
            catalog.add_family({"id": "y", "name": "Y", "kind": "cms", "kev": [{"product": "Y"}]})
        catalog.add_family({"id": "z", "name": "Z", "kind": "cms", "cves": ["cve-2020-1234"],
                            "kev": [{"vendor": "Zed"}]})
        self.assertEqual(catalog.software["z"].cves, ["CVE-2020-1234"])
        self.assertEqual(catalog.software["z"].kev, [("Zed", "")])


class FakeResponse:
    def __init__(self, data=None, fail=False):
        self.data, self.fail = data, fail

    def raise_for_status(self):
        if self.fail:
            import requests
            raise requests.HTTPError("403 Forbidden")

    def json(self):
        return self.data


class FakeSession:
    def __init__(self):
        self.headers, self.calls = {}, []

    def get(self, url, timeout=None):
        self.calls.append(url)
        return FakeResponse(fail=True) if "cisa.gov" in url else FakeResponse(kev_data())


class DownloadTests(unittest.TestCase):
    def test_falls_back_to_mirror_and_saves(self):
        with tempfile.TemporaryDirectory() as home:
            self.assertIsNone(load_kev(home))
            session = FakeSession()
            kev = download_kev(home, session=session)
            self.assertEqual(len(session.calls), 2)
            self.assertIn("raw.githubusercontent.com/cisagov", session.calls[1])
            self.assertEqual(len(kev), 9)
            self.assertEqual(load_kev(home).version, "2026.12.18")


class HealthTests(unittest.TestCase):
    def test_statuses(self):
        with tempfile.TemporaryDirectory() as home:
            os.environ.pop("EMTHREAT_URLHAUS_KEY", None)
            store = Store(Path(home) / "history.db")
            now = END
            store.add_records([rec("http://a.ex/x/y.php", 1, source="openphish")], now)
            store.add_records([rec("http://b.ex/x/y.php", 1, source="phishstats")], now - timedelta(days=4))
            store.add_records([rec("http://c.ex/x/y.php", 1, source="mylist")], now)
            state = FeedState(home)
            state.update("openphish", last_fetch=now.isoformat())
            state.update("phishstats", last_fetch=(now - timedelta(days=4)).isoformat())
            state.update("phishtank", last_fetch=now.isoformat(), last_error="HTTP 429",
                         last_error_at=(now + timedelta(minutes=1)).isoformat())
            health = feed_health(store, home, KeyStore(home), now=now)
            rows = {r["name"]: r for r in health["feeds"]}
            self.assertEqual(rows["openphish"]["status"], "ok")
            self.assertEqual(rows["openphish"]["recent_imported"], 1)
            self.assertEqual(rows["phishstats"]["status"], "stale")
            self.assertEqual(rows["phishtank"]["status"], "error")
            self.assertEqual(rows["phishtank"]["reason"], "HTTP 429")
            self.assertTrue(rows["mylist"]["imported"])
            self.assertNotIn("urlhaus", rows)             # not set up, no data
            self.assertEqual(health["overall"], "error")
            store.close()


class SuggestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rows = []
        for d in range(6):
            for k in range(2):
                rows.append(rec(f"http://v{d}{k}.ex/virtuemart/assets/x.php", d))
                rows.append(rec(f"http://j{d}{k}.ex/com_jdownloads/upload/x.php", d))
                rows.append(rec(f"http://r{d}{k}.ex/roundcube/skins/x.php", d))
                rows.append(rec(f"http://o{d}{k}.ex/office365/secure/x.php", d, "Office365"))
                rows.append(rec(f"http://vw{d}{k}.ex/viewer/docs/x.php", d))
                rows.append(rec(f"http://w{d}{k}.ex/wp-content/plugins/contact/x.php", d))
                rows.append(rec(f"http://w{d}{k}.ex/lib/fancyform/x.php", d))
        cls.analysis = Analysis(rows, Catalog.load())
        patterns = cls.analysis.unmapped(min_urls=2, min_domains=2)
        cls.by = {p["pattern"]: p["suggestions"] for p in suggest(cls.analysis, patterns, KevCatalog(kev_data()))}

    def top(self, pattern):
        return self.by[pattern][0] if self.by.get(pattern) else None

    def test_name_of_known_software(self):
        top = self.top("virtuemart/assets/")
        self.assertEqual((top["software_id"], top["confidence"], top["path"]), ("joomla", "high", "virtuemart/"))
        self.assertIn("VirtueMart", top["reason"])

    def test_naming_convention(self):
        self.assertEqual(self.top("com_jdownloads/upload/")["software_id"], "joomla")

    def test_kev_suggests_new_software(self):
        top = self.top("roundcube/skins/")
        self.assertTrue(top["new"])
        self.assertEqual(top["software_id"], "roundcube-roundcube-webmail")
        self.assertIn("CISA KEV", top["reason"])

    def test_co_occurrence_is_low_confidence_and_whole_path(self):
        top = self.top("lib/fancyform/")
        self.assertEqual((top["software_id"], top["confidence"], top["path"]),
                         ("wordpress", "low", "lib/fancyform/"))
        self.assertIn("12 of 12 domains", top["reason"])

    def test_brands_and_generic_products_are_not_suggested(self):
        self.assertFalse(self.by.get("office365/secure/"))
        self.assertFalse(self.by.get("viewer/docs/"))


class ViewsTests(unittest.TestCase):
    def test_round_trip(self):
        with tempfile.TemporaryDirectory() as home:
            self.assertEqual(load_views(home), [])
            save_views(home, [{"name": 'WP "14"', "window": "14", "source": "urlhaus",
                               "threat": "", "stack": "Web", "route": "/software"}])
            self.assertEqual(load_views(home)[0]["name"], 'WP "14"')
            self.assertEqual(load_views(home)[0]["route"], "/software")


class HuntHardeningTests(unittest.TestCase):
    def test_splunk_falls_back_to_raw_access_log_fields(self):
        rows = [rec(f"http://p{d}.ex/vendor/phpunit/phpunit/a.php", d) for d in range(5)]
        spl = build_pack(Analysis(rows, Catalog.load()), ids=["phpunit"]).render("splunk")
        self.assertIn("dest=coalesce(dest, host)", spl)
        self.assertIn("src=coalesce(src, clientip)", spl)
        self.assertIn("http_method=coalesce(http_method, method)", spl)


class CliTests(unittest.TestCase):
    def test_kev_and_feed_health(self):
        with tempfile.TemporaryDirectory() as home:
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cli.main(["kev", "--home", home]), 2)        # not downloaded
                self.assertEqual(cli.main(["feeds", "--health", "--home", home]), 0)
            self.assertIn("openphish          never", out.getvalue())   # free feeds are set up
            Path(home, "kev.json").write_text(json.dumps(kev_data()))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(cli.main(["kev", "drupal", "phpunit", "--home", home]), 0)
            self.assertIn("CVE-2018-7602", out.getvalue())
            self.assertIn("ransomware", out.getvalue())
            self.assertIn("CVE-2017-9841", out.getvalue())


try:
    from fastapi.testclient import TestClient
    from emthreat.gui.server import create_app
except ImportError:  # GUI extras not installed
    TestClient = None


@unittest.skipIf(TestClient is None, "GUI extras not installed")
class ApiTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        Path(self.dir.name, "kev.json").write_text(json.dumps(kev_data()))
        self.client = TestClient(create_app(self.dir.name))
        lines = []
        for d in range(5):
            lines.append(json.dumps({"url": f"http://p{d}.ex/vendor/phpunit/phpunit/a.php",
                                     "submitted_at": f"2026-12-1{d}T00:00:00+00:00"}))
            lines.append(json.dumps({"url": f"http://v{d}.ex/virtuemart/assets/a.php",
                                     "submitted_at": f"2026-12-1{d}T00:00:00+00:00"}))
        r = self.client.post("/api/import", files={"file": ("feed.jsonl", "\n".join(lines))},
                             data={"source": "mylist"})
        self.assertEqual(r.status_code, 200, r.text)

    def test_exploit_context(self):
        rows = {r["id"]: r for r in self.client.get("/api/software").json()["software"]}
        self.assertEqual(rows["phpunit"]["kev"]["latest_cve"], "CVE-2017-9841")
        self.assertEqual(rows["phpunit"]["disclosed"], "2017-06-27")
        detail = self.client.get("/api/software/phpunit").json()
        self.assertEqual(detail["exploits"]["kev"][0]["cve"], "CVE-2017-9841")
        self.assertEqual(detail["exploits"]["kev_info"]["version"], "2026.12.18")

    def test_state_health_and_suggestions(self):
        state = self.client.get("/api/state").json()
        self.assertEqual(state["total"], 10)
        self.assertEqual(state["kev"]["count"], 9)
        self.assertEqual([f["name"] for f in state["health"]["feeds"] if f["imported"]], ["mylist"])
        self.assertIn("feeds", self.client.get("/api/health").json())
        patterns = self.client.get("/api/unmapped").json()["patterns"]
        vm = next(p for p in patterns if p["pattern"].startswith("virtuemart/"))
        sg = vm["suggestions"][0]
        r = self.client.post("/api/labels", json={"pattern": sg["path"], "software_id": sg["software_id"],
                                                  "confidence": sg["confidence"]})
        self.assertEqual(r.status_code, 200, r.text)
        left = [p["pattern"] for p in self.client.get("/api/unmapped").json()["patterns"]]
        self.assertFalse(any(p.startswith("virtuemart/") for p in left))

    def test_views(self):
        r = self.client.put("/api/views/WP", json={"window": "14", "source": "mylist", "route": "/software"})
        self.assertEqual(r.json()["views"][0]["window"], "14")
        self.assertEqual(self.client.get("/api/state").json()["views"][0]["name"], "WP")
        self.assertEqual(self.client.delete("/api/views/WP").json()["views"], [])

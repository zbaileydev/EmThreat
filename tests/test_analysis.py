import json
import unittest
from datetime import datetime, timedelta, timezone

from emthreat.analysis import Analysis
from emthreat.catalog import Catalog
from emthreat.store import Store, read_records

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)


def ago(days):
    return NOW - timedelta(days=days)


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.store = Store(":memory:")
        self.addCleanup(self.store.close)

    def test_phishtank_json(self):
        feed = json.dumps([
            {"phish_id": 1, "url": "http://a.ex/x/y/z.php",
             "submission_time": "2026-12-01T10:00:00+00:00", "target": "PayPal"},
            {"phish_id": 2, "url": "http://b.ex/x/y/z.php",
             "submission_time": "2026-12-02T10:00:00+00:00", "target": "Other"},
        ])
        self.assertEqual(self.store.import_text(feed, "json", now=NOW), (2, 2))
        # The same feed again adds nothing; a newer feed adds only new rows.
        self.assertEqual(self.store.import_text(feed, "json", now=NOW), (2, 0))
        rows = self.store.observations()
        self.assertEqual(rows[0][1], datetime(2026, 12, 1, 10, tzinfo=timezone.utc))
        self.assertEqual(rows[0][2], "PayPal")

    def test_phishtank_csv_with_header(self):
        feed = ("phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target\n"
                "7,http://a.ex/p/q/r,http://pt/7,2026-12-03T00:00:00+00:00,yes,,yes,Bank\n")
        self.store.import_text(feed, "csv", now=NOW)
        url, when, target = self.store.observations()[0]
        self.assertEqual((url, target), ("http://a.ex/p/q/r", "Bank"))
        self.assertEqual(when.day, 3)

    def test_txt_uses_import_time(self):
        self.store.import_text("http://a.ex/p/q\n\nhttp://b.ex/p/q\n", "txt", now=NOW)
        self.assertEqual([r[1] for r in self.store.observations()], [NOW, NOW])

    def test_filters(self):
        records = list(read_records(json.dumps([
            {"url": "http://a.ex/1/", "submission_time": "2026-01-01T00:00:00Z"}]), "json", NOW))
        self.assertEqual(records[0]["submitted_at"].year, 2026)
        self.store.import_text("http://a.ex/p/q\n", "txt", now=ago(30))
        self.store.import_text("http://b.ex/p/q\n", "txt", now=ago(1))
        self.assertEqual(len(self.store.observations(since=ago(7))), 1)


class AnalysisTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        obs = []
        # An old, steady Joomla component: 3 domains a week for 10 weeks.
        for week in range(1, 11):
            for i in range(3):
                obs.append((f"http://old{week}-{i}.ex/components/com_expose/expose/img/a.php",
                            ago(7 * week + 1), ""))
        # A plugin first seen this week on 6 domains.
        for i in range(6):
            obs.append((f"http://new{i}.ex/wp-content/plugins/fancykit/x/a.php", ago(i), "PayPal"))
        # A rising XOOPS wave: 1 domain a week before, 5 this week.
        for week in range(1, 9):
            obs.append((f"http://x{week}.ex/xoops_lib/modules/bank/a.php", ago(7 * week + 2), ""))
        for i in range(5):
            obs.append((f"http://xr{i}.ex/xoops_lib/modules/bank/a.php", ago(i), ""))
        # "class/" alone is low confidence: counted for XOOPS only on a domain
        # where a XOOPS path was also seen.
        obs.append(("http://x1.ex/class/file/kit/a.php", ago(3), ""))
        obs.append(("http://elsewhere.ex/class/file/kit/a.php", ago(3), ""))
        # Unknown recurring path on 4 domains, and noise.
        for i in range(4):
            obs.append((f"http://u{i}.ex/zz/secure/a.php", ago(i), ""))
            obs.append((f"http://n{i}.ex/images/a.php", ago(i), ""))
        # Many URLs on a single domain: one site, not a trend.
        for i in range(20):
            obs.append((f"http://one.ex/components/com_single/{i}/a.php", ago(1), ""))
        cls.analysis = Analysis(obs, Catalog.load(), as_of=NOW)
        cls.rows = {r["id"]: r for r in cls.analysis.software_rows()}

    def test_new_software(self):
        row = self.rows["wordpress:plugin-fancykit"]
        self.assertEqual(row["status"], "new")
        self.assertEqual(row["domains"], 6)

    def test_emerging_against_baseline(self):
        row = self.rows["xoops"]
        self.assertEqual(row["status"], "emerging")
        # 5 new domains plus x1.ex, whose "class/" hit this week counts for XOOPS.
        self.assertEqual(row["recent_domains"], 6)
        self.assertEqual(row["baseline_avg"], 1.0)

    def test_quiet_old_software(self):
        row = self.rows["joomla:com_expose"]
        self.assertEqual(row["status"], "quiet")
        self.assertEqual(row["domains"], 30)
        self.assertEqual(sum(row["weekly"]), 30)

    def test_family_includes_children(self):
        self.assertGreaterEqual(self.rows["joomla"]["domains"], self.rows["joomla:com_expose"]["domains"] + 1)
        self.assertEqual(self.rows["joomla"]["children"], 2)

    def test_single_domain_is_not_emerging(self):
        row = self.rows["joomla:com_single"]
        self.assertEqual(row["urls"], 20)
        self.assertEqual(row["domains"], 1)
        self.assertNotEqual(row["status"], "emerging")

    def test_low_confidence_needs_high_on_same_domain(self):
        xoops_urls = {self.analysis.parsed[i].url for i in self.analysis.stats["xoops"].urls}
        self.assertIn("http://x1.ex/class/file/kit/a.php", xoops_urls)
        self.assertNotIn("http://elsewhere.ex/class/file/kit/a.php", xoops_urls)

    def test_noise_hidden(self):
        self.assertNotIn("generic-folders", self.rows)
        hidden = {r["id"] for r in self.analysis.software_rows(include_hidden=True)}
        self.assertIn("generic-folders", hidden)

    def test_unmapped(self):
        patterns = {p["pattern"]: p for p in self.analysis.unmapped()}
        self.assertIn("zz/secure/", patterns)
        self.assertEqual(patterns["zz/secure/"]["domains"], 4)
        self.assertEqual(len(patterns["zz/secure/"]["samples"]), 4)
        self.assertNotIn("images/", patterns)
        self.assertFalse(any("com_expose" in p for p in patterns))

    def test_detail(self):
        detail = self.analysis.detail("joomla:com_expose")
        self.assertTrue(detail["references"])
        self.assertEqual(detail["paths"][0]["pattern"], "components/com_expose/expose/img/")
        self.assertEqual(self.analysis.detail("xoops")["paths"][0]["pattern"],
                         "xoops_lib/modules/bank/")
        self.assertEqual(len(detail["weekly"]), len(detail["weeks"]))
        self.assertIsNone(self.analysis.detail("nope"))
        family = self.analysis.detail("joomla")
        self.assertEqual({c["id"] for c in family["children_rows"]},
                         {"joomla:com_expose", "joomla:com_single"})

    def test_empty(self):
        analysis = Analysis([], Catalog.load())
        self.assertEqual(analysis.software_rows(), [])
        self.assertEqual(analysis.unmapped(), [])
        self.assertEqual(analysis.summary()["urls"], 0)


if __name__ == "__main__":
    unittest.main()


class FeedFileTests(unittest.TestCase):
    FEED = json.dumps([{"phish_id": 1, "url": "http://a.ex/x/y/z.php",
                        "submission_time": "2026-12-01T10:00:00+00:00"}])

    def import_bytes(self, name, raw):
        import os, tempfile
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, name)
            with open(path, "wb") as fh:
                fh.write(raw)
            store = Store(":memory:")
            try:
                return store.import_file(path)
            finally:
                store.close()

    def test_compressed_and_windows_encodings(self):
        import bz2, gzip, io, zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("verified_online.json", self.FEED)
        cases = {
            "online-valid.json.bz2": bz2.compress(self.FEED.encode()),
            "online-valid.json.gz": gzip.compress(self.FEED.encode()),
            "online-valid.json.zip": buf.getvalue(),
            "bom.json": b"\xef\xbb\xbf" + self.FEED.encode(),
            "powershell.json": self.FEED.encode("utf-16"),
            "compressed-but-named.json": bz2.compress(self.FEED.encode()),
        }
        for name, raw in cases.items():
            with self.subTest(name=name):
                self.assertEqual(self.import_bytes(name, raw), (1, 1))

    def test_clear_errors(self):
        with self.assertRaisesRegex(ValueError, "web page"):
            self.import_bytes("a.json", b"<!DOCTYPE html><html>Rate limited</html>")
        with self.assertRaisesRegex(ValueError, "empty"):
            self.import_bytes("a.json", b"  \n")
        with self.assertRaisesRegex(ValueError, "does not look like JSON"):
            self.import_bytes("a.json", b"phish_id,url\n1,http://a.ex/x/")

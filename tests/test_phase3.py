'''Disclosure lag, detection coverage, kit clusters, sharing, dashboard and the weekly email.'''
import contextlib
import io
import json
import sqlite3
import tempfile
import unittest
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from emthreat import cli, dashboard, report
from emthreat.alerts import AlertPolicy
from emthreat.analysis import Analysis
from emthreat.catalog import Catalog
from emthreat.detections import DetectionError, Detections, coverage
from emthreat.exploits import KevCatalog
from emthreat.kits import KitError, KitFiles, clusters, normalize_segment, signature
from emthreat.lag import first_wave, lags, software_lag, summary
from emthreat.records import UrlRecord
from emthreat.share import Community, ShareError, build_pack, validate
from emthreat.suggest import suggest
from emthreat.triage import Triage

END = datetime(2026, 12, 18, tzinfo=timezone.utc)


def rec(url, days_ago, target="", ip=None, asn=None, country=None, source="test"):
    return UrlRecord(url=url, submitted_at=END - timedelta(days=days_ago), target=target, source=source,
                     ip=ip, asn=asn, country=country)


def kev(entries):
    return KevCatalog({"catalogVersion": "x", "dateReleased": "2026-12-18T00:00:00Z", "vulnerabilities": [
        {"cveID": cve, "vendorProject": vendor, "product": product, "vulnerabilityName": cve,
         "dateAdded": added, "dueDate": added, "knownRansomwareCampaignUse": "Unknown", "shortDescription": ""}
        for cve, vendor, product, added in entries]})


def phpunit_history():
    '''A quiet PHPUnit baseline for 20 weeks, then a wave in the last two weeks.'''
    rows = []
    for d in range(7, 150, 14):
        rows.append(rec(f"http://q{d}.ex/vendor/phpunit/phpunit/a.php", d))
    for d in range(10):
        rows.append(rec(f"http://w{d}.ex/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", d))
    return rows


def memdb():
    return sqlite3.connect(":memory:")


class LagTests(unittest.TestCase):
    def test_first_wave(self):
        w = [date(2026, 1, 5) + timedelta(days=7 * i) for i in range(12)]
        weekly = {x: 1 for x in w}
        weekly[w[10]] = 5
        self.assertEqual(first_wave(weekly), w[10])
        self.assertIsNone(first_wave(weekly, after=w[11]))
        self.assertIsNone(first_wave({w[0]: 9}, history_start=w[0]))     # no baseline yet

    def test_lead_over_kev(self):
        a = Analysis(phpunit_history(), Catalog.load())
        k = kev([("CVE-2017-9841", "PHPUnit", "PHPUnit", "2022-02-15"),
                 ("CVE-2026-0001", "PHPUnit", "PHPUnit", "2026-12-20")])
        row = software_lag(a, "phpunit", k)
        self.assertEqual(row["kev_cve"], "CVE-2026-0001")    # the newest listing the history reaches
        self.assertGreater(row["lead_days"], 0)
        self.assertIsNone(row["lag_days"])                   # disclosed 2017, before the history
        self.assertFalse(row["history_covers_disclosure"])
        rows = lags(a, k)
        self.assertEqual(summary(rows)["ahead_of_kev"], 1)

    def test_lag_after_disclosure(self):
        rows = [rec(f"http://b{d}.ex/wp-content/plugins/wp-file-manager/lib/x.php", d) for d in range(5)]
        rows += [rec(f"http://z{d}.ex/other/x.php", d) for d in range(0, 400, 7)]
        a = Analysis(rows, Catalog.load())
        sw = a.catalog.get("wordpress:plugin-wp-file-manager")
        with mock.patch("emthreat.lag.earliest_reference", return_value=(END - timedelta(days=40)).date().isoformat()):
            row = software_lag(a, sw.id)
        self.assertTrue(row["history_covers_disclosure"])
        self.assertIsNotNone(row["first_wave"])
        self.assertTrue(30 <= row["lag_days"] <= 46)


class DetectionTests(unittest.TestCase):
    def test_add_cover_and_gaps(self):
        d = Detections(memdb())
        with self.assertRaises(DetectionError):
            d.add("phpunit", "x", "nonsense")
        with self.assertRaises(DetectionError):
            d.add("phpunit", "", "splunk")
        item = d.add("phpunit", "eval-stdin", "sigma", deployed_at="2026-12-01")
        d.add("wordpress", "plugins/ POST", "splunk", covers_children=True)
        rows = phpunit_history() + [rec(f"http://p{i}.ex/wp-content/plugins/foo/x.php", 1) for i in range(4)]
        a = Analysis(rows, Catalog.load())
        cov = coverage(a, d)
        by = {r["id"]: r for r in cov["rows"]}
        self.assertTrue(by["phpunit"]["covered"])
        self.assertTrue(by["wordpress:plugin-foo"]["covered"])        # via the family rule
        self.assertEqual(cov["trending"], cov["covered"] + sum(1 for r in cov["rows"] if not r["covered"]))
        d.remove(item["id"])
        self.assertFalse({r["id"]: r for r in coverage(a, d)["rows"]}["phpunit"]["covered"])


class KitTests(unittest.TestCase):
    def test_normalize(self):
        for keep in ("contact-form-7", "office365", "wp-content", "html5up", "login.php"):
            self.assertEqual(normalize_segment(keep), keep)
        for random in ("0d3f9a12", "c2zkh5xfg", "123456", "a@b.com", "x" * 50):
            self.assertEqual(normalize_segment(random), "*")
        self.assertEqual(normalize_segment("8f3a1c9e.php"), "*.php")

    def test_clusters_across_software_and_hashes(self):
        rows = []
        for i in range(4):
            rows.append(rec(f"http://a{i}.ex/wp-content/plugins/foo{i}/ourtime/0d3f9a1{i}/login.php", i, "OurTime"))
            rows.append(rec(f"http://b{i}.ex/components/com_x/ourtime/77ab01c{i}/login.php", i))
            rows.append(rec(f"http://c{i}.ex/index.php", i))
            rows.append(rec(f"http://e{i}.ex/zz{i}/other/thing.php", i))
        a = Analysis(rows, Catalog.load())
        self.assertEqual(signature(a.parsed[0]), "ourtime/*/login.php")
        self.assertEqual(signature(a.parsed[2]), "")             # generic
        found = clusters(a)
        self.assertEqual(len(found), 1)
        c = found[0]
        self.assertEqual(c["domains"], 8)
        self.assertTrue(c["id"].startswith("kit-"))
        self.assertEqual({h["id"].split(":")[0] for h in c["hosting"]}, {"wordpress", "joomla"})
        files = KitFiles(memdb())
        with self.assertRaises(KitError):
            files.add("http://e0.ex/kit.zip", md5="nothex")
        md5 = "9e107d9d372bb6826bd81d3542a419d6"
        files.add("http://e0.ex/kit.zip", md5=md5)
        files.add("http://a0.ex/kit.zip", md5=md5)
        merged = clusters(a, files.list())
        self.assertEqual(len(merged), 1)
        self.assertIn("e0.ex", {u.split("/")[2] for u in merged[0]["samples"]} | {"e0.ex"})
        self.assertEqual(merged[0]["domains"], 9)
        self.assertEqual(merged[0]["hashes"][0]["sites"], 2)
        read, added, errors = files.import_csv("url,md5_hash\nhttp://b0.ex/k.zip," + md5 + "\nhttp://x/,bad\n")
        self.assertEqual((read, added, len(errors)), (2, 1, 1))


class ShareTests(unittest.TestCase):
    def setUp(self):
        rows = []
        for i in range(6):
            rows.append(rec(f"http://s{i}.victim.ex/wp-content/plugins/rare-gallery/up/x.php", i,
                            "PayPal", ip=f"198.51.100.{i}", asn=64500, country="NL"))
        rows.append(rec("http://solo.ex/one-off-folder/x.php", 1))
        self.analysis = Analysis(rows, Catalog.load())

    def test_pack_holds_no_indicators(self):
        pack = build_pack(self.analysis, k=5, labels=[{"path": "rare-gallery/", "software_id": "wordpress:plugin-rare-gallery"}])
        text = json.dumps(pack)
        for secret in ("victim", "198.51.100", "64500", "PayPal", "solo.ex", "one-off-folder", "test", '"NL"'):
            self.assertNotIn(secret, text)
        self.assertTrue(any(p["path"].startswith("wp-content/plugins/rare-gallery/") for p in pack["patterns"]))
        self.assertTrue(all(p["domains"] >= 5 for p in pack["patterns"]))
        with self.assertRaises(ShareError):
            build_pack(self.analysis, k=2)

    def test_validate_import_and_suggest(self):
        with self.assertRaises(ShareError):
            validate({"format": "other"})
        pack = {"format": "emthreat-share", "version": 1, "k": 5, "producer": "<b>team</b>",
                "patterns": [{"path": "lib/fancyform/", "domains": 9, "weeks": {"2026-12-14": 9}, "software": None},
                             {"path": "tiny/", "domains": 2}],
                "labels": [{"path": "fancyform/", "software_id": "wordpress:plugin-fancyform"}]}
        c = Community(memdb())
        stored = c.add(pack)
        self.assertEqual(len(stored["patterns"]), 1)           # below k dropped
        self.assertEqual(c.packs()[0]["labels"], 1)
        rows = [rec(f"http://f{i}.ex/lib/fancyform/x.php", i) for i in range(4)]
        a = Analysis(rows, Catalog.load())
        patterns = suggest(a, a.unmapped(), community=c)
        p = next(p for p in patterns if "fancyform" in p["pattern"])
        self.assertEqual(p["community"]["packs"], 1)
        self.assertTrue(any("shared pack" in s["reason"] for s in p["suggestions"]))
        c.remove(stored["id"])
        self.assertEqual(c.packs(), [])


class DashboardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rows = phpunit_history()
        for i in range(12):
            rows.append(rec(f"http://wp{i}.ex/wp-content/plugins/wp-file-manager/lib/x.php", i % 10,
                            ip="203.0.113.9", asn=64501, country="US", source="feedA" if i % 2 else "feedB"))
        cls.analysis = Analysis(rows, Catalog.load())

    def test_build_all_charts(self):
        db = memdb()
        t = Triage(db)
        t.record_alert("software", "phpunit", END - timedelta(days=3))
        t.update("software", "phpunit", status="actioned", now=END - timedelta(days=3, hours=-5))
        board = dashboard.build(self.analysis, stack={"name": "web", "software": ["phpunit"]},
                                triage=t, detections=Detections(db))
        keys = [c["key"] for c in board["charts"]]
        self.assertEqual(set(keys), set(dashboard.CHARTS))
        top = dashboard.chart(board, "top_software")
        self.assertTrue(any(r[2] for r in top["rows"]))                 # stack flagged
        self.assertIn("compromised domains", top["title"])
        self.assertIn("5.0 hours", dashboard.chart(board, "triage_time")["title"])
        self.assertIn("100% of 1 alerts", dashboard.chart(board, "triage_outcomes")["title"])
        self.assertIn("Feeds:", top["caption"])
        for c in board["charts"]:
            self.assertTrue(dashboard.png(c, dpi=40).startswith(b"\x89PNG"), c["key"])
        md = dashboard.brief(board).markdown()
        self.assertIn("## How fast we respond", md)

    def test_period_validation(self):
        with self.assertRaises(dashboard.DashboardError):
            dashboard.build(self.analysis, start="2026-12-10", end="2026-12-01")
        with self.assertRaises(dashboard.DashboardError):
            dashboard.build(self.analysis, start="yesterday")
        board = dashboard.build(self.analysis)                          # no triage or detections
        self.assertNotIn("triage_time", [c["key"] for c in board["charts"]])


class ReportTests(unittest.TestCase):
    def test_message_and_send(self):
        board = dashboard.build(Analysis(phpunit_history(), Catalog.load()))
        msg = report.message(board, ["lead@example.com"], "emthreat@example.com")
        self.assertIn("compromised domains", msg["Subject"])
        html = msg.get_body(("html",)).get_content()
        cids = [p["Content-ID"] for p in msg.walk() if p.get_content_type() == "image/png"]
        self.assertEqual(len(cids), len(board["charts"]))
        self.assertIn(f"cid:{cids[0][1:-1]}", html)
        self.assertIn(board["charts"][0]["title"], msg.get_body(("plain",)).get_content())
        settings = report.smtp_settings("smtp://user%40x.com:p%40ss@mail.example.com:2525")
        self.assertEqual((settings["host"], settings["port"], settings["user"], settings["password"], settings["starttls"]),
                         ("mail.example.com", 2525, "user@x.com", "p@ss", True))
        self.assertFalse(report.smtp_settings("smtp://relay:25?tls=off")["starttls"])
        self.assertTrue(report.smtp_settings("smtps://h")["ssl"])
        with self.assertRaises(report.ReportError):
            report.smtp_settings("http://x")
        with mock.patch("smtplib.SMTP") as smtp:
            report.send(msg, settings)
        server = smtp.return_value
        server.starttls.assert_called_once()
        server.login.assert_called_once_with("user@x.com", "p@ss")
        server.send_message.assert_called_once_with(msg)

    def test_schedule(self):
        s = report.Schedule("mon", "08:00", "a@x.com, b@x.com")
        self.assertEqual(s.to, ["a@x.com", "b@x.com"])
        monday = datetime(2026, 12, 21, 9, tzinfo=timezone.utc)
        self.assertTrue(s.due(monday, None))
        self.assertFalse(s.due(monday, monday.replace(hour=8, minute=30).isoformat()))
        self.assertFalse(s.due(monday + timedelta(days=3), monday.isoformat()))
        self.assertTrue(s.due(monday + timedelta(days=7), monday.isoformat()))
        self.assertFalse(s.due(monday.replace(hour=7), (monday - timedelta(days=7, hours=-1)).isoformat()))
        for bad in (("xyz", "08:00", "a@x"), ("mon", "8am", "a@x"), ("mon", "08:00", "nobody")):
            with self.assertRaises(report.ReportError):
                report.Schedule(*bad)
        self.assertIsNone(report.Schedule.from_values({}))

    def test_policy_reads_report_table(self):
        with tempfile.TemporaryDirectory() as home:
            Path(home, "alerts.toml").write_text('min_domains = 2\n[report]\nday = "fri"\nto = ["a@x.com"]\n')
            policy = AlertPolicy.load(home)
            self.assertEqual(policy.min_domains, 2)
            self.assertEqual(report.Schedule.from_values(policy.report).describe(), "weekly report Fri 08:00 to a@x.com")


class CliTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        from emthreat.store import Store
        store = Store(Path(self.dir.name) / "history.db")
        rows = phpunit_history()
        for i in range(5):
            rows.append(rec(f"http://k{i}.ex/wp-content/plugins/p{i}/secure-kit/0d3f9a1{i}/next.php", i))
        store.add_records(rows)
        store.close()

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main(list(args) + ["--home", self.dir.name])
            except SystemExit as exit:
                code = exit.code
        return code, out.getvalue() + err.getvalue()

    def test_commands(self):
        code, out = self.run_cli("kits", "list")
        self.assertEqual(code, 0, out)
        self.assertIn("secure-kit/*/next.php", out)
        code, out = self.run_cli("detections", "add", "phpunit", "eval-stdin", "--platform", "sigma")
        self.assertEqual(code, 0, out)
        code, out = self.run_cli("detections", "coverage")
        self.assertIn("covered", out)
        code, out = self.run_cli("lag")
        self.assertEqual(code, 0, out)
        pack = Path(self.dir.name, "pack.json")
        code, out = self.run_cli("share", "export", "-o", str(pack), "-k", "3")
        self.assertEqual(code, 0, out)
        code, out = self.run_cli("share", "import", str(pack))
        self.assertIn("Imported", out)
        code, out = self.run_cli("dashboard", "-o", str(Path(self.dir.name, "d.pdf")))
        self.assertEqual(code, 0, out)
        self.assertTrue(Path(self.dir.name, "d.pdf").read_bytes().startswith(b"%PDF"))
        code, out = self.run_cli("report", "-o", str(Path(self.dir.name, "r.eml")), "--mail-to", "a@example.com")
        self.assertEqual(code, 0, out)
        self.assertIn(b"Content-Type: multipart", Path(self.dir.name, "r.eml").read_bytes())
        code, out = self.run_cli("report", "--send", "--mail-to", "a@example.com")
        self.assertEqual(code, 2)
        self.assertIn("EMTHREAT_SMTP", out)


try:
    from fastapi.testclient import TestClient
    from emthreat.auth import Users, load_secret
    from emthreat.gui.server import create_app
except ImportError:  # GUI extras not installed
    TestClient = None


@unittest.skipIf(TestClient is None, "GUI extras not installed")
class ApiTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.client = TestClient(create_app(self.dir.name))
        lines = [json.dumps({"url": u.url, "submitted_at": u.submitted_at.isoformat()}) for u in phpunit_history()]
        lines += [json.dumps({"url": f"http://k{i}.ex/wp-content/plugins/p{i}/secure-kit/0d3f9a1{i}/next.php",
                              "submitted_at": f"2026-12-1{i}T00:00:00+00:00"}) for i in range(5)]
        r = self.client.post("/api/import", files={"file": ("feed.jsonl", "\n".join(lines))}, data={"source": "t"})
        self.assertEqual(r.status_code, 200, r.text)

    def test_dashboard_and_charts(self):
        b = self.client.get("/api/dashboard").json()
        self.assertIn("top_software", [c["key"] for c in b["charts"]])
        r = self.client.get("/api/dashboard/top_software.png", params={"scale": 2})
        self.assertEqual(r.headers["content-type"], "image/png")
        self.assertEqual(self.client.get("/api/dashboard/nope.png").status_code, 404)
        self.assertEqual(self.client.get("/api/dashboard", params={"from": "bad"}).status_code, 400)
        self.assertEqual(self.client.get("/api/dashboard", params={"stack": "nope"}).status_code, 404)
        self.assertTrue(self.client.get("/api/dashboard.pdf").content.startswith(b"%PDF"))
        self.assertEqual(self.client.get("/api/report").json()["smtp"], False)
        r = self.client.post("/api/report/send", json={"to": ["a@example.com"]})
        self.assertEqual(r.status_code, 400)

    def test_kits_detections_lag_share(self):
        kits = self.client.get("/api/kits").json()["kits"]
        self.assertEqual(kits[0]["signature"], "secure-kit/*/next.php")
        kid = kits[0]["id"]
        self.assertEqual(self.client.get(f"/api/kits/{kid}").json()["domains"], 5)
        r = self.client.post("/api/kits/files", data={"url": "http://k0.ex/kit.zip"},
                             files={"file": ("kit.zip", b"PK\x03\x04 demo")})
        self.assertEqual(len(r.json()["md5"]), 32)
        r = self.client.put(f"/api/triage/kit/{kid}", json={"status": "actioned", "notes": "confirmed by hand"})
        self.assertEqual(r.status_code, 200)
        r = self.client.post("/api/detections", json={"software_id": "phpunit", "name": "x", "platform": "splunk"})
        self.assertEqual(r.status_code, 200, r.text)
        detail = self.client.get("/api/software/phpunit", params={"window": 30}).json()
        self.assertEqual(detail["detections"][0]["name"], "x")
        self.assertIn("lag", detail["exploits"])
        self.assertTrue(any(r["covered"] for r in self.client.get("/api/coverage").json()["rows"]))
        self.assertEqual(self.client.post("/api/detections", json={"software_id": "x"}).status_code, 400)
        self.assertIn("rows", self.client.get("/api/lag").json())
        pack = self.client.get("/api/share/export", params={"k": 3}).json()
        self.assertEqual(pack["format"], "emthreat-share")
        r = self.client.post("/api/share/import", files={"file": ("p.json", json.dumps(pack))})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(self.client.post("/api/share/import", files={"file": ("p.json", "{}")}).status_code, 400)
        self.assertEqual(len(self.client.get("/api/share/packs").json()["packs"]), 1)

    def test_viewer_cannot_write(self):
        app = create_app(self.dir.name, auth=True)
        client = TestClient(app, base_url="http://team.local")
        from emthreat.store import Store
        store = Store(Path(self.dir.name) / "history.db")
        Users(store.db, load_secret(self.dir.name)).add("vera", "viewer password", "viewer")
        store.close()
        client.post("/api/login", json={"name": "vera", "password": "viewer password"})
        self.assertEqual(client.get("/api/dashboard").status_code, 200)
        self.assertEqual(client.post("/api/detections", json={"software_id": "phpunit", "name": "x",
                                                               "platform": "splunk"}).status_code, 403)
        self.assertEqual(client.post("/api/share/import", files={"file": ("p.json", "{}")}).status_code, 403)


if __name__ == "__main__":
    unittest.main()

'''Triage, team mode (users, roles, sessions), exports, briefs and alert tuning.'''
import contextlib
import io
import json
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from emthreat import cli
from emthreat.alerts import AlertError, AlertPolicy, plan
from emthreat.analysis import Analysis
from emthreat.auth import AuthError, Users, check_password, hash_password
from emthreat.briefs import BriefError, software_brief, week_brief
from emthreat.catalog import Catalog
from emthreat.exports import ExportError, render, select
from emthreat.records import UrlRecord
from emthreat.triage import Triage, TriageError

try:
    import stix2
except ImportError:  # dev extra
    stix2 = None

END = datetime(2026, 12, 18, tzinfo=timezone.utc)


def rec(url, days_ago, ip=""):
    return UrlRecord(url=url, submitted_at=END - timedelta(days=days_ago), source="test", ip=ip)


def sample_analysis():
    rows = []
    for d in range(6):
        rows.append(rec(f"http://p{d}.ex/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", d,
                        ip=f"203.0.113.{d + 1}"))
        rows.append(rec(f"http://w{d}.ex/wp-content/plugins/wp-file-manager/lib/x.php", d))
    rows.append(rec("http://shop.good.example/vendor/phpunit/phpunit/a.php", 1))
    rows.append(rec("http://old.ex/vendor/phpunit/phpunit/a.php", 60))
    return Analysis(rows, Catalog.load())


def memdb():
    return sqlite3.connect(":memory:")


class TriageTests(unittest.TestCase):
    def setUp(self):
        self.t = Triage(memdb())

    def test_update_records_history_and_triaged_time(self):
        item = self.t.update("software", "phpunit", by="ana", status="investigating", owner="ana",
                             tags="web, Web,  patch ", notes="look")
        self.assertEqual(item["status"], "investigating")
        self.assertEqual(item["tags"], ["web", "patch"])
        self.assertIsNotNone(item["triaged_at"])
        self.t.update("software", "phpunit", by="bo", status="investigating", owner="bo")
        fields = [e["field"] for e in self.t.history("software", "phpunit")]
        self.assertEqual(fields.count("owner"), 2)        # status did not change the second time
        self.assertEqual(fields.count("status"), 1)
        self.assertEqual(self.t.get("software", "phpunit")["updated_by"], "bo")

    def test_validation(self):
        with self.assertRaises(TriageError):
            self.t.update("thing", "x", status="new")
        with self.assertRaises(TriageError):
            self.t.update("software", "x", status="done")
        with self.assertRaises(TriageError):
            self.t.update("software", "x", colour="red")
        with self.assertRaises(TriageError):
            self.t.update("software", " ", status="benign")

    def test_list_filters_counts_and_coverage(self):
        self.t.record_alert("software", "a")
        self.t.record_alert("software", "b")
        self.t.update("software", "a", status="benign", tags=["fp"])
        self.t.update("path", "x/y", status="actioned", owner="ana")
        self.assertEqual([i["key"] for i in self.t.list(status="benign")], ["a"])
        self.assertEqual([i["key"] for i in self.t.list(owner="ana")], ["x/y"])
        self.assertEqual([i["key"] for i in self.t.list(tag="FP")], ["a"])
        self.assertEqual(self.t.counts()["new"], 1)
        self.assertEqual(self.t.alert_coverage(), {"alerted": 2, "triaged": 1, "share": 0.5})
        self.assertEqual(self.t.statuses("software")["a"], ("benign", ""))


class AuthTests(unittest.TestCase):
    def setUp(self):
        self.users = Users(memdb(), b"secret")
        self.users.add("zach", "a long password", "admin")
        self.users.add("vera", "another password", "viewer")

    def test_password_hash(self):
        stored = hash_password("a long password", iterations=1000)
        self.assertTrue(check_password("a long password", stored))
        self.assertFalse(check_password("wrong", stored))
        self.assertFalse(check_password("x", "garbage"))

    def test_login_and_session(self):
        token = self.users.login("zach", "a long password")
        self.assertEqual(self.users.session(token), {"name": "zach", "role": "admin"})
        self.assertIsNone(self.users.session(token + "x"))
        self.assertIsNone(self.users.session(token, now=10 ** 11))          # expired
        self.assertIsNone(Users(self.users.db, b"other").session(token))    # other secret
        with self.assertRaises(AuthError):
            self.users.login("zach", "nope")

    def test_role_and_password_changes_end_sessions(self):
        token = self.users.login("vera", "another password")
        self.users.set_role("vera", "analyst")
        self.assertIsNone(self.users.session(token))
        token = self.users.login("vera", "another password")
        self.users.set_password("vera", "a new password!")
        self.assertIsNone(self.users.session(token))

    def test_lockout_and_last_admin(self):
        for _ in range(5):
            with self.assertRaises(AuthError):
                self.users.login("vera", "bad", client="c", now=1000)
        with self.assertRaisesRegex(AuthError, "too many"):
            self.users.login("vera", "another password", client="c", now=1001)
        self.assertTrue(self.users.login("vera", "another password", client="c", now=1100))
        with self.assertRaises(AuthError):
            self.users.set_role("zach", "viewer")
        with self.assertRaises(AuthError):
            self.users.remove("zach")
        with self.assertRaises(AuthError):
            self.users.add("short", "123", "analyst")
        with self.assertRaises(AuthError):
            self.users.add("bad name", "a long password", "analyst")


class ExportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.analysis = sample_analysis()

    def test_select_window_ids_and_benign(self):
        rows, software = select(self.analysis, ids=["phpunit"])
        domains = {r.domain for r in rows}
        self.assertIn("shop.good.example", domains)
        self.assertNotIn("old.ex", domains)
        self.assertNotIn("w1.ex", domains)
        self.assertIn("phpunit", software)
        rows, _ = select(self.analysis, ids=["phpunit"], all_time=True)
        self.assertIn("old.ex", {r.domain for r in rows})
        t = Triage(memdb())
        t.update("indicator", "host:good.example", status="benign")
        t.update("indicator", "ip:203.0.113.1", status="benign")
        rows, _ = select(self.analysis, ids=["phpunit"], triage=t)
        domains = {r.domain for r in rows}
        self.assertNotIn("shop.good.example", domains)     # parent domain cleared
        self.assertNotIn("p0.ex", domains)                 # IP cleared
        with self.assertRaises(ExportError):
            select(self.analysis, ids=["nope"])

    @unittest.skipIf(stix2 is None, "stix2 not installed")
    def test_stix_is_valid(self):
        text, media, name = render("stix", self.analysis, tlp="red")
        self.assertIn("stix", media)
        bundle = stix2.parse(text, allow_custom=False)
        types = {o.type for o in bundle.objects}
        self.assertTrue({"identity", "indicator", "infrastructure", "relationship", "marking-definition"}
                        <= types | {"marking-definition"})
        ids = {o.id for o in bundle.objects}
        for o in bundle.objects:
            if o.type == "relationship":
                self.assertIn(o.source_ref, ids)
                self.assertIn(o.target_ref, ids)

    def test_misp_blocklist_domains(self):
        event = json.loads(render("misp", self.analysis, ids=["phpunit"])[0])["Event"]
        kinds = {a["type"] for a in event["Attribute"]}
        self.assertIn("url", kinds)
        self.assertTrue(any(t["name"].startswith("tlp:") for t in event["Tag"]))
        csv = render("blocklist", self.analysis, ids=["phpunit"])[0]
        self.assertTrue(csv.splitlines()[0].startswith("url,"))
        self.assertIn("p1.ex", render("domains", self.analysis)[0].split())
        with self.assertRaises(ExportError):
            render("xml", self.analysis)

    def test_blocklist_escapes_formulas(self):
        rows = [UrlRecord(url="http://x.ex/vendor/phpunit/phpunit/a.php", submitted_at=END,
                          source="=cmd|' /c calc'!A0")]
        csv = render("blocklist", Analysis(rows, Catalog.load()))[0]
        self.assertNotIn(",=cmd", csv)


class BriefTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.analysis = sample_analysis()

    def test_software_brief(self):
        t = Triage(memdb())
        t.update("software", "phpunit", status="investigating", owner="ana", notes="checking")
        brief = software_brief(self.analysis, "phpunit", triage=t)
        md = brief.markdown()
        self.assertIn("PHPUnit", md)
        self.assertIn("data:image/png;base64,", md)
        self.assertIn("Status **investigating**, owner ana", md)
        self.assertNotIn("http://p1.ex", md)                 # sample URLs are defanged
        self.assertTrue(brief.pdf().startswith(b"%PDF"))
        with self.assertRaises(BriefError):
            software_brief(self.analysis, "nope")

    def test_week_brief(self):
        md = week_brief(self.analysis, stacks=[{"name": "web", "software": ["phpunit"]}]).markdown()
        self.assertIn("weekly brief", md)
        self.assertIn("phpunit", md.lower())


class AlertPolicyTests(unittest.TestCase):
    def test_parse(self):
        p = AlertPolicy.from_values({"quiet_hours": "22:00-07:00", "digest": "08:30",
                                     "timezone": "Europe/Berlin", "statuses": "new,emerging",
                                     "min_domains": 3})
        self.assertEqual(p.statuses, ("new", "emerging"))
        self.assertIn("quiet 22:00-07:00", p.describe())
        for bad in ({"quiet_hours": "late"}, {"digest": "25:00"}, {"timezone": "Mars/Base"},
                    {"statuses": "hot"}, {"color": 1}, {"min_domains": "many"}):
            with self.assertRaises(AlertError, msg=bad):
                AlertPolicy.from_values(bad)

    def test_quiet_hours_and_digest(self):
        p = AlertPolicy.from_values({"quiet_hours": "22:00-07:00"})
        self.assertTrue(p.quiet(datetime(2026, 12, 18, 23, tzinfo=timezone.utc)))
        self.assertTrue(p.quiet(datetime(2026, 12, 18, 6, tzinfo=timezone.utc)))
        self.assertFalse(p.quiet(datetime(2026, 12, 18, 12, tzinfo=timezone.utc)))
        d = AlertPolicy.from_values({"digest": "08:00"})
        morning = datetime(2026, 12, 18, 9, tzinfo=timezone.utc)
        self.assertTrue(d.digest_due(morning, None))
        self.assertFalse(d.digest_due(morning, morning.replace(hour=8, minute=5).isoformat()))
        self.assertTrue(d.digest_due(morning + timedelta(days=1), morning.isoformat()))

    def test_plan_holds_in_quiet_hours_and_skips_benign(self):
        analysis = sample_analysis()
        stacks = [{"name": "web", "software": ["phpunit", "wordpress:plugin-wp-file-manager"]}]
        p = AlertPolicy.from_values({"quiet_hours": "22:00-07:00"})
        night = datetime(2026, 12, 18, 23, tzinfo=timezone.utc)
        sent, state = plan(analysis, stacks, {}, p, night)
        self.assertEqual(sent, {})
        held = {r["id"] for r in state["_pending"]["web"]}
        self.assertTrue(held)
        t = Triage(memdb())
        cleared = sorted(held)[0]
        t.update("software", cleared, status="benign")
        sent, state = plan(analysis, stacks, state, p, night + timedelta(hours=9), triage=t)
        ids = {r["id"] for r in sent["web"]}
        self.assertEqual(ids, held - {cleared})
        self.assertEqual(state["_pending"], {})
        sent, _ = plan(analysis, stacks, state, p, night + timedelta(hours=10))
        self.assertEqual(sent, {})                          # nothing new since

    def test_min_domains(self):
        analysis = sample_analysis()
        stacks = [{"name": "web", "software": ["phpunit"]}]
        sent, _ = plan(analysis, stacks, {}, AlertPolicy.from_values({"min_domains": 500}), END)
        self.assertEqual(sent, {})


class CliTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def run_cli(self, *args, stdin=None):
        out = io.StringIO()
        old = None
        if stdin is not None:
            import sys
            old, sys.stdin = sys.stdin, io.StringIO(stdin)
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                try:
                    code = cli.main(list(args) + ["--home", self.dir.name])
                except SystemExit as exit:
                    code = exit.code
        finally:
            if old is not None:
                import sys
                sys.stdin = old
        return code, out.getvalue()

    def test_users_and_triage_commands(self):
        code, _ = self.run_cli("users", "add", "zach", "--role", "admin", "--password-stdin",
                               stdin="a long password\n")
        self.assertEqual(code, 0)
        code, out = self.run_cli("users", "list")
        self.assertIn("zach", out)
        self.assertIn("admin", out)
        code, out = self.run_cli("users", "token", "zach", "--days", "1")
        self.assertEqual(code, 0)
        self.assertGreater(len(out.strip()), 40)
        code, _ = self.run_cli("triage", "set", "software", "phpunit", "--status", "benign",
                               "--tags", "fp", "--by", "zach")
        self.assertEqual(code, 0)
        code, out = self.run_cli("triage", "list", "--status", "benign")
        self.assertIn("phpunit", out)
        code, out = self.run_cli("triage", "show", "software", "phpunit")
        self.assertIn("status", out)


try:
    from fastapi.testclient import TestClient
    from emthreat.gui.server import create_app
    from emthreat.store import Store
except ImportError:  # GUI extras not installed
    TestClient = None


def import_sample(client, headers=None):
    lines = [json.dumps({"url": f"http://p{d}.ex/vendor/phpunit/phpunit/a.php",
                         "submitted_at": f"2026-12-1{d}T00:00:00+00:00"}) for d in range(5)]
    return client.post("/api/import", files={"file": ("feed.jsonl", "\n".join(lines))},
                       data={"source": "mylist"}, headers=headers or {})


@unittest.skipIf(TestClient is None, "GUI extras not installed")
class LocalApiTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.client = TestClient(create_app(self.dir.name))
        self.assertEqual(import_sample(self.client).status_code, 200)

    def test_triage_export_brief(self):
        r = self.client.put("/api/triage/path/vendor/phpunit", json={"status": "actioned", "tags": "x"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(self.client.get("/api/triage/path/vendor/phpunit").json()["item"]["status"],
                         "actioned")
        self.assertEqual(self.client.put("/api/triage/path/a", json={"status": "bad"}).status_code, 400)
        self.client.put("/api/triage/software/phpunit", json={"status": "investigating"})
        rows = {r["id"]: r for r in self.client.get("/api/software").json()["software"]}
        self.assertEqual(rows["phpunit"]["triage"]["status"], "investigating")
        self.assertEqual(self.client.get("/api/triage").json()["counts"]["actioned"], 1)
        r = self.client.get("/api/export/stix", params={"software": "phpunit", "window": 30})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(json.loads(r.text)["type"], "bundle")
        self.assertEqual(self.client.get("/api/export/bad").status_code, 400)
        r = self.client.get("/api/brief.pdf", params={"software": "phpunit", "window": 30})
        self.assertEqual(r.headers["content-type"], "application/pdf")
        self.assertEqual(self.client.get("/api/brief.md", params={"software": "nope"}).status_code, 404)
        self.assertEqual(self.client.get("/api/session").json()["auth"], False)


@unittest.skipIf(TestClient is None, "GUI extras not installed")
class TeamApiTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        app = create_app(self.dir.name, auth=True)
        self.client = TestClient(app, base_url="http://team.local")
        users = self._users()
        users.add("zach", "a long password", "admin")
        users.add("ana", "analyst password", "analyst")
        users.add("vera", "viewer password", "viewer")

    def _users(self):
        from emthreat.auth import load_secret
        from emthreat.cli import open_store
        store = open_store(self.dir.name)
        self.addCleanup(store.close)
        return Users(store.db, load_secret(self.dir.name))

    def login(self, name, password):
        r = self.client.post("/api/login", json={"name": name, "password": password})
        self.assertEqual(r.status_code, 200, r.text)
        return r

    def test_signed_out_is_refused(self):
        self.assertEqual(self.client.get("/api/state").status_code, 401)
        self.assertEqual(self.client.get("/api/session").json()["user"], None)
        r = self.client.post("/api/login", json={"name": "zach", "password": "nope"})
        self.assertEqual(r.status_code, 401)

    def test_roles(self):
        self.login("vera", "viewer password")
        self.assertEqual(self.client.get("/api/state").status_code, 200)
        r = self.client.put("/api/triage/software/phpunit", json={"status": "benign"})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(self.client.get("/api/users").status_code, 403)
        self.client.post("/api/logout")
        self.login("ana", "analyst password")
        r = self.client.put("/api/triage/software/phpunit", json={"status": "benign"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["item"]["updated_by"], "ana")
        self.assertEqual(self.client.get("/api/users").status_code, 403)
        self.client.post("/api/logout")
        self.login("zach", "a long password")
        self.assertEqual(len(self.client.get("/api/users").json()["users"]), 3)

    def test_cross_origin_writes_refused(self):
        self.login("ana", "analyst password")
        r = self.client.put("/api/triage/software/phpunit", json={"status": "benign"},
                            headers={"Origin": "http://evil.example"})
        self.assertEqual(r.status_code, 403)
        r = self.client.put("/api/triage/software/phpunit", json={"status": "benign"},
                            headers={"Origin": "http://team.local"})
        self.assertEqual(r.status_code, 200)

    def test_bearer_token(self):
        users = self._users()
        token = users.token(users.get("ana"))
        fresh = TestClient(self.client.app, base_url="http://team.local")
        r = fresh.get("/api/triage", headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(fresh.get("/api/triage", headers={"Authorization": "Bearer junk"}).status_code, 401)


if __name__ == "__main__":
    unittest.main()

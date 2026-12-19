import os
import re
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from emthreat.alerts import AlertError, destinations, find_changes, payload, send
from emthreat.analysis import Analysis
from emthreat.catalog import Catalog
from emthreat.hunt import FORMATS, build_pack, expand, minimal_needles, safe_needle
from emthreat.records import UrlRecord
from emthreat.search import SearchError, parse_query, refang, search

END = datetime(2026, 12, 18, tzinfo=timezone.utc)


def rec(url, days_ago, target="", ip=None, asn=None, country=None):
    return UrlRecord(url=url, submitted_at=END - timedelta(days=days_ago), target=target,
                     source="test", ip=ip, asn=asn, country=country)


def dataset():
    rows = []
    for d in range(120):           # steady for months: active, not emerging
        rows.append(rec(f"http://old{d}.example/wp-content/plugins/oldplug/x/login.php", d, "PayPal"))
    for d in range(6):             # new this week
        for k in range(3):
            rows.append(rec(f"http://p{d}-{k}.example/vendor/phpunit/phpunit/src/Util/verify.php", d,
                            "Chase", f"198.51.100.{k}", 64501, "DE"))
            rows.append(rec(f"http://h{d}-{k}.example/wp-content/plugins/hotform/inc/login.php", d,
                            "Microsoft", f"203.0.113.{k}", 64502, "NL"))
    # Attacker-controlled junk that must never reach a rule.
    for d in range(4):
        rows.append(rec(f'http://x{d}.example/wp-content/plugins/a"b%22;drop/login.php', d,
                        'Evil" OR 1=1 |'))
    return rows


class HuntTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.analysis = Analysis(dataset(), Catalog.load())

    def test_platform_expands_to_hot_children(self):
        ids = expand(self.analysis, ["wordpress", "phpunit"])
        self.assertIn("wordpress:plugin-hotform", ids)
        self.assertIn("phpunit", ids)
        self.assertNotIn("wordpress", ids)
        self.assertNotIn("wordpress:plugin-oldplug", ids)   # active, not new or emerging

    def test_stack_pack(self):
        pack = build_pack(self.analysis, stack={"name": "Web", "software": ["wordpress", "phpunit"]})
        needles = {t.id: t.needles for t in pack.targets}
        self.assertEqual(needles["phpunit"], ["vendor/phpunit/"])
        self.assertEqual(needles["wordpress:plugin-hotform"], ["wp-content/plugins/hotform/"])
        hot = {t.id: t for t in pack.targets}["wordpress:plugin-hotform"]
        self.assertEqual(hot.files, ["login.php"])
        self.assertEqual(hot.brands, ["Microsoft"])

    def test_untrusted_text_is_dropped(self):
        pack = build_pack(self.analysis, ids=["wordpress"], statuses=("new", "emerging", "active"))
        everything = "\n".join(pack.render_all().values()) + pack.markdown()
        self.assertNotIn('a"b', everything)
        self.assertNotIn("%22", everything)
        self.assertNotIn(";drop", everything)
        self.assertNotIn("Evil", everything)
        for t in pack.targets:
            for n in t.needles:
                self.assertTrue(safe_needle(n), n)

    def test_every_format_renders(self):
        pack = build_pack(self.analysis, ids=["phpunit", "wordpress"])
        for fmt in FORMATS:
            text = pack.render(fmt)
            self.assertIn("phpunit", text.lower(), fmt)
        self.assertIn('uri_path="*/vendor/phpunit/*"', pack.render("splunk"))
        self.assertIn("_Im_WebSession", pack.render("sentinel"))
        self.assertIn("W3CIISLog", pack.render("sentinel-iis"))
        self.assertIn('path LIKE "*/vendor/phpunit/*"', pack.render("elastic"))
        self.assertIn("2026-12-18", pack.render("splunk"))
        self.assertIn("-newermt", pack.render("find"))
        self.assertRegex(pack.render("regex"), r"\(\?i\)\(/vendor/phpunit/\|")
        self.assertIn("````spl", pack.markdown())

    def test_regex_matches_log_line(self):
        pack = build_pack(self.analysis, ids=["phpunit"])
        regex = re.compile(pack.render("regex").strip())
        self.assertTrue(regex.search('GET /Vendor/PHPUnit/phpunit/src/Util/PHP/eval-stdin.php'))
        self.assertFalse(regex.search('GET /vendor/autoload.php'))

    def test_sigma_is_valid_yaml(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML not installed")
        docs = list(yaml.safe_load_all(build_pack(self.analysis, ids=["phpunit"]).render("sigma")))
        self.assertEqual(len(docs), 2)
        self.assertEqual(docs[0]["logsource"], {"category": "webserver"})
        self.assertEqual(docs[0]["detection"]["selection"]["cs-uri-stem|contains"], ["/vendor/phpunit/"])
        self.assertIn("sc-status", docs[1]["detection"]["selection"])
        self.assertNotEqual(docs[0]["id"], docs[1]["id"])

    def test_yara_compiles_and_matches(self):
        try:
            import yara
        except ImportError:
            self.skipTest("yara-python not installed")
        rules = yara.compile(source=build_pack(self.analysis, ids=["phpunit", "wordpress"]).render("yara"))
        log = b'1.2.3.4 - - "GET /vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php HTTP/1.1" 404 0\n'
        self.assertEqual([m.rule for m in rules.match(data=log)], ["EmThreat_Logs_phpunit"])
        kit = (b'<?php $u=$_POST["user"]; file_get_contents("https://api.telegram.org/bot1/x"); ?>'
               b'<title>Chase Online</title><input type="password" name="p">')
        self.assertEqual([m.rule for m in rules.match(data=kit)], ["EmThreat_PhishKit_trending_brands"])
        self.assertEqual(rules.match(data=b"<html>Chase</html>"), [])

    def test_minimal_needles(self):
        self.assertEqual(minimal_needles(["a/b/c/", "a/b/", "x/a/b/", "ab/"]), ["a/b/", "ab/"])

    def test_quiet_catalog_software_uses_catalog_paths(self):
        pack = build_pack(self.analysis, ids=["drupal"])
        self.assertEqual(pack.targets[0].needles, ["sites/default/files/", "sites/all/themes/"])

    def test_nothing_to_hunt(self):
        pack = build_pack(self.analysis, ids=["nothing:here"])
        self.assertEqual(pack.targets, [])
        self.assertEqual(pack.render("splunk"), "")


class SearchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.analysis = Analysis(dataset(), Catalog.load())

    def test_parse(self):
        self.assertEqual(parse_query("AS64501"), ("asn", "64501"))
        self.assertEqual(parse_query("198.51.100.0/24"), ("ip", "198.51.100.0/24"))
        self.assertEqual(parse_query("2001:db8::1"), ("ip", "2001:db8::1"))
        self.assertEqual(parse_query("hxxp://p1-0[.]example/vendor"), ("url", "http://p1-0.example/vendor"))
        self.assertEqual(parse_query("target:Chase"), ("brand", "Chase"))
        self.assertEqual(parse_query("software:wordpress:plugin-hotform"),
                         ("software", "wordpress:plugin-hotform"))
        self.assertEqual(parse_query("example"), ("text", "example"))
        self.assertEqual(refang("bad[.]example[.]com"), "bad.example.com")
        with self.assertRaises(SearchError):
            parse_query("  ")

    def test_cidr_and_facets(self):
        r = search(self.analysis, "198.51.100.0/24")
        self.assertEqual(r["urls"], 18)
        self.assertEqual(r["facets"]["software"][0]["id"], "phpunit")
        self.assertEqual(r["facets"]["networks"][0]["query"], "asn:64501")
        self.assertEqual(search(self.analysis, r["facets"]["networks"][0]["query"])["urls"], 18)

    def test_host_brand_country_software(self):
        self.assertEqual(search(self.analysis, "host:p1-0.example")["urls"], 1)
        self.assertEqual(search(self.analysis, "brand:microsoft")["urls"], 18)
        self.assertEqual(search(self.analysis, "country:nl")["urls"], 18)
        self.assertEqual(search(self.analysis, "software:wordpress:plugin-hotform")["urls"], 18)
        self.assertEqual(search(self.analysis, "url:/vendor/phpunit/")["urls"], 18)

    def test_bad_ip(self):
        with self.assertRaises(SearchError):
            search(self.analysis, "ip:not-an-ip")

    def test_limit(self):
        r = search(self.analysis, "example", limit=5)
        self.assertEqual(len(r["results"]), 5)
        self.assertTrue(r["truncated"])


class AlertTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.analysis = Analysis(dataset(), Catalog.load())

    def test_destinations(self):
        self.assertEqual(destinations(["slack:https://hooks.example/a"], env={}),
                         [("slack", "https://hooks.example/a")])
        self.assertEqual(destinations([], env={"EMTHREAT_NOTIFY": "webhook:https://a teams:https://b"}),
                         [("webhook", "https://a"), ("teams", "https://b")])
        with self.assertRaises(AlertError):
            destinations(["slack:http://insecure"], env={})
        with self.assertRaises(AlertError):
            destinations(["email:https://x"], env={})

    def test_alert_once_per_status(self):
        stacks = [{"name": "Web", "software": ["wordpress", "phpunit"]}]
        changes, state = find_changes(self.analysis, stacks, {})
        ids = [r["id"] for r in changes["Web"]]
        self.assertIn("phpunit", ids)
        self.assertIn("wordpress:plugin-hotform", ids)
        self.assertNotIn("wordpress", ids)
        again, _ = find_changes(self.analysis, stacks, state)
        self.assertEqual(again, {})

    def test_payloads_and_send(self):
        stacks = [{"name": "Web", "software": ["phpunit"]}]
        changes, _ = find_changes(self.analysis, stacks, {})
        rows = changes["Web"]
        self.assertIn("PHPUnit", payload("slack", "Web", rows, self.analysis)["text"])
        teams = payload("teams", "Web", rows, self.analysis)
        self.assertEqual(teams["attachments"][0]["contentType"], "application/vnd.microsoft.card.adaptive")
        hook = payload("webhook", "Web", rows, self.analysis)
        self.assertEqual(hook["items"][0]["id"], "phpunit")
        sent = []

        class Response:
            status_code = 500

        def post(url, body):
            sent.append((url, body))
            return Response()
        errors = send([("webhook", "https://secret.example/token")], changes, self.analysis, post=post)
        self.assertEqual(len(sent), 1)
        self.assertEqual(errors, ["webhook webhook answered HTTP 500"])
        self.assertNotIn("secret", " ".join(errors))


if __name__ == "__main__":
    unittest.main()

import json
import tempfile
import unittest

try:
    from fastapi.testclient import TestClient
    from emthreat.gui.server import create_app
except ImportError:  # GUI extras not installed
    TestClient = None


def feed():
    rows = []
    for i in range(5):
        rows.append({"phish_id": i, "url": f"http://w{i}.ex/wp-content/plugins/kitx/a/b.php",
                     "submission_time": "2026-12-1%dT00:00:00+00:00" % i, "target": "PayPal"})
        rows.append({"phish_id": 100 + i, "url": f"http://u{i}.ex/odd/path/b.php",
                     "submission_time": "2026-12-1%dT00:00:00+00:00" % i, "target": ""})
    return json.dumps(rows)


@unittest.skipIf(TestClient is None, "GUI extras not installed")
class ApiTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.client = TestClient(create_app(self.dir.name))
        r = self.client.post("/api/import", files={"file": ("feed.json", feed())})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["added"], 10)

    def test_state_and_software(self):
        state = self.client.get("/api/state").json()
        self.assertEqual(state["summary"]["urls"], 10)
        self.assertIn("wordpress", [c["id"] for c in state["catalog"]])
        rows = {r["id"]: r for r in self.client.get("/api/software").json()["software"]}
        self.assertEqual(rows["wordpress:plugin-kitx"]["domains"], 5)

    def test_detail(self):
        r = self.client.get("/api/software/wordpress:plugin-kitx")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["targets"][0]["target"], "PayPal")
        self.assertEqual(self.client.get("/api/software/nope").status_code, 404)

    def test_label_moves_path_out_of_unmapped(self):
        patterns = [p["pattern"] for p in self.client.get("/api/unmapped").json()["patterns"]]
        self.assertIn("odd/path/", patterns)
        bad = self.client.post("/api/labels", json={"pattern": "odd/path/", "software_id": "oddapp"})
        self.assertEqual(bad.status_code, 400)
        ok = self.client.post("/api/labels", json={"pattern": "odd/path/", "software_id": "oddapp",
                                                   "name": "Odd App", "kind": "application"})
        self.assertEqual(ok.status_code, 200, ok.text)
        patterns = [p["pattern"] for p in self.client.get("/api/unmapped").json()["patterns"]]
        self.assertNotIn("odd/path/", patterns)
        rows = {r["id"]: r for r in self.client.get("/api/software").json()["software"]}
        self.assertEqual(rows["oddapp"]["name"], "Odd App")

    def test_stacks(self):
        r = self.client.put("/api/stacks/Web team", json={"software": ["wordpress", "joomla"]})
        self.assertEqual(r.json()["stacks"], [{"name": "Web team", "software": ["wordpress", "joomla"]}])
        r = self.client.put("/api/stacks/Web team", json={"name": "Web", "software": ["drupal"]})
        self.assertEqual(r.json()["stacks"], [{"name": "Web", "software": ["drupal"]}])
        self.assertEqual(self.client.delete("/api/stacks/Web").json()["stacks"], [])

    def test_search_and_pivot(self):
        r = self.client.get("/api/search", params={"q": "host:w1.ex"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["urls"], 1)
        self.assertEqual(r.json()["results"][0]["software"][0]["id"], "wordpress:plugin-kitx")
        r = self.client.get("/api/search", params={"q": "brand:PayPal"}).json()
        self.assertEqual(r["urls"], 5)
        self.assertEqual(r["facets"]["software"][0]["query"], "software:wordpress:plugin-kitx")
        self.assertEqual(self.client.get("/api/search", params={"q": "ip:nope"}).status_code, 400)
        self.assertEqual(self.client.get("/api/search", params={"q": ""}).status_code, 400)

    def test_hunt(self):
        r = self.client.get("/api/hunt", params={"software": ["wordpress"]})
        self.assertEqual(r.status_code, 200, r.text)
        data = r.json()
        self.assertEqual([t["id"] for t in data["targets"]], ["wordpress:plugin-kitx"])
        self.assertIn('uri_path="*/wp-content/plugins/kitx/*"', data["outputs"]["splunk"])
        self.assertIn("rule EmThreat_Logs_wordpress_plugin_kitx", data["outputs"]["yara"])
        self.client.put("/api/stacks/Web", json={"software": ["wordpress"]})
        r = self.client.get("/api/hunt", params={"stack": "Web", "web_root": "/srv/www"})
        self.assertIn("find /srv/www", r.json()["outputs"]["find"])
        self.assertEqual(self.client.get("/api/hunt", params={"stack": "Nope"}).status_code, 404)
        bad = self.client.get("/api/hunt", params={"stack": "Web", "web_root": "/x; rm -rf /"})
        self.assertEqual(bad.status_code, 400)
        md = self.client.get("/api/hunt.md", params={"stack": "Web"})
        self.assertTrue(md.text.startswith("# EmThreat hunt: stack Web"))

    def test_reimport_adds_nothing(self):
        r = self.client.post("/api/import", files={"file": ("feed.json", feed())})
        self.assertEqual(r.json()["added"], 0)
        bad = self.client.post("/api/import", files={"file": ("x.json", "not json")})
        self.assertEqual(bad.status_code, 400)


    def test_feeds_keys_are_write_only(self):
        feeds = {f["name"]: f for f in self.client.get("/api/feeds").json()["feeds"]}
        self.assertFalse(feeds["urlhaus"]["configured"])
        self.assertTrue(feeds["openphish"]["configured"])
        r = self.client.put("/api/keys/urlhaus", json={"key": "secret-value-1234"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertNotIn("secret-value-1234", r.text)
        feeds = {f["name"]: f for f in r.json()["feeds"]}
        self.assertTrue(feeds["urlhaus"]["configured"])
        self.assertEqual(feeds["urlhaus"]["fields"][0]["set"], "file")
        self.assertEqual(self.client.put("/api/keys/urlhaus", json={"nope": "x"}).status_code, 400)
        self.assertEqual(self.client.put("/api/keys/unknown", json={"key": "x"}).status_code, 404)
        r = self.client.delete("/api/keys/urlhaus")
        self.assertFalse({f["name"]: f for f in r.json()["feeds"]}["urlhaus"]["configured"])

    def test_ingest_threat_filter_and_export(self):
        from unittest import mock
        from emthreat.feeds import BY_NAME, Fetched
        urlhaus = ('# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n'
                   '"1","2026-12-18 10:00:00","http://m1.ex/wp-content/plugins/kitx/x.sh","online","",'
                   '"malware_download","","",""\n')
        self.client.put("/api/keys/urlhaus", json={"key": "k"})
        with mock.patch.object(BY_NAME["urlhaus"], "fetch",
                               lambda self, state: Fetched(urlhaus.encode(), "csv")):
            r = self.client.post("/api/ingest", json={"feeds": ["urlhaus"]})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["results"][0]["added"], 1)
        all_rows = {x["id"]: x for x in self.client.get("/api/software").json()["software"]}
        phish = {x["id"]: x for x in self.client.get("/api/software?threat=phishing").json()["software"]}
        self.assertEqual(all_rows["wordpress:plugin-kitx"]["domains"], 6)
        self.assertEqual(phish["wordpress:plugin-kitx"]["domains"], 5)
        self.assertEqual(self.client.get("/api/software?threat=bogus").status_code, 400)
        self.assertEqual(self.client.post("/api/ingest", json={"feeds": ["nope"]}).status_code, 400)
        lines = self.client.get("/api/export.jsonl?threat=malware_download").text.strip().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertEqual(json.loads(lines[0])["source"], "urlhaus")
        detail = self.client.get("/api/software/wordpress:plugin-kitx").json()
        self.assertIn("networks", detail)
        self.assertIn("sources", detail["samples"][0])


if __name__ == "__main__":
    unittest.main()

import os
import tempfile
import unittest

from emthreat import cli, fetch

PATHS = ["wp-admin/includes/", "paypal/secure/update/", "dropbox/files/share/"]


def make_urls(n):
    return [f"http://site{i}.com/a{i % 7}/{PATHS[i % 3]}p{i}/index.php" for i in range(n)]


class CliTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.txt = os.path.join(self.dir.name, "urls.txt")
        with open(self.txt, "w") as f:
            f.write("\n".join(make_urls(300)))

    def test_count_and_output_are_optional(self):
        self.assertIsNone(cli.build_parser().parse_args(["-f", "x"]).count)
        self.assertEqual(cli.build_parser().parse_args(["-f", "x"]).output, "print")

    def test_reads_all_urls_when_count_omitted(self):
        self.assertEqual(len(fetch.open_database(self.txt, None, "txt")), 300)

    def test_small_input_finds_paths(self):
        small = os.path.join(self.dir.name, "small.txt")
        with open(small, "w") as f:
            f.write("\n".join(make_urls(12)))
        patterns = cli.count_patterns(fetch.open_database(small, None, "txt"))
        found = {p.pattern: p for p in patterns}
        # 12 URLs, 4 per path, each on its own domain.
        self.assertEqual(found["wp-admin/includes/"].domain_count, 4)

    def test_end_to_end_saves_report_and_graph(self):
        report = os.path.join(self.dir.name, "report.txt")
        graph = os.path.join(self.dir.name, "graph.png")
        rc = cli.main(["-f", self.txt, "-o", "save", "-n", report, "-g", graph])
        self.assertEqual(rc, 0)
        with open(report) as f:
            self.assertIn("wp-admin/includes/", f.read())
        self.assertTrue(os.path.getsize(graph) > 0)

    def test_new_options_parse(self):
        args = cli.build_parser().parse_args(
            ["-f", "x", "-m", "3", "-d", "4", "--min-depth", "2", "-k", "both", "--all-patterns"])
        self.assertEqual((args.min_urls, args.min_domains, args.min_depth, args.kind),
                         (3, 4, 2, "both"))
        self.assertTrue(args.all_patterns)

    def test_missing_file_returns_error(self):
        self.assertEqual(cli.main(["-f", os.path.join(self.dir.name, "nope.txt")]), 2)


if __name__ == "__main__":
    unittest.main()


class ImportCommandTests(unittest.TestCase):
    def test_import_builds_history(self):
        with tempfile.TemporaryDirectory() as home:
            feed = os.path.join(home, "urls.txt")
            with open(feed, "w") as fh:
                fh.write("http://a.ex/wp-content/plugins/x/a.php\nhttp://b.ex/wp-content/plugins/x/a.php\n")
            self.assertEqual(cli.main(["import", feed, "--home", home]), 0)
            self.assertEqual(cli.main(["import", feed, "--home", home]), 0)
            from emthreat.store import Store
            store = Store(os.path.join(home, "history.db"))
            self.assertEqual(store.count(), 2)
            store.close()
            self.assertEqual(cli.main(["import", os.path.join(home, "missing.txt"), "--home", home]), 2)


class FeedCommandTests(unittest.TestCase):
    def test_feeds_keys_export_round_trip(self):
        import contextlib
        import io
        from unittest import mock
        with tempfile.TemporaryDirectory() as home:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(cli.main(["feeds", "--home", home]), 0)
            self.assertIn("urlhaus", out.getvalue())
            self.assertIn("needs Auth-Key", out.getvalue())
            with mock.patch("getpass.getpass", return_value="hunter2-secret-key"), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(["keys", "set", "urlhaus", "--field", "key", "--home", home]), 0)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                cli.main(["keys", "list", "--home", home])
            self.assertIn("urlhaus", out.getvalue())
            self.assertNotIn("hunter2-secret-key", out.getvalue())
            feed = os.path.join(home, "urls.txt")
            with open(feed, "w") as fh:
                fh.write("http://a.ex/wp-content/plugins/x/a.php\n")
            with contextlib.redirect_stdout(io.StringIO()):
                cli.main(["import", feed, "--home", home, "--source", "mylist"])
            target = os.path.join(home, "out.jsonl")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cli.main(["export", "-o", target, "--home", home]), 0)
            other = os.path.join(home, "other")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(["import", target, "--home", other]), 0)
            from emthreat.store import Store
            store = Store(os.path.join(other, "history.db"))
            self.assertEqual([r.source for r in store.records()], ["mylist"])
            store.close()


class HuntCliTests(unittest.TestCase):
    def setUp(self):
        import json
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.home = self.dir.name
        feed = os.path.join(self.home, "feed.jsonl")
        with open(feed, "w") as fh:
            for i in range(6):
                fh.write(json.dumps({"url": f"http://s{i}.ex/vendor/phpunit/phpunit/src/Util/v.php",
                                     "submitted_at": f"2026-12-1{i}T00:00:00+00:00",
                                     "ip": f"198.51.100.{i}", "asn": 64501, "target": "Chase"}) + "\n")
        self.assertEqual(cli.main(["import", feed, "--home", self.home]), 0)

    def test_hunt_formats(self):
        out = os.path.join(self.home, "rules.yar")
        self.assertEqual(cli.main(["hunt", "-s", "phpunit", "-f", "yara", "-o", out,
                                   "--home", self.home]), 0)
        with open(out) as fh:
            self.assertIn('"/vendor/phpunit/"', fh.read())
        self.assertEqual(cli.main(["hunt", "--stack", "missing", "--home", self.home]), 2)

    def test_search(self):
        self.assertEqual(cli.main(["search", "AS64501", "--home", self.home]), 0)
        self.assertEqual(cli.main(["search", "ip:10.0.0.1", "--home", self.home]), 1)

    def test_watch_dry_run(self):
        from emthreat.stacks import save_stacks
        self.assertEqual(cli.main(["watch", "--once", "--no-ingest", "--home", self.home]), 2)
        save_stacks(self.home, [{"name": "Web", "software": ["phpunit"]}])
        self.assertEqual(cli.main(["watch", "--once", "--no-ingest", "--dry-run",
                                   "--home", self.home]), 0)
        self.assertEqual(cli.main(["watch", "--once", "--no-ingest", "--notify", "slack:http://x",
                                   "--home", self.home]), 2)

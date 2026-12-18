import os
import tempfile
import unittest

from emthreat import chunking, cli, fetch

PATHS = ["wp-admin/includes/", "paypal/secure/update/", "dropbox/files/share/"]


def make_urls(n):
    return [f"http://site{i}.com/a{i % 7}/{PATHS[i % 3]}p{i}/index.php" for i in range(n)]


class BlockGenTests(unittest.TestCase):
    def test_keeps_every_item(self):
        for n in [0, 1, 12, 49, 50, 99, 100, 999, 1013, 5000]:
            items = list(range(n))
            self.assertEqual(sum(chunking.block_gen(items), []), items)

    def test_small_input_is_one_block(self):
        self.assertEqual(len(chunking.block_gen(list(range(12)))), 1)

    def test_no_empty_blocks(self):
        self.assertTrue(all(chunking.block_gen(list(range(1013)))))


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
        words = cli.dataset_utility.path_clean(fetch.open_database(small, None, "txt"))
        results = cli.block_lcs(chunking.block_gen(words), workers=1)
        self.assertTrue(cli.loop_dict(results, freq=1))

    def test_end_to_end_saves_report_and_graph(self):
        report = os.path.join(self.dir.name, "report.txt")
        graph = os.path.join(self.dir.name, "graph.png")
        rc = cli.main(["-f", self.txt, "-o", "save", "-n", report, "-g", graph, "-w", "2"])
        self.assertEqual(rc, 0)
        with open(report) as f:
            self.assertIn("wp-admin/includes/", f.read())
        self.assertTrue(os.path.getsize(graph) > 0)

    def test_missing_file_returns_error(self):
        self.assertEqual(cli.main(["-f", os.path.join(self.dir.name, "nope.txt")]), 2)


if __name__ == "__main__":
    unittest.main()

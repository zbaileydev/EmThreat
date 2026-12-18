import os
import tempfile
import unittest

from emthreat.catalog import Catalog, CatalogError, add_user_label


def match_ids(catalog, path):
    # Generic-folder noise (uploads/, images/) is left out to keep cases short.
    return sorted(m.software for m in catalog.match(path.strip("/").split("/"))
                  if m.family != "generic-folders")


class SeedCatalogTests(unittest.TestCase):
    '''The built-in catalog maps the application paths from the UAB paper.'''

    @classmethod
    def setUpClass(cls):
        cls.catalog = Catalog.load()

    def test_paper_paths(self):
        cases = {
            "components/com_expose/expose/img": "joomla:com_expose",
            "components/com_expose/expose/img/alb": "joomla:com_expose",
            "administrator/components/com_virtuemart": "joomla:com_virtuemart",
            "components/com_virtuemart/js/admin_menu/css": "joomla:com_virtuemart",
            "blog/wp-content/plugins/wp-lytebox": "wordpress:plugin-wp-lytebox",
            "wp-content/themes/vistered-little": "wordpress:theme-vistered-little",
            "xoops_lib/modules/ibank.cahoot.com": "xoops",
            "vendor/phpunit/phpunit/src/util/php": "phpunit",
        }
        for path, expected in cases.items():
            with self.subTest(path=path):
                self.assertIn(expected, match_ids(self.catalog, path))

    def test_case_insensitive(self):
        self.assertIn("joomla:com_virtuemart",
                      match_ids(self.catalog, "Components/COM_VirtueMart/x"))

    def test_most_specific_fingerprint_wins_within_family(self):
        self.assertEqual(match_ids(self.catalog, "wp-content/uploads/2020"), ["wordpress"])
        self.assertEqual(match_ids(self.catalog, "wp-content/plugins/revslider"),
                         ["wordpress:plugin-revslider"])

    def test_no_match(self):
        self.assertEqual(match_ids(self.catalog, "paypal/secure/update"), [])

    def test_known_child_has_references(self):
        sw = self.catalog.get("joomla:com_virtuemart")
        self.assertEqual(sw.family, "joomla")
        self.assertTrue(sw.references)

    def test_unknown_child_gets_readable_name(self):
        sw = self.catalog.get("wordpress:plugin-revslider")
        self.assertEqual(sw.name, "revslider (WordPress plugin)")
        self.assertEqual(sw.parent, "wordpress")
        self.assertIsNone(self.catalog.get("nosuchfamily:thing"))

    def test_fingerprints_for_child(self):
        paths = [f.path for f in self.catalog.fingerprints_for("joomla:com_expose")]
        self.assertIn("components/com_{name}/", paths)
        self.assertNotIn("administrator/components/", paths)

    def test_noise_covers_exact_pattern_only(self):
        self.assertTrue(self.catalog.covers_pattern("images/"))
        self.assertFalse(self.catalog.covers_pattern("images/paypal/"))


class CatalogFormatTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def write(self, name, text):
        path = os.path.join(self.dir.name, name)
        with open(path, "w") as fh:
            fh.write(text)
        return path

    def test_anchored_fingerprint(self):
        self.write("a.toml", 'id = "a"\nname = "A"\nkind = "cms"\n'
                             '[[fingerprint]]\npath = "shop/"\nanchored = true\n')
        catalog = Catalog.load(data_dir=self.dir.name)
        self.assertEqual(match_ids(catalog, "shop/x"), ["a"])
        self.assertEqual(match_ids(catalog, "x/shop"), [])

    def test_bad_kind_is_reported_with_file(self):
        self.write("bad.toml", 'id = "a"\nname = "A"\nkind = "nonsense"\n')
        with self.assertRaisesRegex(CatalogError, "bad.toml"):
            Catalog.load(data_dir=self.dir.name)

    def test_child_slot_must_exist_in_path(self):
        self.write("bad.toml", 'id = "a"\nname = "A"\nkind = "cms"\n'
                               '[[fingerprint]]\npath = "x/"\nchild = "a:{name}"\n')
        with self.assertRaises(CatalogError):
            Catalog.load(data_dir=self.dir.name)

    def test_user_label_round_trip(self):
        user = os.path.join(self.dir.name, "user", "user_catalog.toml")
        add_user_label(user, "Acme Portal", "/acme/portal/", name='Acme "Portal"',
                       kind="application", note="seen in kit")
        add_user_label(user, "wordpress", "wp-json/")
        catalog = Catalog.load(user_file=user)
        self.assertEqual(match_ids(catalog, "acme/portal/x"), ["acme-portal"])
        self.assertEqual(catalog.get("acme-portal").name, 'Acme "Portal"')
        self.assertTrue(catalog.get("acme-portal").user_defined)
        self.assertEqual(match_ids(catalog, "wp-json/v2"), ["wordpress"])

    def test_user_label_for_unknown_family_needs_name(self):
        user = os.path.join(self.dir.name, "user_catalog.toml")
        add_user_label(user, "mystery", "m/")
        with self.assertRaisesRegex(CatalogError, "needs a name"):
            Catalog.load(user_file=user)


if __name__ == "__main__":
    unittest.main()

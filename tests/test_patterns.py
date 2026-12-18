import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from patterns import PREFIX, SEGMENT, count_patterns, parse_url, url_patterns  # noqa: E402

SAMPLE = os.path.join(os.path.dirname(__file__), "sample_urls.txt")


@pytest.fixture(scope="module")
def sample():
    with open(SAMPLE) as f:
        return [line.rstrip("\n") for line in f]


def by_pattern(results, kind=SEGMENT):
    return {p.pattern: p for p in results if p.kind == kind}


# --- parse_url -------------------------------------------------------------

@pytest.mark.parametrize("raw, expected", [
    ("http://a.example/wp-admin/includes/x.php", ("a.example", ["wp-admin", "includes"])),
    ("http://A.Example/wp-admin/includes/", ("a.example", ["wp-admin", "includes"])),
    ("https://a.example/x/?q=/not/a/dir/", ("a.example", ["x"])),
    ("https://a.example/x/#/frag/dir/", ("a.example", ["x"])),
    ("a.example/x/y/z.php", ("a.example", ["x", "y"])),
    ("http://a.example:8080/x/y.php", ("a.example", ["x"])),
    ("http://a.example", ("a.example", [])),
    ("http://a.example//x///y/", ("a.example", ["x", "y"])),
    # Embedded target URLs and victim emails are cut off.
    ("http://a.example/r/https://bank.example/login/", ("a.example", ["r"])),
    ("http://a.example/r/http//bank.example/login/", ("a.example", ["r"])),
    ("http://a.example/r/www.bank.example/login/", ("a.example", ["r"])),
    ("http://a.example/m/victim@corp.example/owa/", ("a.example", ["m"])),
    # A directory merely starting with "http" is kept.
    ("http://a.example/httpdocs/x/", ("a.example", ["httpdocs", "x"])),
])
def test_parse_url(raw, expected):
    assert parse_url(raw) == expected


@pytest.mark.parametrize("raw", ["", "   ", None, "http:///nohost/"])
def test_parse_url_rejects_junk(raw):
    assert parse_url(raw) is None


def test_duplicate_urls_count_once():
    urls = ["http://a.example/x/y/1.php", "https://A.EXAMPLE/x/y/1.php",
            "http://b.example/x/y/1.php"]
    p = by_pattern(count_patterns(urls))["x/y/"]
    assert (p.url_count, p.domain_count) == (2, 2)


def test_url_patterns_counts_each_once():
    found = url_patterns(["a", "b", "a", "b"])
    assert (SEGMENT, "a/b/", 2) in found
    # A set: a repeated run inside one URL is still one hit.
    assert len([f for f in found if f[1] == "a/b/" and f[0] == SEGMENT]) == 1
    assert (PREFIX, "a/b/a/", 3) in found
    assert (PREFIX, "b/", 1) not in found


def test_url_patterns_respects_max_run():
    found = url_patterns(list("abcdef"), max_run=2)
    assert max(d for k, _, d in found if k == SEGMENT) == 2
    assert max(d for k, _, d in found if k == PREFIX) == 6


# --- count_patterns on the fixed sample -----------------------------------

def test_two_level_paths_are_reported(sample):
    # The old 3-slash filter dropped this pattern.
    results = by_pattern(count_patterns(sample))
    p = results["wp-admin/includes/"]
    # alpha (listed twice, counted once), beta, gamma (under /blog/).
    assert (p.url_count, p.domain_count) == (3, 3)


def test_patterns_are_reported_once(sample):
    results = count_patterns(sample, kinds=(PREFIX, SEGMENT))
    keys = [(p.kind, p.pattern) for p in results]
    assert len(keys) == len(set(keys))


def test_collapse_keeps_most_specific(sample):
    results = by_pattern(count_patterns(sample))
    # Every wp-admin/ URL is also wp-admin/includes/, so only the latter stays.
    assert "wp-admin/" not in results
    # Every plugins/kit/ URL continues to secure/.
    assert "wp-content/plugins/kit/secure/" in results
    assert "wp-content/plugins/kit/" not in results
    assert "kit/" not in results
    # wp-content/ also covers alpha's uploads URL, so it carries more URLs.
    assert results["wp-content/"].url_count == 4
    assert results["wp-content/"].domain_count == 4


def test_without_collapse_all_patterns_present(sample):
    results = by_pattern(count_patterns(sample, collapse=False))
    assert results["wp-admin/"].url_count == 3
    assert results["wp-content/plugins/kit/"].url_count == 3


def test_domain_count_separates_one_site_from_many(sample):
    # Three distinct paypal URLs on one site (the uppercase-host copy is the
    # same URL): several URLs, one domain.
    loose = by_pattern(count_patterns(sample, min_domains=1))
    assert loose["paypal/update/"].url_count == 3
    assert loose["paypal/update/"].domain_count == 1
    assert "paypal/update/" not in by_pattern(count_patterns(sample))


def test_prefix_kind_is_anchored(sample):
    results = by_pattern(count_patterns(sample, kinds=(PREFIX,)), PREFIX)
    # gamma's /blog/wp-admin/includes/ is not a root-anchored match.
    assert results["wp-admin/includes/"].url_count == 2
    # epsilon's /site/wp-content/... likewise.
    assert results["wp-content/plugins/kit/secure/"].domain_count == 2


def test_embedded_targets_do_not_create_patterns(sample):
    results = by_pattern(count_patterns(sample, min_domains=1, min_urls=1))
    assert "login/" not in results or results["login/"].domain_count == 1
    assert "bank.example/" not in results
    assert "owa/" not in results


def test_thresholds(sample):
    results = count_patterns(sample, min_urls=4, min_domains=4)
    assert [p.pattern for p in results] == ["wp-content/"]
    assert all(p.depth >= 2 for p in count_patterns(sample, min_depth=2))


def test_sorted_by_domains_then_urls(sample):
    results = count_patterns(sample, min_domains=1)
    keys = [(-p.domain_count, -p.url_count) for p in results]
    assert keys == sorted(keys)


def test_order_independent(sample):
    forward = count_patterns(sample, kinds=(PREFIX, SEGMENT))
    backward = count_patterns(list(reversed(sample)), kinds=(PREFIX, SEGMENT))
    assert sorted(forward, key=repr) == sorted(backward, key=repr)

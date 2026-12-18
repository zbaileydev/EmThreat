'''
patterns.py

Counts shared URL path patterns across a whole dataset.

Every URL is parsed into its domain and its directory segments, e.g.

    http://Example.com/blog/wp-admin/includes/login.php?x=1
    -> domain "example.com", directories ["blog", "wp-admin", "includes"]

Two kinds of pattern are counted:

- prefix:  directory paths anchored at the web root
           ("blog/", "blog/wp-admin/", "blog/wp-admin/includes/")
- segment: contiguous runs of directories anywhere in the path
           ("wp-admin/includes/" matches /blog/wp-admin/includes/ and
           /wp-admin/includes/ alike), up to MAX_SEGMENT_RUN directories long

Each pattern is counted at most once per URL, and for each pattern the report
gives the number of distinct URLs and distinct domains it was seen on. The
domain count is the signal that matters: 500 URLs on one compromised site is
one site, while 40 domains sharing a path suggests shared software or a kit.

This replaces the old approach (pairwise longest-common-substring inside 20
sorted blocks), whose counts depended on block boundaries and on how many
pairs happened to share a substring, and so could not be compared across runs.
'''
import re
from collections import defaultdict
from dataclasses import dataclass
from urllib.parse import urlsplit

PREFIX = "prefix"
SEGMENT = "segment"

# Longest run of directories counted as a "segment" pattern.
MAX_SEGMENT_RUN = 4

# Phishing URLs often embed the target URL or the victim's email in the path.
# Everything from that point on is victim-specific, so it is cut off.
_EMBEDDED_URL = re.compile(r"https?:/{0,2}|https?//|www\.", re.IGNORECASE)
_SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_EMAIL = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+")


@dataclass(frozen=True)
class Pattern:
    pattern: str        # e.g. "wp-admin/includes/"
    kind: str           # PREFIX or SEGMENT
    depth: int          # number of directories in the pattern
    url_count: int      # distinct URLs containing it
    domain_count: int   # distinct domains containing it

    def as_row(self):
        return [self.pattern, self.url_count, self.domain_count]


def parse_url(raw):
    '''
    Returns (domain, [directory, ...]) for a URL, or None if it has no domain.
    The last path segment is treated as a file name and dropped unless the
    path ends in "/". Query strings and fragments are ignored.
    '''
    parsed = _parse(raw)
    return None if parsed is None else parsed[:2]


def _parse(raw):
    # Returns (domain, directories, identity) where identity is used to count
    # the same URL once, ignoring scheme and hostname case.
    if raw is None:
        return None
    raw = raw.strip()
    if not raw:
        return None
    # urlsplit only finds the host when a scheme is present.
    if not _SCHEME.match(raw):
        raw = "http://" + raw.lstrip("/")
    try:
        parts = urlsplit(raw)
        domain = (parts.hostname or "").lower().rstrip(".")
    except ValueError:
        return None
    if not domain:
        return None

    path = _truncate_victim_data(parts.path)
    segments = path.split("/")
    # Path "/a/b/file.php" -> ["", "a", "b", "file.php"]; keep only directories.
    directories = [s for s in segments[:-1] if s]
    return domain, directories, (domain, parts.path, parts.query)


def _truncate_victim_data(path):
    # Search from index 1 so the leading "/" is never part of a match.
    cut = len(path)
    for regex in (_EMBEDDED_URL, _EMAIL):
        match = regex.search(path, 1)
        if match:
            cut = min(cut, match.start())
    if cut == len(path):
        return path
    kept = path[:cut]
    # Keep only the complete directories before the cut. The trailing "x"
    # stands in for the cut-off part, which parse_url drops as a file name.
    return kept[: kept.rfind("/") + 1] + "x"


def url_patterns(directories, max_run=MAX_SEGMENT_RUN):
    '''
    Returns the set of (kind, pattern, depth) tuples found in one URL's
    directories. A set, so each pattern counts once per URL.
    '''
    found = set()
    for end in range(1, len(directories) + 1):
        found.add((PREFIX, "/".join(directories[:end]) + "/", end))
    for start in range(len(directories)):
        for end in range(start + 1, min(start + max_run, len(directories)) + 1):
            found.add((SEGMENT, "/".join(directories[start:end]) + "/", end - start))
    return found


def count_patterns(urls, min_urls=2, min_domains=2, min_depth=1,
                   kinds=(SEGMENT,), max_run=MAX_SEGMENT_RUN,
                   collapse=True):
    '''
    Counts path patterns over every URL in `urls`.

    Duplicate URLs are counted once. A pattern is kept when it appears on at
    least `min_urls` distinct URLs and `min_domains` distinct domains and has
    at least `min_depth` directories.

    With `collapse`, a pattern is dropped when a longer pattern of the same
    kind that contains it was seen on exactly the same URLs, so each finding
    is reported once at its most specific form. For example if every URL
    under "wp-admin/" is under "wp-admin/includes/", only the latter is kept.

    Returns a list of Pattern sorted by domain count, then URL count.
    '''
    url_hits = defaultdict(set)
    domain_hits = defaultdict(set)
    seen = set()
    for raw in urls:
        parsed = _parse(raw)
        if parsed is None:
            continue
        domain, directories, key = parsed
        if key in seen:
            continue
        seen.add(key)
        url_id = len(seen)
        for kind, pattern, depth in url_patterns(directories, max_run):
            if kind not in kinds:
                continue
            url_hits[(kind, pattern, depth)].add(url_id)
            domain_hits[(kind, pattern, depth)].add(domain)

    counts = {key: len(ids) for key, ids in url_hits.items()}
    redundant = _redundant(counts) if collapse else set()

    results = []
    for key, url_count in counts.items():
        kind, pattern, depth = key
        domain_count = len(domain_hits[key])
        if key in redundant:
            continue
        if url_count < min_urls or domain_count < min_domains or depth < min_depth:
            continue
        results.append(Pattern(pattern, kind, depth, url_count, domain_count))

    results.sort(key=lambda p: (-p.domain_count, -p.url_count, p.kind, p.pattern))
    return results


def _redundant(counts):
    '''
    A pattern is redundant when a one-directory extension of it (same kind)
    has the same URL count. Because an extension's URLs are a subset of the
    shorter pattern's URLs, equal counts mean equal URL sets.
    '''
    redundant = set()
    for (kind, pattern, depth), count in counts.items():
        if depth < 2:
            continue
        dirs = pattern.rstrip("/").split("/")
        parents = [dirs[:-1]]
        if kind == SEGMENT:
            parents.append(dirs[1:])
        for parent in parents:
            parent_key = (kind, "/".join(parent) + "/", depth - 1)
            if counts.get(parent_key) == count:
                redundant.add(parent_key)
    return redundant

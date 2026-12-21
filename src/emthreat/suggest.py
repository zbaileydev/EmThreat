'''
suggest.py

Suggests which software an unmapped path belongs to, so labelling it is one
click instead of research (issue #2). Every suggestion says why it was made,
because the analyst still decides. Four signals, strongest first:

1. Name: a directory in the path is the name of software the catalog knows
   ("virtuemart" is VirtueMart, a Joomla component), so the path belongs to
   that software's family.
2. Domain co-occurrence: on most of the domains where this path appears,
   other phishing URLs map to the same software. A path seen on 9 domains,
   7 of which also show WordPress paths, is probably a WordPress plugin or
   theme folder the catalog does not know yet.
3. Naming conventions: com_*/mod_*/plg_* are Joomla extensions, wp-* folders
   are usually WordPress.
4. KEV: a directory matches a vendor or product in the CISA Known Exploited
   Vulnerabilities catalog that the catalog does not cover yet, suggesting
   new software (with its exploited CVE count as the reason to care).

5. Shared packs: another team labelled the path (``emthreat share``).

Phishing kits name folders after the brands they imitate ("office365",
"paypal"), so directory names that equal a brand seen as a phishing target
in the data, or a vendor with many products (Microsoft, Adobe), are never
used for name or KEV suggestions.
'''
import re
from collections import Counter, defaultdict

from .catalog import HIGH, KIT, LOW, NOISE, split_path
from .exploits import child_name, norm

MAX_SUGGESTIONS = 3
MIN_SHARE = 0.6
MIN_DOMAINS = 2
MIN_TOKEN = 5
MAX_VENDOR_PRODUCTS = 2

CONVENTIONS = (
    (re.compile(r"com_[a-z0-9_]{3,}"), "joomla", "Joomla component naming (com_*)", 0.75),
    (re.compile(r"mod_[a-z0-9_]{3,}"), "joomla", "Joomla module naming (mod_*)", 0.7),
    (re.compile(r"plg_[a-z0-9_]{3,}"), "joomla", "Joomla plugin naming (plg_*)", 0.7),
    (re.compile(r"wp-[a-z0-9-]{3,}"), "wordpress", "WordPress naming (wp-*)", 0.45),
)

# Words that name kinds of things, brands that kits imitate, or hosting
# folders; never treated as a software name on their own.
GENERIC = {
    "admin", "administrator", "account", "accounts", "assets", "auth", "bank", "banking",
    "billing", "cache", "cgi-bin", "client", "cloud", "common", "config", "content", "core",
    "css", "data", "docs", "document", "documents", "download", "drive", "email", "files",
    "fonts", "forms", "gallery", "home", "images", "img", "include", "includes", "index",
    "javascript", "js", "lib", "libs", "library", "login", "mail", "manager", "media",
    "mobile", "modules", "office", "online", "portal", "public", "secure", "security",
    "server", "service", "services", "signin", "static", "support", "system", "temp",
    "template", "templates", "theme", "themes", "tmp", "update", "upload", "uploads",
    "user", "users", "vendor", "verify", "verification", "webmail", "windows", "wallet",
    "plugins", "plugin", "components", "component", "extensions", "framework", "editor",
}


def suggest(analysis, patterns, kev=None, limit=MAX_SUGGESTIONS, community=None):
    '''
    Adds "suggestions" to each unmapped pattern dict (as returned by
    Analysis.unmapped) and returns the list. Each suggestion is a dict with
    software_id, name, kind, new, confidence (for the label), score (0-1),
    reason, and path: what to label, cut after the directory that gave the
    evidence (the whole pattern for co-occurrence).
    '''
    catalog = analysis.catalog
    families_by_domain = _families_by_domain(analysis)
    brands = {norm(r.target).replace(" ", "") for r in analysis.parsed if r.target}
    names = _catalog_names(catalog)
    kev_index = _kev_index(kev, catalog) if kev is not None else {}
    domains_by_pattern = _domains_by_pattern(analysis, [p["pattern"] for p in patterns])

    for item in patterns:
        needle = [d.lower() for d in split_path(item["pattern"])]
        domains = domains_by_pattern.get(item["pattern"], set())
        found = {}

        def offer(sid, name, kind, score, reason, confidence, new=False, upto=None):
            current = found.get(sid)
            if current is None or score > current["score"]:
                # Label the path only up to the directory that gave the
                # evidence, so "virtuemart/" covers every URL beneath it.
                path = "/".join(needle[:upto + 1] if upto is not None else needle) + "/"
                found[sid] = {"software_id": sid, "name": name, "kind": kind, "new": new,
                              "confidence": confidence, "score": round(score, 2),
                              "reason": reason, "path": path}

        for position, segment in enumerate(needle):
            token = norm(segment).replace(" ", "")
            if token in brands or segment in GENERIC or token in GENERIC:
                continue
            for family_id, label in names.get(token, ()):
                fam = catalog.software[family_id]
                offer(family_id, fam.name, fam.kind, 0.9,
                      f"'{segment}' is the name of {label}", HIGH, upto=position)
            for regex, family_id, why, score in CONVENTIONS:
                if regex.fullmatch(segment) and family_id in catalog.software:
                    fam = catalog.software[family_id]
                    offer(family_id, fam.name, fam.kind, score, f"'{segment}' follows {why}",
                          HIGH if score >= 0.7 else LOW, upto=position)
            hit = kev_index.get(token) if len(token) >= MIN_TOKEN else None
            if hit:
                if hit["family"]:
                    fam = catalog.software[hit["family"]]
                    offer(fam.id, fam.name, fam.kind, 0.8,
                          f"'{segment}' is {hit['label']}, which has {hit['count']} known "
                          f"exploited CVE(s) in CISA KEV", HIGH, upto=position)
                else:
                    offer(hit["id"], hit["label"], "application", 0.6,
                          f"'{segment}' matches {hit['label']} in CISA KEV ({hit['count']} known "
                          f"exploited CVE(s)); not in the catalog yet", HIGH, new=True,
                          upto=position)

        if len(domains) >= MIN_DOMAINS and not all(_DATEISH.fullmatch(d) for d in needle):
            counts = Counter()
            for d in domains:
                counts.update(families_by_domain.get(d, ()))
            for family_id, n in counts.most_common(2):
                share = n / len(domains)
                if share < MIN_SHARE or n < MIN_DOMAINS:
                    break
                fam = catalog.software[family_id]
                offer(family_id, fam.name, fam.kind, 0.3 + 0.5 * share,
                      f"on {n} of {len(domains)} domains with this path, other URLs map to "
                      f"{fam.name}", LOW)

        shared = community.lookup(item["pattern"]) if community is not None else None
        if shared:
            item["community"] = {"packs": shared["packs"], "domains": shared["domains"]}
            by_software = defaultdict(list)
            for label in shared["labels"]:
                by_software[label["software_id"]].append(label)
            for sid, labels in by_software.items():
                sw = catalog.get(sid)
                packs = len({l["pack"] for l in labels})
                label_path = min((l["path"] for l in labels), key=len)
                why = f"labelled {sw.name if sw else sid} in {packs} shared pack(s)"
                score = min(0.95, 0.75 + 0.05 * packs) if sw else 0.5
                current = found.get(sid)
                if current is None or score > current["score"]:
                    found[sid] = {"software_id": sid, "name": sw.name if sw else sid,
                                  "kind": sw.kind if sw else "application", "new": sw is None,
                                  "confidence": HIGH if labels[0]["confidence"] == "high" else LOW,
                                  "score": round(score, 2), "reason": why, "path": label_path}
        item["suggestions"] = sorted(found.values(), key=lambda s: -s["score"])[:limit]
    return patterns


_DATEISH = re.compile(r"[0-9_-]+")


def _domains_by_pattern(analysis, patterns):
    '''Pattern -> domains of unmapped URLs containing it, in one pass over the URLs.'''
    by_first = defaultdict(list)
    for pattern in patterns:
        needle = tuple(d.lower() for d in split_path(pattern))
        if needle:
            by_first[needle[0]].append((pattern, needle))
    out = defaultdict(set)
    for i in analysis.unmatched:
        row = analysis.parsed[i]
        dirs = tuple(d.lower() for d in row.directories)
        for start, d in enumerate(dirs):
            for pattern, needle in by_first.get(d, ()):
                if dirs[start:start + len(needle)] == needle:
                    out[pattern].add(row.domain)
    return out


def _families_by_domain(analysis):
    out = defaultdict(set)
    catalog = analysis.catalog
    for row in analysis.parsed:
        for m in row.matches:
            if catalog.software[m.family].kind not in (NOISE, KIT):
                out[row.domain].add(m.family)
    return out


def _catalog_names(catalog):
    '''Normalised name -> [(family id, label)] for every software the catalog names.'''
    names = defaultdict(list)

    def add(token, family_id, label):
        token = token.replace(" ", "")
        if len(token) >= MIN_TOKEN and token not in GENERIC and \
                (family_id, label) not in names[token]:
            names[token].append((family_id, label))

    for sw in catalog.software.values():
        fam = catalog.software.get(sw.family)
        if fam is None or fam.kind in (NOISE, KIT):
            continue
        if sw.is_family:
            add(norm(sw.id), sw.id, sw.name)
            add(norm(sw.name.split("/")[0].split("(")[0]), sw.id, sw.name)
        else:
            name = child_name(sw.id)
            if name:
                add(name, sw.family, f"{sw.name}, part of {fam.name}")
    return names


def _kev_index(kev, catalog):
    '''Token -> KEV software for vendors/products with a distinctive name.'''
    products = defaultdict(set)
    counts = Counter()
    for e in kev.entries:
        products[e["_vendor"]].add(e["_product"])
        counts[(e["_vendor"], e["_product"])] += 1
    covered = {}
    for sw in catalog.software.values():
        for vendor, product in sw.kev:
            covered[(norm(vendor), norm(product))] = sw.family
    index = {}
    for (vendor, product), count in counts.items():
        family = None
        for (cv, cp), fam in covered.items():
            if cv == vendor and (not cp or f" {cp} " in f" {product} "):
                family = fam
        label = vendor.title() if product in ("", vendor) else f"{vendor.title()} {product.title()}"
        entry = {"family": family, "label": label, "count": count,
                 "id": re.sub(r"[^a-z0-9]+", "-", f"{vendor} {product}").strip("-")}
        # A one-word product ("Viewer", "Webmail") is too generic on its own;
        # use it only when it is also the vendor's name (vBulletin, PHPUnit).
        tokens = []
        if " " in product or product == vendor:
            tokens.append(product.replace(" ", ""))
        if len(products[vendor]) <= MAX_VENDOR_PRODUCTS:
            tokens.append(vendor.replace(" ", ""))
        for token in tokens:
            if len(token) < MIN_TOKEN or token in GENERIC:
                continue
            if token not in index or index[token]["count"] < count:
                index[token] = entry
    return index



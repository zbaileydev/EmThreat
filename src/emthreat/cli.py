'''
EmThreat is a tool to help web admins notice spikes in phishing activity
for software that they use by analyzing the URLs on PhishTank
and comparing them to URLs used by the admin.

Many websites have similar URL paths because they use the same software
so if many URLs pop up on PhishTank that match the ones used by a web admin,
that software may have a new exploit targeting it.

emthreat --help
'''
import argparse
import os
import sys
from time import perf_counter as timer

from . import __version__, fetch
from .known_paths import identify_software
from .patterns import PREFIX, SEGMENT, count_patterns

DEFAULT_MIN_URLS = 2
DEFAULT_MIN_DOMAINS = 2
DEFAULT_MIN_DEPTH = 1
DEFAULT_LIMIT = 50


def format_report(patterns, limit=None):
    '''Returns the report lines (a header plus one row per pattern).'''
    shown = patterns if limit is None else patterns[:limit]
    width = max([len(p.pattern) for p in shown] + [len("PATTERN")])
    lines = [f"{'PATTERN':<{width}}  {'KIND':<7}  {'URLS':>6}  {'DOMAINS':>7}"]
    for p in shown:
        lines.append(f"{p.pattern:<{width}}  {p.kind:<7}  {p.url_count:>6}  {p.domain_count:>7}")
    return lines


def print_output(patterns, limit=DEFAULT_LIMIT):
    print(f"{len(patterns)} patterns found.")
    if patterns:
        for line in format_report(patterns, limit):
            print(line)
        if limit is not None and len(patterns) > limit:
            print(f"... {len(patterns) - limit} more. Use --limit or -o save to see them all.")


def save_output(patterns, file_name):
    with open(file_name, "w") as file:
        for line in format_report(patterns):
            file.write(line + "\n")
    print(f"Wrote {len(patterns)} patterns to {file_name}")


def positive_int(value):
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"expected a whole number, got {value!r}")
    if number < 1:
        raise argparse.ArgumentTypeError(f"must be at least 1, got {number}")
    return number


def non_negative_int(value):
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"expected a whole number, got {value!r}")
    if number < 0:
        raise argparse.ArgumentTypeError(f"must be 0 or more, got {number}")
    return number


def build_parser():
    parser = argparse.ArgumentParser(
        prog="emthreat",
        description=f"EmThreat {__version__} helps web admins notice spikes in phishing activity "
                    "for software they use by finding common URL paths in PhishTank data.")
    parser.add_argument('-V', '--version', action='version', version=f"%(prog)s {__version__}")
    parser.add_argument('-f', '--file', dest='file', required=True,
                        help="The file that URLs will be read from.")
    parser.add_argument('-c', '--count', dest='count', type=positive_int, default=None,
                        help="Number of URLs to process (default: all).")
    parser.add_argument('-i', '--input-type', dest='input_type', default="txt",
                        choices=["csv", "json", "txt"],
                        help="File type of the database (default: txt).")
    parser.add_argument('-o', '--output', dest='output', default="print", choices=["print", "save"],
                        help="Print results to the screen or save them to a file (default: print).")
    parser.add_argument('-n', '--name', dest='name', default="report.txt",
                        help="File name for the report when using -o save (default: report.txt).")
    parser.add_argument('-s', '--software', dest='software', action="store_true",
                        help="Print matches against known software paths.")
    parser.add_argument('-g', '--graph', dest='graph', default="emthreat_graph.png",
                        help="Image file the bar graph is saved to (default: emthreat_graph.png).")
    parser.add_argument('--no-graph', dest='no_graph', action="store_true",
                        help="Skip building the graph.")
    parser.add_argument('-t', '--top', dest='top', type=positive_int, default=10,
                        help="Number of patterns to show in the graph (default: 10).")
    parser.add_argument('-l', '--limit', dest='limit', type=positive_int, default=DEFAULT_LIMIT,
                        help=f"Number of patterns to print (default: {DEFAULT_LIMIT}). "
                             "Saved reports include all of them.")
    parser.add_argument('-m', '--min-urls', dest='min_urls', type=positive_int,
                        default=DEFAULT_MIN_URLS,
                        help="Only report patterns seen on at least this many distinct URLs "
                             f"(default: {DEFAULT_MIN_URLS}).")
    parser.add_argument('-d', '--min-domains', dest='min_domains', type=positive_int,
                        default=DEFAULT_MIN_DOMAINS,
                        help="Only report patterns seen on at least this many distinct domains "
                             f"(default: {DEFAULT_MIN_DOMAINS}).")
    parser.add_argument('--min-depth', dest='min_depth', type=positive_int,
                        default=DEFAULT_MIN_DEPTH,
                        help="Only report patterns with at least this many directories "
                             f"(default: {DEFAULT_MIN_DEPTH}).")
    parser.add_argument('-k', '--kind', dest='kind', default=SEGMENT,
                        choices=[SEGMENT, PREFIX, "both"],
                        help="segment: directory runs anywhere in the path (default). "
                             "prefix: directory paths anchored at the web root.")
    parser.add_argument('--all-patterns', dest='all_patterns', action="store_true",
                        help="Keep shorter patterns even when a longer one covers exactly the same URLs.")
    return parser


def build_gui_parser():
    parser = argparse.ArgumentParser(
        prog="emthreat gui",
        description="Open the EmThreat investigation GUI in your browser. "
                    "Needs the GUI extras: pip install 'emthreat[gui]'.")
    parser.add_argument('--port', type=positive_int, default=8765, help="Port (default: 8765).")
    parser.add_argument('--no-browser', action="store_true", help="Do not open a browser window.")
    parser.add_argument('--home', default=None,
                        help="Folder for the history database, stacks and user catalog "
                             "(default: $EMTHREAT_HOME or ~/.local/share/emthreat).")
    return parser


def build_import_parser():
    parser = argparse.ArgumentParser(
        prog="emthreat import",
        description="Add a feed to the history the GUI analyses. Re-importing only adds new URLs, "
                    "so running this daily builds up trends.")
    parser.add_argument('file', help="A feed file: PhishTank or URLhaus JSON/CSV, JSONL records "
                                     "(as written by emthreat export), or one URL per line.")
    parser.add_argument('-i', '--input-type', dest='input_type',
                        choices=["csv", "json", "jsonl", "txt"],
                        default=None, help="File type (default: from the file name).")
    parser.add_argument('--source', default="phishtank", help="Name for this feed (default: phishtank).")
    parser.add_argument('--home', default=None, help="Same as for emthreat gui.")
    return parser


def home_arg(parser):
    parser.add_argument('--home', default=None,
                        help="Folder for the history database, keys and stacks "
                             "(default: $EMTHREAT_HOME or ~/.local/share/emthreat).")


def resolve_home(value):
    from .catalog import data_home
    return data_home() if value is None else value


def open_store(home):
    from .store import Store
    return Store(os.path.join(home, "history.db"))


def build_ingest_parser():
    from .feeds import BY_NAME
    parser = argparse.ArgumentParser(
        prog="emthreat ingest",
        description="Fetch phishing feeds and add them to the history. With no --feed, every feed "
                    "that is set up runs: free feeds always, keyed and paid feeds once their key "
                    "is set (emthreat keys set FEED).")
    parser.add_argument('--feed', action='append', choices=sorted(BY_NAME), default=None,
                        help="Feed to fetch; repeat for several (default: all that are set up).")
    parser.add_argument('--force', action='store_true',
                        help="Fetch even if the feed's minimum interval has not passed.")
    parser.add_argument('--resolve', action='store_true',
                        help="Look up IP addresses in DNS for URLs whose feed gave none. Slow, "
                             "and it contacts the attackers' DNS.")
    home_arg(parser)
    return parser


def ingest_main(argv):
    args = build_ingest_parser().parse_args(argv)
    from .ingest import run_feeds
    home = resolve_home(args.home)
    store = open_store(home)
    try:
        results = run_feeds(store, home, names=args.feed, force=args.force, resolve=args.resolve)
    finally:
        store.close()
    if not results:
        print("No feeds are set up. See 'emthreat feeds'.")
        return 1
    failed = False
    for r in results:
        label = r["feed"] or r["title"].lower()
        print(f"{label:<18} {r['status']:<9} {r['message']}")
        failed = failed or r["status"] == "error"
    return 1 if failed else 0


def feeds_main(argv):
    parser = argparse.ArgumentParser(prog="emthreat feeds",
                                     description="List the feeds EmThreat can fetch and their setup.")
    home_arg(parser)
    parser.add_argument("--health", action="store_true",
                        help="Show each feed's health: last fetch, errors and the last 7 days' volume.")
    args = parser.parse_args(argv)
    from .ingest import feed_health, feed_overview
    home = resolve_home(args.home)
    store = open_store(home)
    try:
        if args.health:
            health = feed_health(store, home)
        else:
            rows = feed_overview(store, home)
    finally:
        store.close()
    if args.health:
        if not health["feeds"]:
            print("No feeds set up and no data yet. Run 'emthreat ingest' or 'emthreat import FILE'.")
            return 0
        print(f"Overall: {health['overall']}")
        for f in health["feeds"]:
            last = f"{f['ago']} ago" if f["ago"] else "never"
            print(f"{f['name']:<18} {f['status']:<7} last {last:<14} stored {f['stored']:>7}  "
                  f"last {health['days']} days {f['recent_imported']:>6} imported")
            if f["reason"] and f["status"] != "ok":
                print(f"{'':<18} {f['reason']}")
        return 0 if health["overall"] in ("ok", "never") else 1
    for f in rows:
        state = "ready" if f["configured"] else "needs " + ", ".join(f["missing"])
        paid = " (paid)" if f["paid"] else ""
        last = f["last_fetch"] or "never"
        print(f"{f['name']:<18} {state:<28} stored {f['stored']:>7}  last fetch {last}{paid}")
        if f["last_error"]:
            print(f"{'':<18} last error: {f['last_error']}")
    return 0


def kev_main(argv):
    parser = argparse.ArgumentParser(
        prog="emthreat kev",
        description="Exploit context from the CISA Known Exploited Vulnerabilities catalog: "
                    "download it, then list the exploited CVEs for software EmThreat maps.")
    home_arg(parser)
    parser.add_argument("software", nargs="*",
                        help="Software ids to show (default: every software seen in the window "
                             "that has a KEV entry).")
    parser.add_argument("--update", action="store_true", help="Download the latest KEV catalog first.")
    parser.add_argument("--url", help="Download from this URL instead of cisa.gov.")
    window_arg(parser)
    args = parser.parse_args(argv)
    from .catalog import Catalog
    from .exploits import KevError, download_kev, load_kev
    home = resolve_home(args.home)
    if args.update or args.url:
        try:
            kev = download_kev(home, url=args.url)
        except KevError as error:
            print(f"emthreat: error: {error}", file=sys.stderr)
            return 2
        print(f"Saved KEV catalog {kev.version} ({len(kev)} CVEs) to {kev.path}.")
    else:
        kev = load_kev(home)
        if kev is None:
            print("emthreat: error: no KEV catalog yet; run 'emthreat kev --update'.", file=sys.stderr)
            return 2
    info = kev.info()
    if info["stale"]:
        print(f"Note: the KEV catalog is {info['age_days']} days old; run 'emthreat kev --update'.")
    catalog = Catalog.load(user_file=os.path.join(home, "user_catalog.toml"))
    ids = args.software
    if not ids:
        analysis = load_analysis(home, window=args.window)
        ids = [r["id"] for r in analysis.software_rows()]
    shown = 0
    for sid in ids:
        sw = catalog.get(sid)
        if sw is None:
            print(f"{sid}: not in the catalog")
            continue
        entries = kev.match(sw, catalog)
        if not entries:
            if args.software:
                print(f"{sw.name}: no known exploited CVEs in KEV")
            continue
        shown += 1
        print(f"{sw.name} ({sid}): {len(entries)} known exploited")
        for e in entries:
            flags = " ransomware" if e["ransomware"] else ""
            lead = " (name match, check it)" if e["match"] == "name" else ""
            print(f"  {e['cve']:<16} added {e['date_added']}  {e['name']}{flags}{lead}")
            print(f"  {'':<16} {e['url']}")
    if not shown and not args.software:
        print("No software seen in the window has a KEV entry.")
    return 0


def keys_main(argv):
    from .feeds import BY_NAME
    from .keys import KeyStore, env_name, mask
    parser = argparse.ArgumentParser(
        prog="emthreat keys",
        description="Store feed keys in keys.toml in the home folder (owner-only permissions). "
                    "Environment variables EMTHREAT_<FEED>_<FIELD> take precedence.")
    sub = parser.add_subparsers(dest="action", required=True)
    set_p = sub.add_parser("set", help="Set a feed's key(s); prompts without echoing.")
    set_p.add_argument("feed", choices=sorted(BY_NAME) + ["ipinfo"])
    set_p.add_argument("--field", default=None,
                       help="Set only this field (default: prompt for each field).")
    list_p = sub.add_parser("list", help="Show which keys are set (masked).")
    rm_p = sub.add_parser("remove", help="Remove a feed's saved keys.")
    rm_p.add_argument("feed")
    for p in (set_p, list_p, rm_p):
        home_arg(p)
    args = parser.parse_args(argv)
    home = resolve_home(args.home)
    keys = KeyStore(home)

    def fields_for(name):
        if name == "ipinfo":
            from .feeds import KeyField
            return [KeyField("token", "IPinfo Lite token", help="Free from https://ipinfo.io/lite")]
        return list(BY_NAME[name].fields)

    if args.action == "list":
        for name in sorted(BY_NAME) + ["ipinfo"]:
            for f in fields_for(name):
                where = keys.where(name, f.name)
                if where:
                    value = keys.get(name, f.name)
                    shown = mask(value) if f.secret else value
                    print(f"{name:<18} {f.name:<6} {shown}  ({'env ' + env_name(name, f.name) if where == 'env' else 'keys.toml'})")
        return 0
    if args.action == "remove":
        keys.remove(args.feed)
        print(f"Removed saved keys for {args.feed}.")
        return 0

    import getpass
    fields = fields_for(args.feed)
    if args.field:
        fields = [f for f in fields if f.name == args.field]
        if not fields:
            print(f"emthreat: error: {args.feed} has no field {args.field!r}", file=sys.stderr)
            return 2
    values = {}
    for f in fields:
        hint = f" ({f.help})" if f.help else ""
        optional = "" if f.required else " [optional, Enter to skip]"
        prompt = f"{f.label}{optional}{hint}: "
        value = getpass.getpass(prompt) if f.secret else input(prompt)
        if value.strip():
            values[f.name] = value.strip()
    if not values:
        print("Nothing entered; no changes.")
        return 1
    keys.set(args.feed, values)
    print(f"Saved {', '.join(values)} for {args.feed} in {keys.path}.")
    return 0


def enrich_main(argv):
    parser = argparse.ArgumentParser(
        prog="emthreat enrich",
        description="Fill missing ASN and country for URLs already in the history, from a local "
                    "IPinfo Lite (or GeoLite2) database. Needs: pip install 'emthreat[enrich]'.")
    parser.add_argument('--download', action='store_true',
                        help="Download the free IPinfo Lite database first (token from "
                             "'emthreat keys set ipinfo' or EMTHREAT_IPINFO_TOKEN).")
    parser.add_argument('--resolve', action='store_true',
                        help="Also look up missing IP addresses in DNS.")
    home_arg(parser)
    args = parser.parse_args(argv)
    from .enrich import ATTRIBUTION, EnrichError, download_ipinfo
    from .ingest import enrich_store
    from .keys import KeyStore
    home = resolve_home(args.home)
    keys = KeyStore(home)
    try:
        if args.download:
            token = keys.get("ipinfo", "token")
            if not token:
                print("emthreat: error: no IPinfo token. Run 'emthreat keys set ipinfo' first.",
                      file=sys.stderr)
                return 2
            path = download_ipinfo(home, token)
            print(f"Saved IPinfo Lite database to {path}. {ATTRIBUTION}.")
        store = open_store(home)
        try:
            updated = enrich_store(store, home, resolve=args.resolve, keys=keys)
        finally:
            store.close()
    except EnrichError as error:
        print(f"emthreat: error: {error}", file=sys.stderr)
        return 2
    print(f"Added hosting details to {updated} URLs.")
    return 0


def export_main(argv):
    from .records import THREAT_TYPES
    parser = argparse.ArgumentParser(
        prog="emthreat export",
        description="Write the history as JSONL, one record per line with url, host, ip, asn, "
                    "as_name, country, submitted_at, source and threat_type. The same format "
                    "imports with 'emthreat import'.")
    parser.add_argument('-o', '--output', default="-", help="File to write (default: stdout).")
    parser.add_argument('--source', default=None, help="Only this feed.")
    parser.add_argument('--threat', choices=THREAT_TYPES, default=None, help="Only this threat type.")
    parser.add_argument('--since-days', type=positive_int, default=None,
                        help="Only URLs submitted in the last N days.")
    home_arg(parser)
    args = parser.parse_args(argv)
    from datetime import timedelta
    from .records import utcnow
    since = utcnow() - timedelta(days=args.since_days) if args.since_days else None
    store = open_store(resolve_home(args.home))
    try:
        if args.output == "-":
            count = store.export_jsonl(sys.stdout, since=since, source=args.source, threat=args.threat)
        else:
            with open(args.output, "w", encoding="utf-8") as fh:
                count = store.export_jsonl(fh, since=since, source=args.source, threat=args.threat)
    finally:
        store.close()
    print(f"Exported {count} records.", file=sys.stderr)
    return 0


def load_analysis(home, window=7, source=None, threat=None):
    from .analysis import Analysis
    from .catalog import Catalog
    store = open_store(home)
    try:
        records = store.records(source=source, threat=threat, merge=True)
    finally:
        store.close()
    catalog = Catalog.load(user_file=os.path.join(home, "user_catalog.toml"))
    return Analysis(records, catalog, window_days=window)


def window_arg(parser):
    parser.add_argument('-w', '--window', type=positive_int, default=7,
                        help="Days counted as recent when deciding new or emerging (default 7).")


def hunt_main(argv):
    from .hunt import FORMATS, HOT, build_pack
    parser = argparse.ArgumentParser(
        prog="emthreat hunt",
        description="Generate hunts on your own infrastructure for software trending in phishing "
                    "URLs: web log queries (Splunk, Sentinel, Elastic) that rank servers by "
                    "whether the paths answered, Sigma rules, YARA rules for log archives and "
                    "web roots, and find commands. With no --software or --stack, covers "
                    "everything new or emerging.")
    parser.add_argument('-s', '--software', action='append', default=[],
                        help="Software id, e.g. phpunit or wordpress:plugin-foo (repeatable). "
                             "A platform stands for its new or emerging plugins.")
    parser.add_argument('--stack', default=None, help="Hunt for the new or emerging items of this stack.")
    parser.add_argument('--active', action='store_true',
                        help="Also include software that is merely active in the window.")
    parser.add_argument('-f', '--format', choices=FORMATS + ("markdown", "json"), default="markdown",
                        help="One output (default: markdown with every format).")
    parser.add_argument('-o', '--output', default="-", help="File to write (default: stdout).")
    parser.add_argument('--web-root', default="/var/www", help="Web root for the find commands.")
    parser.add_argument('--splunk-index', default="*", help="Splunk index to search (default *).")
    parser.add_argument('--elastic-index', default="logs-*", help="Elastic index pattern.")
    window_arg(parser)
    home_arg(parser)
    args = parser.parse_args(argv)
    home = resolve_home(args.home)
    stack = None
    if args.stack and not args.software:
        from .stacks import find_stack, load_stacks
        stack = find_stack(load_stacks(home), args.stack)
        if stack is None:
            print(f"emthreat: error: no stack named {args.stack!r}", file=sys.stderr)
            return 2
    analysis = load_analysis(home, args.window)
    statuses = HOT + (("active",) if args.active else ())
    pack = build_pack(analysis, ids=args.software or None, stack=stack, statuses=statuses,
                      web_root=args.web_root, splunk_index=args.splunk_index,
                      elastic_index=args.elastic_index)
    if not pack.targets:
        print("Nothing to hunt for: no matching software is new or emerging with usable paths. "
              "Try --active, or name software with --software.", file=sys.stderr)
        return 1
    if args.format == "markdown":
        text = pack.markdown()
    elif args.format == "json":
        import json
        text = json.dumps({"title": pack.title, "targets": [t.as_dict() for t in pack.targets],
                           "outputs": pack.render_all()}, indent=1) + "\n"
    else:
        text = pack.render(args.format)
    if args.output == "-":
        sys.stdout.write(text)
    else:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"Wrote {args.format} hunt for {len(pack.targets)} software to {args.output}.",
              file=sys.stderr)
    return 0


def search_main(argv):
    from .search import SearchError, search
    parser = argparse.ArgumentParser(
        prog="emthreat search",
        description="Search the history for an IP, network (CIDR), ASN (AS64500), host, URL "
                    "fragment, or field:value (host:, ip:, asn:, url:, country:, brand:, "
                    "software:). Defanged input is accepted.")
    parser.add_argument('query', nargs='+')
    parser.add_argument('-n', '--limit', type=positive_int, default=25, help="URLs to list (default 25).")
    parser.add_argument('--json', action='store_true', help="Print the full result as JSON.")
    window_arg(parser)
    home_arg(parser)
    args = parser.parse_args(argv)
    analysis = load_analysis(resolve_home(args.home), args.window)
    try:
        result = search(analysis, " ".join(args.query), limit=args.limit)
    except SearchError as error:
        print(f"emthreat: error: {error}", file=sys.stderr)
        return 2
    if args.json:
        import json
        print(json.dumps(result, indent=1))
        return 0
    if not result["urls"]:
        print(f"No URLs match {result['field']}:{result['value']}.")
        return 1
    print(f"{result['urls']} URLs on {result['domains']} domains match "
          f"{result['field']}:{result['value']}, {result['first_seen'][:10]} to "
          f"{result['last_seen'][:10]}.")
    for title, key in (("Software", "software"), ("Networks", "networks"), ("IPs", "ips"),
                       ("Countries", "countries"), ("Brands", "brands"), ("Hosts", "hosts")):
        items = result["facets"][key][:5]
        if items:
            shown = ", ".join(f"{i['value']}{' ' + i['label'] if i.get('label') else ''} ({i['count']})"
                              for i in items)
            print(f"  {title}: {shown}")
    print()
    for r in result["results"]:
        defanged = r["url"].replace("http", "hxxp", 1).replace(".", "[.]")
        extra = " ".join(x for x in (r["ip"] or "", f"AS{r['asn']}" if r["asn"] else "",
                                     r["country"] or "", r["target"]) if x)
        print(f"{r['submitted_at'][:10]}  {defanged}  {extra}")
    if result["truncated"]:
        print(f"... {result['urls'] - len(result['results'])} more; use -n to list more.")
    return 0


def parse_interval(text):
    units = {"s": 1, "m": 60, "h": 3600}
    text = text.strip().lower()
    try:
        if text[-1] in units:
            seconds = int(text[:-1]) * units[text[-1]]
        else:
            seconds = int(text) * 60
    except (ValueError, IndexError):
        raise argparse.ArgumentTypeError(f"{text!r} is not an interval like 15m or 1h")
    if seconds < 60:
        raise argparse.ArgumentTypeError("interval must be at least 1m")
    return seconds


def watch_main(argv):
    from .alerts import AlertError, destinations, find_changes, load_state, save_state, send, summary_lines
    from .stacks import find_stack, load_stacks
    parser = argparse.ArgumentParser(
        prog="emthreat watch",
        description="Fetch due feeds, then alert when software in a stack turns new or emerging. "
                    "Destinations: --notify slack:URL, teams:URL or webhook:URL, or the "
                    "EMTHREAT_NOTIFY environment variable (space separated). Each item is "
                    "alerted once per status. Alerts are always printed too.")
    parser.add_argument('--notify', action='append', default=[], metavar="KIND:URL")
    parser.add_argument('--stack', action='append', default=[],
                        help="Only this stack (repeatable; default: every stack).")
    parser.add_argument('--once', action='store_true', help="Run one cycle and exit (for cron).")
    parser.add_argument('--interval', type=parse_interval, default=parse_interval("15m"),
                        help="Time between cycles when looping (default 15m).")
    parser.add_argument('--no-ingest', action='store_true', help="Do not fetch feeds; analyse what is stored.")
    parser.add_argument('--dry-run', action='store_true',
                        help="Print what would be sent; send nothing and do not record it.")
    window_arg(parser)
    home_arg(parser)
    args = parser.parse_args(argv)
    home = resolve_home(args.home)
    try:
        dests = destinations(args.notify)
    except AlertError as error:
        print(f"emthreat: error: {error}", file=sys.stderr)
        return 2
    stacks = load_stacks(home)
    if args.stack:
        missing = [n for n in args.stack if find_stack(stacks, n) is None]
        if missing:
            print(f"emthreat: error: no stack named {', '.join(map(repr, missing))}", file=sys.stderr)
            return 2
        stacks = [s for s in stacks if s["name"] in args.stack]
    if not stacks:
        print("emthreat: error: no stacks yet. Create one in the GUI (emthreat gui) first.",
              file=sys.stderr)
        return 2
    if not dests and not args.dry_run:
        print("No --notify destination or EMTHREAT_NOTIFY set; alerts are only printed.",
              file=sys.stderr)
    import time
    while True:
        if not args.no_ingest:
            from .ingest import run_feeds
            store = open_store(home)
            try:
                for r in run_feeds(store, home):
                    if r["status"] == "error":
                        print(f"{r['feed']}: error: {r['message']}", file=sys.stderr)
            finally:
                store.close()
        analysis = load_analysis(home, args.window)
        state = load_state(home)
        changes, new_state = find_changes(analysis, stacks, state)
        stamp = time.strftime("%Y-%m-%d %H:%M")
        if not changes:
            print(f"{stamp} nothing new in {', '.join(s['name'] for s in stacks)}.")
        for name, rows in changes.items():
            print(f"{stamp} stack {name!r}: {len(rows)} item(s) turned new or emerging")
            for line in summary_lines(name, rows, analysis):
                print("  - " + line)
        if not args.dry_run:
            errors = send(dests, changes, analysis) if dests else []
            for e in errors:
                print(f"emthreat: alert not delivered: {e}", file=sys.stderr)
            if not errors:
                save_state(home, {**state, **new_state})
        if args.once:
            return 0
        time.sleep(args.interval)


SUBCOMMANDS = {
    "ingest": ingest_main,
    "feeds": feeds_main,
    "kev": kev_main,
    "keys": keys_main,
    "enrich": enrich_main,
    "export": export_main,
    "hunt": hunt_main,
    "search": search_main,
    "watch": watch_main,
}


def gui_main(argv):
    args = build_gui_parser().parse_args(argv)
    try:
        from .gui.server import run
    except ImportError as error:
        print(f"emthreat: error: {error}", file=sys.stderr)
        return 2
    run(port=args.port, open_browser=not args.no_browser, home=args.home)
    return 0


def import_main(argv):
    args = build_import_parser().parse_args(argv)
    from .catalog import data_home
    from .store import Store
    home = data_home() if args.home is None else args.home
    store = Store(os.path.join(home, "history.db"))
    try:
        read, added = store.import_file(args.file, args.input_type, args.source)
    except FileNotFoundError:
        print(f"emthreat: error: file not found: {args.file}", file=sys.stderr)
        return 2
    except (ValueError, OSError, EOFError) as error:
        print(f"emthreat: error: could not read {args.file}: {error}", file=sys.stderr)
        return 2
    finally:
        store.close()
    print(f"Read {read} URLs, {added} new. History is in {home}.")
    return 0


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv and argv[0] == "gui":
        return gui_main(argv[1:])
    if argv and argv[0] == "import":
        return import_main(argv[1:])
    if argv and argv[0] in SUBCOMMANDS:
        return SUBCOMMANDS[argv[0]](argv[1:])
    args = build_parser().parse_args(argv)

    try:
        urls = fetch.open_database(args.file, args.count, args.input_type)
    except FileNotFoundError:
        print(f"emthreat: error: file not found: {args.file}", file=sys.stderr)
        return 2
    except (ValueError, KeyError, IndexError) as error:
        print(f"emthreat: error: could not read {args.file} as {args.input_type}: {error}",
              file=sys.stderr)
        return 2

    kinds = (PREFIX, SEGMENT) if args.kind == "both" else (args.kind,)
    start = timer()
    patterns = count_patterns(
        urls,
        min_urls=args.min_urls,
        min_domains=args.min_domains,
        min_depth=args.min_depth,
        kinds=kinds,
        collapse=not args.all_patterns,
    )
    print(f"Counted patterns over {len(urls)} URLs in {timer() - start:.2f} seconds.\n")
    if not patterns and (args.min_urls > 1 or args.min_domains > 1):
        print("No patterns met the thresholds. For small inputs, try lower "
              "--min-urls and --min-domains.")

    if args.output == "print":
        print_output(patterns, args.limit)
    else:
        save_output(patterns, args.name)

    if args.software:
        software_count = identify_software([p.as_row() for p in patterns])
        for software, count in software_count.items():
            print(f"There are {count} URL path patterns related to {software}")

    if not args.no_graph:
        from .urlgraph import URLGraph
        # Graph by distinct domains, the more trustworthy count.
        rows = [[p.pattern, p.domain_count] for p in patterns]
        written = URLGraph(rows, args.top).build_graph(args.graph)
        if written:
            print(f"Saved graph to {written}")
        else:
            print("No results to graph.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

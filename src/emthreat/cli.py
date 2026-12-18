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
    args = parser.parse_args(argv)
    from .ingest import feed_overview
    home = resolve_home(args.home)
    store = open_store(home)
    try:
        rows = feed_overview(store, home)
    finally:
        store.close()
    for f in rows:
        state = "ready" if f["configured"] else "needs " + ", ".join(f["missing"])
        paid = " (paid)" if f["paid"] else ""
        last = f["last_fetch"] or "never"
        print(f"{f['name']:<18} {state:<28} stored {f['stored']:>7}  last fetch {last}{paid}")
        if f["last_error"]:
            print(f"{'':<18} last error: {f['last_error']}")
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


SUBCOMMANDS = {
    "ingest": ingest_main,
    "feeds": feeds_main,
    "keys": keys_main,
    "enrich": enrich_main,
    "export": export_main,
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

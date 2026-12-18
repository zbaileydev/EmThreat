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
    parser.add_argument('file', help="PhishTank JSON or CSV, or a text file with one URL per line.")
    parser.add_argument('-i', '--input-type', dest='input_type', choices=["csv", "json", "txt"],
                        default=None, help="File type (default: from the file name).")
    parser.add_argument('--source', default="phishtank", help="Name for this feed (default: phishtank).")
    parser.add_argument('--home', default=None, help="Same as for emthreat gui.")
    return parser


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

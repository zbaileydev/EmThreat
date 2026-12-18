#!/usr/bin/env python3
import argparse

from patterns import count_patterns, PREFIX, SEGMENT
from known_paths import identify_software
from time import perf_counter as timer

import fetch

'''
EmThreat is a tool to help web admins notice spikes in phishing activity
for software that they use by analyzing the URLs on PhishTank
and comparing them to URLs used by the admin.

Many websites have similar URL paths because they use the same software
so if many URLs pop up on PhishTank that match the ones used by a web admin,
that software may have a new exploit targeting it.

python3 EmThreat.py --help
'''

def format_report(patterns, limit=None):
    """Returns the report lines for a list of patterns.Pattern."""
    shown = patterns if limit is None else patterns[:limit]
    width = max([len(p.pattern) for p in shown] + [len("PATTERN")])
    lines = [f"{'PATTERN':<{width}}  {'KIND':<7}  {'URLS':>6}  {'DOMAINS':>7}"]
    for p in shown:
        lines.append(f"{p.pattern:<{width}}  {p.kind:<7}  {p.url_count:>6}  {p.domain_count:>7}")
    return lines


# Prints out results to the command line.
def print_output(patterns, limit):
    print(f"{len(patterns)} patterns found.")
    for line in format_report(patterns, limit):
        print(line)

# Saves output to a file.
def save_output(patterns, file_name):
    with open(file_name, "w") as file:
        for line in format_report(patterns):
            file.write(line + "\n")
    print(f"Wrote {len(patterns)} patterns to {file_name}")

if __name__ == "__main__":
    # Using ArgumentParser to handle our arguments.
    parser = argparse.ArgumentParser(description='EmThreat 1.5 is a tool to help web admins notice spikes in phishing activity for software \
        that they use by analyzing the URLs on PhishTank and comparing them to URLs used by the admin.')
    group = parser.add_mutually_exclusive_group(required=True)
    parser.add_argument('-f', help="db_file: The file that URLs will be read from.")
    parser.add_argument('-c', help="total_urls: The amount of URLs that will be processed.")
    parser.add_argument('-i', default="txt", choices=["csv", "json", "txt"], help="Input: Determines the file type of the database used.")
    group.add_argument('-o', default = "print", choices=["print", "save"], help="Output: Determines if saved to a file or printed to screen.")
    parser.add_argument('-n', default ="report.txt", help="Name: The name that the report file will be saved as.")
    parser.add_argument('-s', default=False, action="store_true", help="Software Paths: Prints the output of software path matches.")
    parser.add_argument('--min-urls', type=int, default=2, help="Only report patterns seen on at least this many distinct URLs (default 2).")
    parser.add_argument('--min-domains', type=int, default=2, help="Only report patterns seen on at least this many distinct domains (default 2).")
    parser.add_argument('--min-depth', type=int, default=1, help="Only report patterns with at least this many directories (default 1).")
    parser.add_argument('--kind', default=SEGMENT, choices=[SEGMENT, PREFIX, "both"], help="segment: directory runs anywhere in the path (default). prefix: directory paths anchored at the web root.")
    parser.add_argument('--all-patterns', default=False, action="store_true", help="Keep shorter patterns even when a longer one covers exactly the same URLs.")
    parser.add_argument('--top', type=int, default=50, help="How many patterns to print (default 50). Saved reports include all of them.")
    parser.add_argument('--graph', default=False, action="store_true", help="Show a bar chart of the top 10 patterns by domain count.")
    args = parser.parse_args()

    # Variables to store main actions we will take.
    total_urls = int(args.c)
    db_file = str(args.f)
    db_type = str(args.i)
    # Report type and output.
    report_output = str(args.o)
    report_name = str(args.n)
    # Additional actions
    check_softwarepaths = args.s

    # An array of URLs extracted from supported file types.
    urls = fetch.open_database(db_file, total_urls, db_type)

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
    end = timer()
    print(f"Counted patterns over {len(urls)} URLs in {end - start:.2f} seconds\n")

    # Handle what we do after reaching our results.
    if report_output == "print":
        print_output(patterns, args.top)
    else:
        save_output(patterns, report_name)

    rows = [p.as_row() for p in patterns]
    if check_softwarepaths:
        software_count = identify_software(rows)
        for software in software_count:
            print(f"There are {software_count[software]} URL path patterns related to {software}")

    if args.graph:
        from urlgraph import URLGraph
        # Graph by distinct domains, the more trustworthy count.
        URLGraph([[p.pattern, p.domain_count] for p in patterns], 10).build_graph()

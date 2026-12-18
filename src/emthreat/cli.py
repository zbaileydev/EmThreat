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
from concurrent.futures import ProcessPoolExecutor
from time import perf_counter as timer

from . import __version__, chunking, dataset_utility, fetch
from .known_paths import identify_software
from .lcs import driver

DEFAULT_MIN_COUNT = 10
DEFAULT_MIN_LENGTH = 5


def block_lcs(blocks, workers=None):
    '''Run LCS on each block, in parallel across processes.

    LCS is CPU-bound pure Python, so threads are held back by the GIL;
    separate processes give real parallelism. Returns [{url: count}, ...].
    '''
    if not blocks:
        return []
    if workers is None:
        workers = os.cpu_count() or 1
    workers = max(1, min(workers, len(blocks)))
    if workers == 1:
        return [driver(block) for block in blocks]
    with ProcessPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(driver, blocks))


def format_results(new_results):
    return [f"URL:{path} Count: {count}" for path, count in new_results]


def print_output(new_results):
    print(f"{len(new_results)} results found after cleaning output.")
    for line in format_results(new_results):
        print(line)


def save_output(new_results, file_name):
    with open(file_name, "w") as file:
        for line in format_results(new_results):
            file.write(line + "\n")
    print(f"Wrote {len(new_results)} results to {file_name}")


def loop_dict(results, freq=DEFAULT_MIN_COUNT, minlength=DEFAULT_MIN_LENGTH):
    '''Keep substrings seen more than `freq` times and longer than `minlength` characters.'''
    reslen = sum(len(block) for block in results)
    print(f"EmThreat has found {reslen} common substrings.")
    print(f"Searching for substrings that appear more than {freq} times "
          f"and are longer than {minlength} characters.")
    new_results = []
    for pair in results:
        for value, count in pair.items():
            if count > freq and len(value) > minlength:
                new_results.append([value, count])
    # Returns 2D array of paths that only have directories and their counts.
    return directory_elim(new_results)


def directory_elim(results):
    # Input is a 2D array of [value, count]. Keep paths with a directory level.
    return [pair for pair in results if dataset_utility.high_level(pair[0])]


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
                        help="Number of paths to show in the graph (default: 10).")
    parser.add_argument('-m', '--min-count', dest='min_count', type=non_negative_int,
                        default=DEFAULT_MIN_COUNT,
                        help="Only report substrings seen more than this many times "
                             f"(default: {DEFAULT_MIN_COUNT}). Lower it for small inputs.")
    parser.add_argument('-b', '--blocks', dest='blocks', type=positive_int,
                        default=chunking.BLOCK_SIZE,
                        help=f"Number of blocks to split the input into (default: {chunking.BLOCK_SIZE}).")
    parser.add_argument('-w', '--workers', dest='workers', type=positive_int, default=None,
                        help="Number of worker processes (default: number of CPUs).")
    return parser


def main(argv=None):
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

    # Grabs just the paths from the URLs.
    words = dataset_utility.path_clean(urls)
    print(f"Read {len(urls)} URLs, {len(words)} usable paths.")

    start = timer()
    blocks = chunking.block_gen(words, args.blocks)
    results = block_lcs(blocks, args.workers)
    print(f'Finished in {(timer() - start) / 60:.2f} minutes\n')

    cleaned_results = loop_dict(results, freq=args.min_count)
    if not cleaned_results and args.min_count > 0:
        print(f"No paths appeared more than {args.min_count} times. "
              "For small inputs, try a lower --min-count.")

    if args.output == "print":
        print_output(cleaned_results)
    else:
        save_output(cleaned_results, args.name)

    if args.software:
        software_count = identify_software(cleaned_results)
        for software, count in software_count.items():
            print(f"There are {count} URL paths related to {software}")

    if not args.no_graph:
        from .urlgraph import URLGraph
        written = URLGraph(cleaned_results, args.top).build_graph(args.graph)
        if written:
            print(f"Saved graph to {written}")
        else:
            print("No results to graph.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

![EmThreat Logo](https://imgur.com/Hv703W4.png)

# About EmThreat 1.5
Threat Intelligence tool utilizing a CLI interface to detect emerging threats by analyzing reports from PhishTank. Download the dataset at [PhishTank's website.](https://www.phishtank.com/developer_info.php)

The goal of this tool is to quickly analyze the most common paths of phishing websites, which can be used to classify recently vulnerable software and provide immediate warning to security teams before wide-scale attacks are reported.

This is built off of the amazing research done by [UAB's Center for Cyber Security](https://www.uab.edu/cas/thecenter/images/Documents/Identifying-Vulnerable-Websites-by-Analysis-of-Common-Strings-in-Phishing-URLs.pdf)

## Updates

### 1.5
- Pattern counting rebuilt. Instead of running longest-common-substring on pairs of URLs inside 20 blocks, EmThreat now counts directory patterns across the whole dataset in one pass. Each pattern is reported once, with the number of distinct URLs and distinct domains it appears on, and results no longer depend on input order or block boundaries.
- Two-level paths such as `wp-admin/includes/` are no longer dropped.
- Embedded target URLs and victim email addresses in paths are cut off before counting.
- New options: `--min-urls`, `--min-domains`, `--min-depth`, `--kind`, `--all-patterns`, `--top`. The graph is now opt-in with `--graph`.
- Tests: `pip install -r requirements-dev.txt && pytest`.

### 1.4

- Speed boost by revisiting how chunking.py works and moving async calls from lcs.py to emthreat.py. (0.55 minutes on 10k URLs to 0.07 minutes!)
- Graphs are now back by default! (Toggles and options coming soon)
- Cleaned up code, other performance improvements.
- Base function made to identify common software paths. 

# What we want out of intelligence
- Domain & Paths
- Submission Time to understand trends over time
  - Such as geographic location or software used in compromised sites.
- Details Array containing a dict with ip_address, cidr_block, country

### Dependency list:
- matplotlib (only for `--graph`)
- requests (only for downloading PhishTank data)

### Usage:
`usage: emthreat.py [-h] [-f F] [-c C] [-i {csv,json,txt}] -o {print,save}
                   [-n N] [-s] [--min-urls N] [--min-domains N] [--min-depth N]
                   [--kind {segment,prefix,both}] [--all-patterns] [--top N] [--graph]`

optional arguments:

  - -h, --help         show this help message and exit 
  - -f |               db_file: The file that URLs will be read from.
  - -c |               total_urls: The amount of URLs that will be processed.
  - -i | {csv,json,txt} | Input: Determines the file type of the database used.
  - -o | {print,save} |   Output: Determines if saved to a file or printed to screen.
  - -n |              Name: The name that the report file will be saved as.
  - -s |              To print out software paths found in the report.
  - --min-urls N |    Only report patterns seen on at least N distinct URLs (default 2).
  - --min-domains N | Only report patterns seen on at least N distinct domains (default 2).
  - --min-depth N |   Only report patterns with at least N directories (default 1).
  - --kind | {segment,prefix,both} | segment: directory runs anywhere in the path (default). prefix: anchored at the web root.
  - --all-patterns |  Keep shorter patterns even when a longer one covers exactly the same URLs.
  - --top N |         How many patterns to print (default 50).
  - --graph |         Show a bar chart of the top 10 patterns by domain count.

Example output:

```
PATTERN                         KIND       URLS  DOMAINS
wp-content/                     segment       4        4
wp-admin/includes/              segment       3        3
wp-content/plugins/kit/secure/  segment       3        3
```

## Contributing
emthreat.py is the main driver file that handles arguments, calls functions from supporting libraries, and executes the output.

patterns.py parses URLs into domain and directories and counts shared path patterns across the whole dataset.

dataset_utility.py has code for interacting with JSON and XLS files.

fetch.py holds functions for interacting with PhishTank and pulling data from local files.

urlgraph.py builds the Graph.

known_paths.py has functions related to comparing software paths to known software.

tests/ holds pytest tests run against a fixed URL sample (tests/sample_urls.txt).

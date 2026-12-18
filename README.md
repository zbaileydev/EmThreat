![EmThreat Logo](https://imgur.com/Hv703W4.png)

# About EmThreat 1.5
Threat Intelligence tool utilizing a CLI interface to detect emerging threats by analyzing reports from PhishTank. Download the dataset at [PhishTank's website.](https://www.phishtank.com/developer_info.php)

The goal of this tool is to quickly analyze the most common paths of phishing websites, which can be used to classify recently vulnerable software and provide immediate warning to security teams before wide-scale attacks are reported.

This is built off of the amazing research done by [UAB's Center for Cyber Security][(https://www.uab.edu/cas/thecenter/images/Documents/Identifying-Vulnerable-Websites-by-Analysis-of-Common-Strings-in-Phishing-URLs.pdf](https://web.archive.org/web/20170810082219if_/http://www.uab.edu/cas/thecenter/images/Documents/Identifying-Vulnerable-Websites-by-Analysis-of-Common-Strings-in-Phishing-URLs.pdf))

## Updates

### 1.5
- Pattern counting rebuilt. Instead of running longest-common-substring on pairs of URLs inside 20 blocks, EmThreat counts directory patterns across the whole dataset in one pass. Each pattern is reported once, with the number of distinct URLs and distinct domains it appears on, and results no longer depend on input order or block boundaries.
- Two-level paths such as `wp-admin/includes/` are no longer dropped.
- Embedded target URLs and victim email addresses in paths are cut off before counting.
- Installable `emthreat` command, headless graph output, friendlier errors.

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

### Install
Requires Python 3.8+.

```
pip install .            # or: pip install -e .  while developing
emthreat --help          # also available as: python -m emthreat
```

Dependencies (installed automatically): matplotlib, requests.

### Usage
```
emthreat -f FILE [-c COUNT] [-i {csv,json,txt}] [-o {print,save}] [-n NAME] [-s]
         [-g GRAPH] [--no-graph] [-t TOP] [-l LIMIT] [-m MIN_URLS] [-d MIN_DOMAINS]
         [--min-depth N] [-k {segment,prefix,both}] [--all-patterns]
```

| Option | Default | Meaning |
| --- | --- | --- |
| `-f, --file` | required | File that URLs are read from. |
| `-c, --count` | all | Number of URLs to process. |
| `-i, --input-type` | `txt` | File type of the database: `csv`, `json` or `txt`. |
| `-o, --output` | `print` | Print results to the screen or `save` them to a file. |
| `-n, --name` | `report.txt` | Report file name when using `-o save`. |
| `-s, --software` | off | Print matches against known software paths. |
| `-g, --graph` | `emthreat_graph.png` | Image file the bar graph (by distinct domains) is saved to. Works on headless machines. |
| `--no-graph` | off | Skip building the graph. |
| `-t, --top` | 10 | Number of patterns shown in the graph. |
| `-l, --limit` | 50 | Number of patterns printed. Saved reports include all of them. |
| `-m, --min-urls` | 2 | Only report patterns seen on at least this many distinct URLs. |
| `-d, --min-domains` | 2 | Only report patterns seen on at least this many distinct domains. |
| `--min-depth` | 1 | Only report patterns with at least this many directories. |
| `-k, --kind` | `segment` | `segment`: directory runs anywhere in the path. `prefix`: anchored at the web root. `both`. |
| `--all-patterns` | off | Keep shorter patterns even when a longer one covers exactly the same URLs. |

Example: `emthreat -f verified_online.json -i json -c 5000 -s -o save -n report.txt`

Example output:

```
PATTERN                         KIND       URLS  DOMAINS
wp-content/                     segment       4        4
wp-admin/includes/              segment       3        3
wp-content/plugins/kit/secure/  segment       3        3
```

Run the tests with `pip install -e ".[dev]"` and then `pytest`.

## Contributing
The code lives in `src/emthreat/`. cli.py is the main driver file that handles arguments, calls functions from supporting libraries, and executes the output.

patterns.py parses URLs into domain and directories and counts shared path patterns across the whole dataset.

dataset_utility.py has code for interacting with JSON and XLS files.

fetch.py holds functions for interacting with PhishTank and pulling data from local files.

urlgraph.py builds the Graph.

known_paths.py has functions related to comparing software paths to known software.

tests/ holds the pytest tests. tests/sample_urls.txt is the fixed URL sample the pattern tests run against.

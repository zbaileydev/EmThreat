![EmThreat Logo](https://imgur.com/Hv703W4.png)

# About EmThreat 1.5
Threat Intelligence tool utilizing a CLI interface to detect emerging threats by analyzing reports from PhishTank. Download the dataset at [PhishTank's website.](https://www.phishtank.com/developer_info.php)

The goal of this tool is to quickly analyze the most common paths of phishing websites, which can be used to classify recently vulnerable software and provide immediate warning to security teams before wide-scale attacks are reported.

This is built off of the amazing research done by [UAB's Center for Cyber Security][(https://www.uab.edu/cas/thecenter/images/Documents/Identifying-Vulnerable-Websites-by-Analysis-of-Common-Strings-in-Phishing-URLs.pdf](https://web.archive.org/web/20170810082219if_/http://www.uab.edu/cas/thecenter/images/Documents/Identifying-Vulnerable-Websites-by-Analysis-of-Common-Strings-in-Phishing-URLs.pdf))

## Updates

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
         [-g GRAPH] [--no-graph] [-t TOP] [-m MIN_COUNT] [-b BLOCKS] [-w WORKERS]
```

| Option | Default | Meaning |
| --- | --- | --- |
| `-f, --file` | required | File that URLs are read from. |
| `-c, --count` | all | Number of URLs to process. |
| `-i, --input-type` | `txt` | File type of the database: `csv`, `json` or `txt`. |
| `-o, --output` | `print` | Print results to the screen or `save` them to a file. |
| `-n, --name` | `report.txt` | Report file name when using `-o save`. |
| `-s, --software` | off | Print matches against known software paths. |
| `-g, --graph` | `emthreat_graph.png` | Image file the bar graph is saved to. Works on headless machines. |
| `--no-graph` | off | Skip building the graph. |
| `-t, --top` | 10 | Number of paths shown in the graph. |
| `-m, --min-count` | 10 | Only report substrings seen more than this many times. Lower it for small inputs. |
| `-b, --blocks` | 20 | Number of blocks the input is split into. |
| `-w, --workers` | CPU count | Number of worker processes for the LCS step. |

Example: `emthreat -f verified_online.json -i json -c 5000 -s -o save -n report.txt`

Run the tests with `python -m unittest discover -s tests` after installing.

## Contributing
The code lives in `src/emthreat/`. cli.py is the main driver file that handles arguments, calls functions from supporting libraries, and executes the output.

lcs.py handles the longest-common-substring code. It also has a driver to iterate over a combination of every possible input. This needs to have a suffix tree implementation added to considerably speed up  the n\*m computation time.

dataset_utility.py cleans up the URLs and has code for interacting with XLS files.

chunking.py holds functions to break up large datasets to improve the speed of lcs.py. 

fetch.py holds functions for interacting with PhishTank and pulling data from local files.

urlgraph.py builds the Graph.

known_paths.py has functions related to comparing software paths to known software.

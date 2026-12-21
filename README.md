![EmThreat Logo](https://imgur.com/Hv703W4.png)

# About EmThreat 2.0
Threat Intelligence tool utilizing a CLI interface to detect emerging threats by analyzing reports from phishing feeds: PhishTank, URLhaus, OpenPhish, PhishStats, and paid feeds such as OpenPhish Premium and urlscan Pro. `emthreat ingest` fetches them directly; files downloaded by hand can be imported too.

The goal of this tool is to quickly analyze the most common paths of phishing websites, which can be used to classify recently vulnerable software and provide immediate warning to security teams before wide-scale attacks are reported.

This is built off of the amazing research done by [UAB's Center for Cyber Security][(https://www.uab.edu/cas/thecenter/images/Documents/Identifying-Vulnerable-Websites-by-Analysis-of-Common-Strings-in-Phishing-URLs.pdf](https://web.archive.org/web/20170810082219if_/http://www.uab.edu/cas/thecenter/images/Documents/Identifying-Vulnerable-Websites-by-Analysis-of-Common-Strings-in-Phishing-URLs.pdf))

## Updates

### 2.0
- **Leadership dashboard.** A *Dashboard* page (and `emthreat dashboard`) with the charts leadership asked for: the most exploited software, the weekly trend for your stack with KEV dates marked, what rose week on week, hosting concentration, feed contribution and overlap, mapping coverage, time from alert to decision, triage outcomes, detection coverage and disclosure-to-attack lag. Each title states its finding, each chart names its feeds and dates, and each can be downloaded as PNG or as part of a PDF.
- **Weekly email.** `emthreat watch` sends the dashboard by email once a week (a `[report]` table in `alerts.toml`), and `emthreat report` sends or saves one now.
- **Phishing-kit clustering.** The *Kits* page groups sites by the kit's own folder tree, with random parts ignored, and by kit file hashes you record, to point to common actors. Confirm a cluster by hand with a triage decision.
- **Disclosure-to-attack tracking.** For each software, the days from disclosure to the first attack wave and how far the wave came before its CISA KEV listing (`emthreat lag`).
- **Detection coverage.** Record which software has a deployed detection (SIEM search, Sigma, YARA, WAF) and see the gaps among what is trending (`emthreat detections`).
- **Community sharing (optional).** Export an anonymised pack of path patterns seen on at least K domains, kit signatures and your labels, and import other teams' packs, whose labels show up as suggestions (`emthreat share`). Nothing is uploaded.

### 1.9
- **Triage.** Software, unmapped paths and indicators (IPs, hosts, AS numbers) get a status (new, investigating, benign, actioned), an owner, tags and notes, with a full history of who changed what. The *Triage* page lists them with filters and shows how many alerted items got a decision. `emthreat triage list|set|show` does the same from the shell. Hosts and IPs marked benign are left out of exports; software marked benign is not alerted again.
- **Team mode.** `emthreat serve` (or `docker compose up`) runs one shared server with sign-in and three roles: viewers read, analysts triage and label, admins also manage users and feed keys. `emthreat users` adds people and prints API tokens for scripts.
- **Exports for other tools.** STIX 2.1 bundles, MISP events, a CSV blocklist and a plain domain list, for one software or everything in the window, with a TLP marking. From the GUI (*Export*), the CLI (`emthreat export -f stix`) or the API, documented in [docs/API.md](docs/API.md) and at `/api/docs`.
- **Briefs.** One click turns a software page or the week into a Markdown or PDF brief with charts, for people who do not open the tool (`emthreat brief -o week.pdf`).
- **Alert tuning.** `emthreat watch` takes a minimum domain count, a minimum rise, which statuses alert, quiet hours and a daily digest, from flags or `alerts.toml`.

### 1.8
- **Exploit context.** Software rows show known exploited CVEs from the CISA [Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog, with ransomware use, due dates and NVD links. KEV dates are marked on each software's trend chart, so the lag between disclosure and attack shows. `emthreat kev --update` downloads the catalog; `emthreat kev` lists what applies to the software you are seeing.
- **Feed health.** The GUI header shows each feed's last fetch, errors and the last 7 days' volume, and flags stale feeds, so a quiet trend is not mistaken for a broken feed. `emthreat feeds --health` prints the same and exits 1 when a feed needs attention.
- **Suggested software for unmapped paths.** Each unmapped path gets up to three suggestions with the reason (a directory named after known software, a naming convention, the software the same domains run, or a KEV product), and one click adds it to your catalog.
- **Faster analyst loop.** Keyboard shortcuts (`/` search, `g s`/`g a`/`g u` pages, `h` hunt, `?` for the list), saved views of filters, clearer empty states, and a first-run guide from data to first hunt.
- **Hunt queries tested on real engines.** The SPL, KQL and ES|QL were run on Splunk, Elasticsearch and the Kusto engine against logs with known answers (`scripts/siem_check`). SPL now falls back to raw `access_combined` fields (`clientip`, `method`, `host`) when CIM fields are missing, where rows were dropped before.

### 1.7
- **Hunt on your own servers.** `emthreat hunt` (or *Hunt on my servers* in the GUI) turns what is trending into Splunk, Microsoft Sentinel and Elastic queries, Sigma rules, YARA rules and find commands for your own web servers. The log queries rank each server from "2xx answer to a POST" down to "plain probing" and compare your recent requests against your own baseline.
- **Search and pivots.** Search the history for an IP, network, ASN, host, URL, country, brand or software (`emthreat search`, or the search box in the GUI). Every host, IP, network, country and brand in the GUI is a link that pivots to it.
- **Alerts.** `emthreat watch` fetches due feeds and posts to Slack, Microsoft Teams or any webhook when software in a stack turns new or emerging. Run it from cron with `--once`.

### 1.6
- Multi-feed ingestion. `emthreat ingest` (or Feeds in the GUI) fetches PhishTank, URLhaus, OpenPhish Community and PhishStats, plus OpenPhish Premium and urlscan Pro with your own key. Each feed is fetched no more often than its update cycle, and raw downloads are kept for auditing.
- Every URL keeps its host, IP, ASN, AS name, country, submission time, feed and threat type (phishing or malware download). The same URL from several feeds is counted once and lists every feed that reported it.
- Missing ASN and country are filled from a local IPinfo Lite database (`emthreat enrich`), with optional DNS lookups for feeds that give only URLs.
- Software detail shows hosting networks and countries; the GUI can filter by threat type.
- JSONL import and export (`emthreat export`): one record per line, the format other datasets can be converted to.
- Keys are stored per user in `keys.toml` (owner-only) or environment variables, never shown again in the GUI.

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

## Feeds

```
emthreat feeds                    # what is set up, what was fetched, last errors
emthreat keys set phishtank       # prompts for the key without echoing it
emthreat keys set urlhaus         # free abuse.ch Auth-Key from https://auth.abuse.ch/
emthreat ingest                   # fetch every feed that is set up
emthreat ingest --feed openphish  # just one feed (repeat --feed for several)
```

| Feed | Key | Gives | Fetched at most every |
| --- | --- | --- | --- |
| `phishtank` | Application key (optional, but needed for regular downloads; sign-ups are closed) | URL, submission time, brand, IP, ASN, country | 1 h |
| `urlhaus` | Free abuse.ch Auth-Key | URL, time added, threat type (malware download) | 5 min |
| `openphish` | None | URL only; EmThreat records when it first saw it | 1 h (feed updates every 12 h) |
| `phishstats` | Optional free key (raises the daily quota) | URL, time, IP, ASN, country | 90 min |
| `openphish_premium` | Paid: your personal feed URL (and login, if any) | URL, brand, IP, ASN, country | 5 min |
| `urlscan` | Paid: urlscan Pro API key | URL, time, IP, ASN, country, brand | 10 min |

Keys are read from `EMTHREAT_<FEED>_<FIELD>` environment variables first (for example `EMTHREAT_PHISHTANK_KEY`, `EMTHREAT_URLSCAN_KEY`), then from `keys.toml` in the EmThreat home folder, which `emthreat keys set` and the GUI write with owner-only permissions. Every feed also takes a `url` setting that replaces its default endpoint. `--force` fetches even when a feed was fetched recently. Feeds that need a key are skipped, with a note, until it is set.

Paid feed formats are taken from the providers' public documentation and have not been tested against live subscriptions; if one does not parse, the raw download is kept in `raw/<feed>/` in the home folder.

**IP, ASN and country.** Feed values are kept as given. For the rest, install `pip install '.[enrich]'`, save a free [IPinfo Lite](https://ipinfo.io/lite) token with `emthreat keys set ipinfo`, and run `emthreat enrich --download`. New ingests are enriched automatically, and `emthreat enrich` backfills URLs already stored. MaxMind GeoLite2 `GeoLite2-ASN.mmdb` and `GeoLite2-Country.mmdb` files in the home folder work too. `--resolve` looks up IPs in DNS for URL-only feeds; it is off by default because it is slow and contacts the attackers' DNS. IP address data is powered by IPinfo.

**JSONL.** `emthreat export -o records.jsonl` writes one record per line:

```json
{"url": "http://bad.example/wp-content/plugins/x/login.php", "host": "bad.example", "ip": "203.0.113.7", "asn": 64500, "as_name": null, "country": "US", "submitted_at": "2026-12-17T08:00:00+00:00", "time_source": "feed", "source": "phishtank", "source_id": "9001", "threat_type": "phishing", "target": "PayPal", "provenance": {"asn": "phishtank", "country": "phishtank", "ip": "phishtank"}}
```

`emthreat import records.jsonl` reads it back, and any other dataset imports once it is reduced to at least a `url` field (common alternatives such as `ip_address`, `countrycode`, `date` and `brand` are recognised). `time_source` is `import` when the feed gave no time and EmThreat used the time it first saw the URL.

## Investigation GUI

`emthreat gui` opens a local web app (on 127.0.0.1 only) that does the paper's manual step for you: it maps every recurring phishing path to the software it indicates, and ranks what is rising for the software you run.

```
pip install '.[gui]'                  # adds FastAPI and uvicorn
emthreat import verified_online.json  # add a PhishTank feed to the local history
emthreat gui                          # opens http://127.0.0.1:8765/
```

- **Feed health.** A strip under the top bar shows each feed's status (ok, stale, error), its last fetch and the URLs it added in the last 7 days, plus the age of the KEV catalog. Click one to open Feeds.
- **Feeds.** Shows every feed, whether its key is set, when it was last fetched and any error. Save keys (they are never shown again), fetch one feed or all of them, and export the history as JSONL.
- **History.** Imports go into a SQLite file in `~/.local/share/emthreat` (or `$EMTHREAT_HOME`, or `--home`). Re-importing a newer feed only adds new URLs, so importing daily builds the history that trends need. Feeds can also be imported from the GUI.
- **My stack.** Pick the platforms and plugins you run. They are ranked by how many distinct domains used them in the last 7, 14 or 30 days against the weekly average of the 8 weeks before. *New* means first seen in the window; *Emerging* means at least 3 domains and at least twice the earlier average. Picking a platform includes all of its plugins, even ones never seen before. A second table shows what is rising outside your stack.
- **Software.** Everything seen in the data, with weekly sparklines and CSV export.
- **Software detail.** Weekly chart with KEV dates marked, exploit context (known exploited CVEs, ransomware use, due date), full paths seen (copy them as a log-search regex), references, targeted brands and recent URLs (defanged).
- **Unmapped paths.** Recurring paths that match no software, each with suggested software and the reason. *Add to …* labels it in one click; *Label…* lets you choose. Labels are saved to your user catalog and mapped from then on.
- **Saved views.** *View* in the top bar saves the window, source, threat type, stack and page under a name (`views.toml` in the history folder).
- **Keyboard.** `/` search, `g` then `s`, `a` or `u` for My stack, Software and Unmapped paths, `f` feeds, `h` hunt for the page you are on, `v` save a view, `?` the list.
- **Guide.** A first-run guide walks through getting data, picking a stack and running a first hunt; reopen it from *Guide*.

![My stack](docs/gui-stack.png)

![Suggested software for unmapped paths](docs/gui-unmapped.png)

### Exploit context (CISA KEV)

```
emthreat kev --update          # download the KEV catalog (cisa.gov, or CISA's GitHub mirror)
emthreat kev                   # known exploited CVEs for software seen in the window
emthreat kev drupal phpunit    # for named software
```

The catalog is saved as `kev.json` in the history folder; the GUI's Feeds dialog can update it too. Software is tied to KEV in the fingerprint catalog with a `kev` vendor (and optional product), so WordPress core matches "WordPress / Core" but not every WordPress plugin. Plugins, themes and components named from their path are matched by name against KEV entries that name the same platform; those are marked *name only* because they are a lead to confirm, not a certainty. `cves = ["CVE-…"]` on a catalog entry links CVEs whether or not they are in KEV.

![Software detail with exploit context](docs/gui-software-detail.png)

### Fingerprint catalog

The mapping lives in `src/emthreat/catalog/data/*.toml`, one file per software family. A fingerprint is a run of directory names matched anywhere in a URL's path, case-insensitive. A `{name}` slot names extensions automatically, so `components/com_{name}/` turns `/components/com_jbcatalog/` into a "jbcatalog (Joomla component)" row without a catalog entry for it.

```toml
id = "joomla"
name = "Joomla / Mambo"
kind = "cms"

[[fingerprint]]
path = "components/com_{name}/"
confidence = "high"            # low = shared path; counts only with a high hit on the same domain
child = "joomla:com_{name}"

[[software]]
id = "joomla:com_virtuemart"
name = "VirtueMart (com_virtuemart)"
  [[software.reference]]
  title = "VirtueMart <= 1.1.2 multiple remote vulnerabilities"
  url = "https://www.exploit-db.com/exploits/8327"
  [[software.kev]]                # ties it to CISA KEV entries
  vendor = "VirtueMart"
```

The seed catalog covers the paper's applications (WordPress, Joomla/Mambo with com_expose and com_virtuemart, XOOPS, phpBB) plus Drupal, Magento, OpenCart, PrestaShop, Laravel, exposed PHPUnit and `/.well-known/`. Kinds `noise` (generic folders such as `images/` and `cgi-bin/`) and `kit` (phishing kit folders) are hidden by default, as the paper removed them. Labels made in the GUI go to `user_catalog.toml` in the history folder, which uses the same format.

## Hunting on your own infrastructure

A phishing URL on `/vendor/phpunit/phpunit/src/Util/` says that sites with an exposed PHPUnit are being compromised to host phishing pages. The same paths are what attackers request when they probe your servers, and where a kit dropped on your servers would be served from. `emthreat hunt` writes the checks for you:

```
emthreat hunt                          # everything new or emerging, every format, as Markdown
emthreat hunt --stack "Web team"       # only your stack's new or emerging items
emthreat hunt -s phpunit -f splunk     # one software, one format
emthreat hunt -s wordpress --active -f yara -o rules.yar
```

| Format (`-f`) | What it is |
| --- | --- |
| `splunk` | SPL over CIM Web fields (`uri_path`, `src`, `dest`, `status`, `http_method`). `--splunk-index` sets the index. |
| `sentinel` | KQL over the ASIM web session parser (`_Im_WebSession`), which covers most web server, proxy and WAF sources. |
| `sentinel-iis` | KQL over `W3CIISLog`. |
| `elastic` | ES&#124;QL over ECS fields (`url.path`, `source.ip`, `host.name`, `http.*`). `--elastic-index` sets the index pattern. |
| `sigma` | Two Sigma rules (`category: webserver`): requests to the paths, and 2xx answers for them. |
| `yara` | One rule per software for access log archives (`yara -r rules.yar /var/log/nginx/`), plus one for web roots that looks for phishing kit pages naming the brands these sites were used against and collecting credentials. |
| `find` | Lists those folders under `--web-root`, files in them changed since the trend began, and the kit file names seen. |
| `regex` | One case-insensitive regex for grep or any log search. |
| `json`, `markdown` | Everything at once. |

The log queries group requests by server and software over the window plus four weeks, and rank each row:

1. **critical**: a 2xx answer to a POST (the software was exploited, or a kit is receiving credentials),
2. **high**: any 2xx answer (the path exists on your server),
3. **medium**: probes in the window at least twice your own weekly baseline,
4. **low**: probing, nothing served.

A platform such as WordPress stands for its new or emerging plugins, because its own paths are on every WordPress site. Stack items not seen in the data use the catalog's fixed paths, so you can check ahead. Paths, file names and brands come from phishing feeds, which attackers write, so anything outside a small safe character set is dropped before it reaches a rule. Field names follow each platform's common schema; rename them if your sources differ. The SPL, KQL and ES|QL are checked against Splunk, Elasticsearch and the Kusto engine in Docker by `scripts/siem_check/run.sh`, on synthetic logs where each server's expected finding is known.

## Search and pivots

```
emthreat search 203.0.113.7            # an IP; 203.0.113.0/24 for a network
emthreat search AS64500
emthreat search host:bad.example       # a host and its subdomains
emthreat search hxxp://bad[.]example/wp-content/   # defanged input works
emthreat search brand:PayPal --json
```

Fields: `ip:`, `asn:`, `host:`, `url:`, `country:`, `brand:` (or `target:`), `software:`. Without a field, IPs, networks and `AS` numbers are recognised, text with a `/` searches URLs, and anything else searches hosts. Results list the software, networks, IPs, hosts, countries and brands the matching URLs share; in the GUI each is a link to the next search.

![Search](docs/gui-search.png)

## Team mode

One server for the whole team, with sign-in. The quickest way is Docker:

```
EMTHREAT_ADMIN_PASSWORD='a long password' docker compose up -d
docker compose exec emthreat emthreat users add ana --role analyst
```

This starts the GUI on port 8765 and a watcher that fetches feeds every 30 minutes and sends stack alerts; both share the history in a volume. Without Docker:

```
emthreat users add zach --role admin      # prompts for the password
emthreat serve --port 8765                # listens on all addresses, sign-in required
```

| Role | Can |
|---|---|
| viewer | read everything, export, download briefs |
| analyst | also triage, label paths, import files, fetch feeds, save stacks and views |
| admin | also add and remove users and set feed keys |

Sessions last 12 hours and end when a user's password or role changes. Five wrong passwords lock that name out for 30 seconds. Changes from a browser must come from the same site. `emthreat gui` stays a local, single-user app on 127.0.0.1 with no sign-in; it refuses to listen on another address without `--auth`. Put the server behind an HTTPS reverse proxy before exposing it beyond your network, and set `EMTHREAT_SECURE_COOKIES=1`.

### Triage

```
emthreat triage set software phpunit --status investigating --owner ana --tags web
emthreat triage set indicator host:cdn.partner.example --status benign --notes "our CDN"
emthreat triage list --status investigating
emthreat triage show software phpunit                 # with history
```

In the GUI every software page, unmapped path and search result has a *Team decision* panel, and the *Triage* page (`g t`) lists everything with its status. The tile on that page shows the share of alerted items that got a decision.

![Triage page](docs/gui-triage.png)

![Team decision on a software page](docs/gui-team-decision.png)

## Leadership dashboard and weekly email

```
emthreat dashboard -o dashboard.pdf --stack "Web team"        # or .md, or --png-dir charts/
emthreat dashboard --from 2026-10-01 --to 2026-12-31 --json   # the numbers behind every chart
emthreat report -o weekly.eml --mail-to ciso@example.com      # build the email and open it in a mail client
emthreat report --send --mail-to ciso@example.com             # send it now
```

The *Dashboard* page shows the same charts for a date range and a stack, with the numbers behind each chart, PNG downloads and a PDF of the whole page. Your stack is the one accent colour; everything else is grey.

To send it every week, add a `[report]` table to `alerts.toml` and keep `emthreat watch` running (the Docker watcher does):

```toml
[report]
day = "mon"
time = "08:00"           # in the alerts.toml timezone
to = ["ciso@example.com", "soc-leads@example.com"]
stack = "Web team"       # optional
```

Mail goes through the SMTP server in `EMTHREAT_SMTP` (`smtp://user:password@mail.example.com:587` for STARTTLS, `smtps://…:465`, or `smtp://relay:25?tls=off` for an internal relay), from `EMTHREAT_MAIL_FROM`.

![Dashboard](docs/gui-dashboard.png)

## Research: kits, lag, detections and sharing

### Phishing-kit clusters

```
emthreat kits list                                   # clusters, biggest first
emthreat kits show kit-0ac7358c98
emthreat kits hash --url http://site.example/kit.zip kit.zip   # record a kit file you downloaded (in a sandbox)
emthreat kits import-hashes payloads.csv             # url plus md5 and/or sha256 columns (URLhaus style works)
emthreat triage set kit kit-0ac7358c98 --status actioned --notes "same kit, same Telegram exfil"
```

A kit's signature is the part of the path after the compromised software's folder, with hex runs, long numbers and tokens replaced by `*`, so the same kit on a WordPress plugin and a Joomla component lands in one cluster. Signatures that share most of their sites, or share a hashed kit file, merge. A cluster where nearly every URL sits on one plugin is flagged: it may be that plugin's own files rather than a kit.

![Kit clusters](docs/gui-kits.png)

### Disclosure to attack

```
emthreat lag
```

For each software with a dated advisory in the catalog or a CISA KEV entry: the first wave (3 or more domains and at least twice the 8 weeks before) after the disclosure, the days that took, and the days between the wave and the KEV listing. Positive means the feeds showed the wave first, which is the lead time EmThreat buys you. A lag is only given when the history reaches back to the disclosure.

### Detection coverage

```
emthreat detections add phpunit "eval-stdin.php access" --platform sigma --reference sigma/web_phpunit.yml
emthreat detections add wordpress "plugins/ POST probes" --platform splunk --covers-children
emthreat detections coverage --stack "Web team"
```

Every software page has a *Detection coverage* panel to record the same. The dashboard shows trending software with and without a deployed detection.

### Community sharing

```
emthreat share export -o pack.json -k 5 --days 90     # read it before you pass it on
emthreat share import their-pack.json
emthreat share list
```

A pack holds path patterns seen on at least K distinct domains (default 5, never under 3) with weekly counts and their software, kit signatures, and your path labels. It never holds URLs, hosts, IPs, AS numbers, countries, phishing targets, feed names or triage decisions, and segments that look random or personal are replaced by `*`. Nothing is uploaded; you share the file yourself. Imported labels show up as suggestions on *Unmapped paths*, never applied on their own.

### Exports and the API

```
emthreat export -f stix -s phpunit --tlp amber -o phpunit.stix.json
emthreat export -f misp -o week.misp.json
emthreat export -f blocklist -o block.csv
emthreat users token soar-bot --days 90         # token for a SOAR playbook
curl -H "Authorization: Bearer $TOKEN" "https://emthreat.example/api/export/stix?software=phpunit"
```

See [docs/API.md](docs/API.md) for the routes a SOAR or SIEM integration needs. Every route is also listed at `/api/docs`.

### Briefs

```
emthreat brief -o week.pdf                    # this week: what rose, your stacks, decisions
emthreat brief -s phpunit -o phpunit.md       # one software
```

## Alerts

```
export EMTHREAT_NOTIFY="slack:https://hooks.slack.com/services/... webhook:https://soar.example/hook"
emthreat watch --once                  # from cron, e.g. every 15 minutes
emthreat watch --interval 30m          # or keep it running
emthreat watch --once --dry-run        # print what would be sent
```

Each cycle fetches the feeds that are due, re-runs the analysis and sends one message per stack listing the items that turned new or emerging, with their paths and references. `teams:` takes a Teams Workflows webhook URL and sends an Adaptive Card; `webhook:` posts JSON (`event`, `stack`, `items`, `summary`) for a SOAR or ticketing tool. An item is alerted once per status, and again if its domains in the window double. Webhook URLs are secrets: keep them in `EMTHREAT_NOTIFY` rather than on the command line.

To cut noise, tune what alerts, with flags or in `alerts.toml` in the history folder:

```toml
min_domains = 3            # ignore items seen on fewer domains in the window
min_change = 3.0           # emerging items must be at least 3x their baseline
statuses = ["new", "emerging"]
quiet_hours = "22:00-07:00"  # hold alerts at night, send them together after
digest = "08:30"           # or: one message a day at this time
timezone = "Europe/London"
```

Software triaged *benign* is not alerted again. Each alert is recorded against the item, so the *Triage* page can show how many alerts got a decision.

![Hunt](docs/gui-hunt.png)

## Contributing
The code lives in `src/emthreat/`. cli.py is the main driver file that handles arguments, calls functions from supporting libraries, and executes the output.

patterns.py parses URLs into domain and directories and counts shared path patterns across the whole dataset.

dataset_utility.py has code for interacting with JSON and XLS files.

fetch.py reads local files for the classic CLI.

records.py defines `UrlRecord`, the one shape every feed is turned into. feeds/ holds the feed adapters (`builtin.py`) and the file readers shared by imports (`formats.py`); to add a feed, subclass `Feed` in `feeds/base.py` and list it in `feeds/__init__.py`. ingest.py runs feeds (fetch, cache, parse, enrich, store), enrich.py does the IP database and DNS lookups, and keys.py stores credentials.

urlgraph.py builds the Graph.

hunt.py builds the hunt packs (queries, Sigma, YARA, find). search.py runs searches and pivots over the analysis. alerts.py finds stack changes and formats Slack, Teams and webhook messages. stacks.py reads and writes stacks.toml.

known_paths.py has the CLI's older software matching (`-s`); the catalog replaces it.

catalog/ loads the fingerprint catalog and matches directory paths to software. store.py keeps imported feeds in SQLite, with host, IP, ASN, country and threat type per URL, and exports JSONL. analysis.py computes per-software counts, weekly trends and unmapped paths. gui/ is the FastAPI server and the static page (plain HTML, CSS and JS, no build step).

tests/ holds the pytest tests. tests/sample_urls.txt is the fixed URL sample the pattern tests run against.

# EmThreat API

The GUI uses this API for every page, so anything the GUI shows, a script or a SOAR playbook can read too. The server also lists every route, with parameters, at `/api/docs` (OpenAPI at `/api/openapi.json`).

## Signing in

`emthreat gui` is a local single-user app: no sign-in, and every call acts as the local user.

`emthreat serve` (team mode) needs a session for every route except `GET /api/session`, `POST /api/login` and `POST /api/logout`. Scripts should use an API token:

```
emthreat users add soar-bot --role analyst      # or viewer, if it only reads
emthreat users token soar-bot --days 90
curl -H "Authorization: Bearer $TOKEN" https://emthreat.example/api/triage
```

A token carries the user's role and stops working when the user's password or role changes, or the user is removed. Answers are `401` with no valid session and `403` when the role is too low.

| Role needed | Routes |
|---|---|
| viewer | every `GET` |
| analyst | every `PUT`, `POST` and `DELETE` except the two below |
| admin | `/api/users…` and `/api/keys…` |

Changes sent by a browser (with an `Origin` header) must come from the same host as the server. Calls without `Origin`, such as curl and SOAR tools, are not affected.

Common query parameters for analysis routes: `window` (days, default 7), `source` (one feed), `threat` (phishing, malware, …).

## Exports

`GET /api/export/{format}` with `format` one of:

| Format | Media type | What it holds |
|---|---|---|
| `stix` | `application/stix+json;version=2.1` | STIX 2.1 bundle: an `indicator` per URL, an `infrastructure` per software with `indicates` relationships, a path pattern indicator per software, `vulnerability` objects for its KEV CVEs, and the TLP marking |
| `misp` | `application/json` | MISP event (`Event` with `url`, `domain`, `ip-dst` and `vulnerability` attributes, TLP tag) ready for `/events/add` |
| `blocklist` | `text/csv` | `url,domain,ip,asn,country,submitted_at,target,software,feeds` |
| `domains` | `text/plain` | one domain per line |

Parameters:

- `software` (repeatable): only URLs that map to these software ids. Without it, everything in the window.
- `all_time=true`: not just the window.
- `tlp`: `clear`, `green`, `amber` (default), `amber+strict` or `red`.

Hosts and IPs triaged *benign* (and subdomains of a benign host) are left out.

```
curl -H "Authorization: Bearer $TOKEN" \
  "https://emthreat.example/api/export/stix?software=phpunit&tlp=green" -o phpunit.json
```

`GET /api/export.jsonl` returns the raw history, one record per line.

## Triage

| Route | |
|---|---|
| `GET /api/triage?kind=&status=&owner=&tag=&limit=` | Items, newest change first, plus `counts` per status and alert `coverage` |
| `GET /api/triage/{kind}/{key}` | One item and its history (`item` is `null` when never triaged) |
| `PUT /api/triage/{kind}/{key}` | Set any of `status`, `owner`, `notes`, `tags`; returns the item and history |

`kind` is `software` (key: software id, such as `phpunit` or `wordpress:plugin-wp-file-manager`), `path` (key: the unmapped path, such as `vendor/acme/upload/`) or `indicator` (key: `ip:203.0.113.7`, `host:example.com`, `asn:64500` or `url:…`). `status` is `new`, `investigating`, `benign` or `actioned`. Changes are recorded under the caller's user name.

```
curl -X PUT -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"status": "actioned", "notes": "Blocked at the WAF", "tags": ["soar"]}' \
  https://emthreat.example/api/triage/software/phpunit
```

## Reading the analysis

| Route | |
|---|---|
| `GET /api/state` | Summary, stacks, feed health, KEV catalog, triage counts |
| `GET /api/software` | Every software row: status, domains in the window, baseline, KEV, triage |
| `GET /api/software/{id}` | Detail: weekly counts, paths, references, exploit context, recent URLs |
| `GET /api/unmapped` | Recurring paths that map to no software, with suggestions |
| `GET /api/search?q=` | Look up an IP, AS, host or URL in the history |
| `GET /api/hunt?software=` | Hunt queries (Splunk, Sentinel, Elastic, Sigma, YARA) as JSON; `/api/hunt.md` as Markdown |
| `GET /api/health` | Feed health |
| `GET /api/brief.md?software=` and `/api/brief.pdf?software=` | Brief for one software, or the week without `software` |

## Writing

| Route | Role |
|---|---|
| `POST /api/import` (multipart `file`, `source`) | analyst |
| `POST /api/ingest` | analyst |
| `POST /api/labels` (`pattern`, `software_id`, `confidence`) | analyst |
| `PUT`/`DELETE /api/stacks/{name}`, `/api/views/{name}` | analyst |
| `POST /api/kev/update` | analyst |
| `PUT`/`DELETE /api/keys/{feed}` | admin |
| `GET`/`POST /api/users`, `PUT`/`DELETE /api/users/{name}` | admin |

## Dashboard and the weekly email

| Route | |
|---|---|
| `GET /api/dashboard?from=&to=&stack=` | Every chart as data: `key`, `title` (the finding), `caption` (feeds and dates), `columns` and `rows` |
| `GET /api/dashboard/{key}.png?from=&to=&stack=&scale=` | One chart as PNG (`scale` 1 to 3) |
| `GET /api/dashboard.pdf`, `/api/dashboard.md` | The whole dashboard |
| `GET /api/report` | The weekly email schedule from `alerts.toml`, and whether SMTP is set up |
| `POST /api/report/send` (`to`: list of addresses; optional `from`, `to_date`, `stack`) | Send the email now (analyst) |

Chart keys: `top_software`, `stack_trend`, `change`, `hosting_asn`, `hosting_country`, `feeds`, `mapping`, `triage_time`, `triage_outcomes`, `detection`, `lag`.

## Kits, detections, lag and sharing

| Route | Role |
|---|---|
| `GET /api/kits`, `GET /api/kits/{id}` | viewer |
| `POST /api/kits/files` (form: `url`, and `file` or `md5`/`sha256`) | analyst |
| `PUT /api/triage/kit/{id}` | analyst: confirm a cluster |
| `GET /api/detections?software=`, `POST /api/detections` (`software_id`, `name`, `platform`, `reference`, `covers_children`, `deployed_at`), `DELETE /api/detections/{id}` | viewer / analyst |
| `GET /api/coverage?stack=` | Trending software with and without a detection |
| `GET /api/lag?software=` | Disclosure-to-attack rows and their medians |
| `GET /api/share/export?k=&days=&producer=&labels=&kits=` | Download an anonymised pack |
| `POST /api/share/import` (multipart `file`), `GET /api/share/packs`, `DELETE /api/share/packs/{id}` | analyst to change |

# Live SIEM check for hunt queries

`run.sh` runs the Splunk (SPL), Sentinel (KQL, ASIM and IIS) and Elastic (ES|QL)
queries that `emthreat hunt` generates against real engines in Docker:

- Splunk Enterprise (`splunk/splunk`), events sent through HEC,
- Elasticsearch 9 (`elasticsearch`), ECS-mapped index,
- the Azure Data Explorer emulator (`kustainer-linux`) for KQL, with a `W3CIISLog`
  table and a stand-in `_Im_WebSession` function that returns the ASIM WebSession
  columns the query reads.

`events.py` writes the same synthetic web logs to each one: a server answering a
POST to a trending plugin path with 200 (critical), servers serving the paths
(high), one whose probes jump against its own 4-week baseline (medium), plain
probing (low), mixed-case paths, events outside the look-back, unrelated
requests, and a raw `access_combined` event without CIM fields (Splunk). Each
script checks that every server gets the expected finding and prints PASS or
FAIL.

```
pip install -e '.[dev]' && scripts/siem_check/run.sh
```

It needs Docker, about 8 GB of RAM and 15 GB of disk for the images. The KQL
check uses the Kusto engine, which is the engine behind Sentinel's Log
Analytics, but not Sentinel itself, so the real ASIM parsers are not exercised.

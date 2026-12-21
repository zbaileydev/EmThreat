#!/usr/bin/env bash
# Runs EmThreat's generated hunt queries against real Splunk, Elasticsearch and
# the Azure Data Explorer (Kusto) emulator in Docker, on synthetic web logs whose
# expected findings are known (see events.py). Needs Docker, about 8 GB of RAM
# and 15 GB of disk for the three images. Leaves the containers running; stop
# them with: docker rm -f emt-es emt-kusto emt-splunk
set -euo pipefail
cd "$(dirname "$0")"
export SPLUNK_PASSWORD="${SPLUNK_PASSWORD:-EmThreat-test-1}"
docker start emt-es 2>/dev/null || docker run -d --name emt-es -p 9200:9200 -e discovery.type=single-node \
  -e xpack.security.enabled=false -e ES_JAVA_OPTS="-Xms1g -Xmx1g" elasticsearch:9.2.3
docker start emt-kusto 2>/dev/null || docker run -d --name emt-kusto -p 8080:8080 -e ACCEPT_EULA=Y \
  mcr.microsoft.com/azuredataexplorer/kustainer-linux:latest
docker start emt-splunk 2>/dev/null || docker run -d --name emt-splunk -p 8089:8089 -p 8088:8088 \
  -e SPLUNK_START_ARGS=--accept-license -e SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com \
  -e SPLUNK_PASSWORD="$SPLUNK_PASSWORD" splunk/splunk:latest
echo "Waiting for the services to start (Splunk takes a few minutes)…"
until curl -sf localhost:9200 >/dev/null; do sleep 5; done
until curl -sf -X POST localhost:8080/v1/rest/mgmt -H 'Content-Type: application/json' \
  -d '{"db":"NetDefaultDB","csl":".show version"}' >/dev/null; do sleep 5; done
until curl -skf -u "admin:$SPLUNK_PASSWORD" https://localhost:8089/services/server/info >/dev/null; do sleep 10; done
python make_pack.py
status=0
python es.py || status=1
python kusto.py || status=1
SPLUNK_HEC=http://localhost:8088 python splunk.py || status=1
exit $status

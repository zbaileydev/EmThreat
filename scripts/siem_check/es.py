from pathlib import Path
import json, sys, requests
sys.path.insert(0, str(Path(__file__).parent))
from events import events, check
ES = "http://localhost:9200"
s = requests.Session(); s.trust_env = False
s.delete(f"{ES}/logs-emt")
s.put(f"{ES}/logs-emt", json={"mappings": {"properties": {"@timestamp": {"type": "date"}, "url": {"properties": {"path": {"type": "keyword"}}}, "http": {"properties": {"request": {"properties": {"method": {"type": "keyword"}}}, "response": {"properties": {"status_code": {"type": "long"}}}}}, "source": {"properties": {"ip": {"type": "ip"}}}, "host": {"properties": {"name": {"type": "keyword"}}}}}}).raise_for_status()
lines = []
for e in events():
    lines.append(json.dumps({"index": {}}))
    lines.append(json.dumps({"@timestamp": e["t"].isoformat(), "url": {"path": e["path"]}, "http": {"request": {"method": e["method"]}, "response": {"status_code": e["status"]}}, "source": {"ip": e["src"]}, "host": {"name": e["server"]}}))
r = s.post(f"{ES}/logs-emt/_bulk?refresh=true", data="\n".join(lines) + "\n", headers={"Content-Type": "application/x-ndjson"}); r.raise_for_status()
assert not r.json()["errors"]
q = json.load(open(str(Path(__file__).with_name('pack.json'))))["elastic"]
r = s.post(f"{ES}/_query?format=json", json={"query": q})
if not r.ok:
    print(r.status_code, r.text[:2000]); sys.exit(1)
d = r.json(); cols = [c["name"] for c in d["columns"]]
rows = [dict(zip(cols, v)) for v in d["values"]]
for row in rows: print("  ", row)
ok = check([(r["host.name"], r["software"], r["finding"]) for r in rows], "Elastic ES|QL")
sys.exit(0 if ok else 1)

from pathlib import Path
import json, os, sys, time, subprocess, requests, urllib3
urllib3.disable_warnings()
sys.path.insert(0, str(Path(__file__).parent))
from events import events, check
HEC = os.environ.get("SPLUNK_HEC") or "http://%s:8088" % subprocess.check_output(
    ["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
     os.environ.get("SPLUNK_CONTAINER", "splunk")]).decode().strip()
API = f"https://localhost:8089"; AUTH = ("admin", os.environ.get("SPLUNK_PASSWORD", "EmThreat-test-1"))
s = requests.Session(); s.trust_env = False; s.verify = False; s.auth = AUTH
# HEC: enable and create a token
s.post(f"{API}/servicesNS/nobody/splunk_httpinput/data/inputs/http/http", data={"disabled": "0", "enableSSL": "0"})
r = s.post(f"{API}/servicesNS/nobody/splunk_httpinput/data/inputs/http", data={"name": "emt", "index": "emt", "output_mode": "json"})
r = s.get(f"{API}/servicesNS/nobody/splunk_httpinput/data/inputs/http/emt", params={"output_mode": "json"})
token = r.json()["entry"][0]["content"]["token"]
# A fresh index per run, so re-runs do not double the counts
s.delete(f"{API}/services/data/indexes/emt")
time.sleep(3)
s.post(f"{API}/services/data/indexes", data={"name": "emt"}).raise_for_status()
s.post(f"{API}/servicesNS/nobody/splunk_httpinput/data/inputs/http/emt", data={"indexes": "emt", "index": "emt"})
payload = "".join(json.dumps({"time": e["t"].timestamp(), "host": e["server"], "sourcetype": "_json", "index": "emt",
                              "event": ({"uri_path": e["path"], "method": e["method"], "status": e["status"], "clientip": e["src"]} if e.get("raw") else {"uri_path": e["path"], "http_method": e["method"], "status": e["status"], "src": e["src"], "dest": e["server"]})}) for e in events())
for attempt in range(20):
    try:
        r = requests.post(f"{HEC}/services/collector/event", data=payload, headers={"Authorization": f"Splunk {token}"}, timeout=10)
        if r.ok: break
        print(r.status_code, r.text)
    except requests.RequestException as error:
        print("waiting for HEC", error)
    time.sleep(3)
time.sleep(8)
q = json.load(open(str(Path(__file__).with_name('pack.json'))))["splunk"]
def run(search):
    r = s.post(f"{API}/services/search/jobs", data={"search": search, "exec_mode": "oneshot", "output_mode": "json", "count": 0})
    return r
n = run("search index=emt | stats count").json()
print("events in main:", n.get("results"))
r = run(q if q.lstrip().startswith(("search", "|")) else "search " + q)
if not r.ok:
    print(r.status_code, r.text[:2000]); sys.exit(1)
d = r.json()
for m in d.get("messages", []): print("MSG", m)
rows = d.get("results", [])
for row in rows: print("  ", {k: row.get(k) for k in ("finding", "dest", "emthreat_software", "requests", "recent_requests", "baseline_per_week", "change", "ok_2xx", "ok_post", "statuses")})
ok = check([(r["dest"], r["emthreat_software"], r["finding"]) for r in rows], "Splunk SPL")
sys.exit(0 if ok else 1)

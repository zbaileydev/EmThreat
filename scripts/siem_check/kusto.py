from pathlib import Path
import json, sys, requests
sys.path.insert(0, str(Path(__file__).parent))
from events import events, check
K = "http://localhost:8080"
s = requests.Session(); s.trust_env = False
def mgmt(csl):
    r = s.post(f"{K}/v1/rest/mgmt", json={"db": "NetDefaultDB", "csl": csl})
    if not r.ok: print(csl[:200], r.text[:1500]); sys.exit(1)
    return r.json()
def query(csl):
    r = s.post(f"{K}/v1/rest/query", json={"db": "NetDefaultDB", "csl": csl})
    if not r.ok: return None, r.text
    t = r.json()["Tables"][0]
    cols = [c["ColumnName"] for c in t["Columns"]]
    return [dict(zip(cols, row)) for row in t["Rows"]], None
ev = events()
# IIS table, columns as in the Log Analytics W3CIISLog schema
mgmt(".drop table W3CIISLog ifexists")
mgmt(".create table W3CIISLog (TimeGenerated:datetime, Computer:string, sSiteName:string, csMethod:string, csUriStem:string, scStatus:string, cIP:string)")
rows = "\n".join(",".join([e["t"].strftime("%Y-%m-%dT%H:%M:%S.%fZ"), e["server"], "Default Web Site", e["method"], e["path"], str(e["status"]), e["src"]]) for e in ev)
mgmt(".ingest inline into table W3CIISLog <|\n" + rows)
# ASIM: a stand-in for the _Im_WebSession parser with the ASIM WebSession columns it reads
mgmt(".drop table WebSessionRaw ifexists")
mgmt(".create table WebSessionRaw (TimeGenerated:datetime, Url:string, EventResultDetails:string, HttpRequestMethod:string, DstHostname:string, DstIpAddr:string, Dvc:string, SrcIpAddr:string)")
rows = "\n".join(",".join([e["t"].strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "https://" + e["server"] + ".example" + e["path"], str(e["status"]), e["method"], e["server"], "10.0.0.1", "waf1", e["src"]]) for e in ev)
mgmt(".ingest inline into table WebSessionRaw <|\n" + rows)
mgmt(".create-or-alter function _Im_WebSession(starttime:datetime=datetime(null), endtime:datetime=datetime(null)) { WebSessionRaw | where isnull(starttime) or TimeGenerated >= starttime | where isnull(endtime) or TimeGenerated <= endtime }")
pack = json.load(open(str(Path(__file__).with_name('pack.json'))))
ok = True
for fmt in ("sentinel", "sentinel-iis"):
    result, err = query(pack[fmt])
    if err:
        print(f"[{fmt}] ERROR", err[:2000]); ok = False; continue
    for r in result: print("  ", {k: r[k] for k in ("Finding", "Server", "Software", "Requests", "RecentRequests", "BaselinePerWeek", "Change", "Ok2xx", "OkPost")})
    ok &= check([(r["Server"], r["Software"], r["Finding"]) for r in result], f"Sentinel KQL {fmt}")
sys.exit(0 if ok else 1)

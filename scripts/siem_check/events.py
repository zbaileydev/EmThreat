from datetime import datetime, timezone, timedelta
NOW = datetime.now(timezone.utc)
def ev(server, days, method, path, status, src="192.0.2.10"):
    return {"t": NOW - timedelta(days=days), "server": server, "method": method, "path": path, "status": status, "src": src}
HOT = "/wp-content/plugins/hotform/inc/login.php"
PU = "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"
def events():
    e = []
    e += [ev("srv-a", 0.5 + i * 0.3, "POST", HOT, 200, f"198.51.100.{i}") for i in range(3)]
    e += [ev("srv-a", 1, "GET", HOT, 404)]
    e += [ev("srv-b", 10, "GET", PU, 200), ev("srv-b", 11, "GET", PU, 200)]
    e += [ev("srv-c", d, "GET", PU, 404) for d in (10, 17, 24, 31)]
    e += [ev("srv-c", 0.2 + i * 0.2, "GET", PU, 404, f"203.0.113.{i}") for i in range(12)]
    e += [ev("srv-d", 1, "GET", HOT, 404), ev("srv-d", 20, "GET", HOT, 404)]
    e += [ev("srv-e", 2, "GET", "/Vendor/PHPUnit/phpunit/x.php", 200)]
    e += [ev("srv-f", 40, "POST", HOT, 200)]
    # Raw access_combined style: no CIM dest/src/http_method fields (Splunk only)
    e += [dict(ev("srv-g", 1, "GET", PU, 200), raw=True)]
    for s in ("srv-a", "srv-b", "srv-c", "srv-d"):
        e += [ev(s, 1, "GET", "/index.php", 200), ev(s, 2, "GET", "/wp-content/plugins/other/a.php", 200)]
    return e
EXPECTED = {("srv-a", "hotform"): "critical", ("srv-b", "phpunit"): "high", ("srv-c", "phpunit"): "medium",
            ("srv-d", "hotform"): "low", ("srv-e", "phpunit"): "high", ("srv-g", "phpunit"): "high"}
def check(rows, label):
    """rows: list of (server, software, finding)"""
    got = {}
    for server, software, finding in rows:
        key = (server.split()[0], "hotform" if "hotform" in software.lower() else "phpunit" if "phpunit" in software.lower() else software)
        got[key] = finding.split(":")[0]
    ok = got == EXPECTED
    print(f"[{label}] {'PASS' if ok else 'FAIL'}")
    for k in sorted(set(got) | set(EXPECTED)):
        mark = "" if got.get(k) == EXPECTED.get(k) else "   <-- expected " + str(EXPECTED.get(k))
        print(f"   {k}: {got.get(k)}{mark}")
    return ok

"""Builds a hunt pack (PHPUnit and a new WordPress plugin) dated to now, saved as pack.json."""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from emthreat.analysis import Analysis
from emthreat.catalog import Catalog
from emthreat.hunt import build_pack
from emthreat.records import UrlRecord

NOW = datetime.now(timezone.utc)


def rec(url, days):
    return UrlRecord(url=url, submitted_at=NOW - timedelta(days=days), source="siem-check")


rows = [rec(f"http://old{d}.example/wp-content/plugins/oldplug/x/login.php", d) for d in range(120)]
for d in range(6):
    for k in range(3):
        rows.append(rec(f"http://p{d}-{k}.example/vendor/phpunit/phpunit/src/Util/verify.php", d))
        rows.append(rec(f"http://h{d}-{k}.example/wp-content/plugins/hotform/inc/login.php", d))
pack = build_pack(Analysis(rows, Catalog.load()), stack={"name": "Web", "software": ["wordpress", "phpunit"]},
                  elastic_index="logs-emt", splunk_index="emt")
out = Path(__file__).with_name("pack.json")
out.write_text(json.dumps(pack.render_all(), indent=1))
print(f"wrote {out}")

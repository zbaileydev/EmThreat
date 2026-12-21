'''
exports.py

Sends findings to the tools a team already uses, instead of rebuilding them:

- STIX 2.1 bundles for threat intelligence platforms (OpenCTI, TAXII
  servers): an indicator per phishing URL, an indicator per software with a
  URL pattern for its paths (what to block or hunt for), an infrastructure
  object per software ("sites compromised through X"), the known exploited
  CVEs as vulnerabilities, and the relationships between them,
- MISP events: url, domain and ip-dst attributes, the CVEs as vulnerability
  attributes, and TLP and EmThreat tags,
- blocklist CSV and a plain domain list for proxies, DNS firewalls and SOAR.

What goes in: URLs submitted in the window (or all time), optionally only
those credited to some software. Hosts and IPs a team triaged as benign
(an indicator ``host:example.com`` or ``ip:203.0.113.7`` with status benign)
are left out, so an export never blocks something the team cleared.
'''
import csv
import io
import json
import uuid
from datetime import datetime, timezone

from .catalog import split_path

FORMATS = ("stix", "misp", "blocklist", "domains")
TLP = ("clear", "green", "amber", "amber+strict", "red")
NAMESPACE = uuid.UUID("0d6a5f0e-3d1b-4b7e-9a51-2f3c1f6a7e21")
IDENTITY_ID = f"identity--{uuid.uuid5(NAMESPACE, 'emthreat')}"
# STIX 2.1 TLP 1.0 marking definitions (fixed ids from the specification).
TLP_MARKINGS = {
    "clear": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    "green": "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
    "amber": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
    "amber+strict": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
    "red": "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
}


class ExportError(ValueError):
    pass


def select(analysis, ids=None, all_time=False, triage=None):
    '''
    Returns (rows, software) for an export: Parsed rows (newest first) and
    {software id: [row indexes]} for the software involved.
    '''
    if ids:
        missing = [i for i in ids if i not in analysis.stats]
        if missing:
            raise ExportError(f"not seen in the data: {', '.join(missing)}")
    benign = _benign(triage)
    chosen = set()
    software = {}
    for sid, stat in analysis.stats.items():
        sw = analysis.catalog.get(sid)
        if sw is None or sw.kind in ("noise", "kit"):
            continue
        if ids and sid not in ids:
            continue
        for index in stat.urls:
            row = analysis.parsed[index]
            if not all_time and analysis.window_start and row.submitted_at <= analysis.window_start:
                continue
            if _is_benign(row, benign):
                continue
            chosen.add(index)
            software.setdefault(sid, []).append(index)
    if not ids:          # everything in the window, mapped or not
        for index, row in enumerate(analysis.parsed):
            if not all_time and analysis.window_start and row.submitted_at <= analysis.window_start:
                continue
            if not _is_benign(row, benign):
                chosen.add(index)
    rows = sorted((analysis.parsed[i] for i in chosen), key=lambda r: r.submitted_at, reverse=True)
    return rows, software


def _benign(triage):
    if triage is None:
        return set()
    return {item["key"].lower() for item in triage.list(kind="indicator", status="benign", limit=100000)}


def _is_benign(row, benign):
    if not benign:
        return False
    host = row.domain.lower()
    parts = host.split(".")
    hosts = {".".join(parts[i:]) for i in range(len(parts) - 1)}
    return any(f"host:{h}" in benign for h in hosts) or (row.ip and f"ip:{row.ip}" in benign)


def _software_of(analysis, software):
    by_row = {}
    for sid, indexes in software.items():
        sw = analysis.catalog.get(sid)
        for i in indexes:
            by_row.setdefault(id(analysis.parsed[i]), []).append(sw.name if sw else sid)
    return by_row


def _ts(moment):
    moment = moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _stix_str(text):
    return str(text).replace("\\", "\\\\").replace("'", "\\'")


def _sid(kind, *parts):
    return f"{kind}--{uuid.uuid5(NAMESPACE, '|'.join(str(p) for p in parts))}"


# ---- STIX 2.1 -----------------------------------------------------------------

def stix_bundle(analysis, rows, software, kev=None, tlp="amber", now=None):
    if tlp not in TLP:
        raise ExportError(f"tlp must be one of {', '.join(TLP)}")
    now = _ts(now or datetime.now(timezone.utc))
    marking = [TLP_MARKINGS[tlp]]
    base = {"spec_version": "2.1", "created": now, "modified": now, "created_by_ref": IDENTITY_ID,
            "object_marking_refs": marking}
    objects = [{"type": "identity", "spec_version": "2.1", "id": IDENTITY_ID, "created": now,
                "modified": now, "name": "EmThreat", "identity_class": "system",
                "description": "Phishing URL path analysis (https://github.com/zbaileydev/EmThreat)"}]
    names = _software_of(analysis, software)
    for row in rows:
        labels = names.get(id(row), [])
        desc = f"Phishing URL reported by {', '.join(row.sources) or 'a feed'}"
        if row.target:
            desc += f", imitating {row.target}"
        if labels:
            desc += f", on a site compromised through {', '.join(labels)}"
        objects.append({**base, "type": "indicator", "id": _sid("indicator", "url", row.url),
                        "name": f"Phishing URL on {row.domain}", "description": desc + ".",
                        "indicator_types": ["malicious-activity"],
                        "pattern": f"[url:value = '{_stix_str(row.url)}']", "pattern_type": "stix",
                        "valid_from": _ts(row.submitted_at)})
    for sid, indexes in software.items():
        sw = analysis.catalog.get(sid)
        name = sw.name if sw else sid
        infra_id = _sid("infrastructure", sid)
        objects.append({**base, "type": "infrastructure", "id": infra_id,
                        "name": f"Sites compromised through {name}",
                        "infrastructure_types": ["hosting-malware"],
                        "description": f"{len({analysis.parsed[i].domain for i in indexes})} domains "
                                       f"hosting phishing pages under {name} paths."})
        detail = analysis.detail(sid, samples=0) or {}
        paths = [p["pattern"] for p in detail.get("paths", [])[:10]]
        needles = sorted({"/".join(split_path(p)[:3]) for p in paths if p})
        if needles:
            pattern = " OR ".join(f"[url:value LIKE '%/{_stix_str(n)}/%']" for n in needles)
            ind_id = _sid("indicator", "paths", sid)
            first = min(analysis.parsed[i].submitted_at for i in indexes)
            objects.append({**base, "type": "indicator", "id": ind_id,
                            "name": f"Requests to {name} paths used in phishing",
                            "indicator_types": ["compromised"], "pattern": pattern,
                            "pattern_type": "stix", "valid_from": _ts(first)})
            objects.append({**base, "type": "relationship", "id": _sid("relationship", ind_id, infra_id),
                            "relationship_type": "indicates", "source_ref": ind_id,
                            "target_ref": infra_id})
        for row_index in indexes[:500]:
            ind = _sid("indicator", "url", analysis.parsed[row_index].url)
            objects.append({**base, "type": "relationship", "id": _sid("relationship", ind, infra_id),
                            "relationship_type": "indicates", "source_ref": ind,
                            "target_ref": infra_id})
        for entry in (kev.match(sw, analysis.catalog) if kev and sw else []):
            vuln_id = _sid("vulnerability", entry["cve"])
            if not any(o["id"] == vuln_id for o in objects):
                objects.append({**base, "type": "vulnerability", "id": vuln_id, "name": entry["cve"],
                                "description": entry["name"],
                                "external_references": [{"source_name": "cve",
                                                         "external_id": entry["cve"],
                                                         "url": entry["url"]}]})
            objects.append({**base, "type": "relationship", "id": _sid("relationship", infra_id, vuln_id),
                            "relationship_type": "has", "source_ref": infra_id, "target_ref": vuln_id})
    # Relationships to URLs outside the selection would dangle; drop them.
    ids = {o["id"] for o in objects}
    objects = [o for o in objects if o["type"] != "relationship"
               or (o["source_ref"] in ids and o["target_ref"] in ids)]
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}


# ---- MISP ----------------------------------------------------------------------

def misp_event(analysis, rows, software, kev=None, tlp="amber", title=None, now=None):
    if tlp not in TLP:
        raise ExportError(f"tlp must be one of {', '.join(TLP)}")
    now = now or datetime.now(timezone.utc)
    names = _software_of(analysis, software)
    attrs = []
    seen = set()

    def attr(kind, category, value, to_ids, comment="", first_seen=None):
        if (kind, value) in seen:
            return
        seen.add((kind, value))
        item = {"type": kind, "category": category, "value": value, "to_ids": to_ids,
                "comment": comment[:250], "uuid": str(uuid.uuid5(NAMESPACE, f"misp|{kind}|{value}"))}
        if first_seen is not None:
            item["first_seen"] = _ts(first_seen)
        attrs.append(item)

    for row in rows:
        via = names.get(id(row), [])
        comment = "phishing URL" + (f" via {', '.join(via)}" if via else "") + \
                  (f", target {row.target}" if row.target else "")
        attr("url", "Network activity", row.url, True, comment, row.submitted_at)
        attr("domain", "Network activity", row.domain, False, "host of a phishing URL")
        if row.ip:
            attr("ip-dst", "Network activity", row.ip, False,
                 f"hosting AS{row.asn} {row.as_name or ''}".strip() if row.asn else "hosting")
    for sid in software:
        sw = analysis.catalog.get(sid)
        for entry in (kev.match(sw, analysis.catalog) if kev and sw else []):
            attr("vulnerability", "External analysis", entry["cve"], False,
                 f"{sw.name}: {entry['name']} (CISA KEV)")
    tags = [{"name": f"tlp:{tlp}"}, {"name": "emthreat"}]
    tags += [{"name": f"emthreat:software=\"{sid}\""} for sid in sorted(software)][:20]
    info = title or (f"EmThreat: phishing on sites compromised through "
                     f"{', '.join(analysis.catalog.get(s).name for s in software if analysis.catalog.get(s))}"
                     if software else "EmThreat: phishing URLs")
    return {"Event": {"info": info[:250], "date": now.date().isoformat(), "threat_level_id": "2",
                      "analysis": "1", "distribution": "0", "published": False,
                      "uuid": str(uuid.uuid4()), "Tag": tags, "Attribute": attrs}}


# ---- blocklists -------------------------------------------------------------------

def blocklist_csv(analysis, rows, software):
    names = _software_of(analysis, software)
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["url", "domain", "ip", "asn", "country", "submitted_at", "target", "software", "feeds"])
    for r in rows:
        writer.writerow([_cell(v) for v in (r.url, r.domain, r.ip or "", r.asn or "", r.country or "",
                                            r.submitted_at.isoformat(), r.target,
                                            "; ".join(names.get(id(r), [])), " ".join(r.sources))])
    return out.getvalue()


def domain_list(rows):
    return "".join(d + "\n" for d in sorted({r.domain for r in rows}))


def _cell(value):
    text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@") else text


def render(fmt, analysis, ids=None, all_time=False, triage=None, kev=None, tlp="amber", title=None):
    '''Returns (text, media type, file name).'''
    if fmt not in FORMATS:
        raise ExportError(f"format must be one of {', '.join(FORMATS)}")
    rows, software = select(analysis, ids, all_time, triage)
    if fmt == "stix":
        return (json.dumps(stix_bundle(analysis, rows, software, kev, tlp), indent=1),
                "application/stix+json;version=2.1", "emthreat-stix.json")
    if fmt == "misp":
        return (json.dumps(misp_event(analysis, rows, software, kev, tlp, title), indent=1),
                "application/json", "emthreat-misp.json")
    if fmt == "blocklist":
        return blocklist_csv(analysis, rows, software), "text/csv", "emthreat-blocklist.csv"
    return domain_list(rows), "text/plain", "emthreat-domains.txt"

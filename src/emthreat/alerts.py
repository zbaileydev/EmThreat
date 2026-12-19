'''
alerts.py

Tells a team when software in one of their stacks turns new or emerging,
without anyone having to open the GUI. ``emthreat watch`` fetches the feeds
that are due, re-runs the analysis and sends one message per stack with what
changed, to Slack, Microsoft Teams (a Workflows webhook) or any webhook that
takes JSON. Run it from cron with ``--once``, or let it loop.

An item is alerted once per status: a plugin that turns emerging is
reported, then again only if it later goes quiet and comes back, or if its
distinct domains in the window at least double since the last alert. What
was sent is kept in ``alerts_state.json`` in the EmThreat home folder.

Destinations come from ``--notify`` or from the EMTHREAT_NOTIFY environment
variable (space separated), each written as ``kind:url``:

    slack:https://hooks.slack.com/services/...
    teams:https://prod-00.westus.logic.azure.com/workflows/...
    webhook:https://soar.example/hooks/emthreat

Webhook URLs are secrets; the environment variable keeps them out of shell
history and crontabs.
'''
import json
import os
from datetime import datetime, timezone
from pathlib import Path

import requests

from .hunt import HOT

KINDS = ("slack", "teams", "webhook")
STATE_FILE = "alerts_state.json"
TIMEOUT = 20


class AlertError(ValueError):
    pass


def parse_destination(text):
    kind, sep, url = text.strip().partition(":")
    kind = kind.lower()
    if not sep or kind not in KINDS:
        raise AlertError(f"notify target must look like slack:URL, teams:URL or webhook:URL, "
                         f"got {text.split(':', 1)[0]!r}")
    if not url.startswith("https://"):
        raise AlertError(f"{kind} webhook must be an https:// URL")
    return kind, url


def destinations(cli_values=(), env=None):
    env = os.environ if env is None else env
    values = list(cli_values or [])
    values += (env.get("EMTHREAT_NOTIFY") or "").split()
    return [parse_destination(v) for v in values if v.strip()]


def load_state(home):
    path = Path(home) / STATE_FILE
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def save_state(home, state):
    path = Path(home) / STATE_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=1, sort_keys=True), encoding="utf-8")
    tmp.replace(path)


def find_changes(analysis, stacks, state, statuses=HOT):
    '''
    Returns ({stack name: [row, ...]}, new_state). A row is a software row
    from the analysis (status, domains in the window, ...) that should be
    alerted for that stack.
    '''
    rows = analysis.software_rows()
    new_state = {}
    changes = {}
    for stack in stacks:
        picked = set(stack["software"])
        seen = state.get(stack["name"], {})
        kept = {}
        fresh = []
        for row in rows:
            if row["id"] not in picked and row["family"] not in picked:
                continue
            if row["status"] not in statuses:
                continue     # dropping out clears it, so a comeback alerts again
            last = seen.get(row["id"])
            if (last is None or last.get("status") != row["status"]
                    or row["recent_domains"] >= 2 * max(1, last.get("recent_domains", 0))):
                fresh.append(row)
                kept[row["id"]] = {"status": row["status"], "recent_domains": row["recent_domains"]}
            else:
                kept[row["id"]] = last
        new_state[stack["name"]] = kept
        # A platform turns emerging because its plugins do; report the plugins.
        fresh_children = {r["family"] for r in fresh if r["parent"]}
        fresh = [r for r in fresh if r["parent"] or r["id"] not in fresh_children]
        if fresh:
            changes[stack["name"]] = fresh
    return changes, new_state


def summary_lines(stack_name, rows, analysis):
    lines = []
    for r in rows:
        detail = analysis.detail(r["id"], samples=0) or {}
        paths = ", ".join("/" + p["pattern"] for p in detail.get("paths", [])[:3])
        refs = [x for x in detail.get("references", []) if x.get("url", "").startswith("https://")]
        line = (f"{r['name']}: {r['status']}, {r['recent_domains']} compromised domains in the last "
                f"{analysis.window_days} days (weekly average before: {r['baseline_avg']:.1f})")
        if paths:
            line += f". Paths: {paths}"
        if refs:
            line += f". {refs[0]['title']} {refs[0]['url']}"
        lines.append(line)
    return lines


def payload(kind, stack_name, rows, analysis):
    lines = summary_lines(stack_name, rows, analysis)
    title = f"EmThreat: {len(rows)} item(s) in stack '{stack_name}' turned new or emerging"
    hint = ("Hunt for them on your own servers: emthreat hunt --stack "
            + json.dumps(stack_name) + " (or the Hunt button in the GUI).")
    if kind == "slack":
        text = "*" + title + "*\n" + "\n".join("• " + _slack_escape(l) for l in lines) + "\n" + hint
        return {"text": text}
    if kind == "teams":
        body = [{"type": "TextBlock", "text": title, "weight": "Bolder", "wrap": True}]
        body += [{"type": "TextBlock", "text": "- " + l, "wrap": True} for l in lines]
        body.append({"type": "TextBlock", "text": hint, "wrap": True, "isSubtle": True})
        return {"type": "message", "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                        "type": "AdaptiveCard", "version": "1.4", "body": body}}]}
    return {
        "event": "emthreat.stack_alert",
        "sent_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "stack": stack_name,
        "window_days": analysis.window_days,
        "as_of": analysis.as_of.isoformat() if analysis.as_of else None,
        "items": [{k: r[k] for k in ("id", "name", "kind", "status", "recent_domains",
                                     "baseline_avg", "score", "domains", "first_seen", "last_seen")}
                  for r in rows],
        "summary": lines,
    }


def _slack_escape(text):
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def send(dests, changes, analysis, post=None):
    '''Sends every change to every destination. Returns a list of error strings.'''
    post = post or (lambda url, body: requests.post(url, json=body, timeout=TIMEOUT))
    errors = []
    for stack_name, rows in changes.items():
        for kind, url in dests:
            try:
                response = post(url, payload(kind, stack_name, rows, analysis))
                status = getattr(response, "status_code", 200)
                if status >= 300:
                    errors.append(f"{kind} webhook answered HTTP {status}")
            except requests.RequestException as error:
                errors.append(f"{kind} webhook failed: {type(error).__name__}")
    return errors

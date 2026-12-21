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

Tuning (``alerts.toml`` in the EmThreat folder, or the same names as
``emthreat watch`` options) keeps alerts few and worth reading, as the UAB
paper urged for IDS alerts:

    min_domains = 3            # ignore items with fewer domains in the window
    min_change = 2.0           # emerging must be at least this many times the baseline
    statuses = ["new", "emerging"]
    quiet_hours = "22:00-07:00"  # hold alerts, send them together when it ends
    digest = "08:00"           # or: one message a day at this time instead of as they come
    timezone = "Europe/London"

Items the team triaged as benign are never alerted again; every alert that
goes out is recorded on the item's triage history, which is how the time
from alert to decision is measured.
'''
import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, time as dtime, timedelta, timezone
from pathlib import Path

import requests

from .hunt import HOT

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    import tomli as tomllib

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


POLICY_FILE = "alerts.toml"
_HHMM = re.compile(r"([01]?\d|2[0-3]):([0-5]\d)")


def _parse_hhmm(text, what):
    m = _HHMM.fullmatch(str(text).strip())
    if not m:
        raise AlertError(f"{what} must be HH:MM, got {text!r}")
    return dtime(int(m.group(1)), int(m.group(2)))


@dataclass
class AlertPolicy:
    min_domains: int = 1
    min_change: float = 0.0
    statuses: tuple = HOT
    quiet_start: object = None
    quiet_end: object = None
    digest_at: object = None
    tz: object = timezone.utc
    notes: list = field(default_factory=list)
    report: dict = field(default_factory=dict)      # the [report] table, read by report.Schedule

    @classmethod
    def load(cls, home, overrides=None):
        '''Reads alerts.toml, then applies non-empty overrides (from the command line).'''
        values = {}
        path = Path(home) / POLICY_FILE
        if path.exists():
            try:
                with open(path, "rb") as fh:
                    values = tomllib.load(fh)
            except (OSError, tomllib.TOMLDecodeError) as error:
                raise AlertError(f"{path}: {error}") from None
        report = values.pop("report", {})
        if not isinstance(report, dict):
            raise AlertError("[report] in alerts.toml must be a table")
        values.update({k: v for k, v in (overrides or {}).items() if v not in (None, "", [])})
        policy = cls.from_values(values)
        policy.report = report
        return policy

    @classmethod
    def from_values(cls, values):
        unknown = set(values) - {"min_domains", "min_change", "statuses", "quiet_hours", "digest", "timezone"}
        if unknown:
            raise AlertError(f"unknown alert setting(s): {', '.join(sorted(unknown))}")
        policy = cls()
        try:
            policy.min_domains = max(1, int(values.get("min_domains", 1)))
            policy.min_change = max(0.0, float(values.get("min_change", 0)))
        except (TypeError, ValueError):
            raise AlertError("min_domains must be a whole number and min_change a number") from None
        statuses = values.get("statuses") or list(HOT)
        if isinstance(statuses, str):
            statuses = [s.strip() for s in statuses.split(",") if s.strip()]
        bad = [s for s in statuses if s not in ("new", "emerging", "active")]
        if bad:
            raise AlertError(f"statuses may be new, emerging and active, got {', '.join(bad)}")
        policy.statuses = tuple(statuses)
        if values.get("quiet_hours"):
            start, sep, end = str(values["quiet_hours"]).partition("-")
            if not sep:
                raise AlertError("quiet_hours must look like 22:00-07:00")
            policy.quiet_start = _parse_hhmm(start, "quiet_hours")
            policy.quiet_end = _parse_hhmm(end, "quiet_hours")
        if values.get("digest") and str(values["digest"]).lower() not in ("off", "no", "false"):
            policy.digest_at = _parse_hhmm(values["digest"], "digest")
        if values.get("timezone"):
            try:
                from zoneinfo import ZoneInfo
                policy.tz = ZoneInfo(str(values["timezone"]))
            except Exception:  # ZoneInfoNotFoundError, ValueError
                raise AlertError(f"unknown timezone {values['timezone']!r}") from None
        return policy

    def describe(self):
        parts = [f"statuses {', '.join(self.statuses)}"]
        if self.min_domains > 1:
            parts.append(f"at least {self.min_domains} domains")
        if self.min_change:
            parts.append(f"emerging at least x{self.min_change:g}")
        if self.quiet_start:
            parts.append(f"quiet {self.quiet_start:%H:%M}-{self.quiet_end:%H:%M}")
        if self.digest_at:
            parts.append(f"daily digest at {self.digest_at:%H:%M}")
        return "; ".join(parts) + f" ({self.tz})"

    def quiet(self, now):
        if self.quiet_start is None:
            return False
        t = now.astimezone(self.tz).time()
        if self.quiet_start <= self.quiet_end:
            return self.quiet_start <= t < self.quiet_end
        return t >= self.quiet_start or t < self.quiet_end

    def digest_due(self, now, last_sent):
        '''True once a day, at or after digest_at local time.'''
        if self.digest_at is None:
            return True
        local = now.astimezone(self.tz)
        due = datetime.combine(local.date(), self.digest_at, tzinfo=self.tz)
        if local < due:
            due -= timedelta(days=1)
        last = datetime.fromisoformat(last_sent) if last_sent else None
        return last is None or last < due

    def should_send(self, now, last_sent):
        if self.digest_at is not None:
            return self.digest_due(now, last_sent) and not self.quiet(now)
        return not self.quiet(now)


def plan(analysis, stacks, state, policy, now, triage=None):
    '''
    Applies the policy: finds changes, drops what the team cleared, holds
    them in quiet hours or until the digest. Returns (to_send, new_state):
    to_send is {stack: [rows]}, possibly empty; new_state is what to save
    once sending succeeded (or right away when nothing is sent).
    '''
    changes, seen = find_changes(analysis, stacks, state, policy.statuses,
                                 policy.min_domains, policy.min_change)
    cleared = set()
    if triage is not None:
        cleared = {k for k, (status, _) in triage.statuses("software").items() if status == "benign"}
    pending = {name: {r["id"]: r for r in rows} for name, rows in state.get("_pending", {}).items()}
    for name, rows in changes.items():
        for r in rows:
            pending.setdefault(name, {})[r["id"]] = r
    pending = {name: {i: r for i, r in rows.items() if i not in cleared}
               for name, rows in pending.items()}
    pending = {name: rows for name, rows in pending.items() if rows}
    new_state = {k: v for k, v in state.items() if not k.startswith("_")}
    new_state.update(seen)
    new_state["_last_sent"] = state.get("_last_sent")
    if pending and policy.should_send(now, state.get("_last_sent")):
        to_send = {name: list(rows.values()) for name, rows in pending.items()}
        new_state["_last_sent"] = now.isoformat()
        new_state["_pending"] = {}
        return to_send, new_state
    new_state["_pending"] = {name: list(rows.values()) for name, rows in pending.items()}
    return {}, new_state


def find_changes(analysis, stacks, state, statuses=HOT, min_domains=1, min_change=0.0):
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
            if row["recent_domains"] < min_domains:
                continue
            if row["status"] != "new" and row["score"] < min_change:
                continue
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
    title = f"EmThreat: {len(rows)} item(s) in stack '{stack_name}' need a look"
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

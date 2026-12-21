'''
report.py

The weekly email for leadership: the dashboard's charts as inline images
in an HTML email, with a plain-text part that carries every chart's title
and numbers, so it reads in any mail client and on a phone.

Mail goes out through an SMTP server given as a URL in EMTHREAT_SMTP:

    smtp://user:password@mail.example.com:587     STARTTLS (the default)
    smtps://user:password@mail.example.com:465    TLS from the start
    smtp://relay.internal:25?tls=off              plain, for an internal relay

The sender is EMTHREAT_MAIL_FROM (default: the SMTP user). Credentials
belong in the environment, not on the command line.

Scheduling: ``emthreat watch`` sends the report once a week when a
``[report]`` table in alerts.toml (or --report-day/--report-time/--report-to)
says when and to whom; ``emthreat report`` sends or saves one now.
'''
import html
import os
import smtplib
import ssl
from datetime import datetime, time, timedelta
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from urllib.parse import parse_qs, unquote, urlsplit

from . import dashboard

DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")


class ReportError(ValueError):
    pass


# ---- the message -------------------------------------------------------------------

def message(board, to, sender, subject=None):
    '''An EmailMessage with an HTML part (inline PNG charts) and a text part.'''
    if not to:
        raise ReportError("no recipients")
    subject = subject or (f"EmThreat weekly: {board['headline']['domains']} compromised domains, "
                          f"{board['from']} to {board['to']}")
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = ", ".join(to)
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain="emthreat.local")
    msg.set_content(text(board))
    images = []
    parts = []
    h = board["headline"]
    esc = html.escape
    parts.append(f"<h1 style='font:600 20px sans-serif;color:#191919'>EmThreat, {esc(board['from'])} to "
                 f"{esc(board['to'])}{' · stack ' + esc(board['stack']) if board['stack'] else ''}</h1>")
    parts.append(f"<p style='font:14px sans-serif;color:#191919'>{esc(_headline(h, board))}</p>")
    for c in board["charts"]:
        cid = make_msgid(domain="emthreat.local")
        images.append((cid, dashboard.png(c, dpi=100)))
        parts.append(f"<p><img src='cid:{cid[1:-1]}' alt='{esc(c['title'])}' width='800' "
                     f"style='max-width:100%;height:auto'></p>")
    parts.append("<p style='font:12px sans-serif;color:#666666'>Sent by EmThreat. Every chart names its feeds and "
                 "dates underneath. Open the Dashboard page for the numbers behind each chart.</p>")
    msg.add_alternative("<html><body>" + "".join(parts) + "</body></html>", subtype="html")
    html_part = msg.get_payload()[1]
    for cid, png in images:
        html_part.add_related(png, maintype="image", subtype="png", cid=cid)
    return msg


def _headline(h, board):
    parts = [f"{h['domains']} compromised domains and {h['urls']} phishing URLs in the period"]
    if h["stack_domains"] is not None:
        parts.append(f"{h['stack_domains']} ran software in stack {board['stack']}")
    if h["mapped_pct"] is not None:
        parts.append(f"{h['mapped_pct']}% of URLs mapped to known software")
    return "; ".join(parts) + "."


def text(board):
    lines = [f"EmThreat, {board['from']} to {board['to']}"
             + (f", stack {board['stack']}" if board["stack"] else ""), "",
             _headline(board["headline"], board), ""]
    for c in board["charts"]:
        lines.append(c["title"])
        for row in (c.get("rows") or [])[:5]:
            lines.append("  " + " | ".join("" if v is None else str(v) for v in row))
        lines.append("")
    return "\n".join(lines)


# ---- sending ------------------------------------------------------------------------

def smtp_settings(url=None):
    url = url or os.environ.get("EMTHREAT_SMTP", "")
    if not url:
        raise ReportError("set EMTHREAT_SMTP, e.g. smtp://user:password@mail.example.com:587")
    parts = urlsplit(url)
    if parts.scheme not in ("smtp", "smtps") or not parts.hostname:
        raise ReportError("EMTHREAT_SMTP must look like smtp://user:password@host:587 or smtps://...")
    query = parse_qs(parts.query)
    tls = query.get("tls", ["on"])[0].lower() not in ("off", "no", "0", "false")
    return {"host": parts.hostname, "port": parts.port or (465 if parts.scheme == "smtps" else 587),
            "ssl": parts.scheme == "smtps", "starttls": parts.scheme == "smtp" and tls,
            "user": unquote(parts.username or ""), "password": unquote(parts.password or "")}


def default_sender(settings=None):
    sender = os.environ.get("EMTHREAT_MAIL_FROM", "")
    if not sender and settings and "@" in settings["user"]:
        sender = settings["user"]
    if not sender:
        raise ReportError("set EMTHREAT_MAIL_FROM to the sender address")
    return sender


def send(msg, settings, timeout=30):
    context = ssl.create_default_context()
    if settings["ssl"]:
        server = smtplib.SMTP_SSL(settings["host"], settings["port"], timeout=timeout, context=context)
    else:
        server = smtplib.SMTP(settings["host"], settings["port"], timeout=timeout)
    try:
        if settings["starttls"]:
            server.starttls(context=context)
        if settings["user"]:
            server.login(settings["user"], settings["password"])
        server.send_message(msg)
    finally:
        try:
            server.quit()
        except smtplib.SMTPException:
            pass


# ---- schedule -----------------------------------------------------------------------

class Schedule:
    '''When the weekly report goes out: a weekday, a local time and recipients.'''

    def __init__(self, day="mon", at="08:00", to=(), stack="", tz=None):
        day = str(day).lower()[:3]
        if day not in DAYS:
            raise ReportError(f"report day must be one of {', '.join(DAYS)}")
        try:
            hour, minute = (int(x) for x in str(at).split(":"))
            self.at = time(hour, minute)
        except ValueError:
            raise ReportError("report time must look like 08:00") from None
        self.day = DAYS.index(day)
        if isinstance(to, str):
            to = [t.strip() for t in to.replace(";", ",").split(",") if t.strip()]
        bad = [t for t in to if "@" not in t]
        if bad:
            raise ReportError(f"not an email address: {', '.join(bad)}")
        self.to = list(to)
        self.stack = stack
        self.tz = tz

    @classmethod
    def from_values(cls, values, tz=None):
        if not values or not values.get("to"):
            return None
        unknown = set(values) - {"day", "time", "to", "stack"}
        if unknown:
            raise ReportError(f"unknown report setting(s): {', '.join(sorted(unknown))}")
        return cls(values.get("day", "mon"), values.get("time", "08:00"), values["to"],
                   values.get("stack", ""), tz)

    def describe(self):
        return f"weekly report {DAYS[self.day].title()} {self.at:%H:%M} to {', '.join(self.to)}"

    def due(self, now, last_sent):
        '''True once a week, at or after the day and time (local).'''
        local = now.astimezone(self.tz) if self.tz else now
        days_back = (local.weekday() - self.day) % 7
        slot = datetime.combine(local.date() - timedelta(days=days_back), self.at, tzinfo=local.tzinfo)
        if slot > local:
            slot -= timedelta(days=7)
        last = datetime.fromisoformat(last_sent) if last_sent else None
        return last is None or last < slot

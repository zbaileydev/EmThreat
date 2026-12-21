'''
briefs.py

One-click briefs to hand to someone who will not open EmThreat: a software
brief (what is being compromised, how fast, the exploits behind it, where it
is hosted, what the team decided and how to hunt for it) or a weekly brief
(what turned new or emerging, what touches each stack, newly exploited CVEs,
feed health and triage progress).

Both come as Markdown, with charts embedded as PNG data URIs so the file is
self-contained, or as PDF. Every chart's title states the finding with its
number, and its caption names the feeds and date range, so a chart forwarded
on its own still says where it came from.
'''
import base64
import io
import textwrap
from datetime import timedelta

HOT = ("new", "emerging")


class BriefError(ValueError):
    pass


# ---- charts ------------------------------------------------------------------------

def _chart_png(title, weeks, values, markers=(), caption=""):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig, ax = plt.subplots(figsize=(8, 2.8), dpi=110)
    xs = list(range(len(values)))
    ax.bar(xs, values, color="#257de0", width=0.8)
    ax.set_title(title, loc="left", fontsize=11, fontweight="bold")
    step = max(1, len(weeks) // 8)
    ax.set_xticks(xs[::step])
    ax.set_xticklabels([w.strftime("%b %d") for w in weeks][::step], fontsize=8)
    ax.tick_params(axis="y", labelsize=8)
    ax.spines[["top", "right"]].set_visible(False)
    ax.set_ylabel("domains", fontsize=8)
    for date, label in markers:
        for i, w in enumerate(weeks):
            if w <= date < w + timedelta(days=7):
                ax.axvline(i, color="#dc3c3d", linestyle="--", linewidth=1)
                ax.text(i + 0.1, max(values or [1]) * 0.95, label, color="#dc3c3d", fontsize=7)
                break
    if caption:
        fig.text(0.01, 0.01, caption, fontsize=7, color="#666666")
    fig.tight_layout(rect=(0, 0.05, 1, 1))
    buf = io.BytesIO()
    fig.savefig(buf, format="png")
    plt.close(fig)
    return buf.getvalue()


def _caption(analysis):
    sources = sorted({s for r in analysis.parsed for s in r.sources})
    first = analysis.first.date().isoformat() if analysis.first else "?"
    last = analysis.as_of.date().isoformat() if analysis.as_of else "?"
    return f"Distinct domains per week. Feeds: {', '.join(sources) or 'none'}. Data {first} to {last}."


def _parse_date(text):
    from datetime import date
    try:
        return date.fromisoformat(str(text)[:10])
    except ValueError:
        return None


# ---- content ------------------------------------------------------------------------

class Brief:
    '''A brief as blocks: ("h1"|"h2"|"p"|"li"|"table"|"chart", payload).'''

    def __init__(self, title):
        self.title = title
        self.blocks = [("h1", title)]

    def add(self, kind, payload):
        self.blocks.append((kind, payload))

    def markdown(self):
        out = []
        for kind, payload in self.blocks:
            if kind == "h1":
                out += [f"# {payload}", ""]
            elif kind == "h2":
                out += [f"## {payload}", ""]
            elif kind == "p":
                out += [payload, ""]
            elif kind == "li":
                out += [f"- {x}" for x in payload] + [""]
            elif kind == "table":
                head, rows = payload
                out.append("| " + " | ".join(head) + " |")
                out.append("|" + "---|" * len(head))
                out += ["| " + " | ".join(_md_cell(c) for c in r) + " |" for r in rows]
                out.append("")
            elif kind == "chart":
                title, png = payload
                out += [f"![{title}](data:image/png;base64,{base64.b64encode(png).decode('ascii')})", ""]
        return "\n".join(out)

    def pdf(self):
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.image as mpimg
        import matplotlib.pyplot as plt
        from matplotlib.backends.backend_pdf import PdfPages
        buf = io.BytesIO()
        width, height = 8.27, 11.69            # A4 in inches
        margin, line = 0.6, 0.19
        with PdfPages(buf) as pdf:
            fig = page = None
            y = 0

            def new_page():
                nonlocal fig, y
                if fig is not None:
                    pdf.savefig(fig)
                    plt.close(fig)
                fig = plt.figure(figsize=(width, height))
                y = height - margin
                return fig

            def need(space):
                if fig is None or y - space < margin:
                    new_page()

            def text(s, size=9, weight="normal", indent=0.0, family="sans-serif", wrap=105):
                nonlocal y
                s = s.replace("**", "").replace("`", "")
                for chunk in textwrap.wrap(s, wrap) or [""]:
                    need(line * size / 9)
                    fig.text((margin + indent) / width, y / height, chunk, fontsize=size,
                             fontweight=weight, family=family, va="top")
                    y -= line * size / 9 * 1.05
            for kind, payload in self.blocks:
                if kind == "h1":
                    text(payload, 15, "bold", wrap=70)
                    y -= 0.1
                elif kind == "h2":
                    need(0.6)
                    y -= 0.12
                    text(payload, 11.5, "bold", wrap=85)
                elif kind == "p":
                    text(payload)
                    y -= 0.06
                elif kind == "li":
                    for item in payload:
                        lines = textwrap.wrap(item, 100) or [""]
                        text("•  " + lines[0])
                        for more in lines[1:]:
                            text(more, indent=0.18)
                    y -= 0.06
                elif kind == "table":
                    head, rows = payload
                    widths = [max(len(str(c)) for c in col) for col in zip(head, *rows)]
                    widths = [min(w, 48) for w in widths]
                    fmt_row = lambda r: "  ".join(str(c)[:w].ljust(w) for c, w in zip(r, widths))
                    text(fmt_row(head), 8, "bold", family="monospace", wrap=200)
                    for r in rows:
                        text(fmt_row(r), 8, family="monospace", wrap=200)
                    y -= 0.08
                elif kind == "chart":
                    _, png = payload
                    img = mpimg.imread(io.BytesIO(png), format="png")
                    h_in = (width - 2 * margin) * img.shape[0] / img.shape[1]
                    need(h_in + 0.1)
                    ax = fig.add_axes([margin / width, (y - h_in) / height,
                                       (width - 2 * margin) / width, h_in / height])
                    ax.imshow(img)
                    ax.axis("off")
                    y -= h_in + 0.15
            if fig is None:
                new_page()
            pdf.savefig(fig)
            plt.close(fig)
        return buf.getvalue()


def _md_cell(value):
    return str(value).replace("|", "\\|").replace("\n", " ")


def _defang(url):
    return url.replace("http", "hxxp", 1).replace(".", "[.]")


def software_brief(analysis, sid, kev=None, triage=None, feeds=None):
    detail = analysis.detail(sid, samples=10)
    if detail is None:
        raise BriefError(f"{sid} was not seen in the data")
    sw = analysis.catalog.get(sid)
    window = analysis.window_days
    change = detail["score"]
    title_finding = (f"{detail['name']}: {detail['recent_domains']} compromised domains in "
                     f"{window} days, x{change:.1f} the weekly average before")
    brief = Brief(f"EmThreat brief: {detail['name']}")
    as_of = analysis.as_of.date().isoformat() if analysis.as_of else ""
    brief.add("p", f"Status **{detail['status']}** as of {as_of}. {detail['recent_domains']} distinct "
                   f"compromised domains in the last {window} days against a weekly average of "
                   f"{detail['baseline_avg']:.1f} in the 8 weeks before; {detail['domains']} domains and "
                   f"{detail['urls']} URLs all time, first seen {detail['first_seen'][:10]}.")
    if detail.get("description"):
        brief.add("p", detail["description"])
    entries = kev.match(sw, analysis.catalog) if kev and sw else []
    weeks = analysis.weeks()
    markers = [(_parse_date(e["date_added"]), "KEV") for e in entries if e["match"] == "catalog"]
    markers = [(d, l) for d, l in markers if d]
    brief.add("chart", (title_finding, _chart_png(title_finding, weeks, detail["weekly"], markers,
                                                  _caption(analysis))))
    if triage is not None:
        item = triage.get("software", sid)
        brief.add("h2", "Team decision")
        if item and (item["status"] != "new" or item["notes"]):
            line = f"Status **{item['status']}**"
            if item["owner"]:
                line += f", owner {item['owner']}"
            line += f", updated {item['updated_at'][:10]}"
            if item["updated_by"]:
                line += f" by {item['updated_by']}"
            brief.add("p", line + ".")
            if item["tags"]:
                brief.add("p", "Tags: " + ", ".join(item["tags"]))
            if item["notes"]:
                brief.add("p", item["notes"])
        else:
            brief.add("p", "Not triaged yet.")
    brief.add("h2", "Exploit context")
    if entries:
        brief.add("table", (["CVE", "Vulnerability", "Added to KEV", "Ransomware", "Match"],
                            [[e["cve"], e["name"], e["date_added"], "known" if e["ransomware"] else "unknown",
                              e["match"]] for e in entries]))
    else:
        brief.add("p", "No known exploited CVEs in CISA KEV." if kev else "CISA KEV not downloaded.")
    refs = detail.get("references") or []
    if refs:
        brief.add("li", [f"{r['title']}" + (f" ({r['date']})" if r.get("date") else "")
                         + (f" {r['url']}" if r.get("url") else "") for r in refs])
    brief.add("h2", "Paths to hunt for")
    brief.add("p", "Search your web server logs for these paths, or run `emthreat hunt -s "
                   f"{sid}` for ready-made Splunk, Sentinel, Elastic, Sigma and YARA rules.")
    brief.add("table", (["Path", "Domains", "URLs"],
                        [["/" + p["pattern"], p["domains"], p["urls"]] for p in detail["paths"][:12]]))
    if detail["networks"]:
        brief.add("h2", "Where the compromised sites are hosted")
        brief.add("table", (["Network", "Domains"],
                            [[f"AS{n['asn']} {n['as_name']}".strip(), n["domains"]] for n in detail["networks"][:8]]))
    if detail["targets"]:
        brief.add("h2", "Brands imitated")
        brief.add("p", ", ".join(f"{t['target']} ({t['urls']})" for t in detail["targets"][:10]))
    brief.add("h2", "Recent examples (defanged)")
    brief.add("li", [f"{s['submitted_at'][:10]} {_defang(s['url'])}" for s in detail["samples"][:8]])
    _footer(brief, analysis, feeds)
    return brief


def week_brief(analysis, stacks=(), kev=None, triage=None, feeds=None):
    rows = analysis.software_rows()
    as_of = analysis.as_of.date().isoformat() if analysis.as_of else "no data"
    brief = Brief(f"EmThreat weekly brief, week to {as_of}")
    hot = [r for r in rows if r["status"] in HOT]
    summary = analysis.summary()
    brief.add("p", f"{summary['urls']} phishing URLs on {summary['domains']} domains in the history; "
                   f"{len(hot)} software turned new or emerging in the last {analysis.window_days} days.")
    if hot:
        top = sorted(hot, key=lambda r: -r["recent_domains"])[:10]
        lead = top[0]
        title = (f"{lead['name']}: {lead['recent_domains']} compromised domains this window, "
                 f"x{lead['score']:.1f} the weekly average before")
        brief.add("chart", (title, _chart_png(title, analysis.weeks(), lead["weekly"], (), _caption(analysis))))
        brief.add("h2", "New and emerging")
        brief.add("table", (["Software", "Status", "Domains in window", "Weekly average before", "KEV"],
                            [[r["name"], r["status"], r["recent_domains"], f"{r['baseline_avg']:.1f}",
                              _kev_text(kev, analysis, r["id"])] for r in top]))
    for stack in stacks:
        picked = set(stack["software"])
        mine = [r for r in rows if (r["id"] in picked or r["family"] in picked) and r["recent_domains"]]
        brief.add("h2", f"Stack: {stack['name']}")
        if not mine:
            brief.add("p", "Nothing from this stack appeared in the window.")
            continue
        brief.add("table", (["Software", "Status", "Domains in window", "Triage"],
                            [[r["name"], r["status"], r["recent_domains"], _triage_text(triage, r["id"])]
                             for r in mine[:15]]))
    if kev is not None:
        since = analysis.as_of.date() - timedelta(days=analysis.window_days) if analysis.as_of else None
        fresh = []
        for r in rows:
            sw = analysis.catalog.get(r["id"])
            for e in kev.match(sw, analysis.catalog) if sw else []:
                d = _parse_date(e["date_added"])
                if since and d and d > since:
                    fresh.append([r["name"], e["cve"], e["name"], e["date_added"]])
        brief.add("h2", "Newly known exploited CVEs for software in the data")
        if fresh:
            brief.add("table", (["Software", "CVE", "Vulnerability", "Added"], fresh[:15]))
        else:
            brief.add("p", "None added to CISA KEV in the window.")
    if triage is not None:
        counts = triage.counts()
        cov = triage.alert_coverage()
        brief.add("h2", "Triage")
        line = ", ".join(f"{n} {s}" for s, n in counts.items())
        if cov["alerted"]:
            line += f". {cov['triaged']} of {cov['alerted']} alerted items have a decision ({cov['share']:.0%})."
        brief.add("p", line)
    _footer(brief, analysis, feeds)
    return brief


def _kev_text(kev, analysis, sid):
    if kev is None:
        return ""
    s = kev.summary(analysis.catalog.get(sid), analysis.catalog)
    return f"{s['count']} (latest {s['latest_cve']})" if s else ""


def _triage_text(triage, sid):
    if triage is None:
        return ""
    item = triage.get("software", sid)
    if not item:
        return "new"
    return item["status"] + (f" ({item['owner']})" if item["owner"] else "")


def _footer(brief, analysis, feeds):
    brief.add("h2", "Sources")
    lines = [_caption(analysis).replace("Distinct domains per week. ", "")]
    for f in (feeds or {}).get("feeds", []):
        if f["status"] != "ok":
            lines.append(f"Feed {f['title']} is {f['status']}: {f['reason']}. Counts may be low.")
    brief.add("li", lines)

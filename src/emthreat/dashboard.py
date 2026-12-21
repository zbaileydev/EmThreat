'''
dashboard.py

The leadership dashboard: three answers each week. What is being attacked,
does it touch us, and how fast do we respond. Every chart from the
roadmap's "Leadership metrics and charts" section, for a date range and an
optional stack.

``build()`` returns the charts as data: a key, a title that states the
finding with its number, a caption naming the feeds and dates, and a table
(columns and rows) that is also the chart's accessible text. ``png()``
draws one chart with matplotlib; the GUI shows those images, the weekly
email embeds them and briefs include them, so a chart looks the same
everywhere it is forwarded.

Colour follows the dashboard's one rule: your stack is the accent blue and
everything else grey. Charts of several categories (feeds, triage outcomes)
use the fixed categorical order, never cycled, and fold the rest into
"Other".
'''
import io
from collections import Counter, defaultdict
from datetime import date, datetime, time, timedelta, timezone
from statistics import median

from .analysis import week_start
from .catalog import KIT, NOISE
from .detections import coverage as detection_coverage
from .lag import lags as lag_rows
from .lag import summary as lag_summary

ACCENT = "#257de0"
GREY = "#b3b3b3"
TEXT = "#191919"
MUTED = "#666666"
GRID = "#e6e6e6"
# Fixed categorical order (validated light-mode slots); never cycled.
SERIES = ("#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647")
OTHER = "#9e9e9e"
UP = "#ec4647"       # diverging: more compromised domains
DOWN = "#257de0"     # diverging: fewer
MAX_LINES = 5
MAX_FEEDS = 5

CHARTS = ("top_software", "stack_trend", "change", "hosting_asn", "hosting_country", "feeds",
          "mapping", "triage_time", "triage_outcomes", "detection", "lag")


class DashboardError(ValueError):
    pass


def _day(value, default):
    if value in (None, ""):
        return default
    if isinstance(value, date):
        return value
    try:
        return date.fromisoformat(str(value)[:10])
    except ValueError:
        raise DashboardError(f"not a date: {value!r} (use YYYY-MM-DD)") from None


def period(analysis, start=None, end=None, weeks=12):
    '''(start date, end date): default the last `weeks` weeks up to the data's end.'''
    last = analysis.as_of.date() if analysis.as_of else date.today()
    end = _day(end, last)
    start = _day(start, end - timedelta(days=7 * weeks - 1))
    if start > end:
        raise DashboardError("the start date is after the end date")
    return start, end


def _weeks(start, end):
    out, w = [], week_start_d(start)
    while w <= end:
        out.append(w)
        w += timedelta(days=7)
    return out


def week_start_d(day):
    return day - timedelta(days=day.weekday())


def _pct(a, b):
    return None if not b else round(100.0 * (a - b) / b)


def build(analysis, start=None, end=None, stack=None, triage=None, detections=None, kev=None):
    '''
    The dashboard as data. `stack` is {"name", "software": [ids]} or None.
    `triage` (Triage), `detections` (Detections) and `kev` (KevCatalog) are
    optional; charts that need them say so in their title when missing.
    '''
    start, end = period(analysis, start, end)
    lo = datetime.combine(start, time.min, tzinfo=timezone.utc)
    hi = datetime.combine(end, time.max, tzinfo=timezone.utc)
    weeks = _weeks(start, end)
    picked = set(stack["software"]) if stack else set()
    stack_name = stack["name"] if stack else ""
    rows = [(i, r) for i, r in enumerate(analysis.parsed) if lo <= r.submitted_at <= hi]
    sources = sorted({s for _, r in rows for s in r.sources})
    span = f"{start:%b %d, %Y} to {end:%b %d, %Y}"
    caption = f"Feeds: {', '.join(sources) or 'none'}. {span}."
    in_rows = {i for i, _ in rows}

    def in_stack(sid):
        if not picked:
            return False
        sw = analysis.catalog.get(sid)
        return sid in picked or (sw is not None and sw.family in picked)

    # Distinct domains per software in the period, and per week.
    per_sw = {}
    per_sw_week = {}
    for sid, stat in analysis.stats.items():
        sw = analysis.catalog.get(sid)
        if sw is None or sw.kind in (NOISE, KIT):
            continue
        idx = stat.urls & in_rows
        if not idx:
            continue
        per_sw[sid] = {analysis.parsed[i].domain for i in idx}
        wk = defaultdict(set)
        for i in idx:
            r = analysis.parsed[i]
            wk[week_start(r.submitted_at)].add(r.domain)
        per_sw_week[sid] = {w: len(d) for w, d in wk.items()}

    def name(sid):
        sw = analysis.catalog.get(sid)
        return sw.name if sw else sid

    charts = []

    # 1. Top 10 exploited software.
    # A family (WordPress plugins) and its children (one plugin) both appear:
    # the family is the total, the child says which one.
    top = sorted(per_sw.items(), key=lambda kv: (-len(kv[1]), name(kv[0])))[:10]
    if top:
        lead = top[0]
        title = f"{name(lead[0])}: {len(lead[1])} compromised domains, the most in the period"
    else:
        title = "No software mapped in the period"
    charts.append({"key": "top_software", "kind": "hbar", "title": title, "caption": caption,
                   "columns": ["Software", "Domains", "In your stack"],
                   "rows": [[name(s), len(d), in_stack(s)] for s, d in top],
                   "ids": [s for s, _ in top]})

    # 2. Weekly trend for the stack (or the top 5 without one), with KEV and disclosure dates.
    if picked:
        trend_ids = [s for s in sorted(per_sw, key=lambda s: -len(per_sw[s])) if in_stack(s)
                     and (s in picked or analysis.catalog.get(s).is_family is False)]
        trend_ids = [s for s in trend_ids if s in picked] or trend_ids
    else:
        trend_ids = [s for s, _ in top]
    trend_ids = trend_ids[:MAX_LINES]
    markers = []
    lag_by_id = {r["id"]: r for r in lag_rows(analysis, kev, ids=trend_ids)} if trend_ids else {}
    for sid in trend_ids:
        lr = lag_by_id.get(sid) or {}
        for label, value in (("KEV", lr.get("kev_added")), ("disclosed", lr.get("disclosure"))):
            d = _day(value, None) if value else None
            if d and start <= d <= end:
                markers.append({"date": d.isoformat(), "label": f"{name(sid)} {label}"})
    series = [{"id": s, "name": name(s), "values": [per_sw_week.get(s, {}).get(w, 0) for w in weeks]}
              for s in trend_ids]
    if series:
        best = max(series, key=lambda s: s["values"][-1] if s["values"] else 0)
        last, prev = best["values"][-1], (best["values"][-2] if len(best["values"]) > 1 else 0)
        change = _pct(last, prev) if prev >= 5 else None
        trend_title = (f"{best['name']}: {last} domains in the last week, "
                       + (f"{'up' if change >= 0 else 'down'} {abs(change)}% on the week before"
                          if change is not None else f"{prev} the week before"))
    else:
        trend_title = f"Nothing from {'stack ' + stack_name if stack_name else 'the catalog'} seen in the period"
    charts.append({"key": "stack_trend", "kind": "lines", "title": trend_title,
                   "caption": f"Distinct domains per week{' for stack ' + stack_name if stack_name else ', top 5 software'}. {caption}",
                   "weeks": [w.isoformat() for w in weeks], "series": series, "markers": markers,
                   "columns": ["Week"] + [s["name"] for s in series],
                   "rows": [[w.isoformat()] + [s["values"][i] for s in series] for i, w in enumerate(weeks)]})

    # 3. Emerging vs established: last week against the week before.
    if len(weeks) >= 2:
        w1, w0 = weeks[-1], weeks[-2]
        changes = []
        for sid, wk in per_sw_week.items():
            a, b = wk.get(w1, 0), wk.get(w0, 0)
            if a or b:
                changes.append((sid, a - b, a, b))
        changes.sort(key=lambda c: (-abs(c[1]), name(c[0])))
        changes = sorted(changes[:10], key=lambda c: c[1], reverse=True)
        rising = [c for c in changes if c[1] > 0]
        if rising:
            c = rising[0]
            ch_title = f"{name(c[0])} rose most: {c[3]} to {c[2]} domains week on week"
        else:
            ch_title = "Nothing rose week on week"
        charts.append({"key": "change", "kind": "diverging", "title": ch_title,
                       "caption": f"Change in distinct domains, week of {w1:%b %d} against week of {w0:%b %d}. {caption}",
                       "columns": ["Software", "Change", "This week", "Week before", "In your stack"],
                       "rows": [[name(s), d, a, b, in_stack(s)] for s, d, a, b in changes]})

    # 4. Hosting concentration.
    by_domain = {}
    for _, r in rows:
        by_domain.setdefault(r.domain, r)
    asn = Counter()
    as_names = {}
    country = Counter()
    for r in by_domain.values():
        if r.asn is not None:
            asn[r.asn] += 1
            if r.as_name:
                as_names[r.asn] = r.as_name
        if r.country:
            country[r.country] += 1
    total_domains = len(by_domain)
    top_asn = asn.most_common(10)
    if top_asn:
        a, n = top_asn[0]
        asn_title = (f"AS{a} {as_names.get(a, '')}".strip()
                     + f" hosts {n} of {total_domains} compromised domains ({round(100 * n / total_domains)}%)")
    else:
        asn_title = "No network data in the period (run enrichment or use feeds that give ASNs)"
    charts.append({"key": "hosting_asn", "kind": "hbar", "title": asn_title, "caption": caption,
                   "columns": ["Network", "Domains", "In your stack"],
                   "rows": [[f"AS{a} {as_names.get(a, '')}".strip(), n, False] for a, n in top_asn]})
    top_cc = country.most_common(10)
    if top_cc:
        c, n = top_cc[0]
        cc_title = f"{c} hosts {n} of {total_domains} compromised domains ({round(100 * n / total_domains)}%)"
    else:
        cc_title = "No country data in the period"
    charts.append({"key": "hosting_country", "kind": "hbar", "title": cc_title, "caption": caption,
                   "columns": ["Country", "Domains", "In your stack"],
                   "rows": [[c, n, False] for c, n in top_cc]})

    # 5. Feed contribution and overlap.
    per_feed = defaultdict(Counter)
    url_feeds = defaultdict(set)
    for _, r in rows:
        w = week_start(r.submitted_at)
        for s in r.sources:
            per_feed[s][w] += 1
        url_feeds[r.url].update(r.sources)
    feed_order = sorted(per_feed, key=lambda f: -sum(per_feed[f].values()))
    shown = feed_order[:MAX_FEEDS]
    feed_series = [{"name": f, "values": [per_feed[f].get(w, 0) for w in weeks]} for f in shown]
    rest = feed_order[MAX_FEEDS:]
    if rest:
        feed_series.append({"name": "Other", "values": [sum(per_feed[f].get(w, 0) for f in rest)
                                                         for w in weeks]})
    multi = sum(1 for f in url_feeds.values() if len(f) > 1)
    overlap = round(100 * multi / len(url_feeds)) if url_feeds else 0
    if feed_order:
        f0 = feed_order[0]
        share = round(100 * sum(per_feed[f0].values()) / max(1, sum(sum(c.values()) for c in per_feed.values())))
        feeds_title = f"{f0} gives {share}% of reports; {overlap}% of URLs came from more than one feed"
    else:
        feeds_title = "No feed data in the period"
    charts.append({"key": "feeds", "kind": "stacked", "title": feeds_title,
                   "caption": f"URLs reported per feed per week. {caption}",
                   "weeks": [w.isoformat() for w in weeks], "series": feed_series,
                   "overlap_pct": overlap,
                   "columns": ["Week"] + [s["name"] for s in feed_series],
                   "rows": [[w.isoformat()] + [s["values"][i] for s in feed_series] for i, w in enumerate(weeks)]})

    # 6. Mapping coverage.
    unmatched = set(analysis.unmatched)
    mapped = Counter()
    total = Counter()
    for i, r in rows:
        w = week_start(r.submitted_at)
        total[w] += 1
        if i not in unmatched:
            mapped[w] += 1
    share_weeks = [round(100 * mapped[w] / total[w], 1) if total[w] else None for w in weeks]
    all_mapped = sum(mapped.values())
    all_total = sum(total.values())
    overall = round(100 * all_mapped / all_total, 1) if all_total else None
    charts.append({"key": "mapping", "kind": "line", "unit": "%",
                   "title": (f"{overall}% of phishing URLs map to known software (target: over 60%)"
                             if overall is not None else "No URLs in the period"),
                   "caption": f"Share of URLs per week whose path maps to catalog software. {caption}",
                   "weeks": [w.isoformat() for w in weeks], "values": share_weeks, "target": 60,
                   "columns": ["Week", "Mapped %", "URLs"],
                   "rows": [[w.isoformat(), share_weeks[i], total[w]] for i, w in enumerate(weeks)]})

    # 7 and 8. Triage speed and outcomes, from alerts in the period.
    if triage is not None:
        alerted = [i for i in triage.list(limit=100000) if i["first_alert_at"]]
        by_week_hours = defaultdict(list)
        outcomes = defaultdict(Counter)
        for item in alerted:
            at = datetime.fromisoformat(item["first_alert_at"])
            if not (lo <= at <= hi):
                continue
            w = week_start(at)
            outcomes[w][item["status"]] += 1
            if item["triaged_at"]:
                hours = (datetime.fromisoformat(item["triaged_at"]) - at).total_seconds() / 3600
                by_week_hours[w].append(max(0.0, hours))
        stats = []
        for w in weeks:
            hrs = by_week_hours.get(w, [])
            stats.append({"week": w.isoformat(), "median": round(median(hrs), 1) if hrs else None,
                          "min": round(min(hrs), 1) if hrs else None,
                          "max": round(max(hrs), 1) if hrs else None, "n": len(hrs)})
        all_hours = [h for v in by_week_hours.values() for h in v]
        tt_title = (f"Median time from alert to a decision: {round(median(all_hours), 1)} hours "
                    f"over {len(all_hours)} alerts" if all_hours
                    else "No alerts got a decision in the period")
        charts.append({"key": "triage_time", "kind": "band", "title": tt_title,
                       "caption": f"Hours from an alert to its first triage status, by alert week: median, with fastest and slowest. {span}.",
                       "weeks": [w.isoformat() for w in weeks], "stats": stats,
                       "columns": ["Week", "Median hours", "Fastest", "Slowest", "Alerts decided"],
                       "rows": [[s["week"], s["median"], s["min"], s["max"], s["n"]] for s in stats]})
        order = ("actioned", "benign", "investigating", "new")
        out_series = [{"name": o, "values": [outcomes.get(w, Counter()).get(o, 0) for w in weeks]}
                      for o in order]
        n_alerts = sum(sum(c.values()) for c in outcomes.values())
        n_done = sum(c[o] for c in outcomes.values() for o in ("actioned", "benign", "investigating"))
        out_title = (f"{round(100 * n_done / n_alerts)}% of {n_alerts} alerts got a decision (target: over 80%)"
                     if n_alerts else "No alerts in the period")
        charts.append({"key": "triage_outcomes", "kind": "stacked", "title": out_title,
                       "caption": f"Alerts per week by their current triage status. {span}.",
                       "weeks": [w.isoformat() for w in weeks], "series": out_series,
                       "columns": ["Week"] + list(order),
                       "rows": [[w.isoformat()] + [s["values"][i] for s in out_series] for i, w in enumerate(weeks)]})

    # 9. Detection coverage.
    if detections is not None:
        cov = detection_coverage(analysis, detections, ids=picked or None)
        shown_rows = sorted(cov["rows"], key=lambda r: -r["recent_domains"])[:12]
        if cov["trending"]:
            det_title = (f"{cov['covered']} of {cov['trending']} trending software have a deployed detection; "
                         f"{cov['trending'] - cov['covered']} gaps on {cov['gap_domains']} domains this week")
        else:
            det_title = "Nothing trending in the last 7 days"
        charts.append({"key": "detection", "kind": "coverage", "title": det_title,
                       "caption": f"New, emerging or active software in the 7 days to {analysis.as_of:%b %d, %Y}"
                                  f"{' in stack ' + stack_name if stack_name else ''}, by domains. "
                                  "Blue: a detection is deployed. Orange: a gap." if analysis.as_of else "",
                       "columns": ["Software", "Domains (7 days)", "Detection"],
                       "rows": [[r["name"], r["recent_domains"],
                                 ", ".join(f"{d['name']} ({d['platform']})" for d in r["detections"]) or ""]
                                for r in shown_rows],
                       "covered": [r["covered"] for r in shown_rows],
                       "summary": {k: cov[k] for k in ("trending", "covered", "share", "gap_domains")}})

    # 10. Disclosure-to-attack lag.
    lr = lag_rows(analysis, kev, ids=list(picked) if picked else None)
    measured = [r for r in lr if r["lag_days"] is not None or r["lead_days"] is not None][:15]
    ls = lag_summary(lr)
    if ls["median_lag_days"] is not None:
        lag_title = f"Median {ls['median_lag_days']:g} days from disclosure to the first attack wave ({ls['measured']} software)"
    elif ls["median_lead_days"] is not None:
        lag_title = (f"Feeds showed the wave before CISA KEV for {ls['ahead_of_kev']} of {ls['with_kev']} software "
                     f"(median {ls['median_lead_days']:g} days)")
    else:
        lag_title = "No disclosure dates in reach of the history yet"
    charts.append({"key": "lag", "kind": "dots", "title": lag_title,
                   "caption": "Days from the earliest advisory to the first wave (3+ domains, twice the 8 weeks before); "
                              "and days the wave came before its CISA KEV listing. All history.",
                   "columns": ["Software", "Disclosed", "First wave", "Days to wave", "KEV added", "Days ahead of KEV"],
                   "rows": [[r["name"], r["disclosure"] or "", r["first_wave"] or r["kev_wave"] or "", r["lag_days"],
                             r["kev_added"] or "", r["lead_days"]] for r in measured],
                   "summary": ls})

    headline = {
        "domains": total_domains, "urls": len(rows),
        "stack_domains": len({d for s, ds in per_sw.items() if in_stack(s) for d in ds}) if picked else None,
        "mapped_pct": overall,
    }
    return {"from": start.isoformat(), "to": end.isoformat(), "stack": stack_name,
            "sources": sources, "headline": headline, "charts": charts}


def chart(board, key):
    for c in board["charts"]:
        if c["key"] == key:
            return c
    raise DashboardError(f"no chart {key!r}")


# ---- drawing ---------------------------------------------------------------------

def _setup():
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({"font.size": 8, "axes.edgecolor": GRID, "axes.labelcolor": MUTED,
                         "xtick.color": MUTED, "ytick.color": MUTED, "text.color": TEXT})
    return plt


def _frame(ax):
    ax.spines[["top", "right", "left"]].set_visible(False)
    ax.spines["bottom"].set_color(GRID)
    ax.tick_params(length=0)
    ax.set_axisbelow(True)


def _wrap(text, width=95):
    import textwrap
    return "\n".join(textwrap.wrap(text, width))


def _week_ticks(ax, weeks, xs):
    step = max(1, len(weeks) // 7)
    ax.set_xticks(xs[::step])
    ax.set_xticklabels([date.fromisoformat(w).strftime("%b %d") for w in weeks][::step])


def png(c, dpi=110, width=8.0):
    '''Draws one chart dict from build() as PNG bytes.'''
    plt = _setup()
    kind = c["kind"]
    n_rows = len(c.get("rows") or [])
    height = 3.0
    if kind in ("hbar", "diverging", "coverage"):
        height = max(2.2, 0.9 + 0.28 * max(1, n_rows))
    elif kind == "dots":
        height = max(2.6, 1.5 + 0.3 * max(1, n_rows))
    elif kind == "lines" and len(c.get("series") or []) > 1:
        height = 3.6
    fig, ax = plt.subplots(figsize=(width, height), dpi=dpi)
    _frame(ax)
    empty = not n_rows
    if kind == "hbar" and not empty:
        labels = [str(r[0]) for r in c["rows"]][::-1]
        values = [r[1] for r in c["rows"]][::-1]
        colors = [ACCENT if r[2] else GREY for r in c["rows"]][::-1]
        if not any(r[2] for r in c["rows"]):
            colors = [ACCENT] * len(values)       # one series: no "stack" to pick out
        ax.barh(range(len(values)), values, color=colors, height=0.6)
        ax.set_yticks(range(len(values)))
        ax.set_yticklabels([l if len(l) <= 42 else l[:40] + "…" for l in labels])
        for i, v in enumerate(values):
            ax.text(v, i, f" {v}", va="center", fontsize=7, color=TEXT)
        ax.xaxis.grid(True, color=GRID)
        ax.set_xlabel("distinct domains")
        if any(r[2] for r in c["rows"]):
            from matplotlib.patches import Patch
            ax.legend(handles=[Patch(color=ACCENT, label="your stack"), Patch(color=GREY, label="other")],
                      frameon=False, loc="lower right", fontsize=7)
    elif kind == "diverging" and not empty:
        labels = [str(r[0]) for r in c["rows"]][::-1]
        values = [r[1] for r in c["rows"]][::-1]
        ax.barh(range(len(values)), values, color=[UP if v > 0 else DOWN for v in values], height=0.6)
        ax.axvline(0, color=MUTED, linewidth=0.8)
        ax.set_yticks(range(len(values)))
        ax.set_yticklabels([l if len(l) <= 42 else l[:40] + "…" for l in labels])
        for i, v in enumerate(values):
            ax.text(v, i, f" {v:+d} " if v else " 0", va="center", ha="left" if v >= 0 else "right",
                    fontsize=7, color=TEXT)
        ax.xaxis.grid(True, color=GRID)
        ax.set_xlabel("change in distinct domains (red: more, blue: fewer)")
    elif kind == "lines" and c["series"]:
        xs = list(range(len(c["weeks"])))
        for i, s in enumerate(c["series"]):
            color = SERIES[i] if len(c["series"]) > 1 else ACCENT
            ax.plot(xs, s["values"], color=color, linewidth=2, label=s["name"][:40])
        top = max([max(s["values"]) for s in c["series"]] + [1])
        for j, m in enumerate(c["markers"]):
            d = date.fromisoformat(m["date"])
            for i, w in enumerate(c["weeks"]):
                wd = date.fromisoformat(w)
                if wd <= d < wd + timedelta(days=7):
                    ax.axvline(i, color=MUTED, linestyle="--", linewidth=0.8)
                    ax.text(i + 0.08, top * (0.97 - 0.09 * (j % 4)), m["label"], fontsize=6.5, color=MUTED)
                    break
        _week_ticks(ax, c["weeks"], xs)
        ax.yaxis.grid(True, color=GRID)
        ax.set_ylabel("distinct domains")
        ax.set_ylim(0, top * 1.1)
        if len(c["series"]) > 1:
            ax.legend(frameon=False, fontsize=7, loc="upper left", bbox_to_anchor=(0, -0.12),
                      ncol=min(3, len(c["series"])))
    elif kind == "stacked" and c["series"] and any(any(s["values"]) for s in c["series"]):
        xs = list(range(len(c["weeks"])))
        bottom = [0] * len(xs)
        palette = list(SERIES)
        for i, s in enumerate(c["series"]):
            color = OTHER if s["name"] == "Other" else palette[i]
            ax.bar(xs, s["values"], bottom=bottom, color=color, width=0.7, label=s["name"],
                   edgecolor="white", linewidth=1)
            bottom = [b + v for b, v in zip(bottom, s["values"])]
        _week_ticks(ax, c["weeks"], xs)
        ax.yaxis.grid(True, color=GRID)
        ax.legend(frameon=False, fontsize=7, loc="upper left", ncol=min(4, len(c["series"])))
        ax.set_ylim(0, max(bottom + [1]) * 1.25)
    elif kind == "line" and any(v is not None for v in c["values"]):
        xs = [i for i, v in enumerate(c["values"]) if v is not None]
        ys = [v for v in c["values"] if v is not None]
        ax.plot(xs, ys, color=ACCENT, linewidth=2, marker="o", markersize=3)
        if c.get("target") is not None:
            ax.axhline(c["target"], color=MUTED, linestyle="--", linewidth=0.8)
            ax.text(len(c["weeks"]) - 1, c["target"] - 6, f"target {c['target']}{c.get('unit', '')}",
                    fontsize=7, color=MUTED, ha="right")
        _week_ticks(ax, c["weeks"], list(range(len(c["weeks"]))))
        ax.set_ylim(0, 100)
        ax.yaxis.grid(True, color=GRID)
        ax.set_ylabel(c.get("unit", ""))
    elif kind == "band" and any(s["median"] is not None for s in c["stats"]):
        pts = [(i, s) for i, s in enumerate(c["stats"]) if s["median"] is not None]
        xs = [i for i, _ in pts]
        ax.fill_between(xs, [s["min"] for _, s in pts], [s["max"] for _, s in pts], color=ACCENT,
                        alpha=0.15, linewidth=0, label="fastest to slowest")
        ax.plot(xs, [s["median"] for _, s in pts], color=ACCENT, linewidth=2, marker="o", markersize=3,
                label="median")
        _week_ticks(ax, c["weeks"], list(range(len(c["weeks"]))))
        ax.yaxis.grid(True, color=GRID)
        ax.set_ylabel("hours")
        ax.set_ylim(bottom=0)
        ax.legend(frameon=False, fontsize=7, loc="upper left")
    elif kind == "coverage" and not empty:
        labels = [str(r[0]) for r in c["rows"]][::-1]
        values = [r[1] for r in c["rows"]][::-1]
        covered = c["covered"][::-1]
        ax.barh(range(len(values)), values, color=[SERIES[0] if k else SERIES[1] for k in covered], height=0.6)
        ax.set_yticks(range(len(values)))
        ax.set_yticklabels([l if len(l) <= 42 else l[:40] + "…" for l in labels])
        for i, (v, k) in enumerate(zip(values, covered)):
            ax.text(v, i, f" {v} · {'covered' if k else 'gap'}", va="center", fontsize=7, color=TEXT)
        ax.xaxis.grid(True, color=GRID)
        ax.set_xlabel("distinct domains in the last 7 days")
        from matplotlib.patches import Patch
        ax.legend(handles=[Patch(color=SERIES[0], label="detection deployed"),
                           Patch(color=SERIES[1], label="gap")], frameon=False, loc="lower right", fontsize=7)
    elif kind == "dots" and not empty:
        labels = [str(r[0]) for r in c["rows"]][::-1]
        lag_v = [r[3] for r in c["rows"]][::-1]
        lead_v = [r[5] for r in c["rows"]][::-1]
        ys = range(len(labels))
        if any(v is not None for v in lag_v):
            ax.scatter([v for v in lag_v if v is not None], [y for y, v in zip(ys, lag_v) if v is not None],
                       color=SERIES[0], s=36, label="days from disclosure to first wave", zorder=3,
                       edgecolors="white", linewidths=1)
        if any(v is not None for v in lead_v):
            ax.scatter([v for v in lead_v if v is not None], [y for y, v in zip(ys, lead_v) if v is not None],
                       color=SERIES[1], s=36, marker="D", label="days the wave came before KEV (negative: after)",
                       zorder=3, edgecolors="white", linewidths=1)
        ax.axvline(0, color=MUTED, linewidth=0.8)
        ax.set_yticks(list(ys))
        ax.set_yticklabels([l if len(l) <= 42 else l[:40] + "…" for l in labels])
        ax.xaxis.grid(True, color=GRID)
        ax.set_xlabel("days")
        ax.set_ylim(-0.7, len(labels) - 0.3)
        ax.legend(frameon=False, fontsize=7, loc="upper left", bbox_to_anchor=(0, -0.35), ncol=2)
    else:
        ax.axis("off")
        ax.text(0.5, 0.5, "No data for this chart in the period", ha="center", va="center", color=MUTED)
    ax.set_title(_wrap(c["title"], 90), loc="left", fontsize=10, fontweight="bold", color=TEXT)
    if c.get("caption"):
        fig.text(0.01, 0.01, _wrap(c["caption"], 130), fontsize=6.5, color=MUTED, va="bottom")
    lines = 1 + _wrap(c.get("caption", ""), 130).count("\n")
    fig.tight_layout(rect=(0, 0.04 + 0.11 * lines / height, 1, 1))
    buf = io.BytesIO()
    fig.savefig(buf, format="png", facecolor="white")
    plt.close(fig)
    return buf.getvalue()


def brief(board):
    '''The dashboard as a Brief (Markdown or PDF), for downloads and the weekly email.'''
    from .briefs import Brief
    title = f"EmThreat leadership dashboard, {board['from']} to {board['to']}"
    if board["stack"]:
        title += f", stack {board['stack']}"
    b = Brief(title)
    h = board["headline"]
    parts = [f"{h['domains']} compromised domains and {h['urls']} phishing URLs in the period"]
    if h["stack_domains"] is not None:
        parts.append(f"{h['stack_domains']} of the domains ran software in stack {board['stack']}")
    if h["mapped_pct"] is not None:
        parts.append(f"{h['mapped_pct']}% of URLs mapped to known software")
    b.add("p", "; ".join(parts) + ".")
    sections = (("What is being attacked", ("top_software", "stack_trend", "change", "lag")),
                ("Where it is hosted", ("hosting_asn", "hosting_country")),
                ("How fast we respond", ("triage_time", "triage_outcomes", "detection")),
                ("Data quality", ("feeds", "mapping")))
    keys = {c["key"]: c for c in board["charts"]}
    for heading, wanted in sections:
        present = [keys[k] for k in wanted if k in keys]
        if not present:
            continue
        b.add("h2", heading)
        for c in present:
            b.add("chart", (c["title"], png(c)))
    return b

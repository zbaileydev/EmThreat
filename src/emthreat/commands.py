'''
commands.py

Command-line entry points for roadmap phase 3: dashboard, report, kits,
detections, lag and share. They are registered in cli.SUBCOMMANDS.
'''
import argparse
import json
import os
import sys


def _cli():
    from . import cli
    return cli


def _err(message):
    print(f"emthreat: error: {message}", file=sys.stderr)
    return 2


def _stack(home, name):
    from .stacks import find_stack, load_stacks
    if not name:
        return None
    stack = find_stack(load_stacks(home), name)
    if stack is None:
        raise ValueError(f"no stack named {name!r}")
    return stack


def _board(args, home, analysis=None):
    from .dashboard import build
    from .detections import Detections
    from .exploits import load_kev
    cli = _cli()
    analysis = analysis or cli.load_analysis(home, 7)
    store = cli.open_store(home)
    try:
        return build(analysis, args.start, args.end, _stack(home, args.stack), store.triage,
                     Detections(store.db), load_kev(home))
    finally:
        store.close()


def _period_args(parser):
    parser.add_argument('--from', dest="start", help="First day, YYYY-MM-DD (default: 12 weeks before the end).")
    parser.add_argument('--to', dest="end", help="Last day, YYYY-MM-DD (default: the newest data).")
    parser.add_argument('--stack', help="Highlight and filter to this stack.")


# ---- dashboard and report ------------------------------------------------------------

def dashboard_main(argv):
    from .dashboard import DashboardError, brief, png
    cli = _cli()
    parser = argparse.ArgumentParser(
        prog="emthreat dashboard",
        description="Write the leadership dashboard: Markdown or PDF (by the extension of -o), "
                    "or one PNG per chart into a folder (--png-dir).")
    parser.add_argument('-o', '--output', help="File to write: .md or .pdf.")
    parser.add_argument('--png-dir', help="Folder for one PNG per chart.")
    parser.add_argument('--json', action='store_true', help="Print the chart data as JSON.")
    _period_args(parser)
    cli.home_arg(parser)
    args = parser.parse_args(argv)
    if not (args.output or args.png_dir or args.json):
        parser.error("give -o FILE, --png-dir DIR or --json")
    home = cli.resolve_home(args.home)
    try:
        board = _board(args, home)
    except (DashboardError, ValueError) as error:
        return _err(error)
    if args.json:
        print(json.dumps(board, indent=1, default=str))
    if args.png_dir:
        os.makedirs(args.png_dir, exist_ok=True)
        for c in board["charts"]:
            with open(os.path.join(args.png_dir, f"{c['key']}.png"), "wb") as fh:
                fh.write(png(c, dpi=150))
        print(f"Wrote {len(board['charts'])} charts to {args.png_dir}.", file=sys.stderr)
    if args.output:
        b = brief(board)
        if args.output.lower().endswith(".pdf"):
            with open(args.output, "wb") as fh:
                fh.write(b.pdf())
        else:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(b.markdown())
        print(f"Wrote {b.title} to {args.output}.", file=sys.stderr)
    return 0


def report_main(argv):
    from .dashboard import DashboardError
    from .report import ReportError, default_sender, message, send, smtp_settings
    cli = _cli()
    parser = argparse.ArgumentParser(
        prog="emthreat report",
        description="Build the weekly leadership email now. --send mails it through EMTHREAT_SMTP; "
                    "-o saves it as .eml (open it in a mail client) or .html instead.")
    parser.add_argument('--mail-to', dest="recipients", action='append', default=[], help="Recipient (repeatable).")
    parser.add_argument('--send', action='store_true', help="Send it (needs EMTHREAT_SMTP and EMTHREAT_MAIL_FROM).")
    parser.add_argument('-o', '--output', help="Save as .eml or .html instead of sending.")
    _period_args(parser)
    cli.home_arg(parser)
    args = parser.parse_args(argv)
    if not args.send and not args.output:
        parser.error("give --send or -o FILE")
    home = cli.resolve_home(args.home)
    try:
        settings = smtp_settings() if args.send else None
        sender = default_sender(settings) if args.send else os.environ.get("EMTHREAT_MAIL_FROM", "emthreat@localhost")
        board = _board(args, home)
        msg = message(board, args.recipients or ["leadership@localhost"], sender)
    except (DashboardError, ReportError, ValueError) as error:
        return _err(error)
    if args.output:
        if args.output.lower().endswith(".html"):
            body = msg.get_body(("html",)).get_content()
            # Inline the images as data URIs so the file opens on its own.
            import base64
            for part in msg.walk():
                cid = part.get("Content-ID")
                if cid and part.get_content_type() == "image/png":
                    data = base64.b64encode(part.get_content()).decode("ascii")
                    body = body.replace(f"cid:{cid[1:-1]}", f"data:image/png;base64,{data}")
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(body)
        else:
            with open(args.output, "wb") as fh:
                fh.write(bytes(msg))
        print(f"Wrote the report to {args.output}.", file=sys.stderr)
    if args.send:
        if not args.recipients:
            return _err("give --mail-to for each recipient")
        try:
            send(msg, settings)
        except (OSError, Exception) as error:     # smtplib raises several unrelated types
            return _err(f"could not send: {error}")
        print(f"Sent the report to {', '.join(args.recipients)}.", file=sys.stderr)
    return 0


# ---- kits -------------------------------------------------------------------------

def kits_main(argv):
    from .kits import KitError, KitFiles, clusters
    cli = _cli()
    parser = argparse.ArgumentParser(
        prog="emthreat kits",
        description="Phishing-kit clusters: sites grouped by the kit's own path tree and by kit "
                    "file hashes. Confirm a cluster with: emthreat triage set kit KIT-ID --status actioned")
    sub = parser.add_subparsers(dest="action", required=True)
    list_p = sub.add_parser("list", help="List clusters, biggest first.")
    list_p.add_argument('--min-domains', type=cli.positive_int, default=3)
    list_p.add_argument('--json', action='store_true')
    show_p = sub.add_parser("show", help="Show one cluster.")
    show_p.add_argument("id")
    hash_p = sub.add_parser("hash", help="Record the MD5 and SHA-256 of a kit file downloaded from a URL.")
    hash_p.add_argument("--url", required=True, help="Where the file was found.")
    hash_p.add_argument("file")
    imp_p = sub.add_parser("import-hashes", help="Import a CSV with url and md5 and/or sha256 columns.")
    imp_p.add_argument("file")
    imp_p.add_argument('--source', default="csv")
    sub.add_parser("files", help="List recorded kit files.")
    for p in (list_p, show_p, hash_p, imp_p):
        cli.home_arg(p)
    args = parser.parse_args(argv)
    home = cli.resolve_home(getattr(args, "home", None))
    store = cli.open_store(home)
    try:
        files = KitFiles(store.db)
        if args.action == "hash":
            md5, sha256 = files.add_file(args.url, args.file, by=_who())
            print(f"md5 {md5}\nsha256 {sha256}")
            return 0
        if args.action == "import-hashes":
            with open(args.file, encoding="utf-8", errors="replace") as fh:
                read, added, errors = files.import_csv(fh.read(), args.source, _who())
            for e in errors[:20]:
                print(f"  {e}", file=sys.stderr)
            print(f"Read {read} rows, added {added} kit file record(s).")
            return 0 if not errors else 1
        if args.action == "files":
            for f in files.list():
                print(f"{f['md5'] or '-':32}  {f['domain']:40} {f['file_name']}")
            return 0
        analysis = cli.load_analysis(home, 7)
        found = clusters(analysis, files.list(), min_domains=getattr(args, "min_domains", 3))
        statuses = store.triage.statuses("kit")
        if args.action == "list":
            if args.json:
                print(json.dumps(found, indent=1, default=str))
                return 0
            if not found:
                print("No kit clusters yet.")
            for c in found:
                status = statuses.get(c["id"], ("", ""))[0]
                print(f"{c['id']}  {c['domains']:4} domains  {c['signature']}"
                      + (f"  [{status}]" if status else "") + ("  NEW" if c["new"] else ""))
            return 0
        c = next((c for c in found if c["id"] == args.id), None)
        if c is None:
            return _err(f"no cluster {args.id}")
        print(json.dumps(dict(c, triage=statuses.get(c["id"])), indent=1, default=str))
        return 0
    except (KitError, OSError) as error:
        return _err(error)
    finally:
        store.close()


def _who():
    try:
        import getpass
        return getpass.getuser()
    except Exception:
        return ""


# ---- detections and lag ---------------------------------------------------------------

def detections_main(argv):
    from .detections import PLATFORMS, DetectionError, Detections, coverage
    cli = _cli()
    parser = argparse.ArgumentParser(
        prog="emthreat detections",
        description="Record which software has a deployed detection, and show the gaps among "
                    "what is trending.")
    sub = parser.add_subparsers(dest="action", required=True)
    add_p = sub.add_parser("add", help="Record a deployed detection.")
    add_p.add_argument("software", help="Software id, such as phpunit or wordpress:plugin-wp-file-manager")
    add_p.add_argument("name", help="The rule or search name.")
    add_p.add_argument('--platform', choices=PLATFORMS, required=True)
    add_p.add_argument('--reference', default="", help="Link or rule id.")
    add_p.add_argument('--covers-children', action='store_true',
                       help="A family rule that also covers its plugins or components.")
    add_p.add_argument('--deployed', help="Date deployed, YYYY-MM-DD (default today).")
    add_p.add_argument('--notes', default="")
    sub.add_parser("list", help="List recorded detections.")
    rm_p = sub.add_parser("remove", help="Remove a detection by id.")
    rm_p.add_argument("id", type=int)
    cov_p = sub.add_parser("coverage", help="Trending software with and without a detection.")
    cov_p.add_argument('--stack')
    for p in (add_p, rm_p, cov_p):
        cli.home_arg(p)
    args = parser.parse_args(argv)
    home = cli.resolve_home(getattr(args, "home", None))
    store = cli.open_store(home)
    try:
        d = Detections(store.db)
        if args.action == "add":
            item = d.add(args.software, args.name, args.platform, args.reference, args.covers_children,
                         args.deployed, _who(), args.notes)
            print(f"Recorded detection {item['id']} for {item['software_id']}.")
        elif args.action == "list":
            for item in d.list():
                print(f"{item['id']:4}  {item['software_id']:40} {item['platform']:9} {item['deployed_at']}  {item['name']}")
        elif args.action == "remove":
            d.remove(args.id)
            print(f"Removed detection {args.id}.")
        else:
            stack = _stack(home, args.stack)
            cov = coverage(cli.load_analysis(home, 7), d, stack["software"] if stack else None)
            print(f"{cov['covered']} of {cov['trending']} trending software have a detection.")
            for r in cov["rows"]:
                mark = "covered" if r["covered"] else "GAP    "
                print(f"  {mark}  {r['recent_domains']:4} domains  {r['name']}")
        return 0
    except (DetectionError, ValueError) as error:
        return _err(error)
    finally:
        store.close()


def lag_main(argv):
    from .exploits import load_kev
    from .lag import lags, summary
    cli = _cli()
    parser = argparse.ArgumentParser(
        prog="emthreat lag",
        description="Days from disclosure to the first attack wave, and how far the wave came "
                    "before its CISA KEV listing, for every software with a disclosure date or a KEV entry.")
    parser.add_argument('-s', '--software', action='append', default=[])
    parser.add_argument('--json', action='store_true')
    cli.home_arg(parser)
    args = parser.parse_args(argv)
    home = cli.resolve_home(args.home)
    rows = lags(cli.load_analysis(home, 7), load_kev(home), ids=args.software or None)
    if args.json:
        print(json.dumps({"rows": rows, "summary": summary(rows)}, indent=1))
        return 0
    s = summary(rows)
    print(f"Median days from disclosure to first wave: {s['median_lag_days']} ({s['measured']} measured). "
          f"Wave before KEV: {s['ahead_of_kev']} of {s['with_kev']}.")
    for r in rows:
        print(f"  {r['name'][:40]:40} disclosed {r['disclosure'] or '-':10}  wave {r['first_wave'] or '-':10}"
              f"  lag {'-' if r['lag_days'] is None else r['lag_days']:>5}  KEV {r['kev_added'] or '-':10}"
              f"  wave near KEV {r['kev_wave'] or '-':10}"
              f"  ahead {'-' if r['lead_days'] is None else r['lead_days']:>5}")
    return 0


# ---- community sharing -------------------------------------------------------------

def user_labels(catalog):
    return [{"path": fp.path, "software_id": fp.family, "confidence": fp.confidence}
            for fp in catalog.fingerprints if fp.user_defined]


def share_main(argv):
    from .share import DEFAULT_K, Community, ShareError, build_pack
    cli = _cli()
    parser = argparse.ArgumentParser(
        prog="emthreat share",
        description="Opt-in community sharing. 'export' writes an anonymised pack (path patterns "
                    "seen on at least K domains, kit signatures and your path labels; no URLs, "
                    "hosts, IPs, networks, brands or feed names) for you to pass on. 'import' "
                    "adds another team's pack. Nothing is uploaded.")
    sub = parser.add_subparsers(dest="action", required=True)
    exp = sub.add_parser("export", help="Write a pack.")
    exp.add_argument('-o', '--output', required=True)
    exp.add_argument('-k', type=int, default=DEFAULT_K, help=f"Minimum distinct domains per pattern (default {DEFAULT_K}, at least 3).")
    exp.add_argument('--producer', default="", help="Optional name for your team in the pack (default: none).")
    exp.add_argument('--days', type=cli.positive_int, default=90, help="Period to share (default 90 days).")
    exp.add_argument('--no-labels', action='store_true', help="Leave your path labels out.")
    exp.add_argument('--no-kits', action='store_true', help="Leave kit signatures out.")
    imp = sub.add_parser("import", help="Import a pack someone shared.")
    imp.add_argument("file")
    sub.add_parser("list", help="List imported packs.")
    rm = sub.add_parser("remove", help="Remove an imported pack.")
    rm.add_argument("id")
    for p in (exp, imp, rm):
        cli.home_arg(p)
    args = parser.parse_args(argv)
    home = cli.resolve_home(getattr(args, "home", None))
    if args.action == "export":
        from datetime import timedelta
        analysis = cli.load_analysis(home, 7)
        since = analysis.as_of - timedelta(days=args.days) if analysis.as_of else None
        try:
            pack = build_pack(analysis, since=since, k=args.k, producer=args.producer,
                              labels=[] if args.no_labels else user_labels(analysis.catalog),
                              kits=not args.no_kits)
        except ShareError as error:
            return _err(error)
        with open(args.output, "w", encoding="utf-8") as fh:
            json.dump(pack, fh, indent=1)
        print(f"Wrote {pack['id']}: {len(pack['patterns'])} patterns, {len(pack['kits'])} kit signatures, "
              f"{len(pack['labels'])} labels, k={pack['k']}. Read it before you share it.", file=sys.stderr)
        return 0
    store = cli.open_store(home)
    try:
        community = Community(store.db)
        if args.action == "import":
            with open(args.file, encoding="utf-8") as fh:
                pack = community.add(json.load(fh))
            print(f"Imported {pack['id']}: {len(pack['patterns'])} patterns, {len(pack['labels'])} labels.")
        elif args.action == "list":
            for p in community.packs():
                print(f"{p['id']}  {p['producer'] or '(anonymous)':20} {p['from']} to {p['to']}  "
                      f"{p['patterns']} patterns, {p['labels']} labels, k={p['k']}")
        else:
            community.remove(args.id)
            print(f"Removed {args.id}.")
        return 0
    except (ShareError, ValueError, OSError) as error:
        return _err(error)
    finally:
        store.close()


COMMANDS = {"dashboard": dashboard_main, "report": report_main, "kits": kits_main,
            "detections": detections_main, "lag": lag_main, "share": share_main}

#!/usr/bin/env python3
"""sijil - read Windows event log files (.evtx) on any system, without Windows.

    python3 sijil.py info   LOG.evtx                  what is in this file
    python3 sijil.py list   LOG.evtx                  one line per event
    python3 sijil.py query  LOG.evtx --event-id 1     filter by event id
    python3 sijil.py query  LOG.evtx --channel Security --after 2020-10-23T21:58
    python3 sijil.py check  LOG.evtx                  integrity checks
    python3 sijil.py report LOG.evtx -o report.html    standalone HTML report

Standard library only. Read-only: the log file is never written to.
"""

import argparse
import os
import sys
from datetime import datetime

import evtx


def fmt(dt):
    return dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + " UTC" if dt else "-"


def text(value):
    """One field value as a person reads it."""
    if value is None:
        return "-"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, datetime):
        return fmt(value)
    if isinstance(value, list):
        return " | ".join(text(v) for v in value)
    return str(value)


def event_time(record):
    """The event's own TimeCreated, falling back to the record header time."""
    node = record.xml.find("System/TimeCreated") if record.xml else None
    if node is not None:
        value = node.attrs.get("SystemTime")
        if isinstance(value, datetime):
            return value
    return record.timestamp


def event_id(record):
    value = record.event_id
    if isinstance(value, list):
        value = value[0] if value else None
    return value


def event_data(record):
    """EventData/Data pairs, or UserData's children when there is no EventData."""
    if not record.xml:
        return []
    pairs = []
    node = record.xml.find("EventData")
    if node is not None:
        for child in node.children:
            pairs.append((child.attrs.get("Name") or child.name, child.text))
    else:
        node = record.xml.find("UserData")
        if node is not None:
            for child in node.children:
                for leaf in child.children or [child]:
                    pairs.append((leaf.name, leaf.text))
    return pairs


def field(record, name):
    """Look a field up in EventData by name, then fall back to System."""
    for key, value in event_data(record):
        if key == name:
            return value
    node = record.xml.find("System/%s" % name) if record.xml else None
    return node.text if node is not None else None


def cmd_info(args):
    f = evtx.EvtxFile(args.file)
    records = list(f.records())
    print("file        %s" % args.file)
    print("bytes       %d" % len(f.data))
    print("chunks      %d (first %d, last %d)" % (f.chunk_count, f.first_chunk, f.last_chunk))
    print("version     %d.%d" % (f.major, f.minor))
    print("records     %d" % len(records))
    if records:
        timed = [r for r in records if event_time(r)]
        print("events      %d" % len(records))
        print("from        %s" % (fmt(event_time(timed[0])) if timed else "-"))
        print("to          %s" % (fmt(event_time(timed[-1])) if timed else "-"))
        if timed:
            print("covers      %s" % (event_time(timed[-1]) - event_time(timed[0])))
        ids = [event_id(r) for r in records if event_id(r) is not None]
        if ids:
            print("event ids   %d distinct, min %d, max %d" % (len(set(ids)), min(ids), max(ids)))
        channels = sorted({r.channel for r in records if r.channel})
        print("channels    %s" % (", ".join(channels) if channels else "-"))
        providers = sorted({r.provider for r in records if r.provider})
        print("providers   %s" % (", ".join(providers[:4]) + (" ..." if len(providers) > 4 else "")
                                  if providers else "-"))
        unread = sum(1 for r in records if r.xml is None)
        if unread:
            print("no xml      %d records could not be decoded" % unread)
    print()
    print("chunk  first id  last id  records")
    for i, ch in enumerate(f.chunks):
        print("%5d  %8d  %7d  %7d" % (i, ch.first_record_id, ch.last_record_id, len(ch.records)))
    return 0


def cmd_list(args):
    f = evtx.EvtxFile(args.file)
    print("record  event id  time (UTC)                     channel                            provider")
    for r in f.records():
        print("%-7d %-9s %-31s %-34s %s" % (r.record_id, text(event_id(r)), fmt(event_time(r)),
                                            r.channel or "-", r.provider or "-"))
    return 0


def parse_time(value):
    for pattern in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(value, pattern)
        except ValueError:
            continue
    raise SystemExit("can't read the time %r (use 2020-10-23T21:57)" % value)


def cmd_query(args):
    after = parse_time(args.after) if args.after else None
    before = parse_time(args.before) if args.before else None
    wanted_ids = set()
    for item in args.event_id or []:
        for part in item.split(","):
            part = part.strip()
            if not part:
                continue
            if "-" in part[1:]:
                low, high = part.split("-", 1)
                wanted_ids.update(range(int(low), int(high) + 1))
            else:
                wanted_ids.add(int(part))
    channels = {c.lower() for c in args.channel or []}
    providers = {p.lower() for p in args.provider or []}
    wanted_data = []
    for item in args.data or []:
        if "=" not in item:
            raise SystemExit("--data wants NAME=VALUE, got %r" % item)
        key, value = item.split("=", 1)
        wanted_data.append((key, value.lower()))

    f = evtx.EvtxFile(args.file)
    shown = 0
    matched = 0
    for r in f.records():
        when = event_time(r)
        if after and (when is None or when < after):
            continue
        if before and (when is None or when > before):
            continue
        if wanted_ids and event_id(r) not in wanted_ids:
            continue
        if channels and (r.channel or "").lower() not in channels:
            continue
        if providers and (r.provider or "").lower() not in providers:
            continue
        if wanted_data:
            pairs = {k.lower(): text(v).lower() for k, v in event_data(r)}
            if any(value not in pairs.get(key.lower(), "") for key, value in wanted_data):
                continue
        matched += 1
        if args.count:
            continue
        print("%-7d %-9s %-31s %-34s %s" % (r.record_id, text(event_id(r)), fmt(when),
                                            r.channel or "-", r.provider or "-"))
        if args.data:
            for key, value in event_data(r):
                print("        %-22s %s" % (key, text(value)[:120]))
        shown += 1
        if args.limit and shown >= args.limit:
            break
    if args.count:
        print("%d matching events" % matched)
    elif not shown:
        print("no events match")
    return 0


def cmd_check(args):
    f = evtx.EvtxFile(args.file)
    problems = []
    records = list(f.records())
    if not records:
        problems.append("no records could be read")
    prev_id = None
    prev_time = None
    for r in records:
        if prev_id is not None and r.record_id != prev_id + 1:
            problems.append("record id jumps: %d after %d" % (r.record_id, prev_id))
        when = event_time(r)
        if prev_time and when and when < prev_time:
            problems.append("time goes backwards at record %d" % r.record_id)
        prev_id, prev_time = r.record_id, when or prev_time
    undecoded = sum(1 for r in records if r.xml is None)
    if undecoded:
        problems.append("%d records could not be decoded" % undecoded)
    no_id = sum(1 for r in records if event_id(r) is None)
    if no_id:
        problems.append("%d records have no EventID" % no_id)
    print("file       %s" % args.file)
    print("chunks     %d" % f.chunk_count)
    print("records    %d" % len(records))
    print("events     %d" % sum(1 for r in records if event_id(r) is not None))
    if problems:
        print("problems   %d" % len(problems))
        for p in problems[:20]:
            print("  - %s" % p)
        return 1
    print("problems   none")
    return 0


def cmd_report(args):
    f = evtx.EvtxFile(args.file)
    records = list(f.records())
    timed = [r for r in records if event_time(r)]
    first = fmt(event_time(timed[0])) if timed else "-"
    last = fmt(event_time(timed[-1])) if timed else "-"

    counts = {}
    for r in records:
        key = (text(event_id(r)), r.channel or "-", r.provider or "-")
        counts[key] = counts.get(key, 0) + 1
    top = sorted(counts.items(), key=lambda kv: -kv[1])[:10]

    rows = "\n".join(
        "<tr><td>%d</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
        % (r.record_id, text(event_id(r)), fmt(event_time(r)),
           r.channel or "-", r.provider or "-")
        for r in records
    )
    summary = "\n".join(
        "<tr><td>%s</td><td>%s</td><td>%s</td><td>%d</td></tr>" % (k[0], k[1], k[2], n)
        for k, n in top
    )
    html = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>sijil report - %(name)s</title>
<style>
 body{font-family:system-ui,sans-serif;margin:2rem;color:#1b1b1f}
 h1{font-size:1.4rem} h2{font-size:1rem;margin-top:2rem}
 table{border-collapse:collapse;font-variant-numeric:tabular-nums}
 th,td{border-bottom:1px solid #e4e4e8;padding:.3rem .8rem;text-align:left}
 .k{color:#6b6b76} .n{font-size:1.6rem;font-weight:600}
</style></head><body>
<h1>sijil report</h1>
<p class="k">%(name)s</p>
<p><span class="n">%(count)d</span> events &middot; <span class="k">from</span> %(first)s <span class="k">to</span> %(last)s</p>
<p><span class="k">chunks</span> %(chunks)d &middot; <span class="k">bytes</span> %(bytes)d &middot; <span class="k">distinct event ids</span> %(ids)d</p>
<h2>most frequent</h2>
<table><thead><tr><th>event id</th><th>channel</th><th>provider</th><th>events</th></tr></thead>
<tbody>
%(summary)s
</tbody></table>
<h2>all events</h2>
<table><thead><tr><th>record</th><th>event id</th><th>time (UTC)</th><th>channel</th><th>provider</th></tr></thead>
<tbody>
%(rows)s
</tbody></table>
</body></html>
""" % dict(name=os.path.basename(args.file), count=len(records), first=first, last=last,
           chunks=f.chunk_count, bytes=len(f.data),
           ids=len({text(event_id(r)) for r in records}), summary=summary, rows=rows)
    out = args.output or "report.html"
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(html)
    print("wrote %s (%d events)" % (out, len(records)))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="sijil", description="read Windows .evtx event logs anywhere")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, fn in (("info", cmd_info), ("list", cmd_list), ("check", cmd_check)):
        p = sub.add_parser(name)
        p.add_argument("file")
        p.set_defaults(func=fn)

    q = sub.add_parser("query", help="filter events")
    q.add_argument("file")
    q.add_argument("--after", help="start time, e.g. 2020-10-23T21:57")
    q.add_argument("--before", help="end time")
    q.add_argument("--event-id", action="append", help="one id, a list (1,11,13) or a range (1-5)")
    q.add_argument("--channel", action="append", help="channel name, case-insensitive")
    q.add_argument("--provider", action="append", help="provider name, case-insensitive")
    q.add_argument("--data", action="append", metavar="NAME=VALUE", help="match an EventData field")
    q.add_argument("--limit", type=int, default=0, help="stop after N events")
    q.add_argument("--count", action="store_true", help="print only how many match")
    q.set_defaults(func=cmd_query)

    r = sub.add_parser("report")
    r.add_argument("file"); r.add_argument("-o", "--output")
    r.set_defaults(func=cmd_report)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

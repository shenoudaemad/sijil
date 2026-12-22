#!/usr/bin/env python3
"""sijil - read Windows event log files (.evtx) on any system, without Windows.

    python3 sijil.py info   LOG.evtx     what is in this file
    python3 sijil.py list   LOG.evtx     one line per record
    python3 sijil.py query  LOG.evtx --after 2020-10-23T21:58
    python3 sijil.py check  LOG.evtx     integrity checks
    python3 sijil.py report LOG.evtx -o report.html

Standard library only. Read-only: the log file is never written to.
"""

import argparse
import os
import sys
from datetime import datetime

import evtx


def fmt(dt):
    return dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + " UTC" if dt else "-"


def cmd_info(args):
    f = evtx.EvtxFile(args.file)
    records = list(f.records())
    print("file        %s" % args.file)
    print("bytes       %d" % len(f.data))
    print("chunks      %d (first %d, last %d)" % (f.chunk_count, f.first_chunk, f.last_chunk))
    print("version     %d.%d" % (f.major, f.minor))
    print("next id     %d" % f.next_record_id)
    print("records     %d" % len(records))
    if records:
        print("ids         %d .. %d" % (records[0].record_id, records[-1].record_id))
        timed = [r for r in records if r.timestamp]
        print("from        %s" % (fmt(timed[0].timestamp) if timed else "-"))
        print("to          %s" % (fmt(timed[-1].timestamp) if timed else "-"))
        if timed:
            print("covers      %s" % (timed[-1].timestamp - timed[0].timestamp))
        if len(timed) < len(records):
            print("no time     %d of %d records have no readable timestamp" % (len(records) - len(timed), len(records)))
    # per chunk
    print()
    print("chunk  first id  last id  records")
    for i, ch in enumerate(f.chunks):
        print("%5d  %8d  %7d  %7d" % (i, ch.first_record_id, ch.last_record_id, len(ch.records)))
    return 0


def cmd_list(args):
    f = evtx.EvtxFile(args.file)
    print("id\tutc time\tsize")
    for r in f.records():
        print("%d\t%s\t%d" % (r.record_id, fmt(r.timestamp), r.raw_size))
    return 0


def parse_time(text):
    for f in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(text, f)
        except ValueError:
            continue
    raise SystemExit("can't read the time %r (use 2020-10-23T21:57)" % text)


def cmd_query(args):
    after = parse_time(args.after) if args.after else None
    before = parse_time(args.before) if args.before else None
    f = evtx.EvtxFile(args.file)
    shown = 0
    for r in f.records():
        t = r.timestamp
        if after and (t is None or t < after):
            continue
        if before and (t is None or t > before):
            continue
        print("%d\t%s\t%d" % (r.record_id, fmt(t), r.raw_size))
        shown += 1
        if args.limit and shown >= args.limit:
            break
    if not shown:
        print("no records in that window")
    return 0


def cmd_check(args):
    f = evtx.EvtxFile(args.file)
    problems = []
    records = list(f.records())
    if not records:
        problems.append("no records could be read")
    prev_id = None
    prev_t = None
    for r in records:
        if prev_id is not None and r.record_id != prev_id + 1:
            problems.append("record id jumps: %d after %d" % (r.record_id, prev_id))
        if prev_t and r.timestamp and r.timestamp < prev_t:
            problems.append("time goes backwards at record %d" % r.record_id)
        prev_id, prev_t = r.record_id, r.timestamp or prev_t
    print("file       %s" % args.file)
    print("chunks     %d" % f.chunk_count)
    print("records    %d" % len(records))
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
    rows = "\n".join(
        "<tr><td>%d</td><td>%s</td><td>%d</td></tr>" % (r.record_id, fmt(r.timestamp), r.raw_size)
        for r in records
    )
    timed = [r for r in records if r.timestamp]
    first = fmt(timed[0].timestamp) if timed else "-"
    last = fmt(timed[-1].timestamp) if timed else "-"
    html = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>sijil report - %(name)s</title>
<style>
 body{font-family:system-ui,sans-serif;margin:2rem;color:#1b1b1f}
 h1{font-size:1.4rem} table{border-collapse:collapse;font-variant-numeric:tabular-nums}
 th,td{border-bottom:1px solid #e4e4e8;padding:.3rem .8rem;text-align:left}
 .k{color:#6b6b76} .n{font-size:1.6rem;font-weight:600}
</style></head><body>
<h1>sijil report</h1>
<p class="k">%(name)s</p>
<p><span class="n">%(count)d</span> records &middot; <span class="k">from</span> %(first)s <span class="k">to</span> %(last)s</p>
<p><span class="k">chunks</span> %(chunks)d &middot; <span class="k">bytes</span> %(bytes)d &middot; <span class="k">record ids</span> %(id0)d .. %(id1)d</p>
<table><thead><tr><th>record id</th><th>time (UTC)</th><th>size</th></tr></thead>
<tbody>
%(rows)s
</tbody></table>
</body></html>
""" % dict(name=os.path.basename(args.file), count=len(records), first=first, last=last, chunks=f.chunk_count,
           bytes=len(f.data), id0=records[0].record_id if records else 0,
           id1=records[-1].record_id if records else 0, rows=rows)
    out = args.output or "report.html"
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(html)
    print("wrote %s (%d records)" % (out, len(records)))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="sijil", description="read Windows .evtx event logs anywhere")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, fn, extra in (("info", cmd_info, ()), ("list", cmd_list, ()),
                            ("check", cmd_check, ())):
        p = sub.add_parser(name)
        p.add_argument("file")
        p.set_defaults(func=fn)
    q = sub.add_parser("query")
    q.add_argument("file")
    q.add_argument("--after"); q.add_argument("--before"); q.add_argument("--limit", type=int, default=0)
    q.set_defaults(func=cmd_query)
    r = sub.add_parser("report")
    r.add_argument("file"); r.add_argument("-o", "--output")
    r.set_defaults(func=cmd_report)
    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

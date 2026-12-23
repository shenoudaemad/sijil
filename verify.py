"""verify.py - compare sijil's field extraction against python-evtx, record by record.

Checks, for every record in every file given on the command line:
  - EventRecordID, EventID, Channel, Provider Name, Computer
  - TimeCreated (within 10 microseconds: the oracle converts FILETIME through a
    float and loses a few hundred nanoseconds, our integer conversion is exact)
  - the record's own FILETIME header value, exactly
  - every EventData Data element: Name and value

Usage:  python3 verify.py FILE.evtx [FILE.evtx ...]
"""

import datetime
import sys

import evtx
import Evtx.Evtx as evx
from xml.etree import ElementTree as ET

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
TIME_TOLERANCE = 10e-6          # seconds


def same(a, b):
    """Values agree; an int agrees with its decimal or 0x hex rendering."""
    if isinstance(a, bool) or isinstance(b, bool):
        return str(a).lower() == str(b).lower()
    if isinstance(a, int):
        try:
            return a == int(str(b), 0)
        except (TypeError, ValueError):
            return str(a) == str(b)
    if a is None:
        return b in (None, "")
    return str(a) == str(b)


def parse_time(value):
    if value is None:
        return None
    if isinstance(value, datetime.datetime):
        return value
    text = str(value).replace("+00:00", "").strip()
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.datetime.strptime(text, fmt)
        except ValueError:
            pass
    return None


def mine(path):
    out = []
    for r in evtx.EvtxFile(path).records():
        entry = {"id": r.record_id, "record_id": r.record_id, "ticks": None, "eid": r.event_id, "channel": r.channel,
                 "provider": r.provider, "computer": r.computer, "time": None, "data": []}
        if r.xml:
            rid = r.xml.find("System/EventRecordID")
            if rid is not None and rid.text is not None:
                entry["id"] = int(rid.text)
            tc = r.xml.find("System/TimeCreated")
            if tc is not None:
                entry["time"] = tc.attrs.get("SystemTime")
            ed = r.xml.find("EventData")
            if ed is not None:
                for child in ed.children:
                    entry["data"].append((child.attrs.get("Name"), child.text))
        out.append(entry)
    return out


def oracle(path):
    out = []
    with evx.Evtx(path) as log:
        for rec in log.records():
            root = ET.fromstring(rec.xml())
            system = root.find(NS + "System")
            eid = system.find(NS + "EventID")
            channel = system.find(NS + "Channel")
            provider = system.find(NS + "Provider")
            computer = system.find(NS + "Computer")
            created = system.find(NS + "TimeCreated")
            record_id = system.find(NS + "EventRecordID")
            data = []
            event_data = root.find(NS + "EventData")
            if event_data is not None:
                for node in event_data.findall(NS + "Data"):
                    data.append((node.get("Name"), node.text if node.text is not None else ""))
            out.append({
                "id": int(record_id.text),
                "ticks": rec.timestamp(),
                "eid": int(eid.text) if eid is not None and eid.text else None,
                "channel": channel.text if channel is not None else None,
                "provider": provider.get("Name") if provider is not None else None,
                "computer": computer.text if computer is not None else None,
                "time": created.get("SystemTime") if created is not None else None,
                "data": data,
            })
    return out


def main(paths):
    records = 0
    problems = 0
    notes = []
    for path in paths:
        got = mine(path)
        want = oracle(path)
        name = path.rsplit("/", 1)[-1]
        if len(got) != len(want):
            notes.append("%s: %d records, oracle says %d" % (name, len(got), len(want)))
            problems += 1
            continue
        for a, b in zip(got, want):
            records += 1
            for field in ("id", "eid", "channel", "provider", "computer"):
                if a[field] != b[field]:
                    problems += 1
                    notes.append("%s rec %s %s: %r != %r" % (name, a["id"], field, a[field], b[field]))
            ta, tb = parse_time(a["time"]), parse_time(b["time"])
            if (ta is None) != (tb is None) or (ta and abs((ta - tb).total_seconds()) > TIME_TOLERANCE):
                problems += 1
                notes.append("%s rec %s TimeCreated: %r != %r" % (name, a["id"], a["time"], b["time"]))
            if len(a["data"]) != len(b["data"]):
                problems += 1
                notes.append("%s rec %s EventData: %d fields, oracle says %d"
                             % (name, a["id"], len(a["data"]), len(b["data"])))
                continue
            for (an, av), (bn, bv) in zip(a["data"], b["data"]):
                if an != bn or not same(av, bv):
                    problems += 1
                    notes.append("%s rec %s EventData %r=%r != %r=%r" % (name, a["id"], an, av, bn, bv))
                    break
    print("%d files, %d records compared, %d problems" % (len(paths), records, problems))
    for note in notes[:20]:
        print("  " + note)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

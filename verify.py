#!/usr/bin/env python3
"""verify.py - check sijil against the reference reader on real .evtx samples.

The reference (python-evtx) is used here only as an oracle; sijil itself needs
nothing but the standard library. Pass the samples as arguments.

    python3 verify.py samples/*.evtx
"""
import sys
import evtx

try:
    import Evtx.Evtx as ref
except ImportError:
    print("python-evtx is not installed: pip install python-evtx (verification only)")
    raise SystemExit(2)


def reference(path):
    with ref.Evtx(path) as f:
        recs = list(f.records())
        times = [r.timestamp() for r in recs]
        ids = [r.record_num() for r in recs]
    return len(recs), ids, times


def main(paths):
    bad = 0
    print("%-46s %8s %8s %s" % ("file", "records", "oracle", "verdict"))
    for p in paths:
        try:
            n_ref, ids_ref, t_ref = reference(p)
        except Exception as exc:
            print("%-46s %8s %8s oracle failed: %s" % (p.split("/")[-1], "-", "-", exc))
            bad += 1
            continue
        try:
            f = evtx.EvtxFile(p)
            recs = list(f.records())
        except Exception as exc:
            print("%-46s %8s %8s sijil failed: %s" % (p.split("/")[-1], "-", n_ref, exc))
            bad += 1
            continue
        ours = len(recs)
        ids_ok = [r.record_id for r in recs] == ids_ref
        def same(a, b):
            # an empty FILETIME reads as year 1 in the oracle and as None here
            if a is None:
                return b is None or getattr(b, "year", 1) <= 1601
            if b is None:
                return False
            if b.tzinfo is not None:
                import datetime as _dt
                b = b.astimezone(_dt.timezone.utc).replace(tzinfo=None)
            return abs((a - b).total_seconds()) < 1.0
        times_ok = all(same(r.timestamp, t) for r, t in zip(recs, t_ref))
        verdict = "ok" if (ours == n_ref and ids_ok and times_ok) else "MISMATCH"
        if verdict != "ok":
            bad += 1
            if not ids_ok:
                verdict += " (ids)"
            if not times_ok:
                verdict += " (times)"
        print("%-46s %8d %8d %s" % (p.split("/")[-1], ours, n_ref, verdict))
    print()
    print("%d files, %d problems" % (len(paths), bad))
    return 1 if bad else 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        raise SystemExit(2)
    sys.exit(main(sys.argv[1:]))

#!/usr/bin/env python3
"""
Per-function match-score distribution for a matched sample.

The coverage numbers reported so far counted a sample function as "identified as
library" if it had **any** match at all. MCRIT returns everything above its
MinHash threshold (default 50), and matches below roughly 70-75 are known to be
FP-prone, so a raw count can overstate the result substantially.

This reports the distribution of each sample function's **best** score, coverage
re-stated at a range of thresholds, and the split between PicHash-backed
(exact, position-independent) and MinHash-only matches -- the two have very
different trust levels and should never be pooled into one headline.

  ./score_profile.py --sample-id <id> [--server ...]
  ./score_profile.py --job <job_id>          # reuse a stored result, no rematch
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import sys

THRESHOLDS = [50, 60, 70, 75, 80, 90, 95, 100]


def pct(n, d):
    return f"{100.0*n/d:5.1f}%" if d else "  n/a"


def analyse(rd, label=""):
    matches = rd.get("matches") or {}
    fns = matches.get("functions") or []
    agg = matches.get("aggregation") or {}
    pic_ids = set()

    # Which sample functions had a PicHash match? The aggregation counts them but
    # does not list them, so recover it from the per-function entries: a PicHash
    # match is exact, so it scores 100.
    best, best_pic = {}, {}
    for f in fns:
        ms = f.get("matches") or []
        if not ms:
            continue
        off = f["offset"]
        scores = [t[3] for t in ms if len(t) > 3 and isinstance(t[3], (int, float))]
        if not scores:
            continue
        best[off] = max(scores)
        if best[off] >= 100.0:
            best_pic[off] = True

    total_fns = len(fns)
    matchable = [f for f in fns if f.get("num_instructions", 0) > 10]
    n_matchable = len(matchable)
    matched = len(best)
    vals = sorted(best.values())

    print(f"\n=== {label} ===")
    print(f"  sample functions            : {total_fns}")
    print(f"  matchable (>10 ins)         : {n_matchable}")
    print(f"  with at least one match     : {matched}  ({pct(matched, n_matchable)} of matchable)")
    if not vals:
        return None

    print(f"\n  best-score distribution over the {matched} matched functions")
    qs = [0, 5, 10, 25, 50, 75, 90, 95, 100]
    line = "   " + "".join(f"p{q:<4}" for q in qs)
    print(line)
    vals_line = "   "
    for q in qs:
        idx = min(int(q / 100 * (len(vals) - 1)), len(vals) - 1)
        vals_line += f"{vals[idx]:<5.0f}"
    print(vals_line)
    print(f"   mean {statistics.fmean(vals):.1f}   median {statistics.median(vals):.1f}")

    print(f"\n  coverage restated at score thresholds (denominator = matchable)")
    print(f"   {'>= score':>10s} {'functions':>10s} {'of matchable':>14s} {'of matched':>12s}")
    rows = {}
    for t in THRESHOLDS:
        n = sum(1 for v in vals if v >= t)
        rows[t] = n
        print(f"   {t:>10d} {n:>10d} {pct(n, n_matchable):>14s} {pct(n, matched):>12s}")

    exact = sum(1 for v in vals if v >= 100.0)
    print(f"\n  exact (score 100, PicHash-grade) : {exact}  ({pct(exact, matched)} of matched)")
    print(f"  aggregation says pichash         : "
          f"{(agg.get('pichash') or {}).get('num_own_functions_matched_as_library', 0)}")
    print(f"  aggregation says minhash         : "
          f"{(agg.get('minhash') or {}).get('num_own_functions_matched_as_library', 0)}")
    return {"total": total_fns, "matchable": n_matchable, "matched": matched,
            "median": statistics.median(vals), "mean": round(statistics.fmean(vals), 1),
            "at_threshold": rows, "exact": exact}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", default=os.environ.get("MCRIT_SERVER", "http://127.0.0.1:8010"))
    ap.add_argument("--sample-id", type=int)
    ap.add_argument("--job")
    ap.add_argument("--label", default="")
    ap.add_argument("--out")
    args = ap.parse_args(argv)

    from mcrit.client.McritClient import McritClient
    from mcrit_wait import guard  # awaitResult with stall/timeout limits
    client = guard(McritClient(mcrit_server=args.server))

    if args.job:
        res = client.getResultForJob(args.job)
    else:
        if args.sample_id is None:
            print("need --sample-id or --job", file=sys.stderr)
            return 1
        job = client.requestMatchesForSample(args.sample_id)
        res = client.awaitResult(job)
    rd = res.toDict() if hasattr(res, "toDict") else res
    if not rd:
        print("no result", file=sys.stderr)
        return 1
    out = analyse(rd, args.label or f"sample {args.sample_id or args.job}")
    if args.out and out:
        with open(args.out, "w") as fh:
            json.dump(out, fh, indent=2)
        print(f"\nwrote {args.out}")
    return 0


if __name__ == "__main__":
    from mcrit_wait import exit_on_stall
    sys.exit(exit_on_stall(main)())

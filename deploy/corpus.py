#!/usr/bin/env python3
"""
Inspect and reset matchplate's MCRIT corpus.

Respawn MCRIT between samples if you are measuring one.
`merge.py` accumulates, and the donor probe leaves eight `probe.std.*` binaries
behind -- leaving them in inflated one sample's coverage by 2.3 points. So a
measurement run has to start from a known corpus, and until now that was done
with ad-hoc one-liners. It is a recurring operation; it should be a tool.

  corpus.py status              what is ingested, grouped by family and build
  corpus.py reset [--yes]       delete every sample (the corpus is rebuildable
                                from the .smda caches next to each reference
                                binary -- a ten-minute re-ingest)
  corpus.py drop <family> ...   delete only these families

Only ever talks to our own instance on :8010. It cannot reach the live
malpedia-flossed deployment, which has no MCRIT and is on :8000/:443.
"""

from __future__ import annotations

import argparse
import collections
import os
import sys

DEFAULT_SERVER = os.environ.get("MCRIT_SERVER", "http://127.0.0.1:8010")


def client(server):
    from mcrit.client.McritClient import McritClient
    return McritClient(mcrit_server=server)


def samples(c):
    s = c.getSamples()
    items = list(s.values()) if isinstance(s, dict) else list(s)
    return [v.toDict() if hasattr(v, "toDict") else v for v in items]


def cmd_status(args):
    c = client(args.server)
    rows = samples(c)
    print(f"{len(rows)} samples on {args.server}")
    if not rows:
        return 0
    by_fam = collections.Counter(r.get("family") for r in rows)
    by_build = collections.Counter(
        (r.get("version"), r.get("component")) for r in rows)
    fns = sum(r.get("statistics", {}).get("num_functions", 0) or 0 for r in rows)
    print(f"{fns} functions total")
    print("\nby build point (version, component):")
    for (ver, comp), n in by_build.most_common():
        print(f"  {n:5d}  {ver}  {comp}")
    print("\nby family:")
    for fam, n in by_fam.most_common():
        print(f"  {n:5d}  {fam}")
    return 0


def _delete(c, rows, label):
    ok = fail = 0
    for r in rows:
        try:
            c.deleteSample(r["sample_id"])
            ok += 1
        except Exception as exc:
            fail += 1
            print(f"  failed {r.get('sample_id')}: {type(exc).__name__}: {exc}",
                  file=sys.stderr)
    print(f"deleted {ok} samples ({label}); {fail} failures")
    return 0 if not fail else 1


def _settle(c, expected, tries=None, delay=1.0, deleted=0):
    """Sample count after the server catches up, or the last value seen.

    A DELETE returns before the count reflects it: the first run of this script
    reported "deleted 63 samples; 0 failures" and then "remaining: 63" from a
    read issued immediately afterwards, which reads as a silent no-op. It had
    in fact deleted everything. The same lag affects the
    status endpoint, so count via getSamples(); this waits for that
    count to agree instead of printing the first thing it sees.

    THE BUDGET MUST SCALE WITH THE DELETE COUNT, and the fixed 180s one did not.
    MCRIT queues one job per sample and the worker drains them serially, so the
    settle time is linear in `deleted`. A 648-sample reset -- what the 81
    version x 8 cell marker sweep leaves behind -- takes well over an hour, so
    the fixed budget expired with 550 samples still present and the caller
    carried straight on into a comparison against them. 0.5s per sample with a
    120s floor is a deliberately generous allowance, not a tight fit.
    """
    import time

    # ADAPTIVE, not a per-sample estimate. The estimate was 0.5s/sample, measured
    # against mcrit 1.5.3; under 1.8.1 a 655-sample reset drained at 0.87
    # samples/sec (1.15s each), so the budget expired mid-drain with 376 still
    # present and verify_headline.sh correctly refused to measure. Guessing a
    # constant is the wrong model -- it has to be recalibrated per version and is
    # silently wrong until something refuses.
    #
    # So: keep waiting while the count is still FALLING, and give up only when it
    # stalls. That is robust to any version's speed, and it fails fast when the
    # queue is genuinely stuck rather than merely slow. `tries` still caps the
    # absolute wait for callers that want one.
    stall_limit = max(30.0, float(os.environ.get("MATCHPLATE_SETTLE_STALL", "60")))
    hard_cap = (tries * delay) if tries else max(1800.0, deleted * 3.0)
    t0 = time.time()
    n = len(samples(c))
    best = n
    last_progress = time.time()
    while n != expected:
        if time.time() - t0 > hard_cap:
            break
        if time.time() - last_progress > stall_limit:
            print("  (count stalled at %d for %ds -- not waiting further)"
                  % (n, int(stall_limit)), file=sys.stderr)
            break
        time.sleep(delay)
        n = len(samples(c))
        if n < best:
            best = n
            last_progress = time.time()
    if n == expected:
        return n
    # Say so rather than returning a number that looks like a failed delete.
    # A 137-sample reset outlasted the original 20s budget and printed
    # "remaining: 137", which reads as "nothing was deleted"; the deletes had
    # in fact landed and the corpus drained moments later.
    # On BOTH streams. This went to stderr only, and run_sample.sh pipes the
    # reset through `2>&1 | tail -1`, which keeps the later "remaining:" line and
    # drops this one -- so a reset that gave up with 550 samples still in the
    # corpus read as a clean reset, and the profile inference that followed
    # compared its donors against a corpus holding 550 foreign ones. A
    # diagnostic only counts if it survives the caller's filter.
    msg = (f"  !! NOT SETTLED: count still {n}, expected {expected} after "
           f"{int(time.time() - t0)}s -- deletes may still be draining. Any "
           f"comparison against this corpus now is unsound; re-run "
           f"`corpus.py status` to confirm.")
    print(msg, file=sys.stderr)
    print(msg)
    return n


def cmd_reset(args):
    c = client(args.server)
    rows = samples(c)
    if not rows:
        print("corpus is already empty")
        return 0
    fams = collections.Counter(r.get("family") for r in rows)
    print(f"about to delete {len(rows)} samples across {len(fams)} families "
          f"on {args.server}:")
    for fam, n in fams.most_common():
        print(f"  {n:5d}  {fam}")
    if not args.yes:
        print("\nrefusing without --yes", file=sys.stderr)
        return 2

    # PER-SAMPLE DELETE IS LINEAR AND THE CONSTANT IS ~1 SAMPLE/SECOND. MCRIT
    # queues one job per sample and the worker drains them serially, so clearing
    # what an 81-version marker sweep leaves behind -- 6293 samples -- is a
    # hundred-minute wait before a measurement can start. `--fast` posts
    # /respawn instead, which drops the data collections server-side in one call
    # and re-creates the indexes.
    #
    # It is opt-in because it is coarser, not because it is riskier: MCRIT's
    # config lives in the mounted config/ files and is read at process start, so
    # respawn cannot alter matching behaviour -- it drops `samples`, `families`,
    # `functions`, `matches`, `candidates`, `counters`, `xcfg` and the band
    # collections, and clears the queue. The per-sample path stays the default
    # so that a reset which is meant to be selective cannot silently become
    # total.
    if args.fast:
        before = c.getStatus().get("status", {})
        c.respawn()
        left = _settle(c, 0, tries=60, delay=1.0)
        after = c.getStatus().get("status", {})
        print(f"respawned: {len(rows)} samples dropped, {left} remaining; "
              f"bands {before.get('num_bands')} -> {after.get('num_bands')}")
        if before.get("num_bands") != after.get("num_bands"):
            print("  !! band count changed across the respawn -- the index is not "
                  "the one the earlier figures were measured on", file=sys.stderr)
            return 3
        return 0 if left == 0 else 1

    rc = _delete(c, rows, "full reset")
    print(f"remaining: {_settle(c, 0, deleted=len(rows))}")
    return rc


def cmd_drop(args):
    c = client(args.server)
    want = set(args.families)
    before = samples(c)
    rows = [r for r in before if r.get("family") in want]
    missing = want - {r.get("family") for r in rows}
    if missing:
        print(f"not present: {', '.join(sorted(missing))}", file=sys.stderr)
    if not rows:
        print("nothing to delete")
        return 0
    print(f"about to delete {len(rows)} samples in {len(want - missing)} families")
    if not args.yes:
        print("refusing without --yes", file=sys.stderr)
        return 2
    rc = _delete(c, rows, ", ".join(sorted(want - missing)))
    print(f"remaining: {_settle(c, len(before) - len(rows), deleted=len(rows))}")
    return rc


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--server", default=DEFAULT_SERVER)
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status").set_defaults(fn=cmd_status)

    p = sub.add_parser("reset")
    p.add_argument("--yes", action="store_true")
    p.add_argument("--fast", action="store_true",
                   help="drop the whole corpus server-side via /respawn instead "
                        "of deleting sample by sample (~1/s). Same end state; "
                        "config is unaffected, as it is read from the mounted "
                        "config files and not from the database.")
    p.set_defaults(fn=cmd_reset)

    p = sub.add_parser("drop")
    p.add_argument("families", nargs="+")
    p.add_argument("--yes", action="store_true")
    p.set_defaults(fn=cmd_drop)

    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())

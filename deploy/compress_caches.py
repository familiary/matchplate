#!/usr/bin/env python3
"""
Compress cached SMDA reports in place. Disk hygiene, safe to rerun.

    deploy/compress_caches.py --dry-run
    deploy/compress_caches.py            # nproc-2 cores, like the rest of matchplate

SMDA reports are JSON and the bulk of this project's disk: 28.4 GB across 1792
reports on 2026-08-20, against 7.7 GB of actual reference binaries. They compress
**9.1-9.7x** at `gzip -6`, and reading one back is no slower than reading it
plain -- JSON parsing dominates, not I/O -- so this is close to free.

Every reader goes through `consumers/smda_mcrit/smda_cache.py`, which accepts
either form, so a partially converted tree is fine and interrupting this is
harmless.

Why shell out to `gzip` rather than use the module: `gzip <file>` writes the
compressed sibling and only then removes the original, so an interruption leaves
one intact copy either way. The bytes are passed through unparsed, so a report
that SMDA can read stays readable byte for byte.
"""

import argparse
import os
import shutil
import subprocess
import sys

FLOOR_GB = 20          # free-disk floor, enforced not trusted


def free_gb(path="/"):
    st = os.statvfs(path)
    return st.f_bavail * st.f_frsize / 1e9


def find_plain(root):
    for dirpath, _dirs, files in os.walk(root):
        for f in files:
            if f.endswith(".smda"):
                yield os.path.join(dirpath, f)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "build"))
    ap.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 4) - 2),
                    help="default: nproc-2, the core budget")
    ap.add_argument("--level", type=int, default=6,
                    help="gzip level; 9 buys 9.7x over 9.1x for 5x the CPU")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)

    if not shutil.which("gzip"):
        print("no gzip on PATH", file=sys.stderr)
        return 2

    targets = sorted(find_plain(args.root))
    total = sum(os.path.getsize(p) for p in targets)
    print("%d uncompressed reports under %s, %.1f GB" %
          (len(targets), args.root, total / 1e9))
    if not targets:
        return 0
    print("expect roughly %.1f GB after, reclaiming ~%.1f GB" %
          (total / 1e9 / 9.1, total / 1e9 * (1 - 1 / 9.1)))
    if args.dry_run:
        for p in targets[:5]:
            print("  would compress %s (%.1f MB)" % (p, os.path.getsize(p) / 1e6))
        if len(targets) > 5:
            print("  ... and %d more" % (len(targets) - 5))
        return 0

    if free_gb() < FLOOR_GB:
        print("only %.1f GB free -- below the %d GB floor, not starting"
              % (free_gb(), FLOOR_GB), file=sys.stderr)
        return 3

    # gzip needs room for the compressed sibling before it drops the original,
    # which is at most ~1/9 of the batch; the floor check above covers it.
    done = failed = 0
    procs = []
    def reap(p):
        nonlocal done, failed
        if p.wait() == 0:
            done += 1
        else:
            failed += 1

    for i, path in enumerate(targets, 1):
        procs.append(subprocess.Popen(["gzip", "-%d" % args.level, path],
                                      stderr=subprocess.DEVNULL))
        while len(procs) >= args.jobs:
            reap(procs.pop(0))
        if i % 200 == 0:
            print("  %d/%d, %.1f GB free" % (i, len(targets), free_gb()), flush=True)
    for p in procs:
        reap(p)

    after = sum(os.path.getsize(p + ".gz") for p in targets
                if os.path.exists(p + ".gz"))
    print("compressed %d, failed %d" % (done, failed))
    print("%.1f GB -> %.1f GB (%.1fx), %.1f GB free" %
          (total / 1e9, after / 1e9, total / max(after, 1), free_gb()))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

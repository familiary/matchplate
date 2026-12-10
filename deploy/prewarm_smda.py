#!/usr/bin/env python3
"""Pre-warm SMDA caches for reference sets in parallel.

    deploy/prewarm_smda.py [--workers 5] [--reverse] <refdir|binary> ...

merge.py disassembles single-threaded, so a reference set whose caches are
stale (every cache is rejected across an SMDA version bump -- smda_cache.load)
costs ~30 s per binary serially: 369 binaries is three hours. This fills the
caches with N workers first, calling merge.load_or_disassemble itself so the
caches are byte-for-byte what merge.py would have written, PE relabelling from
PDBs included.

Safe alongside a running merge on the SAME set: smda_cache.save writes via
rename, and a corrupt cache reads as absent, so a collision wastes work but
cannot corrupt a result. --reverse walks the set from the end so a pre-warmer
and a merge meet in the middle instead of racing file by file.
"""
import argparse
import os
import sys
from concurrent.futures import ProcessPoolExecutor, as_completed

HERE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                    "consumers", "smda_mcrit")
sys.path.insert(0, HERE)


def _one(path):
    sys.path.insert(0, HERE)
    import smda_cache
    from merge import load_or_disassemble, cache_path
    if smda_cache.load(cache_path(path)) is not None:
        return path, "fresh"
    from smda.Disassembler import Disassembler
    try:
        r = load_or_disassemble(path, Disassembler())
        return path, "ok" if r is not None else "none"
    except Exception as exc:                                  # noqa: BLE001
        return path, f"ERR {type(exc).__name__}: {exc}"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("targets", nargs="+")
    ap.add_argument("--workers", type=int, default=max(1, (os.cpu_count() or 4) - 2),
                    help="default: nproc-2, the core budget")
    ap.add_argument("--reverse", action="store_true")
    a = ap.parse_args(argv)
    from ingest import iter_refs
    paths = []
    for t in a.targets:
        paths += [r[2] for r in iter_refs(t)] if os.path.isdir(t) else [t]
    if a.reverse:
        paths.reverse()
    if not paths:
        sys.exit("nothing to warm -- refusing to report success on an empty set")
    os.nice(10)
    n = {"ok": 0, "fresh": 0, "err": 0}
    with ProcessPoolExecutor(max_workers=a.workers) as ex:
        futs = [ex.submit(_one, p) for p in paths]
        for i, f in enumerate(as_completed(futs), 1):
            p, st = f.result()
            k = "ok" if st == "ok" else "fresh" if st == "fresh" else "err"
            n[k] += 1
            if k == "err":
                print(f"  {os.path.basename(p)}: {st}", flush=True)
            if i % 25 == 0 or i == len(paths):
                print(f"  {i}/{len(paths)}  warmed={n['ok']} fresh={n['fresh']} "
                      f"err={n['err']}", flush=True)
    return 0 if n["err"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())

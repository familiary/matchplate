#!/usr/bin/env python3
"""Freeze MCRIT's candidate lists for one sample, for the re-ranking step (rerank.py).

    dump_candidates.py SAMPLE --refdir REFDIR [--std-donor DONOR] --out DUMP

Needs no ground truth, so it runs on any sample. It works after match_sample.py, reusing MCRIT's
stored match result rather than matching again. The dump format is the one verify_precision.py
--dump-candidates writes, because it is the same code (verify_precision.dump_candidates). A
reference binary outside the refdir (the std donor) gets its path from --std-donor.
"""
import argparse
import json
import os
import sys
import types

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(os.path.dirname(os.path.dirname(HERE)), "qa")]
import verify_precision as vp  # noqa: E402


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("sample")
    ap.add_argument("--refdir", required=True)
    ap.add_argument("--std-donor")
    ap.add_argument("--out", required=True)
    ap.add_argument("--top", type=int, default=50)
    ap.add_argument("--server", default=os.environ.get("MCRIT_SERVER", "http://127.0.0.1:8010"))
    a = ap.parse_args(argv)
    a.refdir, a.sample = os.path.abspath(a.refdir), os.path.abspath(a.sample)

    import hashlib
    from mcrit.client.McritClient import McritClient
    from mcrit_wait import guard  # awaitResult with stall/timeout limits
    client = guard(McritClient(mcrit_server=a.server))
    sha = hashlib.sha256(open(a.sample, "rb").read()).hexdigest()
    smp = client.getSampleBySha256(sha)
    if smp is None:
        print("sample is not in MCRIT -- match it first", file=sys.stderr)
        return 1
    result = vp.fetch_match_result(client, smp.sample_id, reuse=True)
    rd = result.toDict() if hasattr(result, "toDict") else result
    fns = (rd.get("matches") or {}).get("functions") or []
    # The sample's SMDA cache lives under build/sample_smda/<sha8> (smda_cache.sample_cache),
    # never beside the sample; rerank.py reads it back through the dump's `sample_smda`.
    import smda_cache
    cache = smda_cache.sample_cache(a.sample)
    # The funclet -> parent map must be the one match_sample.py (step 6) used, so that every
    # label step 6 counts reaches rerank and the export. verify_precision.funclet_parents only
    # knows the x64 prologue (`mov [rsp+0x10], rdx`) and found 0 of the 2,222 funclets step 6
    # inherits on i686-msvc hyperfine (2026-11-14); funclets.inheritance_map is per-arch.
    import funclets
    srep = smda_cache.load(cache)
    if srep is None:
        inherit = vp.funclet_parents(a.sample, cache)   # disassembles and writes the cache
        srep = smda_cache.load(cache)
    if srep is not None:
        inherit = funclets.inheritance_map(srep, binary_path=a.sample)
        print(f"funclet inheritance: {len(inherit)} functions take their parent's pick")
    args = types.SimpleNamespace(dump_candidates=a.out, dump_candidates_top=a.top, refdir=a.refdir,
                                 sample=a.sample, sample_smda=cache)
    vp.dump_candidates(client, fns, inherit, args)
    if a.std_donor:
        d = json.load(open(a.out))
        for r in d["refs"].values():
            if r["path"] is None and r.get("family") == "lib.rust.std":
                r["path"] = os.path.abspath(a.std_donor)
        json.dump(d, open(a.out, "w"))
    if not json.load(open(a.out)).get("sample_smda"):
        print("no SMDA cache for the sample could be written -- re-ranking cannot run", file=sys.stderr)
        return 1
    missing = [k for k, r in json.load(open(a.out))["refs"].items() if not r["path"]]
    if missing:
        print(f"  {len(missing)} reference sample(s) without a path; their candidates keep MCRIT's pick")
    return 0


if __name__ == "__main__":
    from mcrit_wait import exit_on_stall
    sys.exit(exit_on_stall(main)())

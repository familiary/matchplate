#!/usr/bin/env python3
"""
Match a sample against the ingested reference corpus and report library coverage.

This is the product question: given a Rust malware sample, how much of it can
matchplate identify as library code and filter out, leaving the analyst the part
that is actually the malware?

Reports coverage two ways, because they answer different questions:
  * by function count -- how many functions we can label
  * by bytes          -- how much of the binary that represents (MCRIT's
                         `binweight`), which is closer to "analyst effort saved"

Also reports coverage over the *matchable* subset (>10 instructions), because
MCRIT structurally cannot see smaller functions, and counting
them in the denominator understates the result.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("sample")
    ap.add_argument("--server", default=os.environ.get("MCRIT_SERVER", "http://127.0.0.1:8010"))
    ap.add_argument("--family", default="unknown.sample")
    ap.add_argument("--version", default="0")
    ap.add_argument("--out")
    ap.add_argument("--min-score", type=float, default=75.0,
                    help="minimum match score to count as identified (default 75; "
                         "MCRIT returns everything above 50, and 50-74 is FP-prone)")
    ap.add_argument("--no-funclet-inherit", dest="funclet_inherit",
                    action="store_false",
                    help="let each EH cleanup funclet match on its own instead of "
                         "taking the verdict of the function it belongs to. This "
                         "was the behaviour before 2026-08-15 and it is not "
                         "recommended: on windows-msvc it hides 68-91%% of the "
                         "target's OWN code, because a funclet is ~91%% identical "
                         "boilerplate and matches library code whoever it belongs "
                         "to. Kept so the old numbers can be reproduced. See "
                         "consumers/smda_mcrit/funclets.py.")
    ap.set_defaults(funclet_inherit=True)
    ap.add_argument("--smda-cache",
                    help="cached SMDA report for the sample, used by "
                         "--funclet-inherit instead of re-disassembling")
    args = ap.parse_args(argv)

    from mcrit.client.McritClient import McritClient
    from smda.Disassembler import Disassembler

    from mcrit_wait import guard  # awaitResult with stall/timeout limits
    client = guard(McritClient(mcrit_server=args.server))

    data = open(args.sample, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    print(f"sample : {os.path.basename(args.sample)}")
    print(f"sha256 : {sha[:8]}…   (truncated per the Malpedia disclosure rule)")

    ingest_report = None          # reused for funclet inheritance below
    smp = client.getSampleBySha256(sha)
    if smp is None:
        report = ingest_report = Disassembler().disassembleFile(args.sample)
        report.family = args.family
        report.version = args.version
        report.is_library = False
        res = client.addReport(report)
        job = res[1] if isinstance(res, tuple) and len(res) == 2 else res
        if isinstance(job, str):
            client.awaitResult(job)
        smp = client.getSampleBySha256(sha)
    if smp is None:
        print("failed to ingest sample", file=sys.stderr)
        return 1

    d = smp.toDict()
    total_fns = (d.get("statistics") or {}).get("num_functions", 0)
    print(f"sample_id={smp.sample_id}  functions={total_fns}")

    print("\nmatching against the reference corpus …")
    job = client.requestMatchesForSample(smp.sample_id, force_recalculation=True)
    result = client.awaitResult(job)
    rd = result.toDict() if hasattr(result, "toDict") else result
    agg = ((rd.get("matches") or {}).get("aggregation") or {})

    # Per-function `matches` are compact tuples, not dicts, so the aggregation
    # block is the authoritative source for library counts.
    fns = (rd.get("matches") or {}).get("functions") or []
    matchable = [f for f in fns if f.get("num_instructions", 0) > 10]
    def best_score(f):
        sc = [t[3] for t in (f.get("matches") or []) if len(t) > 3
              and isinstance(t[3], (int, float))]
        return max(sc) if sc else None

    # Count only matches at or above the threshold. MCRIT returns everything
    # above its MinHash threshold of 50, and 50-74 is FP-prone -- counting those
    # overstated coverage by 16-44% across the five test samples
    #.
    # A funclet carries no identity of its own -- see funclets.py. With
    # inheritance on, its verdict is the verdict of the function it belongs to,
    # so it is filtered exactly when that function is.
    inherit = {}
    if args.funclet_inherit:
        import funclets
        from smda.common.SmdaReport import SmdaReport

        # Prefer the report we already produced for ingest, then a cache, and
        # only disassemble again as a last resort -- a second pass over a 14k
        # function binary is pure cost.
        import smda_cache
        cache = args.smda_cache or smda_cache.sample_cache(args.sample)
        srep = ingest_report if ingest_report is not None else smda_cache.load(cache)
        if srep is None:
            srep = Disassembler().disassembleFile(args.sample)
            smda_cache.save(srep, cache)   # read-only dir just warns
        # A truncated report silently loses exactly the functions nothing calls
        # directly -- which is what funclets are.
        st = getattr(srep, "status", None)
        if st and st != "ok":
            print(f"  !! SMDA status={st}: the report is TRUNCATED, so funclet "
                  f"detection is working from a partial function set",
                  file=sys.stderr)
        inherit = funclets.inheritance_map(srep, binary_path=args.sample)
        print(f"funclet inheritance: {len(inherit)} of {len(fns)} functions take "
              f"their parent's verdict")

    by_offset = {f["offset"]: f for f in fns}

    def effective_score(f):
        """Best score for this function, or its parent's if it is a funclet."""
        src = by_offset.get(inherit.get(f["offset"]), f) if inherit else f
        return best_score(src) or 0

    matched_offsets = {f["offset"] for f in fns
                       if effective_score(f) >= args.min_score}
    matched_matchable = sum(1 for f in matchable
                            if effective_score(f) >= args.min_score)

    # How each label was arrived at. `direct` means this function matched a
    # library function itself; `inherited` means it is a cleanup chunk of a
    # function we identified, and carries that function's verdict rather than
    # one of its own. The two are not equally strong evidence and collapsing
    # them into one "library" flag throws away something the pipeline knows --
    # so report both and let the consumer choose the cut.
    label_kind = {}
    for f in fns:
        off = f["offset"]
        if effective_score(f) < args.min_score:
            continue
        label_kind[off] = "inherited" if off in inherit else "direct"
    n_direct = sum(1 for k in label_kind.values() if k == "direct")
    n_inherited = len(label_kind) - n_direct
    direct_matchable = sum(1 for f in matchable
                           if label_kind.get(f["offset"]) == "direct")
    loose_offsets = {f["offset"] for f in fns if f.get("matches")}
    total_bytes = sum(f.get("num_bytes", 0) for f in fns) or 1

    # ---- true attribution: by the NAME of the matched reference function -----
    # The per-sample table below credits whichever reference *sample* matched,
    # which lets a binary carrying residual std outrank lib.rust.std. The match
    # tuples are [family_id, sample_id, function_id, score, ...]; resolving
    # element 2 to a FunctionEntry gives the matched function's name, and its
    # demangled leading path segment is the crate that actually owns the code.
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    # Initialised OUTSIDE the try so a failure here degrades to an empty
    # attribution in the report rather than an undefined name at write time.
    owner_tally, resolved, best_ids = {}, 0, []
    try:
        from merge import owning_crate, STD_NAMESPACES
        for f in fns:
            ms = f.get("matches") or []
            if not ms:
                continue
            best = max(ms, key=lambda t: t[3] if len(t) > 3 else 0)
            if len(best) > 2 and isinstance(best[2], int):
                best_ids.append(best[2])
        BATCH = 500
        for i in range(0, len(best_ids), BATCH):
            chunk = best_ids[i:i + BATCH]
            try:
                entries = client.getFunctionsByIds(chunk)
            except Exception:
                entries = None
            if not entries:
                continue
            for fe in (entries.values() if isinstance(entries, dict) else entries):
                d2 = fe.toDict() if hasattr(fe, "toDict") else fe
                nm = d2.get("function_name")
                if not nm:
                    continue
                head = owning_crate(nm)
                if head is None:
                    continue
                own = "std" if head in STD_NAMESPACES else head.replace("_", "-")
                owner_tally[own] = owner_tally.get(own, 0) + 1
                resolved += 1
        if owner_tally:
            print("\n=== TRUE attribution (by matched function's own name) ===")
            print(f"  resolved {resolved} of {len(best_ids)} best matches")
            for k, v in sorted(owner_tally.items(), key=lambda kv: -kv[1])[:18]:
                print(f"  lib.rust.{k:30s} {v:6d}  ({100.0*v/resolved:5.1f}%)")
    except Exception as exc:
        print(f"\n(true attribution unavailable: {type(exc).__name__}: {exc})", file=sys.stderr)

    fam = {}
    for smpl in ((rd.get("matches") or {}).get("samples") or []):
        if smpl.get("is_library"):
            # `matched` is nested counters in mcrit 1.5.3:
            #   matched.functions.{minhashes,pichashes,combined,library}
            mt = smpl.get("matched") or {}
            n = ((mt.get("functions") or {}).get("library", 0)
                 if isinstance(mt, dict) else 0)
            fam[smpl.get("family")] = max(fam.get(smpl.get("family"), 0), n)

    print(f"\n=== library coverage (min score {args.min_score:.0f}) ===")
    print(f"  sample functions                : {len(fns)}")
    print(f"  matchable (>10 instructions)    : {len(matchable)}   "
          f"(MCRIT cannot see the rest)")
    if len(fns):
        print(f"  identified as library           : {len(matched_offsets)} "
              f"({100.0*len(matched_offsets)/len(fns):.1f}% of all functions)")
    if len(matchable):
        print(f"  identified, of matchable        : {matched_matchable} "
              f"({100.0*matched_matchable/len(matchable):.1f}%)")
        print(f"    directly matched              : {direct_matchable} "
              f"({100.0*direct_matchable/len(matchable):.1f}%)")
        print(f"    inherited from a parent       : "
              f"{matched_matchable - direct_matchable} "
              f"({100.0*(matched_matchable-direct_matchable)/len(matchable):.1f}%)"
              f"   <- cleanup chunks; weaker evidence, filter on `label_kind`")
        loose = sum(1 for f in matchable if f.get("matches"))
        if loose:
            # Direct matches against direct matches: `loose` counts only functions with a
            # match of their own, so comparing it with a total that includes inherited labels
            # printed "retained 116%" and hid real gaps.
            ratio = 100.0 * direct_matchable / loose
            print(f"  (at any score >=50, direct      : {loose} "
                  f"({100.0*loose/len(matchable):.1f}%) -- {ratio:.0f}% of them reach the threshold)")
            if ratio < 70:
                print("  -> large gap between >=50 and the threshold: the reference set is "
                      "probably a poor match for this sample")
    for k in ("minhash", "pichash"):
        a = agg.get(k) or {}
        b = a.get("bytes_matched", 0)
        print(f"  {k:8s} as_library={a.get('num_own_functions_matched_as_library', 0):5d}  "
              f"bytes={b:.0f} ({100.0*b/total_bytes:.1f}% of code bytes)")

    if fam:
        print("\n=== contributing reference families (best single binary each) ===")
        print("  (meaningful only if the corpus was ingested via merge.py, which")
        print("   dedups on (pic_hash, function_name) and seeds lib.rust.std from a")
        print("   donor binary. Without it every crate reports a near-identical")
        print("   count, because each reference binary statically links std.)")
        for k, v in sorted(fam.items(), key=lambda kv: -kv[1])[:20]:
            print(f"  {k:34s} {v}")

    if args.out:
        with open(args.out, "w") as fh:
            import provenance
            json.dump({"provenance": provenance.stamp(client),
                       "sha256_prefix": sha[:8], "total_functions": len(fns),
                       "matchable_functions": len(matchable),
                       "library_functions": len(matched_offsets),
                       "library_functions_of_matchable": matched_matchable,
                       "library_functions_direct": n_direct,
                       "library_functions_inherited": n_inherited,
                       "library_functions_direct_of_matchable": direct_matchable,
                       "funclet_inherit": bool(args.funclet_inherit),
                       "label_kind": {f"0x{o:x}": k
                                      for o, k in sorted(label_kind.items())},
                       "aggregation": agg, "families": fam,
                       # TRUE attribution, by the matched function's OWN name.
                       # Persisted since 2026-09-22 because it was printed and
                       # thrown away, and it is the only honest per-crate view:
                       # `families` above credits whichever reference SAMPLE
                       # won, so a binary carrying residual std outranks
                       # lib.rust.std and a crate reads far higher than it owns
                       # (measured: tokio-util showed 78 there against 23 of its
                       # own functions).
                       "true_attribution": owner_tally,
                       "true_attribution_resolved": resolved,
                       "true_attribution_best_matches": len(best_ids),
                       # The screen: a row whose
                       # identified code is overwhelmingly std has crate code
                       # that does not match ours, and building MORE of its
                       # crates will not help it. win.deltastealer reads 0.93
                       # here and gained +0.2 points from three crates rebuilt
                       # with their features on; win.spank_rat reads 0.69 and
                       # gained +4.9 from one. Check this before spending a
                       # build, not after.
                       "std_share_of_attributed": (
                           round(owner_tally.get("std", 0) / resolved, 4)
                           if resolved else None)}, fh, indent=2)
        print(f"\nwrote {args.out}")
    return 0


if __name__ == "__main__":
    from mcrit_wait import exit_on_stall
    sys.exit(exit_on_stall(main)())

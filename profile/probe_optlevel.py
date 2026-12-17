#!/usr/bin/env python3
"""
Can a crate donor read the opt-level axis that a std donor cannot?

    probe_optlevel.py --sample <binary> --truth opt3_ltooff \
        --std-donors build/donor_probe/1.95.0-x86_64-pc-windows-msvc \
        --crate-donors build/crate_probe/aho-corasick-1.1.3-... --crate aho-corasick

## The claim under test

Comparative profile inference works by building the same code at several profiles
and asking which build the sample matches best. On the `lto` axis it is decisive:
6-9x in PicHash between `off` and `fat`. On `opt-level` it is nearly blind --
+0.2% margin on win.blackcat, flat across 2/3/s/z on win.rustonotto.

The mechanism this tests: std ships as a **prebuilt** `rust-std` rlib
compiled by the Rust project, so our opt-level only touches our own crate code
and the generics instantiated into it, whereas `lto` re-optimises across that
prebuilt boundary. If that is the mechanism, a donor built from a crate *we*
compile should read the axis, and the std donor's blindness is a property of the
probe rather than of the sample.

## Why every match is attributed to an owning namespace

A crate donor statically links std as well, and match_sample.py already warns
that without attribution "every crate reports a near-identical count, because
each reference binary statically links std". A per-donor total would therefore be
dominated by std code that is *identical across cells* -- measuring the std donor
again, more expensively, and diluting whatever signal the crate code carries.

So each matched reference function is resolved to a name and attributed with the
same `norm_owner` used by verify_precision.py, and every cell is scored three
ways: on its crate-owned matches, on its std-owned matches, and in total. The
crate-owned column is the experiment; the std column is a built-in control that
should stay flat across opt-levels if the mechanism is real.

## Scoring

Distinct sample offsets claimed, counted separately at any score and at exact
(score 100, the PicHash-equivalent). Distinct offsets rather than match counts,
so a cell with more reference binaries cannot win by volume. PicHash is ranked
on for the reason score_donors.py gives: it is byte-faithful and therefore far
more profile-sensitive than MinHash, whose fuzziness makes it a good matcher and
a poor discriminator.
"""

from __future__ import annotations

import argparse
import collections
import glob
import hashlib
import json
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.join(ROOT, "consumers", "smda_mcrit"))
sys.path.insert(0, os.path.join(ROOT, "qa"))

# "thin" added 2026-08-25. Donor sets built before that carry eight cells, not
# twelve; nothing breaks, the missing cells simply are not found.
CELLS = ["opt%s_lto%s" % (o, l)
         for o in ("2", "3", "s", "z") for l in ("off", "thin", "fat")]


def cell_binaries(root):
    """{cell: [binary, ...]} for either donor layout.

    The std probe writes <root>/<cell>/donor.exe; build_crates.sh writes
    <root>/<cell>/out/<crate>/<name>-<hash>.exe. Globbing both keeps this
    indifferent to which produced the donors.
    """
    out = {}
    for cell in CELLS:
        d = os.path.join(root, cell)
        if not os.path.isdir(d):
            continue
        found = []
        for pat in ("*.exe", "donor", "out/*/*.exe", "out/*/*"):
            for p in sorted(glob.glob(os.path.join(d, pat))):
                if os.path.isfile(p) and not p.endswith((".pdb", ".smda", ".smda.gz", ".log")):
                    found.append(p)
        # de-dup while keeping order
        seen, keep = set(), []
        for p in found:
            if p not in seen:
                seen.add(p)
                keep.append(p)
        if keep:
            out[cell] = keep
    return out


def disassemble_cached(dis, path):
    """SMDA report for `path`, cached next to it as <path>.smda.

    Same convention as the reference builds: rescans are cheap and this script
    is run once per target across the same donor set.
    """
    import smda_cache
    cache = path + ".smda"
    report = smda_cache.load(cache)
    if report is None:
        report = dis.disassembleFile(path)
        smda_cache.save(report, cache)
    return report


def ingest(client, dis, path, family, version):
    """Add one donor binary as its own library family, named where possible.

    Returns the family the sample actually carries, which is not always the one
    asked for: a donor built at cargo's defaults is byte-identical to the std
    donor a reference corpus was seeded from, so MCRIT already holds it under
    `lib.rust.std`. Reporting that back matters -- keying the tally on the
    requested family name silently dropped exactly that cell, and a cell absent
    from the ranking cannot win, which read as "the probe got it wrong".
    """
    from symbols_pe import collect, label_report
    data = open(path, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    smp = client.getSampleBySha256(sha)
    if smp is not None:
        d = smp.toDict() if hasattr(smp, "toDict") else {}
        return smp.sample_id, sha, "already present", d.get("family")
    report = disassemble_cached(dis, path)
    if data[:2] == b"MZ":
        syms, st = collect(path)
        label_report(report, syms, st.get("proc_ranges"))
    import funclets
    nf = 0
    if funclets.probe_drop_enabled():
        nf = funclets.drop_from_report(report, path)     # after caching: the .smda cache stays whole
    report.family, report.version, report.is_library = family, version, True
    res = client.addReport(report)
    job = res[1] if isinstance(res, tuple) and len(res) == 2 else res
    if isinstance(job, str):
        client.awaitResult(job)
    smp = client.getSampleBySha256(sha)
    if smp:
        client.modifySample(smp.sample_id, family_name=family, version=version,
                            component="optlevel-probe", is_library=True)
    n = len(list(report.getFunctions()))
    named = sum(1 for f in report.getFunctions() if f.function_name)
    return ((smp.sample_id if smp else None), sha,
            "%d fns, %d named%s" % (n, named, ", %d funclets dropped" % nf if nf else ""), family)


def resolve_names(client, fids, batch=500):
    """{function_id: (sample_id, function_name)}."""
    out = {}
    fids = sorted(fids)
    for i in range(0, len(fids), batch):
        try:
            ents = client.getFunctionsByIds(fids[i:i + batch])
        except Exception as exc:
            print("  (batch %d: %s)" % (i, exc), file=sys.stderr)
            continue
        for e in (ents.values() if isinstance(ents, dict) else ents):
            d = e.toDict() if hasattr(e, "toDict") else e
            out[d["function_id"]] = (d.get("sample_id"), d.get("function_name"))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample", required=True, help="target binary (known profile)")
    ap.add_argument("--truth", help="the target's real cell, e.g. opt3_ltooff")
    ap.add_argument("--std-donors", help="dir of <cell>/ std donors")
    ap.add_argument("--crate-donors", help="dir of <cell>/ crate donors")
    ap.add_argument("--crate", help="crate name owning the crate donors")
    ap.add_argument("--server", default=os.environ.get("MCRIT_SERVER", "http://127.0.0.1:8010"))
    ap.add_argument("--out")
    ap.add_argument("--emit-profile", action="store_true",
                    help="print one machine-readable INFERRED_PROFILE line for "
                         "run_sample.sh: the lto axis from the std donor, the "
                         "opt-level axis from the crate donor. That split is the "
                         "measured result, not a guess -- against five "
                         "ground-truth targets the crate donor got the opt-level "
                         "right 5/5 with margins to +39%%, while the std donor was "
                         "4/5 and never separated opt-levels by more than 30%%; "
                         "the std donor in turn reads lto strongly and cheaply. "
                         "See OPTLEVEL.md.")
    args = ap.parse_args(argv)

    from mcrit.client.McritClient import McritClient
    from smda.Disassembler import Disassembler
    from verify_precision import norm_owner, demangle_any, strip_fragment

    from mcrit_wait import guard  # awaitResult with stall/timeout limits
    client = guard(McritClient(mcrit_server=args.server))
    dis = Disassembler()
    own_of = lambda n: norm_owner(strip_fragment(demangle_any(n))) if n else None
    crate_key = (args.crate or "").replace("-", "_")

    kinds = []
    if args.std_donors:
        kinds.append(("std", args.std_donors, "probe.std"))
    if args.crate_donors:
        kinds.append(("crate", args.crate_donors, "probe.crate.%s" % crate_key))

    sid_cell = {}          # sample_id -> (kind, cell); NOT keyed on family
    reused = []
    print("=== ingesting donors ===")
    for kind, root, prefix in kinds:
        cells = cell_binaries(root)
        counts = {c: len(v) for c, v in cells.items()}
        if len(set(counts.values())) > 1:
            print("  !! uneven donor counts per cell: %s" % counts)
            print("     a cell with fewer binaries scores lower for a reason that "
                  "is not the profile")
        for cell, paths in sorted(cells.items()):
            family = "%s.%s" % (prefix, cell)
            for p in paths:
                sid, sha, note, got = ingest(client, dis, p, family, cell)
                if sid is not None:
                    sid_cell[sid] = (kind, cell)
                if got and got != family:
                    reused.append((kind, cell, got))
                    note += "  [carried as %s]" % got
                print("  %-34s %-28s %s" % (family, os.path.basename(p)[:28], note))
    if reused:
        print("\n  !! %d donor(s) were already in the corpus under another family."
              % len(reused))
        print("     They still count -- the tally keys on sample_id -- but a sample")
        print("     ingested by merge.py was deduped on (pic_hash, name) against the")
        print("     whole corpus, so it carries fewer")
        print("     functions than the freshly ingested cells and is NOT on equal")
        print("     terms with them. Reset the corpus and rerun for a clean matrix:")
        for kind, cell, got in reused:
            print("       %s/%s is present as %s" % (kind, cell, got))

    data = open(args.sample, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    smp = client.getSampleBySha256(sha)
    if smp is None:
        print("\n=== ingesting the target (not a library) ===")
        report = dis.disassembleFile(args.sample)
        import funclets
        if funclets.probe_drop_enabled():
            print("  sample: %d funclets removed (MATCHPLATE_PROBE_FUNCLETS=keep keeps them)"
                  % funclets.drop_from_report(report, args.sample))
        report.family, report.version, report.is_library = "sample.under.test", "0", False
        res = client.addReport(report)
        job = res[1] if isinstance(res, tuple) and len(res) == 2 else res
        if isinstance(job, str):
            client.awaitResult(job)
        smp = client.getSampleBySha256(sha)
    print("\n=== matching %s (sample_id %s) ===" % (sha[:12], smp.sample_id))

    job = client.requestMatchesForSample(smp.sample_id, force_recalculation=True)
    res = client.awaitResult(job)
    rd = res.toDict() if hasattr(res, "toDict") else res
    fns = [f for f in ((rd.get("matches") or {}).get("functions") or [])
           if f.get("matches")]
    print("  %d of the target's functions have at least one match" % len(fns))

    fids = {t[2] for f in fns for t in f["matches"] if len(t) > 2}
    print("  resolving %d distinct reference functions" % len(fids))
    names = resolve_names(client, fids)

    # per family: distinct target offsets, split by owner and by exactness
    tally = collections.defaultdict(lambda: collections.defaultdict(set))
    for f in fns:
        off = f["offset"]
        for t in f["matches"]:
            if len(t) < 4:
                continue
            fid, score = t[2], t[3]
            sid, fname = names.get(fid, (None, None))
            if sid not in sid_cell:
                continue
            fam = sid
            owner = own_of(fname)
            bucket = ("crate" if owner and owner == crate_key
                      else "std" if owner == "std" else "other")
            tally[fam]["any_all"].add(off)
            tally[fam]["any_" + bucket].add(off)
            if score >= 100:
                tally[fam]["exact_all"].add(off)
                tally[fam]["exact_" + bucket].add(off)

    # Aggregate per (kind, cell), not per donor sample: a crate donor can carry
    # several binaries in one cell (base64 has several examples), and one row per
    # binary made the table repeat cells and the ranking compare binaries against
    # each other instead of cells against each other. Offsets are unioned, so a
    # function claimed by two binaries of the same cell still counts once.
    KEYS = ("any_all", "any_crate", "any_std", "any_other",
            "exact_all", "exact_crate", "exact_std", "exact_other")
    merged = collections.defaultdict(lambda: collections.defaultdict(set))
    for fam, (kind, cell) in sid_cell.items():
        for k in KEYS:
            merged[(kind, cell)][k] |= tally.get(fam, {}).get(k, set())
    rows = [{"kind": kind, "cell": cell,
             **{k: len(v[k]) for k in KEYS}}
            for (kind, cell), v in merged.items()]

    for kind, _root, _prefix in kinds:
        sub = [r for r in rows if r["kind"] == kind]
        if not sub:
            continue
        # Both arms rank on ALL exact matches. The crate arm used to rank on its
        # crate-owned column: on 22 ground-truth targets that combine was
        # right on 12, while the crate donor ranked on exact_all was right on 22
        # (21 clear, 1 opt2/opt3 tie; docs/EVALUATION.md); with funclets dropped
        # from the probes, 22 of 22 again on MCRIT 1.16.0 (21 clear). The
        # crate donor's std generics are instantiated at the probe cell's profile
        # and outnumber the tiny std donor's, so they carry the signal.
        rank_on = "exact_all"
        sub.sort(key=lambda r: (-r[rank_on], -r["any_all"]))
        title = ("crate donor (%s) -- ranked on all exact matches" % args.crate
                 if kind == "crate" else
                 "std donor -- re-scored here, with the crate donor's cells also in the corpus, "
                 "so it can differ from step 3a's table")
        print("\n=== %s ===" % title)
        print("  %-14s %11s %9s %9s %11s %9s" %
              ("cell", "exact:crate", "exact:std", "exact:all", "any:crate", "any:all"))
        for r in sub:
            mark = ""
            if args.truth:
                mark = "  <- truth" if r["cell"] == args.truth else ""
            print("  %-14s %11d %9d %9d %11d %9d%s" %
                  (r["cell"], r["exact_crate"], r["exact_std"], r["exact_all"],
                   r["any_crate"], r["any_all"], mark))

        best = sub[0]
        print("  inferred: %s" % best["cell"], end="")
        if len(sub) > 1:
            m = 100.0 * (best[rank_on] - sub[1][rank_on]) / max(sub[1][rank_on], 1)
            print("   margin over %s: %+.1f%%" % (sub[1]["cell"], m), end="")
            if m < 10:
                print("  (weak)", end="")
        print()
        if args.truth:
            print("  VERDICT: %s" % ("correct" if best["cell"] == args.truth
                                     else "WRONG (truth %s)" % args.truth))
            # the axes separately: getting lto right while missing opt-level is
            # the whole point of the issue, so report them apart
            t_opt, t_lto = args.truth.split("_")
            b_opt, b_lto = best["cell"].split("_")
            print("           lto axis %s, opt-level axis %s"
                  % ("correct" if b_lto == t_lto else "wrong",
                     "correct" if b_opt == t_opt else "wrong"))
            same_lto = [r for r in sub if r["cell"].endswith(t_lto)]
            if len(same_lto) > 1:
                sl = sorted(same_lto, key=lambda r: -r[rank_on])
                spread = 100.0 * (sl[0][rank_on] - sl[-1][rank_on]) / max(sl[-1][rank_on], 1)
                print("           within the true lto (%s), opt-level spread "
                      "best-to-worst: %+.1f%% (%s .. %s)"
                      % (t_lto, spread, sl[0]["cell"], sl[-1]["cell"]))

    if args.emit_profile:
        # A std donor already in the corpus under another family was ingested by
        # merge.py, which dedups on (pic_hash, name) and drops funclets, so it
        # carries far fewer functions than its freshly-ingested siblings and loses
        # for a reason that is not the profile. Seen live: the opt3_ltooff cell
        # scored 478 where a clean corpus gives 2855, and the std arm then picked
        # opt2. When that happens the std arm is not comparable and the crate arm
        # -- which was 5/5 on both axes against ground truth -- decides both.
        std_tainted = any(k == "std" for k, _c, _f in reused)
        # SAME SORT KEY AS THE DISPLAY ABOVE. These used to differ: the table
        # sorts on (-rank_on, -any_all) while this used max() on rank_on alone,
        # which returns the FIRST maximal row in CELLS order. On a tie in the
        # primary column the two therefore named different cells -- and the
        # pipeline consumes this machine-readable line while a human reads the
        # table. Measured on win.sepsys/0b427461 at 1.39.0: all four lto=off
        # cells tied at exact_all=383, the table said opts_ltooff (broken by
        # any_all 647 vs 645) and this line said opt2_ltooff (first in CELLS
        # order). Two answers from one dataset in one script.
        pick, tied = {}, {}
        margin = {}
        for kind, rank_on in (("std", "exact_all"), ("crate", "exact_all")):
            sub = [r for r in rows if r["kind"] == kind and r[rank_on] > 0]
            if not sub:
                continue
            sub.sort(key=lambda r: (-r[rank_on], -r["any_all"]))
            pick[kind] = sub[0]["cell"]
            if len(sub) > 1:
                margin[kind] = ((sub[0][rank_on] - sub[1][rank_on]) / max(sub[1][rank_on], 1),
                                sub[1]["cell"])
            # A tie on the PRIMARY column means the axis is not resolved, however
            # the secondary key breaks it. Say so rather than emitting a cell name
            # that reads like a decision -- the caller builds a whole reference
            # set on this line.
            top = sub[0][rank_on]
            tied[kind] = [r["cell"] for r in sub if r[rank_on] == top]
        for kind, cells in tied.items():
            opts = sorted({c.split("_")[0] for c in cells})
            ltos = sorted({c.split("_")[1] for c in cells})
            if len(cells) > 1:
                print("  TIE (%s arm): %d cells share the top score -- %s. "
                      "opt-level %s, lto %s"
                      % (kind, len(cells), " ".join(cells),
                         "UNDETERMINED (%s)" % "/".join(opts) if len(opts) > 1
                         else "%s" % opts[0],
                         "UNDETERMINED (%s)" % "/".join(ltos) if len(ltos) > 1
                         else "%s" % ltos[0]))
        std_cell, crate_cell = pick.get("std"), pick.get("crate")
        if std_tainted and crate_cell:
            opt, lto = crate_cell.split("_")
            print("INFERRED_PROFILE %s_%s  (std arm discarded: %d of its donors "
                  "were already in the corpus deduped, so its cells are not "
                  "comparable)" % (opt, lto, sum(1 for k, _c, _f in reused if k == "std")))
        elif std_cell and crate_cell:
            # Both axes from the crate arm; the std arm is reported, not combined
            # (the old opt-from-crate, lto-from-std split was 12/22, RESULTS.md).
            opt, lto = crate_cell.split("_")
            note = "" if std_cell == crate_cell else \
                "  (arms disagree: std says %s, crate says %s; crate decides)" % (std_cell, crate_cell)
            m, runner = margin.get("crate", (1.0, None))
            if runner and m <= 0.0:
                # a tie carries no information; calling it "weak" read as a pick (T12)
                note += "  (no information: tied with %s)" % runner
            elif m < 0.02 and runner:
                r_opt, r_lto = runner.split("_")
                note += "  (weak: %+.1f%% over %s%s)" % (
                    100 * m, runner, "; opt-level uncertain" if r_lto == lto else "")
        else:
            only = crate_cell or std_cell
            if not only:
                print("INFERRED_PROFILE none  (no donor scored anything)")
                return 1
            opt, lto = only.split("_")
            note = "  (only the %s arm scored)" % ("crate" if crate_cell else "std")
        print("INFERRED_PROFILE %s_%s%s" % (opt, lto, note))

    if args.out:
        with open(args.out, "w") as fh:
            # record WHICH donor sets produced this, or a later reader cannot
            # tell a narrow-std run from a broad-std one: the filename does not
            # carry it and the numbers differ by 2-3x
            json.dump({"sample": args.sample, "sha256": sha, "truth": args.truth,
                       "crate": args.crate, "std_donors": args.std_donors,
                       "crate_donors": args.crate_donors, "rows": rows},
                      fh, indent=2)
        print("\nwrote %s" % args.out)
    return 0


if __name__ == "__main__":
    from mcrit_wait import exit_on_stall
    sys.exit(exit_on_stall(main)())

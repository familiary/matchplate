#!/usr/bin/env python3
"""
Turn match *scores* into a verified precision and recall, against the sample's
own symbols.

Everything matchplate has reported so far is a MinHash score. A score says the
reference function and the sample function are structurally near-identical under
SMDA's escaper; it does not say the reference function is the code that is
actually there. This script answers that, for the samples that still carry their
own symbol table:

    for every sample function we labelled as library code,
    does the sample's own symbol at that offset agree?

Three questions are answered separately, because they are different claims and
they do not have the same answer:

  1. **Is it library code at all?** The product claim is "the analyst can skip
     this function". A false positive here is real malware code labelled as
     library. Judged by the *owning crate* of the sample's own symbol: std/core/
     alloc or any crate in the sample's own dependency list is library; the
     sample's own crate is not.
  2. **Is the crate right?** owning_crate(matched reference name) ==
     owning_crate(true name).
  3. **Is the name right?** full demangled path equality. This is the number
     that can embarrass us, so it is the headline.

Caveat that bounds question 3 from above: legacy Rust mangling does not encode
monomorphisation in the demangled path -- `RawVec<T,A>::reserve` is the same
string for every instantiation, which differ only in the `17h<hash>` suffix the
demangler drops. So "the name is right" means the right *generic function*, not
provably the right instantiation. v0 mangling would tighten this.

Ground truth comes from `gt_symbols.py` (readelf / COFF+PDB), deliberately not
from SMDA, so a shared parsing bug cannot cancel out. Agreement between the two
is reported as a sanity check.
"""

from __future__ import annotations

import argparse
import bisect
import collections
import hashlib
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "consumers", "smda_mcrit"))
sys.path.insert(0, HERE)

from merge import owning_crate, demangle, STD_NAMESPACES, HARNESS_CRATES  # noqa: E402
import gt_symbols  # noqa: E402

IS_MINHASH, IS_PICHASH, IS_LIBRARY = 1, 2, 4

# Toolchain / C-runtime code that carries no Rust namespace: `_start`, mingw's
# `pre_c_init`, glibc statics, compiler-builtins asm stubs. Not the malware's own
# logic, so labelling it library is not a false positive -- but it is not a Rust
# crate either, so it is counted in its own bucket rather than silently merged.
RE_NO_NAMESPACE = re.compile(r"^(_|\.)")

# `<...>` stripped, for a secondary "same path, different generic spelling" view.
RE_GENERICS = re.compile(r"<[^<>]*>")

# Two spellings of the same demangled name have to be reconciled before any
# comparison, or the mismatch is measured instead of the thing under test:
#
#  * the `as` of a qualified path. Calling smda's rust_demangler directly gives
#    `<F as indicatif::style::ProgressTracker>::write`; the name SMDA itself
#    stored on the function is `<F_as_indicatif::style::ProgressTracker>::write`,
#    and after a `<...>` group it can even lose the space entirely
#    (`<alloc::vec::Vec<T,A>as_core::fmt::Debug>::fmt`).
#  * LLVM's numeric disambiguator on internal symbols, `…encode_utf8_raw.1197`.
#
# Measured on akira: reconciling these (with demangle_any below) moved the reader
# cross-check from 63.5% to 99.1% and the headline name precision from 51.2% to
# 84.7%. Almost everything that looked like disagreement was two spellings of the
# same name -- which is exactly why the cross-check is printed: without it, a
# formatting difference reads as a 35-point accuracy loss.
RE_LLVM_SUFFIX = re.compile(r"\.\d+$")
RE_WS = re.compile(r"\s+")
# `<parent>$+0x<delta>`, the label symbols_pe.attribute_fragment gives an
# outlined chunk. Both sides of every comparison can carry it -- the reference
# corpus because merge.py labels its fragments that way, and now the sample
# because gt_symbols.extract_both() resolves fragments too -- but the deltas
# cannot be expected to agree: the reference is a *different binary*, so the
# same source function is laid out at a different size and its chunks fall at
# different offsets. Comparing the parents is the claim that means something
# ("this chunk belongs to library function X"), so the suffix comes off both
# sides before any comparison. Nothing in Rust or MSVC name decoration produces
# a literal `$+0x`, so this cannot collide with a real symbol.
RE_FRAGMENT = re.compile(r"\$\+0x[0-9a-fA-F]+$")
# SMDA writes the separators of a qualified path with underscores where the
# demangler called directly writes spaces: `<impl_core::fmt::Display_for_u64>`
# vs `<impl core::fmt::Display for u64>`, `<F_as_T>` vs `<F as T>`, `dyn_Fn` vs
# `dyn Fn`. Collapsing whitespace and then these tokens maps both spellings onto
# one string. The transform is applied to *both* sides, so two identical names
# can never be split apart by it; the only theoretical cost is declaring
# `a_for_b` and `a for b` equal, which no real symbol pair does.
SEPARATORS = ("_as_", "as_", "_for_", "for_", "impl_", "dyn_")


def strip_fragment(name):
    """Drop a trailing `$+0x<delta>` so a chunk compares as its parent."""
    return RE_FRAGMENT.sub("", name) if name else name


def canon(name):
    """Canonical form of a demangled name, for comparing two spellings of it."""
    if not name:
        return None
    name = strip_fragment(name)
    name = RE_LLVM_SUFFIX.sub("", name)
    name = RE_WS.sub("", name)
    for sep in SEPARATORS:
        name = name.replace(sep, sep.strip("_"))
    return name


def demangle_any(name):
    """Rust demangling, falling back to C++ (Itanium) for the C parts of std.

    A Rust binary carries C++ symbols too -- LLVM's libunwind is linked into
    every `panic=unwind` build -- and they start with `_ZN` just like legacy Rust
    ones. The Rust demangler returns them unchanged, while SMDA demangles them
    through pycxxfilt, so without this the two readers "disagree" on every
    unwinder function purely because one of them gave up.
    """
    out = demangle(name)
    if out and out.startswith("_Z"):
        try:
            import pycxxfilt
            return pycxxfilt.demangle(out)
        except Exception:
            return out
    return out


def strip_generics(name):
    prev = None
    while prev != name:
        prev = name
        name = RE_GENERICS.sub("", name)
    return name


def norm_owner(name):
    """Owning crate of a symbol, with std namespaces collapsed to 'std'."""
    head = owning_crate(strip_fragment(name))
    if head is None:
        return None
    if head in STD_NAMESPACES:
        return "std"
    return head.replace("-", "_").lower()


def load_dep_crates(sample_path):
    """Crate names the sample's own fingerprint says it depends on."""
    out = subprocess.run([os.path.join(ROOT, ".venv", "bin", "python"),
                          os.path.join(ROOT, "rustfp.py"), sample_path],
                         capture_output=True, text=True)
    try:
        fp = json.loads(out.stdout)
    except Exception:
        return set()
    return {c["name"].replace("-", "_").lower() for c in (fp.get("crates") or [])}


def load_lib_names(refdir):
    """{package name (normalised): lib name} where a manifest sets [lib] name."""
    out = {}
    src = os.path.join(refdir or "", "src")
    if not os.path.isdir(src):
        return out
    for d in os.listdir(src):
        mf = os.path.join(src, d, "Cargo.toml")
        if not os.path.isfile(mf):
            continue
        txt = open(mf, errors="replace").read()
        pk = re.search(r'^\[package\][^\[]*?^name\s*=\s*"([^"]+)"', txt, re.M | re.S)
        lb = re.search(r'^\[lib\][^\[]*?^name\s*=\s*"([^"]+)"', txt, re.M | re.S)
        if pk and lb:
            p, l = pk.group(1).replace("-", "_").lower(), lb.group(1).replace("-", "_").lower()
            if p != l:
                out[p] = l
    return out


def load_refset_crates(refdir):
    """Crate names that have a reference binary built for them."""
    if not refdir or not os.path.isdir(refdir):
        return set()
    from ingest import iter_refs
    return {c.replace("-", "_").lower() for c, _v, _p in iter_refs(refdir)}


def band_of(score):
    if score >= 100:
        return "100"
    for lo in (95, 90, 85, 80, 75, 70, 60, 50):
        if score >= lo:
            return f"{lo}-{lo + (4 if lo >= 75 else 9)}"
    return "<50"


class DumpClient:
    """The few McritClient calls this script makes, served from a --dump-candidates
    file plus the sample's SMDA cache. Match tuples are rebuilt as
    [ref_sample_id, ref_sample_id, ref_function_id, score, flags]; only slots 2-4
    are ever read."""

    def __init__(self, path):
        import types, smda_cache
        self.d = json.load(open(path))
        rep = smda_cache.load(self.d["sample_smda"])
        self.fns = [{"offset": f.offset, "function_name": f.function_name,
                     "num_instructions": f.num_instructions} for f in rep.getFunctions()]
        self._smp = types.SimpleNamespace(sample_id=-1)

    def getSampleBySha256(self, sha):
        return self._smp

    def getFunctionsBySampleId(self, sid):
        return [dict(f) for f in self.fns]

    def getQueueData(self, filter=None):
        return []

    def requestMatchesForSample(self, sid, force_recalculation=True):
        return "offline"

    def awaitResult(self, job):
        c = self.d["functions"]
        out = []
        for f in self.fns:
            ms = c.get("0x%x" % f["offset"]) or []
            out.append({"offset": f["offset"], "num_instructions": f["num_instructions"],
                        "matches": [[m[0], m[0], m[1], m[3], m[4]] for m in ms]})
        return {"matches": {"functions": out}}

    def getFunctionsByIds(self, ids):
        n = self.d.get("names") or {}
        return {i: {"function_id": i, "function_name": n.get(str(i))} for i in ids}


def fetch_match_result(client, sample_id, reuse):
    """MCRIT's match result for this sample: the newest finished getMatchesForSample job's
    result when `reuse`, else (or when none is found) a fresh match.

    force_recalculation=False does NOT reuse anything -- MCRIT queues a new match job either
    way (measured: a fresh 2-hour match on a sample whose result was already stored). The
    actual mechanism is to find the newest finished job for this sample and fetch its result.
    """
    result = None
    if reuse:
        try:
            jobs = client.getQueueData(filter="getMatchesForSample") or []
            cand = [j for j in jobs
                    if getattr(j, "is_finished", False) and getattr(j, "result", None)
                    and f"({sample_id})" in (getattr(j, "parameters", "") or "")]
            cand.sort(key=lambda j: getattr(j, "finished_at", "") or "")
            if cand:
                result = client.getResult(cand[-1].result)
                print(f"reusing match result {cand[-1].result} "
                      f"(job finished {cand[-1].finished_at})")
        except Exception as exc:
            print(f"(match reuse failed, recomputing: {type(exc).__name__}: {exc})",
                  file=sys.stderr)
    if result is None:
        job = client.requestMatchesForSample(sample_id, force_recalculation=True)
        result = client.awaitResult(job)
    return result


def funclet_parents(sample, cache):
    """{funclet offset: parent offset}. An MSVC EH funclet (first instruction
    `mov [rsp+0x10], rdx`) belongs to the preceding non-funclet function and takes its match."""
    import bisect as _bisect
    import smda_cache
    srep = smda_cache.load(cache)
    if srep is not None:
        print(f"funclet inheritance: reusing {smda_cache.resolve(cache)}")
    else:
        print(f"funclet inheritance: disassembling {sample} …")
        from smda.Disassembler import Disassembler
        srep = Disassembler().disassembleFile(sample)
        smda_cache.save(srep, cache)
    inherit, funclets, entries = {}, [], []
    for fn in srep.getFunctions():
        first = next(iter(fn.getInstructions()), None)
        is_funclet = bool(first and first.mnemonic == "mov"
                          and "rsp + 0x10" in first.operands
                          and first.operands.endswith("rdx"))
        (funclets if is_funclet else entries).append(fn.offset)
    entries.sort()
    for off in funclets:
        i = _bisect.bisect_right(entries, off) - 1
        if i >= 0:
            inherit[off] = entries[i]
    print(f"  {len(funclets)} funclet-shaped functions, "
          f"{len(inherit)} attributed to a preceding non-funclet parent")
    return inherit


def _sample_cache(sample):
    import smda_cache
    return smda_cache.sample_cache(sample)


def _smda_path(p):
    import smda_cache
    r = smda_cache.resolve(p)
    return os.path.abspath(r) if r else None


def dump_candidates(client, fns, inherit, args):
    """Write every sample function's candidates as [ref_sample_id, ref_function_id,
    ref_offset, score, flags], plus ref_sample_id -> binary path (resolved by sha256
    under --refdir) and the funclet -> parent map applied after the argmax.

    The offsets are those of the UNFILTERED binary: merge.py filters which
    functions are ingested but never moves one, so a candidate's offset finds it
    in `<bin>.smda.gz` next to the binary.
    """
    import hashlib
    top = args.dump_candidates_top
    cands = {}
    for f in fns:
        ms = sorted(f.get("matches") or [], key=lambda t: -t[3])[:top]
        if ms:
            cands[f["offset"]] = ms
    ids = sorted({t[2] for ms in cands.values() for t in ms})
    meta = {}
    for i in range(0, len(ids), 500):
        got = client.getFunctionsByIds(ids[i:i + 500]) or {}
        for fe in (got.values() if isinstance(got, dict) else got):
            d = fe.toDict() if hasattr(fe, "toDict") else fe
            meta[d["function_id"]] = (d.get("sample_id"), d.get("offset"), d.get("function_name"))
    by_sha = {}
    for dp, _dn, fs in os.walk(os.path.join(args.refdir, "out") if args.refdir else "."):
        for fn in fs:
            if fn.endswith((".exe", ".dll")) or ("." not in fn and os.access(os.path.join(dp, fn), os.X_OK)):
                fp = os.path.join(dp, fn)
                by_sha[hashlib.sha256(open(fp, "rb").read()).hexdigest()] = fp
    refs = {}
    for sid in sorted({m[0] for m in meta.values() if m[0] is not None}):
        smp = client.getSampleById(sid)
        d = smp.toDict() if hasattr(smp, "toDict") else (smp or {})
        refs[sid] = {"family": d.get("family"), "version": d.get("version"),
                     "filename": d.get("filename"), "path": by_sha.get(d.get("sha256"))}
    out = {"sample": os.path.abspath(args.sample),
           "sample_smda": _smda_path(args.sample_smda or _sample_cache(args.sample)),
           "tuple": ["ref_sample_id", "ref_function_id", "ref_offset", "score", "flags"],
           "flags": {"minhash": IS_MINHASH, "pichash": IS_PICHASH, "library": IS_LIBRARY},
           "funclet_parent": {"0x%x" % k: "0x%x" % v for k, v in inherit.items()},
           "functions": {"0x%x" % off: [[meta.get(t[2], (None,))[0], t[2], meta.get(t[2], (None, None))[1],
                                          t[3], t[4]] for t in ms] for off, ms in cands.items()},
           "names": {str(fid): m[2] for fid, m in meta.items() if m[2]},
           "baseline_pick": "first NAMED candidate among those tied at the top score, in dump order; "
                            "the first candidate if none is named",
           "refs": refs}
    with open(args.dump_candidates, "w") as fh:
        json.dump(out, fh)
    miss = sum(1 for r in refs.values() if not r["path"])
    print(f"wrote {args.dump_candidates}: {len(cands)} functions, {len(ids)} candidates, "
          f"{len(refs)} reference samples ({miss} without a path under --refdir)")


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("sample", help="the binary that was matched, i.e. the one MCRIT "
                                   "holds -- for ELF that is the STRIPPED copy")
    ap.add_argument("--truth-from", help="binary carrying the symbols, if that is a "
                    "different file from the one matched. On PE the two are the same "
                    "bytes because symbols live in a companion PDB; on ELF, stripping "
                    "rewrites the file and changes its sha256, so the unstripped copy "
                    "has to be named separately. Code offsets are identical either "
                    "way -- stripping removes .symtab, it does not move code.")
    ap.add_argument("--server", default=os.environ.get("MCRIT_SERVER", "http://127.0.0.1:8010"))
    ap.add_argument("--min-score", type=float, default=75.0)
    ap.add_argument("--out")
    ap.add_argument("--refdir", help="the reference set built for this sample; every "
                                     "crate with a binary in it counts as library code")
    ap.add_argument("--own-crates", default="",
                    help="comma-separated crate namespaces that are the SAMPLE'S OWN "
                         "code. Anything neither library nor listed here is reported "
                         "as unclassified rather than silently counted either way.")
    ap.add_argument("--reuse-match", action="store_true",
                    help="reuse MCRIT's existing match result for this sample instead "
                         "of forcing a recalculation. A QA chain runs match_sample.py "
                         "and then this script against an unchanged corpus, so the "
                         "second full match of a 14k-function sample is pure cost -- "
                         "measured at ~2 hours on the ripgrep target. Opt-in rather "
                         "than default, because a stale result after the corpus has "
                         "changed would be silently wrong.")
    ap.add_argument("--no-fragment-truth", action="store_true",
                    help="judge only functions with a symbol at their own entry, "
                         "which is what every figure published before 2026-08-13 "
                         "did. Kept so the correction is measurable rather than "
                         "asserted: on windows-msvc it drops 69.6%% of the "
                         "identifications from the denominator.")
    ap.add_argument("--no-funclet-inherit", dest="funclet_inherit",
                    action="store_false",
                    help="score the pre-2026-08-15 way, judging each funclet on "
                         "its own best match. Reproduces every figure published "
                         "before that date. The DEFAULT is now inheritance, "
                         "because that is what match_sample.py and merge.py do: a "
                         "scorer whose defaults differ from the pipeline's "
                         "silently measures behaviour the pipeline no longer has.")
    ap.add_argument("--funclet-inherit", dest="funclet_inherit",
                    action="store_true", default=True,
                    help="the default since 2026-08-21; accepted so older "
                         "invocations keep working. Gives every funclet-shaped "
                         "sample function the label its "
                         "PARENT got, instead of the label its own best match got. "
                         "This is the proposed fix, measured: "
                         "a funclet carries no independent identity, so it should be "
                         "filtered exactly when the function it belongs to is. Pair "
                         "with --exclude-fragment-refs, which removes the funclet "
                         "boilerplate from the reference side. Parent = nearest "
                         "preceding non-funclet function, which was 100% accurate "
                         "against the PDB on the msvc baseline.")
    ap.add_argument("--sample-smda",
                    help="cached SMDA report for the sample, for --funclet-inherit "
                         "(it needs instructions, which the match report lacks)")
    ap.add_argument("--keep-fragment-refs", dest="exclude_fragment_refs",
                    action="store_false",
                    help="keep reference functions that are themselves outlined "
                         "chunks (`<parent>$+0x<delta>`). Pre-2026-08-15 scoring.")
    ap.add_argument("--exclude-fragment-refs", dest="exclude_fragment_refs",
                    action="store_true", default=True,
                    help="the default since 2026-08-21, matching merge.py, which "
                         "drops funclet reference functions unless told otherwise. "
                         "Accepted so older invocations keep working.")
    ap.add_argument("--dump-crate", default=None, metavar="CRATE[,CRATE]",
                    help="write every matchable function whose true owner is one of these "
                         "crates, with its match state, to <out>.crate_dump.json -- misses "
                         "included, which nothing else in this report shows")
    ap.add_argument("--dump-candidates", default=None, metavar="JSON",
                    help="freeze MCRIT's full candidate list per sample function (top "
                         "--dump-candidates-top by score) with each candidate's reference "
                         "offset and binary path, for offline re-ranking; no scoring change")
    ap.add_argument("--dump-candidates-top", type=int, default=50)
    ap.add_argument("--choices", default=None, metavar="JSON",
                    help="score an external re-ranking: {variant: {\"0x<off>\": [ref_sample_id, "
                         "ref_function_id, ref_offset, score]}}. Only WHICH candidate names a "
                         "function changes; whether it is identified still rests on its original "
                         "best score, so the identified set (precision) is unchanged. The tie-break ceiling in this mode is the pick itself -- read the ceiling from a run without --choices")
    ap.add_argument("--choices-variant", default="none")
    ap.add_argument("--dump-records", default=None, metavar="JSON",
                    help="write every judged (identified, named, with truth) function: offset, "
                         "truth, pick, name/crate ok, best-of-tied ok, tie count, pick's ref sample")
    ap.add_argument("--offline-dump", default=None, metavar="JSON",
                    help="score from a --dump-candidates file instead of MCRIT (the corpus may "
                         "have moved on). Candidate lists are the dump's top N, so run the "
                         "baseline this way too and check it reproduces the live numbers")
    ap.add_argument("--dump-fp", type=int, default=25,
                    help="print this many false positives / wrong names verbatim")
    args = ap.parse_args(argv)
    own_crates = {c.strip().replace("-", "_").lower()
                  for c in args.own_crates.split(",") if c.strip()}

    if args.offline_dump:
        client = DumpClient(args.offline_dump)
    else:
        from mcrit.client.McritClient import McritClient
        client = McritClient(mcrit_server=args.server)

    data = open(args.sample, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    print(f"sample : {os.path.basename(args.sample)}")
    print(f"sha256 : {sha[:8]}…   (truncated per the Malpedia disclosure rule)")

    smp = client.getSampleBySha256(sha)
    if smp is None:
        print("sample is not in MCRIT -- run the pipeline first (./run_sample.sh)",
              file=sys.stderr)
        return 1

    # ---------------------------------------------------------------- truth
    truth, truth_ranges = gt_symbols.extract_both(args.truth_from or args.sample)
    if not truth:
        print("no ground-truth symbols in this sample", file=sys.stderr)
        return 1
    if args.no_fragment_truth:
        truth_ranges = []
    range_starts = [r[0] for r in truth_ranges]

    # Identical-COMDAT folding means one address can carry several equally-true
    # names: the linker proved the bodies identical and kept one copy. Measured
    # on the ripgrep msvc target, 640 of 6924 procedure addresses carry more
    # than one name, one of them carries 154, and every alias set agrees exactly
    # on code size -- the signature of folding rather than of a parsing bug.
    #
    # A `{address: name}` ground truth cannot express that, so it silently picks
    # one and scores a match against any of the others as wrong. That is
    # measuring a coin flip, not accuracy. `alias_names` keeps the whole set and
    # the report gives both the strict figure (primary name only, what was
    # reported before) and the set-valued one.
    alias_names = collections.defaultdict(set)
    for _s, _e, _n in truth_ranges:
        alias_names[_s].add(_n)
    n_aliased = sum(1 for v in alias_names.values() if len(v) > 1)
    if n_aliased:
        print(f"ICF: {n_aliased} of {len(alias_names)} procedure addresses carry "
              f"more than one name (max {max(len(v) for v in alias_names.values())})")

    def truth_alias_set(off, is_frag):
        """Every name that is true of the code at this offset.

        For an entry, the folded aliases at that address. For an outlined chunk,
        the aliases of its parent -- the chunk belongs to all of them equally,
        because they are one body.
        """
        if is_frag:
            i = bisect.bisect_right(range_starts, off) - 1
            if i >= 0:
                return alias_names.get(truth_ranges[i][0]) or set()
            return set()
        return alias_names.get(off) or set()

    def resolve_truth(off):
        """(name, is_fragment) for a sample offset, or (None, False).

        A symbol at the entry is the direct answer. Failing that, an offset
        inside a procedure's range is an outlined chunk of that procedure --
        MSVC funclets and cold paths, which SMDA reports as separate functions.
        On our own ripgrep msvc build those are 6143 of 10801 matchable
        functions (56.9%), against 742 of 6154 (12.1%) for the same source on
        ELF, so ignoring them discarded most of the msvc evidence.
        """
        name = truth.get(off)
        if name is not None:
            return name, False
        if not range_starts:
            return None, False
        i = bisect.bisect_right(range_starts, off) - 1
        if i < 0:
            return None, False
        start, end, parent = truth_ranges[i]
        if start <= off < end:
            return f"{parent}$+0x{off - start:x}", True
        return None, False
    dep_crates = load_dep_crates(args.sample)
    ref_crates = load_refset_crates(args.refdir)
    # A package's lib can be named differently (`rustls-webpki` builds `webpki`),
    # and ground truth carries the lib name. Map through the manifests the
    # reference build unpacked, or `webpki` is reported as unclassified.
    lib_alias = load_lib_names(args.refdir)
    library_crates = (dep_crates | ref_crates | HARNESS_CRATES
                      | {lib_alias[c] for c in dep_crates | ref_crates if c in lib_alias})
    print(f"ground truth: {len(truth)} symbols; library namespaces = std + "
          f"{len(dep_crates)} fingerprinted deps + {len(ref_crates)} built crates; "
          f"{len(own_crates)} namespaces declared as the sample's own")

    # Cross-check against SMDA's own view of the same symbol table. Disagreement
    # would mean one of the two readers is wrong, and every number below would
    # inherit it.
    smda_named = {}
    try:
        entries = client.getFunctionsBySampleId(smp.sample_id)
        for fe in (entries.values() if isinstance(entries, dict) else entries):
            d = fe.toDict() if hasattr(fe, "toDict") else fe
            if d.get("function_name"):
                smda_named[d["offset"]] = d["function_name"]
    except Exception as exc:
        print(f"(SMDA cross-check unavailable: {type(exc).__name__}: {exc})",
              file=sys.stderr)
    # Two different checks, and conflating them produces a frightening number for
    # no reason. On PE, SMDA recovers essentially no function names at all
    # (0% measured -- which is why symbols_pe.py exists), so it cannot
    # act as a second reader and the name cross-check has no signal. What still
    # has to hold in that case is that the two *address spaces* line up, and the
    # share of ground-truth symbols that land on a function SMDA actually found
    # measures exactly that.
    if len(smda_named) < 0.05 * len(truth):
        print(f"cross-check   : second reader named only {len(smda_named)} functions "
              f"vs {len(truth)} -- blind, as expected on PE. "
              f"Falling back to the address-space check below.")
    else:
        common = set(truth) & set(smda_named)
        agree = sum(1 for o in common
                    if canon(demangle_any(truth[o])) == canon(demangle_any(smda_named[o])))
        print(f"cross-check   : {len(common)} offsets named by both readers, "
              f"{agree} identical after demangling "
              f"({100.0 * agree / max(1, len(common)):.1f}%)")
        if not common:
            print("  !! zero overlap between readelf addresses and SMDA offsets -- "
                  "the address spaces do not line up; results below are meaningless",
                  file=sys.stderr)
            return 1

    # ---------------------------------------------------------------- matches
    print("\nmatching …")
    result = fetch_match_result(client, smp.sample_id, args.reuse_match)
    rd = result.toDict() if hasattr(result, "toDict") else result
    fns = (rd.get("matches") or {}).get("functions") or []
    print(f"{len(fns)} sample functions in the match report")

    # Resolve the names of every reference function tied for best score, so we
    # can report both a strict single-pick precision and what a perfect
    # tie-break would achieve.
    refname = {}

    def resolve_names(ids):
        """Fill `refname` for these reference function ids, in batches."""
        ids = sorted(set(ids) - set(refname))
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            try:
                entries = client.getFunctionsByIds(chunk)
            except Exception as exc:
                print(f"  batch {i}: {type(exc).__name__}: {exc}", file=sys.stderr)
                continue
            for fe in (entries.values() if isinstance(entries, dict) else entries):
                d = fe.toDict() if hasattr(fe, "toDict") else fe
                refname[d["function_id"]] = d.get("function_name")

    # Optionally drop every reference function that is itself an outlined chunk,
    # *before* picking the best match. On windows-msvc these are 43.5% of the
    # reference corpus and they are near-pure boilerplate -- an EH cleanup
    # funclet is a funclet-ABI prologue, one instruction of real content, and an
    # epilogue -- so they match each other at score 100 regardless of which
    # function they came from. This arm answers what the corpus would do without
    # them, using the identical match result rather than a re-ingest, so nothing
    # but the candidate set differs between the two arms.
    if args.exclude_fragment_refs:
        every = {t[2] for f in fns for t in (f.get("matches") or [])}
        print(f"resolving {len(every)} reference ids to filter fragments …")
        resolve_names(every)
        dropped = sum(1 for i in every if RE_FRAGMENT.search(refname.get(i) or ""))
        print(f"  excluding {dropped} of {len(every)} matched reference functions "
              f"that are outlined chunks")

    # ------------------------------------------------------- funclet inheritance
    # Detection is deliberately symbol-free: the first instruction of an x64 EH
    # funclet stores the establisher frame from rdx, which is an entry-ABI
    # convention no ordinary function uses. Measured on the msvc baseline that
    # rule is TPR 98.8% / FPR 0.0%, and the 1.2% it misses are two-instruction
    # `mov;jmp` stubs with a median size of 5 -- below MCRIT's >=11 gate, so they
    # never reach matching anyway.
    inherit = (funclet_parents(args.sample, args.sample_smda or _sample_cache(args.sample))
               if args.funclet_inherit else {})

    choice, stats_choice = None, collections.Counter()
    if args.choices:
        ch = json.load(open(args.choices))[args.choices_variant]
        # funclets are skipped: they inherit their parent's pick below, as always
        choice = {int(k, 16): v for k, v in ch.items() if int(k, 16) not in inherit}
    need = set()
    per_fn = {}
    for f in fns:
        ms = f.get("matches") or []
        if args.exclude_fragment_refs:
            ms = [t for t in ms if not RE_FRAGMENT.search(refname.get(t[2]) or "")]
        if not ms:
            continue
        best = max(t[3] for t in ms)
        tied = [t for t in ms if t[3] == best][:20]
        if choice is not None:
            ch = choice.get(f["offset"])
            pick = [t for t in ms if ch and t[2] == ch[1]]
            if pick:
                tied = pick[:1]
                stats_choice["applied"] += 1
            elif ch:
                stats_choice["not_in_candidates"] += 1
        per_fn[f["offset"]] = (best, tied)
        need.update(t[2] for t in tied)

    if choice is not None:
        print(f"choices ({args.choices_variant}): {dict(stats_choice)}")
    print(f"resolving {len(need)} reference function ids …")
    resolve_names(need)

    if args.dump_candidates:
        dump_candidates(client, fns, inherit, args)

    # ---------------------------------------------------------------- classify
    def truth_class(name):
        """'library' | 'own' | 'runtime' | 'unclassified'.

        The fingerprint's crate list is NOT sufficient on its own: it is built
        from surviving source paths, so transitive crates whose paths did not
        survive (itoa, subtle, digest, rand_core, spki, pkcs8 ... ) are missing
        from it, and calling those "the sample's own code" would invent false
        positives out of nothing. So a namespace is only counted against us when
        it is explicitly declared as the sample's own; the rest is reported as
        unclassified and adjudicated by hand, with the tally printed below.
        """
        owner = norm_owner(name)
        if owner is None:
            return "runtime"
        if owner in own_crates:
            return "own"
        if owner == "std" or owner in library_crates:
            return "library"
        return "unclassified"

    unclassified_owners = collections.Counter()
    for _off, _nm in truth.items():
        if truth_class(_nm) == "unclassified":
            unclassified_owners[norm_owner(_nm)] += 1

    dump_crates = set((args.dump_crate or "").split(",")) - {""}
    crate_dump = []
    stats = collections.Counter()
    bands = collections.defaultdict(collections.Counter)
    per_crate = collections.defaultdict(collections.Counter)
    records = []
    fp_examples, wrongname_examples = [], []
    own_code_identified = []
    judged_records = []

    for f in fns:
        off = f["offset"]
        matchable = f.get("num_instructions", 0) > 10
        t_raw, is_frag = resolve_truth(off)
        stats["functions"] += 1
        stats["matchable"] += matchable
        if t_raw is None:
            stats["no_truth"] += 1
        else:
            stats["with_truth"] += 1
            stats["with_truth_matchable"] += matchable
            stats["truth_fragment" if is_frag else "truth_exact"] += 1
            stats[f"truth_{truth_class(t_raw)}"] += 1
            if matchable:
                stats["truth_fragment_matchable" if is_frag
                      else "truth_exact_matchable"] += 1
                stats[f"truth_{truth_class(t_raw)}_matchable"] += 1
                per_crate[norm_owner(t_raw) or "(no namespace)"]["matchable"] += 1
                if dump_crates and norm_owner(t_raw) in dump_crates:
                    bt = per_fn.get(inherit.get(off, off))
                    crate_dump.append({
                        "offset": off, "truth": demangle_any(t_raw), "fragment": bool(is_frag),
                        "inherited_from": inherit.get(off),
                        "best": bt[0] if bt else None,
                        "pic": bool(bt and any(x[4] & IS_PICHASH for x in bt[1])),
                        "ours": [refname.get(x[2]) for x in bt[1]][:3] if bt else []})

        # A funclet has no independent identity: it is filtered exactly when the
        # function it belongs to is, so it takes that function's match.
        best_tied = per_fn.get(inherit.get(off, off))
        if best_tied is None:
            continue
        best, tied = best_tied
        stats["matched_any"] += 1

        # Classify once, independently of the threshold. MCRIT returns every
        # match above its own threshold of 50, so one match run answers every
        # candidate threshold and the sweep below needs no re-matching.
        is_pic = any(t[4] & IS_PICHASH for t in tied)
        names = [refname.get(t[2]) for t in tied]
        named = [n for n in names if n]
        strict = names[0]                      # tuples come sorted; deterministic
        for n in names:                        # prefer a named pick over an unnamed one
            if n:
                strict = n
                break
        cls = truth_class(t_raw) if t_raw is not None else None
        t_dem = demangle_any(t_raw) if t_raw is not None else None
        t_owner = norm_owner(t_raw) if t_raw is not None else None
        s_dem = demangle_any(strict) if strict else None
        rec = {"score": best, "pic": is_pic, "matchable": bool(matchable),
               "cls": cls, "named": bool(named)}
        if named and t_raw is not None:
            rec["crate_ok"] = (norm_owner(strict) is not None
                               and norm_owner(strict) == t_owner)
            rec["name_ok"] = (canon(s_dem) == canon(t_dem))
            rec["loose_ok"] = (strip_generics(canon(s_dem) or "")
                               == strip_generics(canon(t_dem) or ""))
            rec["truth_name"] = t_dem
            rec["our_name"] = s_dem
        records.append(rec)

        if best < args.min_score:
            continue
        stats["identified"] += 1
        if t_raw is None:
            stats["identified_no_truth"] += 1
            continue

        # Every judged figure is also accumulated split by how its ground truth
        # was obtained, so the exact-only column reproduces the pre-2026-08-13
        # numbers and the correction can be read as a delta instead of taken on
        # trust.
        sub = "frag" if is_frag else "exact"
        band = band_of(best)
        if matchable:
            per_crate[t_owner or "(no namespace)"]["identified"] += 1
        stats[f"identified_{sub}"] += 1
        stats[f"id_{cls}_{sub}"] += 1
        stats[f"id_{cls}"] += 1
        bands[band][f"id_{cls}"] += 1
        bands[band]["identified"] += 1
        if is_pic:
            stats[f"pic_id_{cls}"] += 1

        if cls == "own":
            own_code_identified.append((off, t_dem, demangle_any(strict) if strict else None, best))

        if not named:
            stats["ref_unnamed"] += 1
            bands[band]["ref_unnamed"] += 1
            continue
        stats["ref_named"] += 1
        stats[f"ref_named_{sub}"] += 1
        bands[band]["ref_named"] += 1
        if is_pic:
            stats["pic_ref_named"] += 1

        crate_ok = rec["crate_ok"]
        name_ok = rec["name_ok"]
        loose_ok = rec["loose_ok"]

        # Set-valued truth: correct if it matches ANY name folded onto this body.
        aliases = truth_alias_set(off, is_frag)
        if len(aliases) > 1:
            stats["alias_judged"] += 1
            alias_name_ok = name_ok or any(
                canon(s_dem) == canon(demangle_any(a)) for a in aliases)
            alias_crate_ok = crate_ok or any(
                norm_owner(strict) == norm_owner(a) for a in aliases)
            stats["alias_name_rescued"] += alias_name_ok and not name_ok
            stats["alias_crate_rescued"] += alias_crate_ok and not crate_ok
        else:
            alias_name_ok, alias_crate_ok = name_ok, crate_ok
        stats["alias_name_ok"] += alias_name_ok
        stats["alias_crate_ok"] += alias_crate_ok
        stats[f"alias_name_ok_{sub}"] += alias_name_ok
        any_name_ok = any(canon(demangle_any(n)) == canon(t_dem) for n in named)
        any_crate_ok = any(norm_owner(n) is not None and norm_owner(n) == t_owner for n in named)  # same rule as crate_ok
        if args.dump_records:
            judged_records.append({
                "offset": "0x%x" % off, "inherited": off in inherit, "fragment": bool(is_frag),
                "score": best, "pic": is_pic, "truth": t_dem, "ours": s_dem,
                "name_ok": bool(name_ok), "crate_ok": bool(crate_ok),
                "any_name_ok": bool(any_name_ok), "any_crate_ok": bool(any_crate_ok),
                "tied": len(tied), "ref_sample": next((t[1] for t in tied if refname.get(t[2]) == strict), None)})

        for key, ok in (("crate_ok", crate_ok), ("name_ok", name_ok),
                        ("loose_ok", loose_ok), ("any_name_ok", any_name_ok),
                        ("any_crate_ok", any_crate_ok)):
            stats[key] += ok
            stats[f"{key}_{sub}"] += ok
            bands[band][key] += ok
        if matchable:
            per_crate[t_owner or "(no namespace)"]["named"] += 1
            per_crate[t_owner or "(no namespace)"]["name_ok"] += name_ok
        if is_pic:
            stats["pic_name_ok"] += name_ok
            stats["pic_crate_ok"] += crate_ok
        if not name_ok and len(wrongname_examples) < args.dump_fp:
            wrongname_examples.append((off, best, t_dem, s_dem, bool(is_pic)))
        _ = rec

    # ---------------------------------------------------------------- report
    W = 46
    print(f"\n=== ground-truth coverage of the sample ===")
    print(f"  {'sample functions':{W}s} {stats['functions']}")
    print(f"  {'matchable (>10 instructions)':{W}s} {stats['matchable']}")
    print(f"  {'with ground truth':{W}s} {stats['with_truth']}"
          f"  ({100.0*stats['with_truth']/max(1,stats['functions']):.1f}%)")
    print(f"  {'  symbol at their own entry':{W}s} {stats['truth_exact']}"
          f"  (matchable {stats['truth_exact_matchable']})")
    print(f"  {'  outlined chunk of a named function':{W}s} {stats['truth_fragment']}"
          f"  (matchable {stats['truth_fragment_matchable']})")
    print(f"  {'without any ground truth':{W}s} {stats['no_truth']}")
    for c in ("library", "own", "runtime", "unclassified"):
        print(f"  {'  of which the sample says is ' + c:{W}s} {stats['truth_' + c]}"
              f"  (matchable {stats['truth_' + c + '_matchable']})")
    if unclassified_owners:
        print("  unclassified namespaces (adjudicate by hand; neither counted as a "
              "hit nor as a false positive):")
        for k, v in unclassified_owners.most_common(20):
            print(f"      {v:5d}  {k}")

    print(f"\n=== what we identified (score >= {args.min_score:.0f}) ===")
    print(f"  {'functions with any match (>=50)':{W}s} {stats['matched_any']}")
    print(f"  {'identified as library':{W}s} {stats['identified']}")
    print(f"  {'  of those, no ground truth available':{W}s} {stats['identified_no_truth']}")
    judged = stats["id_library"] + stats["id_own"] + stats["id_runtime"]
    print(f"  {'  judgeable against ground truth':{W}s} {judged}")
    print(f"  {'  unclassified namespace, excluded':{W}s} {stats['id_unclassified']}")

    def pct(n, d):
        return f"{100.0*n/d:5.1f}%" if d else "    - "

    print(f"\n=== 1. is it library code at all? (the product claim) ===")
    print(f"  {'true  library code':{W}s} {stats['id_library']:6d}  {pct(stats['id_library'], judged)}")
    print(f"  {'true  toolchain/CRT (no Rust namespace)':{W}s} {stats['id_runtime']:6d}  {pct(stats['id_runtime'], judged)}")
    print(f"  {'FALSE the sample own code':{W}s} {stats['id_own']:6d}  {pct(stats['id_own'], judged)}")
    prec1 = 100.0 * (judged - stats["id_own"]) / judged if judged else 0.0
    print(f"  {'-> precision (library or runtime)':{W}s} {prec1:5.1f}%")

    named_judged = stats["ref_named"]
    print(f"\n=== 2/3. is the label right? (of {named_judged} with a named reference) ===")
    print(f"  {'reference function was unnamed':{W}s} {stats['ref_unnamed']:6d}")
    print(f"  {'crate correct':{W}s} {stats['crate_ok']:6d}  {pct(stats['crate_ok'], named_judged)}")
    print(f"  {'full name correct  (HEADLINE)':{W}s} {stats['name_ok']:6d}  {pct(stats['name_ok'], named_judged)}")
    print(f"  {'  same path, generics differ':{W}s} {stats['loose_ok']:6d}  {pct(stats['loose_ok'], named_judged)}")
    print(f"  {'best-of-tied name correct (tie-break ceiling)':{W}s} {stats['any_name_ok']:6d}  {pct(stats['any_name_ok'], named_judged)}")
    print(f"  {'best-of-tied crate correct':{W}s} {stats['any_crate_ok']:6d}  {pct(stats['any_crate_ok'], named_judged)}")
    if stats["alias_judged"]:
        print(f"  -- allowing any ICF-folded alias of the true body as correct "
              f"({stats['alias_judged']} judged functions sit on a folded address):")
        print(f"  {'  crate correct':{W}s} {stats['alias_crate_ok']:6d}  "
              f"{pct(stats['alias_crate_ok'], named_judged)}  "
              f"(+{stats['alias_crate_rescued']})")
        print(f"  {'  full name correct':{W}s} {stats['alias_name_ok']:6d}  "
              f"{pct(stats['alias_name_ok'], named_judged)}  "
              f"(+{stats['alias_name_rescued']})")

    # The same three claims, split by how ground truth was obtained. The
    # `entry symbol` column is what this script reported before 2026-08-13; the
    # `outlined chunk` column is everything it used to discard. Printing both
    # is the point -- if they disagree, the headline is a mix of two
    # populations and saying so is more useful than averaging them.
    if stats["ref_named_frag"] or stats["identified_frag"]:
        print(f"\n=== split by how ground truth was obtained ===")
        print(f"  {'':44s} {'entry symbol':>14s} {'outlined chunk':>15s}")
        for label, key, denom in (
                ("identified", "identified", None),
                ("  of which the sample's own code (FALSE)", "id_own", "identified"),
                ("with a named reference", "ref_named", None),
                ("  crate correct", "crate_ok", "ref_named"),
                ("  full name correct", "name_ok", "ref_named"),
                ("  same path, generics differ", "loose_ok", "ref_named")):
            row = f"  {label:44s}"
            for sub in ("exact", "frag"):
                n = stats[f"{key}_{sub}"]
                if denom:
                    d = stats[f"{denom}_{sub}"]
                    row += f" {n:6d} {pct(n, d):>7s}" if sub == "exact" else \
                           f" {n:7d} {pct(n, d):>7s}"
                else:
                    row += f"{n:14d}" if sub == "exact" else f"{n:15d}"
            print(row)

    pj = stats["pic_id_library"] + stats["pic_id_own"] + stats["pic_id_runtime"]
    print(f"\n=== the PicHash (byte-identical) subset ===")
    print(f"  {'identified via a PicHash match':{W}s} {pj}")
    print(f"  {'FALSE the sample own code':{W}s} {stats['pic_id_own']:6d}  {pct(stats['pic_id_own'], pj)}")
    print(f"  {'full name correct':{W}s} {stats['pic_name_ok']:6d}  {pct(stats['pic_name_ok'], stats['pic_ref_named'])}")

    print(f"\n=== recall against ground truth (matchable only) ===")
    lib_matchable = stats["truth_library_matchable"]
    print(f"  {'library functions the sample admits to':{W}s} {lib_matchable}")
    print(f"  {'  identified':{W}s} {stats['id_library']:6d}  {pct(stats['id_library'], lib_matchable)}")
    own_matchable = stats["truth_own_matchable"]
    print(f"  {'own-code functions (must NOT be filtered)':{W}s} {own_matchable}")
    print(f"  {'  wrongly identified as library':{W}s} {stats['id_own']:6d}  {pct(stats['id_own'], own_matchable)}")

    print(f"\n=== precision by score band ===")
    print(f"  {'band':8s} {'n':>6s} {'own-code FP':>12s} {'crate ok':>10s} {'name ok':>10s}")
    for b in sorted(bands, key=lambda x: -float(x.split("-")[0])):
        c = bands[b]
        n = c["identified"]
        nn = c["ref_named"]
        print(f"  {b:8s} {n:6d} {pct(c['id_own'], n):>12s} "
              f"{pct(c['crate_ok'], nn):>10s} {pct(c['name_ok'], nn):>10s}")

    # ---------------------------------------------------------------- sweep
    # The positive half of the threshold question. The negative half (how many
    # false positives a threshold admits) comes from negative_control.py; read
    # the two together, because lowering the threshold buys recall here and
    # costs false positives there.
    lib_denom = stats["truth_library_matchable"]
    print(f"\n=== threshold sweep (positive side) ===")
    print(f"  {'>=':>4s} {'ident':>6s} {'own FP':>7s} {'crate ok':>9s} {'name ok':>9s} "
          f"{'+generics':>10s} {'recall':>8s}")
    sweep = {}
    for thr in range(50, 101, 5):
        sel = [r for r in records if r["score"] >= thr]
        j = [r for r in sel if r["cls"] in ("library", "own", "runtime")]
        nm = [r for r in sel if r.get("name_ok") is not None]
        found_lib = sum(1 for r in sel if r["cls"] == "library" and r["matchable"])
        row = {"identified": len(sel),
               "own_fp": sum(1 for r in j if r["cls"] == "own"),
               "judged": len(j),
               "named": len(nm),
               "crate_ok": sum(1 for r in nm if r["crate_ok"]),
               "name_ok": sum(1 for r in nm if r["name_ok"]),
               "loose_ok": sum(1 for r in nm if r["loose_ok"]),
               "recall": found_lib}
        sweep[thr] = row
        print(f"  {thr:>4d} {row['identified']:>6d} {pct(row['own_fp'], row['judged']):>7s} "
              f"{pct(row['crate_ok'], row['named']):>9s} {pct(row['name_ok'], row['named']):>9s} "
              f"{pct(row['loose_ok'], row['named']):>10s} {pct(found_lib, lib_denom):>8s}")

    # Is the residual PicHash error a matching error, or an unavoidable naming
    # ambiguity? PicHash means byte-identical, and legacy mangling does not
    # encode monomorphisation, so drop glue for Vec<PathBuf> and Vec<String> is
    # the same instruction stream under two names. Nothing can separate those.
    pic_named = [r for r in records
                 if r["pic"] and r["score"] >= args.min_score and r.get("name_ok") is not None]
    pic_wrong = [r for r in pic_named if not r["name_ok"]]
    pic_same_path = [r for r in pic_wrong if r["loose_ok"]]
    print(f"\n=== is the residual PicHash error real? ===")
    print(f"  {'PicHash identifications with a named reference':{W}s} {len(pic_named)}")
    print(f"  {'  wrong name':{W}s} {len(pic_wrong)}  {pct(len(pic_wrong), len(pic_named))}")
    print(f"  {'    same path, only the type parameters differ':{W}s} {len(pic_same_path)}"
          f"  {pct(len(pic_same_path), max(1, len(pic_wrong)))} of those")
    print(f"  {'    genuinely different function':{W}s} {len(pic_wrong) - len(pic_same_path)}")
    print("  The first group is byte-identical code under two names -- an ambiguity")
    print("  legacy mangling cannot resolve, not a matching error. The second is.")

    # Would a fuzzy string rule (edit distance) be a better scorer than exact
    # equality after canonicalisation? Only if wrong names are *dissimilar*. The
    # answer here is no, and this is the evidence: the wrong names that are not
    # explained by the generics rule are mostly very similar strings, because
    # neighbouring functions in the same module differ by a few characters.
    import difflib
    hard = [r for r in records
            if r["score"] >= args.min_score and r.get("name_ok") is False
            and not r["loose_ok"]]
    close = [r for r in hard
             if difflib.SequenceMatcher(None, canon(r["truth_name"]) or "",
                                        canon(r["our_name"]) or "").ratio() >= 0.9]
    print(f"\n=== would an edit-distance rule help? ===")
    print(f"  {'wrong names not explained by the generics rule':{W}s} {len(hard)}")
    print(f"  {'  of those, >=0.90 string-similar to the truth':{W}s} {len(close)}"
          f"  {pct(len(close), max(1, len(hard)))}")
    print("  Those are genuinely different functions that a similarity threshold")
    print("  would accept as correct, so a fuzzy rule buys accuracy on paper by")
    print("  hiding real errors. Structured relaxation (same path, generics differ)")
    print("  is reported instead.")
    for r in hard[:6]:
        print(f"    truth: {r['truth_name'][:96]}\n    ours : {r['our_name'][:96]}")

    print(f"\n=== recall per true crate (matchable functions the sample admits to) ===")
    print("  'in refset' says whether that crate has a reference binary at all: it "
          "separates\n  'we failed to match it' from 'we never built it', which are "
          "different problems.")
    print(f"  {'crate':28s} {'truth':>6s} {'found':>6s} {'recall':>8s} {'name ok':>9s}  refset")
    for crate, c in sorted(per_crate.items(), key=lambda kv: -kv[1]["matchable"])[:28]:
        inref = "yes" if (crate == "std" or crate in ref_crates) else "NO"
        print(f"  {crate:28s} {c['matchable']:6d} {c['identified']:6d} "
              f"{pct(c['identified'], c['matchable']):>8s} "
              f"{pct(c['name_ok'], c['named']):>9s}  {inref}")

    if own_code_identified:
        print(f"\n=== every own-code function labelled as library ({len(own_code_identified)}) ===")
        for off, t, s, sc in own_code_identified[:args.dump_fp]:
            print(f"  0x{off:x} score={sc:5.1f}\n      truth: {t}\n      ours : {s}")
    if wrongname_examples:
        print(f"\n=== wrong names (first {len(wrongname_examples)}) ===")
        for off, sc, t, s, pic in wrongname_examples:
            print(f"  0x{off:x} score={sc:5.1f}{' PIC' if pic else ''}\n      truth: {t}\n      ours : {s}")

    if args.out:
        payload = {"sha256_prefix": sha[:8], "min_score": args.min_score,
                   "stats": dict(stats),
                   "bands": {k: dict(v) for k, v in bands.items()},
                   "per_crate": {k: dict(v) for k, v in per_crate.items()},
                   "sweep": sweep,
                   "pichash_residual": {"named": len(pic_named), "wrong": len(pic_wrong),
                                        "same_path": len(pic_same_path)},
                   "unclassified_owners": dict(unclassified_owners),
                   "precision_is_library": prec1,
                   "own_code_identified": [
                       {"offset": o, "truth": t, "ours": s, "score": sc}
                       for o, t, s, sc in own_code_identified],
                   "wrong_names_sample": [
                       {"offset": o, "score": sc, "truth": t, "ours": s, "pichash": p}
                       for o, sc, t, s, p in wrongname_examples]}
        # What corpus and which SMDA/MCRIT produced this. Neither was recorded
        # before, and both matter: the profile probes silently inflated eight of
        # nine Malpedia samples measured (median 42.5% -> 32.9%), and mixing hash generations makes the SMDA
        # version load-bearing for pic_hash generations.
        try:
            import sys as _sys
            _sys.path.insert(0, os.path.join(
                os.path.dirname(os.path.dirname(
                    os.path.abspath(__file__))), "consumers", "smda_mcrit"))
            import provenance
            payload = {"provenance": provenance.stamp(client), **payload}
        except Exception as e:                      # noqa: BLE001 - never lose the result
            payload = {"provenance": {"error": "%s: %s" % (e.__class__.__name__, e)},
                       **payload}
        os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
        with open(args.out, "w") as fh:
            json.dump(payload, fh, indent=2)
        print(f"\nwrote {args.out}")
        if args.dump_records:
            with open(args.dump_records, "w") as fh:
                json.dump(judged_records, fh)
            print(f"wrote {args.dump_records} ({len(judged_records)} judged functions)")
        if dump_crates:
            dp = os.path.splitext(args.out)[0] + ".crate_dump.json"
            with open(dp, "w") as fh:
                json.dump(crate_dump, fh, indent=1)
            print(f"wrote {dp} ({len(crate_dump)} functions)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

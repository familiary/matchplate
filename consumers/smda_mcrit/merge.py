#!/usr/bin/env python3
"""
Deduplicate reference binaries and split std out into its own family.

## Why

The first end-to-end run exposed the problem: every reference binary statically
links std/core, so ingesting 32 crate binaries put ~32 copies of std in the
corpus. Matching a sample then reported a near-identical count against every
crate (341-361), because the matches were std, attributed to whichever binary
happened to be compared. Per-crate families became meaningless, and the corpus
carried enormous redundancy.

This is the problem `lib2smda/merge.py` already solves for the MSVC/MinGW
corpora, with the rule:

    if not (smda_function.pic_hash, smda_function.function_name) in unique_functions

## What this does

1. Disassemble each reference binary once, caching the SMDA report next to it,
   so re-runs and resumes are cheap.
2. Attribute every named function to a crate by its **demangled name**: the
   leading path segment of `core::fmt::...` or `<alloc::vec::Vec<T>>::push` is
   the owning crate.
3. Dedup globally on `(pic_hash, function_name)`.
4. Emit **one filtered SmdaReport per binary**, containing only the functions
   that binary is the first to contribute.

## The constraint that shapes this: one sample per sha256

MCRIT keys samples by content hash, so a binary can be ingested exactly once.
The obvious design -- slice each binary into per-crate reports and submit each
slice under `lib.rust.<crate>` -- **does not work**: every slice of a binary
carries that binary's sha256, so only the first slice survives and the rest are
silently dropped. Measured: 94 slices collapsed to 36 samples and library
coverage fell from 371 matched functions to 22.

So the unit of ingest is the binary, and attribution works by *ordering*:

  * a dedicated **std donor** (a trivial program built at the same
    rustc x target x profile) is ingested first as `lib.rust.std`, claiming the
    std/core/alloc functions;
  * each crate binary then contributes only what has not been seen yet, under
    `lib.rust.<crate>`.

**Ownership beats arrival order.** A first-come rule alone attributes shared code
to whichever binary is processed first, which is alphabetical and therefore
arbitrary: on the msvc run it put `atomic-waker` (790 functions) and `hyper-tls`
(699) at the top of the match list, ahead of `std`, purely because they sort
early -- code that plainly belongs to tokio/hyper/std. So a binary built for
crate C only claims functions whose **demangled name says C owns them**;
functions owned by some other crate are left for that crate's own binary.
Functions whose owning crate has no binary in the set fall back to first-come,
since nobody better will claim them.

That keeps every unique function in the corpus exactly once while putting the
bulk of std in its own family. Residual std that the donor did not contain is
attributed to whichever crate binary first pulled it in -- imperfect, and the
honest cost of the sha256 constraint.

Filtering is done by rebuilding `report.xcfg` with a subset of the existing
SmdaFunction objects. Nothing is synthesised and no offset is rewritten, so
pic_hash and the instruction stream stay exactly as disassembled.
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import re
import sys

import funclets

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

RE_PLACEHOLDER = re.compile(r"^(sub_[0-9a-fA-F]+|loc_[0-9a-fA-F]+)$")

# Crates that ship *inside* std -- their code is part of the toolchain, not a
# user dependency, so it belongs in lib.rust.std.
STD_NAMESPACES = {
    "core", "std", "alloc", "panic_unwind", "panic_abort", "proc_macro",
    "compiler_builtins", "addr2line", "gimli", "miniz_oxide", "object",
    "hashbrown", "rustc_demangle", "std_detect", "unwind", "adler", "adler2",
    "rustc_std_workspace_core", "rustc_std_workspace_alloc", "libc", "cfg_if",
    "memchr", "getopts", "unicode_width", "allocator_api2", "rsbegin", "rsend",
    # rustc >= 1.87 emits its shim symbols under `___rustc` (the `7___rustc`
    # substring the version discriminators key on). It is
    # the toolchain's own namespace, not a crate.
    "__rustc", "___rustc",
    # compiler_builtins pulls libm in for the float intrinsics; on windows-gnu it
    # is a substantial part of the binary (99 named functions in the cicada3301
    # sample) and it arrives with the toolchain, not from the crate graph.
    "libm",
}

# Test-harness and dev-dependency code. These are linked into the reference
# binaries because we build the crate's own tests, but they are not the crate
# under test and must not enter the corpus as if they were (the known cost of the
# tests/examples strategy).
HARNESS_CRATES = {
    "test", "criterion", "proptest", "quickcheck", "quickcheck_macros", "bencher",
    "env_logger", "log", "blobby", "hex_literal", "serde_test", "tempfile",
    "rand_xorshift", "libfuzzer_sys", "arbitrary", "trybuild", "doc_comment",
    "pretty_assertions", "matches", "static_assertions",
    # Seen leaking into a reference corpus and then serving as a false-positive
    # source: `version_sync::html_root_url::url_matches::closure$3` was matched
    # to two of ripgrep's own `Default::default` bodies.
    "version_sync", "walkdir_bench", "escargot", "assert_cmd", "predicates",
    "insta", "rstest", "test_case", "criterion_plot", "plotters",
    # Build-time and doc-test tooling, which arrives via the dev-dependency
    # closure of a crate's test targets and then sits in the corpus as pure
    # noise. Measured on the ripgrep reference set: 5090 of 30488 attributed
    # functions (16.7%) belong to crates the sample does not use at all, led by
    # syn 2736, toml_edit 451, pulldown_cmark 157, proc_macro2 148, quote 37.
    #
    # It is not only wasted corpus -- it is a false-positive source (a
    # version_sync closure was matched to two of ripgrep's own Default::default
    # bodies) and it feeds candidate-cluster blow-up.
    #
    # Listing the borderline ones (toml, semver, url) here is safe *because* of
    # --sample-crates above: if a sample genuinely depends on one, the
    # fingerprint exempts it. The deny-list is per-sample, not global.
    "syn", "quote", "proc_macro2", "unicode_ident", "prettyplease",
    "toml_edit", "winnow", "pulldown_cmark", "semver", "toml", "serde_spanned",
    "toml_datetime", "trybuild", "glob_match", "termtree", "dissimilar",
    # windows-bindgen generates Win32 bindings at build time. chrono's test
    # target pulls it in and contributed 2271 of its functions to the
    # win.fickle reference corpus while contributing ZERO of chrono's own.
    "windows_bindgen", "windows_metadata", "syn_solidity",
    # Our own scaffolding, not crates: the std-donor program and the test/bench
    # target names cargo derives from file names (tests/test_buf.rs -> test_buf).
    # Without these they surface as pseudo-crates in the attribution table.
    "donor", "tester", "test_buf", "test_bytes", "test_chain", "test_iter",
    "test_reader", "test_serde", "test_take", "test_debug", "test_buf_mut",
    "stddonor", "probe", "values", "normal", "template", "clones", "unitbis",
}

# `<alloc::vec::Vec<T> as core::ops::Drop>::drop` -> the leading token is the
# type's crate, which is what we want. But for `<T as core::ops::Drop>::drop`
# the leading token is a generic PARAMETER, not a crate, and naively taking it
# produced junk families ("T-as-core", "mut-W-as-core", "str-as-core", 190+19+4
# functions on the first run). Detect that case and fall through to the trait
# side, which is a real crate.
RE_LEADING = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# SMDA's rust_demangler renders the `as` of a qualified path with UNDERSCORES,
# not spaces: `<&T_as_core::fmt::Debug>::fmt`. A whitespace-based pattern never
# matches. When the type side is a bare identifier (no `::`), it is a generic
# parameter or primitive, so the trait side is the real owner.
RE_AS_TRAIT = re.compile(r"(?:\bas\s+|_as_)([A-Za-z_][A-Za-z0-9_]*)::")
# Single capitals (T, W, K, V), primitives, and pointer/slice noise are not crates.
NOT_A_CRATE = {
    "T", "U", "V", "W", "K", "E", "F", "R", "S", "A", "B", "I", "O", "P", "Q",
    "mut", "const", "dyn", "impl", "str", "bool", "char", "usize", "isize",
    "u8", "u16", "u32", "u64", "u128", "i8", "i16", "i32", "i64", "i128",
    "f32", "f64", "tuple", "slice", "array", "ref", "fn", "unsafe", "extern",
    "closure", "unknown", "never",
}


def demangle(name):
    from smda.common.labelprovider.rust_demangler import demangle as rd
    if not name:
        return None
    # 32-bit Windows COFF prefixes every cdecl symbol with an underscore, so a
    # legacy Rust symbol arrives as `__ZN5alloc…` rather than `_ZN5alloc…` and
    # never demangled. Measured on our own i686-pc-windows-gnu reference set:
    # 4034 of 4158 symbols in one binary. Consequences were silent -- names were
    # still stored, so nothing errored, but owning_crate() returned junk heads
    # like `__zn5alloc7raw_vec19rawvec`, which disabled crate attribution, the
    # lib.rust.std split and the harness filter for the whole i686 corpus.
    # (That was the cause of the bug "harness filter fires on msvc but not on
    # windows-gnu": the one windows-gnu set we had was i686.)
    if name.startswith("__Z") or name.startswith("___R"):
        name = name[1:]
    if name.startswith(("_ZN", "_R", "__R")):
        try:
            return rd(name)
        except Exception:
            return name
    return name


# MSVC-style PDB names wrap the owning type in a decoration: `enum2$<core::
# option::Option<T> >::unwrap`, `ref$<std::path::Path>`, `tuple$<u64,u64>`. The
# leading token is then the decoration rather than a crate, which surfaced as
# pseudo-crates `enum2` (5 functions) and friends in the ripgrep msvc QA run.
# Strip them so the real owner inside the brackets is found.
RE_MSVC_DECOR = re.compile(
    r"^(?:enum2|ref|ref_mut|ptr|ptr_mut|tuple|array|slice|impl|dyn)\$<")


def owning_crate(name):
    """Leading crate namespace of a (possibly mangled) symbol, or None."""
    d = demangle(name)
    if not d:
        return None
    prev = None
    while prev != d:                         # `ref$<enum2$<core::…> >` nests
        prev = d
        d = RE_MSVC_DECOR.sub("", d).lstrip("<&*")
    d = d.lstrip("<&*")                      # <alloc::vec::Vec<T> as ...>
    m = RE_LEADING.match(d)
    if not m:
        # A slice, array or tuple self type -- `<[T] as core::fmt::Debug>::fmt`,
        # `<(A, B) as core::hash::Hash>` -- has no leading namespace; the trait's
        # crate owns the impl. Without this every such impl read as "no owner" and
        # never counted as crate-correct (33 on ripgrep, 2026-09-30).
        if d[:1] in "[(":
            t = RE_AS_TRAIT.search(d)
            if t and t.group(1) not in NOT_A_CRATE:
                return t.group(1)
        return None
    head = m.group(0)
    # MSVC-style PDB names use `impl$0` / `$` decorations; the head is still first
    if "::" not in d and "$" not in d:
        return None                          # a bare C symbol, not Rust
    if "_as_" in head:
        # `T_as_core` -> the type side is a bare generic/primitive, so the trait
        # side owns it. (`alloc::vec::Vec<T>_as_core::...` never reaches here:
        # RE_LEADING stops at the first `::`, giving `alloc`.)
        left, right = head.split("_as_", 1)
        if right and right not in NOT_A_CRATE:
            return right
        return left if left and left not in NOT_A_CRATE else None
    if head in NOT_A_CRATE:
        t = RE_AS_TRAIT.search(d)
        if t and t.group(1) not in NOT_A_CRATE:
            return t.group(1)
        return None
    return head


def cache_path(binpath):
    return binpath + ".smda"


def load_or_disassemble(path, dis, relabel_pe=True):
    """Disassemble once, cache next to the binary. Returns SmdaReport or None.

    The cache is gzipped (~9.1x on these reports, which are the bulk of the
    project's disk); smda_cache reads either form, so caches written before
    2026-08-20 still work.
    """
    import smda_cache
    cp = cache_path(path)
    cached = smda_cache.load(cp)
    if cached is not None:
        return cached
    report = dis.disassembleFile(path)
    if relabel_pe and open(path, "rb").read(2) == b"MZ":
        from symbols_pe import collect, label_report
        syms, st = collect(path)
        label_report(report, syms, st.get("proc_ranges"))
    smda_cache.save(report, cp)
    return report


def filter_report(report, keep_offsets):
    """Rebuild the report with only `keep_offsets`. In place; returns the report."""
    report.xcfg = {off: fn for off, fn in report.xcfg.items() if off in keep_offsets}
    # num_functions is a read-only property derived from xcfg; only the cached
    # sorted view needs invalidating.
    report._sorted_functions = None
    return report


def main(argv=None):
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser()
    ap.add_argument("--refdir", required=True)
    ap.add_argument("--component", required=True)
    ap.add_argument("--server", default=os.environ.get("MCRIT_SERVER", "http://127.0.0.1:8010"))
    ap.add_argument("--dry-run", action="store_true", help="analyse, do not ingest")
    ap.add_argument("--keep-funclets", dest="drop_funclets",
                    action="store_false",
                    help="keep reference functions that are outlined EH cleanup "
                         "chunks (labelled `<parent>$+0x<delta>`). They are 43.5%% "
                         "of a windows-msvc reference corpus and are ~91%% "
                         "identical boilerplate, so they match any sample funclet "
                         "at score 100 regardless of ownership -- which is why "
                         "they are dropped by default since 2026-08-15. Kept so "
                         "the pre-fix numbers can be reproduced.")
    ap.set_defaults(drop_funclets=True)
    ap.add_argument("--report", help="write the attribution summary here")
    ap.add_argument("--dump-dir", help="also write each deduplicated report exactly "
                    "as ingested, one .smda per binary, for the SMDA half of an "
                    "mcrit-data item. Without this the filtered "
                    "reports exist only in memory between filter_report and "
                    "addReport, so the SMDA and MCRIT artifacts could not be "
                    "guaranteed to hold the same functions.")
    ap.add_argument("--std-donor", help="binary built at the same rustc/target/profile "
                                        "whose std code seeds lib.rust.std")
    ap.add_argument("--sample-crates", help="the sample's own crate list (one 'name "
                    "version' per line, as rustfp emits). Crates the sample actually "
                    "depends on are exempted from the harness filter.")
    ap.add_argument("--holdout", action="append", default=[],
                    help="a reference binary to LEAVE OUT of the corpus, repeatable. "
                         "For the sensitivity probe: a "
                         "held-out binary is then matched against a corpus that "
                         "still contains its crate, built the same way, which is "
                         "exactly the position a real sample's library code is in. "
                         "Its crate stops being 'owned by a binary' if this was the "
                         "only one, so attribution is recomputed over what is left "
                         "rather than over the directory listing.")
    ap.add_argument("--defer-always", dest="defer_only_if_provided", action="store_false",
                    help="defer every function owned by another crate's binary, even when "
                         "no owner binary supplies the same (pic_hash, name) -- the pre-"
                         "2026-09-27 behaviour, kept so older numbers can be reproduced. "
                         "By default a deferred body that no owner provides is kept from "
                         "the host binary: otherwise an http function inlined into hyper's "
                         "tests is deferred to http's own binaries, which hold a different "
                         "body, and is lost everywhere. Measured: xh recall 84.0 -> 92.9%%, "
                         "ripgrep/hyperfine +1.5/+2.5 with precision unchanged "
                         ".")
    ap.add_argument("--defer-only-if-provided", dest="defer_only_if_provided",
                    action="store_true", help="the default since 2026-09-27; accepted "
                    "so older scripts keep working")
    ap.set_defaults(defer_only_if_provided=True)
    args = ap.parse_args(argv)

    from smda.Disassembler import Disassembler
    from ingest import iter_refs

    dis = Disassembler()
    seen = set()                                    # (pic_hash, function_name)
    counts = collections.Counter()
    crate_owners = collections.defaultdict(collections.Counter)   # crate -> owner -> n
    stats = {"binaries": 0, "functions": 0, "unnamed": 0, "dup": 0,
             "harness": 0, "deferred": 0, "kept": 0, "funclet": 0}
    plan = []                                       # (family, version, path, offsets)
    pending = []                                    # deferred, rescued if never provided

    # Which crates have a binary of their own? Anything owned by one of these is
    # left for that crate's binary rather than claimed by whoever comes first.
    def norm(x):
        return (x or "").replace("-", "_").lower()

    # HARNESS_CRATES is a list of things that are *usually* test scaffolding, and
    # some of them are ordinary runtime dependencies of real malware. Measured on
    # win.blackcat, which genuinely uses `env_logger` (8 ground-truth functions)
    # and `log` (4): filtering them removed the only references that could match,
    # so env_logger scored 0/8 recall and the two `log` functions that did match
    # got the wrong name, having been matched to something else instead.
    #
    # The sample's own fingerprint settles it: if the sample depends on the
    # crate, it is not harness code in this reference set.
    harness = set(HARNESS_CRATES)
    if args.sample_crates and os.path.exists(args.sample_crates):
        wanted = {norm(line.split()[0]) for line in open(args.sample_crates)
                  if line.strip()}
        exempt = harness & wanted
        if exempt:
            harness -= exempt
            print(f"  harness filter: exempting {', '.join(sorted(exempt))} -- the "
                  f"sample depends on {'them' if len(exempt) > 1 else 'it'}")

    refs = list(iter_refs(args.refdir))
    if args.holdout:
        held = {os.path.realpath(p) for p in args.holdout}
        kept = [r for r in refs if os.path.realpath(r[2]) not in held]
        missing = held - {os.path.realpath(r[2]) for r in refs}
        for p in sorted(missing):
            print(f"  holdout {os.path.basename(p)} is not in this reference set",
                  file=sys.stderr)
        print(f"  holding out {len(refs) - len(kept)} of {len(refs)} binaries: "
              + ", ".join(sorted(os.path.basename(r[2]) for r in refs
                                 if r not in kept))[:300])
        refs = kept
    owned_by_a_binary = {norm(crate) for crate, _v, _p in refs}

    # The std donor goes first so it claims std/core/alloc before any crate does.
    work = []
    if args.std_donor and os.path.exists(args.std_donor):
        work.append(("std", "std", args.std_donor))
    else:
        print("  (no --std-donor given; std will be attributed to crate binaries)",
              file=sys.stderr)
    work += refs

    for crate, version, path in work:
        report = load_or_disassemble(path, dis)
        if report is None:
            continue
        stats["binaries"] += 1
        offsets = set()
        for fn in report.getFunctions():
            stats["functions"] += 1
            name = fn.function_name
            if not name or RE_PLACEHOLDER.match(name):
                stats["unnamed"] += 1
                continue
            if args.drop_funclets and funclets.is_fragment_label(name):
                stats["funclet"] += 1
                continue
            key = (fn.pic_hash, name)
            if key in seen:
                stats["dup"] += 1
                continue
            head = owning_crate(name)
            if head in harness:
                stats["harness"] += 1
                continue
            owner = "std" if head in STD_NAMESPACES else norm(head)
            mine = norm(crate)
            if owner != mine and owner in owned_by_a_binary:
                # Belongs to another crate that has its own binary -- let that
                # one claim it, so attribution follows ownership, not sort order.
                stats["deferred"] += 1
                if args.defer_only_if_provided:
                    pending.append((key, crate, version, path, fn.offset, owner))
                continue
            seen.add(key)
            offsets.add(fn.offset)
            counts[owner or "?"] += 1
            crate_owners[crate][owner or "?"] += 1
        stats["kept"] += len(offsets)
        if offsets:
            plan.append((f"lib.rust.{crate}", version, path, offsets))
        print(f"  {os.path.basename(path)[:44]:46s} contributes {len(offsets):5d} "
              f"(cumulative unique {len(seen)})", flush=True)

    # Deferred functions whose (pic_hash, name) no owner binary supplied: keep the
    # first host copy. Order is the work order, so the choice is deterministic.
    if pending:
        by_path = {pth: offs for _f, _v, pth, offs in plan}
        rescued = 0
        for key, crate, version, path, off, owner in pending:
            if key in seen:
                continue
            seen.add(key)
            if path not in by_path:
                by_path[path] = set()
                plan.append((f"lib.rust.{crate}", version, path, by_path[path]))
            by_path[path].add(off)
            counts[owner or "?"] += 1
            crate_owners[crate][owner or "?"] += 1
            rescued += 1
        stats["deferred_rescued"] = rescued
        stats["kept"] += rescued
        print(f"  deferred but never provided by the owner, kept from the host: {rescued}")

    # A crate can build, produce an executable, and contain none of its own code.
    # Measured on the elf.akira reference set: `time-0.3.30` contributed exactly
    # ONE function named `time::*` (the sample has 56), `sha3` four, `termcolor`
    # five -- because the artifact that linked was the crate's empty lib-test
    # binary while its real integration tests failed to compile, and lto=fat then
    # removed everything unreferenced. build_crates.sh reported `OK -> 1
    # binaries` for all of them, since it counts artifacts and not content.
    #
    # The cost is not just lost recall: a crate with a thin reference still draws
    # matches, and they go to whatever else looks similar. `time` scored 14.3%
    # recall with 0% of those names correct.
    # So a near-empty contribution is a defect to surface, not a number to hide.
    thin = []
    for crate in sorted({c for c, _v, _p in refs}):
        n = crate_owners[crate].get(norm(crate), 0)
        if n >= 10:
            continue
        # A package name is not always the lib name it compiles to -- `rust-crypto`
        # builds a lib called `crypto` -- so report what this crate's binaries did
        # contribute. A large figure under a different namespace is a naming
        # mismatch; a small one everywhere is a genuinely empty reference.
        alt = [(o, c) for o, c in crate_owners[crate].most_common(3)
               if o not in ("std", "?")]
        thin.append((crate, n, alt[0] if alt else None))

    print("\n=== attribution ===")
    print(json.dumps(stats, indent=2))
    if stats["funclet"]:
        print(f"  outlined EH funclets dropped   : {stats['funclet']}")
    print(f"  distinct (pic_hash, name) kept : {len(seen)}")
    if thin:
        print(f"\n  !! {len(thin)} crate(s) built but contributed almost none of their "
              f"own code.\n     A thin reference does not merely lose recall -- it "
              f"attracts wrong matches:")
        for crate, n, alt in sorted(thin, key=lambda kv: kv[1]):
            hint = f"   (largest namespace it did contribute: {alt[0]} {alt[1]})" if alt else ""
            print(f"       {crate:28s} {n:5d} functions of its own namespace{hint}")
    print("  by owning crate (informational; family follows the binary):")
    for k, v in counts.most_common(25):
        print(f"     {k:30s} {v}")

    if args.report:
        os.makedirs(os.path.dirname(args.report) or ".", exist_ok=True)
        with open(args.report, "w") as fh:
            json.dump({"stats": stats, "owning_crate_counts": dict(counts),
                       "thin_references": {c: n for c, n, _a in thin},
                       "component": args.component,
                       "samples": [(f, v, os.path.basename(p), len(o))
                                   for f, v, p, o in plan]}, fh, indent=2)
        print(f"\nwrote {args.report}")

    if args.dry_run:
        return 0

    from mcrit.client.McritClient import McritClient
    from mcrit_wait import guard  # awaitResult with stall/timeout limits
    client = guard(McritClient(mcrit_server=args.server))
    print("\n=== ingesting one deduplicated report per binary ===")
    for family, version, path, offsets in plan:
        report = load_or_disassemble(path, dis)
        filter_report(report, offsets)
        report.family = family
        report.version = version
        report.is_library = True
        if args.dump_dir:
            os.makedirs(args.dump_dir, exist_ok=True)
            dump = os.path.join(args.dump_dir, "%s__%s.smda" % (
                family, os.path.basename(path)))
            with open(dump, "w") as fh:
                json.dump(report.toDict(), fh)
        try:
            res = client.addReport(report)
            job = res[1] if isinstance(res, tuple) and len(res) == 2 else res
            if isinstance(job, str):
                client.awaitResult(job)
            smp = client.getSampleBySha256(report.sha256)
            if smp is not None:
                client.modifySample(smp.sample_id, family_name=family, version=version,
                                    component=args.component, is_library=True)
        except Exception as exc:
            print(f"  {family}: FAILED {type(exc).__name__}: {exc}", file=sys.stderr)
            continue
        print(f"  {family:30s} {len(offsets):6d} fns  {os.path.basename(path)[:34]}",
              flush=True)
    return 0


if __name__ == "__main__":
    from mcrit_wait import exit_on_stall
    sys.exit(exit_on_stall(main)())

#!/usr/bin/env python3
"""
Post-hoc PE symbol recovery for SMDA reports.

SMDA 4.4.4 recovers ~78% of function names from a Rust ELF, and **0%** from a
Rust PE — measured 2026-08-10. Since 82.7% of
Malpedia's Windows Rust samples are msvc builds, unnamed PE reference binaries would
match but label nothing, which removes most of their value. This module closes
that gap from the outside, without patching SMDA.

Two independent sources, both already present in our own builds:

  COFF symbol table  (windows-gnu, and any non-stripped PE)
      15,554 symbols in an msvc probe build. SMDA's PeSymbolProvider *tries* to read
      these but recovers none, because **`Symbol.section` is `None` for every PE
      symbol**, and its parseSymbols() skips on exactly that condition. The
      information is still there under `Symbol.section_idx` (1-based COFF
      index), which is what we use. Verified identical on LIEF 0.17.6 and
      1.0.0, so this is not a 1.0 regression but a long-standing
      incompatibility across SMDA's declared lief>=0.16.0 range.
      Filed upstream: https://github.com/danielplohmann/smda/issues/229

  PDB publics  (windows-msvc)
      4,634 publics in an msvc probe build. SMDA's PdbSymbolProvider needs the
      VPaulV `pdbparse` fork, which is not installed and is a heavy, Windows-
      flavoured dependency. `llvm-pdbutil dump --publics` is already in the
      base image, is maintained, and reads rust-lld's PDBs correctly (verified
      when the msvc chain was built), so we parse its output instead.

Names are left mangled here. Demangling is SMDA's bundled rust_demangler,
verified at 100% on 53,285 real corpus symbols — apply it downstream so the
raw symbol stays available.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys

RE_PLACEHOLDER = re.compile(r"^(sub_[0-9a-fA-F]+|loc_[0-9a-fA-F]+)$")
# `name`  then  flags = ..., addr = SECT:OFFSET
RE_PUB_NAME = re.compile(r"S_PUB32 \[size = \d+\] `(?P<name>[^`]*)`")
RE_PUB_ADDR = re.compile(r"addr = (?P<sect>\d+):(?P<off>\d+)")
# S_GPROC32/S_LPROC32 are the real procedure records: they cover functions the
# publics stream omits, and carry already-demangled MSVC-style names.
RE_PROC_NAME = re.compile(r"S_[GL]PROC32(?:_ID)? \[size = \d+\] `(?P<name>[^`]*)`")
RE_PROC_ADDR = re.compile(r"addr = (?P<sect>\d+):(?P<off>\d+), code size = (?P<cs>\d+)")


def _sections(lief_binary):
    return list(lief_binary.sections)


def coff_symbols(path, lief_binary=None):
    """{virtual_address: name} from a PE's COFF symbol table.

    Works around LIEF 1.0 returning Symbol.section is None by resolving the
    section through the 1-based Symbol.section_idx instead.
    """
    import lief

    b = lief_binary or lief.parse(path)
    if b is None:
        return {}
    base = b.optional_header.imagebase
    secs = _sections(b)
    out = {}
    for sym in b.symbols:
        if getattr(sym.complex_type, "name", "") != "FUNCTION":
            continue
        idx = getattr(sym, "section_idx", 0)
        if not (1 <= idx <= len(secs)):
            continue  # 0/-1/-2 = undefined-external / absolute / debug
        try:
            name = sym.name
        except (UnicodeDecodeError, AttributeError):
            continue
        if not name or not all(0x20 <= ord(c) < 0x7F for c in name):
            continue
        addr = base + secs[idx - 1].virtual_address + sym.value
        out.setdefault(addr, name)
    return out


def _llvm_pdb_publics(pdb_path, lief_binary, pdbutil="llvm-pdbutil"):
    """{virtual_address: name} from a PDB's public symbols, via llvm-pdbutil."""
    if not os.path.exists(pdb_path):
        return {}
    try:
        proc = subprocess.run([pdbutil, "dump", "--publics", pdb_path],
                              capture_output=True, text=True, timeout=600)
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        print(f"  llvm-pdbutil unavailable or slow: {exc}", file=sys.stderr)
        return {}
    if proc.returncode != 0:
        return {}
    base = lief_binary.optional_header.imagebase
    secs = _sections(lief_binary)
    out, pending = {}, None
    for line in proc.stdout.splitlines():
        m = RE_PUB_NAME.search(line)
        if m:
            pending = m.group("name")
            continue
        if pending is None:
            continue
        a = RE_PUB_ADDR.search(line)
        if a:
            sect, off = int(a.group("sect")), int(a.group("off"))
            if 1 <= sect <= len(secs):
                out.setdefault(base + secs[sect - 1].virtual_address + off, pending)
            pending = None
    return out


def _llvm_pdb_procs(pdb_path, lief_binary, pdbutil="llvm-pdbutil"):
    """{virtual_address: name} from S_GPROC32/S_LPROC32 procedure records.

    Publics alone are a poor source for msvc: they include imports and data,
    and omit many functions. Measured on an msvc probe build, publics gave 31.4%
    coverage where procs+publics gives materially more.
    """
    if not os.path.exists(pdb_path):
        return {}
    try:
        proc = subprocess.run([pdbutil, "dump", "--symbols", pdb_path],
                              capture_output=True, text=True, timeout=900)
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        print(f"  llvm-pdbutil --symbols failed: {exc}", file=sys.stderr)
        return {}
    if proc.returncode != 0:
        return {}
    base = lief_binary.optional_header.imagebase
    secs = _sections(lief_binary)
    out, pending = {}, None
    for line in proc.stdout.splitlines():
        m = RE_PROC_NAME.search(line)
        if m:
            pending = m.group("name")
            continue
        if pending is None:
            continue
        a = RE_PUB_ADDR.search(line)
        if a:
            sect, off = int(a.group("sect")), int(a.group("off"))
            if 1 <= sect <= len(secs):
                out.setdefault(base + secs[sect - 1].virtual_address + off, pending)
            pending = None
    return out


def _llvm_pdb_proc_ranges(pdb_path, lief_binary, pdbutil="llvm-pdbutil"):
    """[(start, end, name)] for every procedure record, sorted by start.

    Needed because MSVC-style codegen outlines cold paths and EH funclets into
    separate chunks, and SMDA reports each chunk as its own function. Measured
    on an msvc probe build: of 1470 matchable functions with no symbol at their
    entry, **1439 (97.9%) fall inside a procedure's range** -- they are
    fragments of named functions, not anonymous functions.
    """
    if not os.path.exists(pdb_path):
        return []
    try:
        proc = subprocess.run([pdbutil, "dump", "--symbols", pdb_path],
                              capture_output=True, text=True, timeout=900)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return []
    if proc.returncode != 0:
        return []
    base = lief_binary.optional_header.imagebase
    secs = _sections(lief_binary)
    ranges, pending = [], None
    for line in proc.stdout.splitlines():
        m = RE_PROC_NAME.search(line)
        if m:
            pending = m.group("name")
            continue
        if pending is None:
            continue
        a = RE_PROC_ADDR.search(line)
        if a:
            sect, off, cs = int(a.group("sect")), int(a.group("off")), int(a.group("cs"))
            if 1 <= sect <= len(secs):
                start = base + secs[sect - 1].virtual_address + off
                ranges.append((start, start + cs, pending))
            pending = None
    ranges.sort()
    return ranges


# ---------------------------------------------------------------------------
# PDB backend. purepdb by default since 2026-09-23, llvm-pdbutil as fallback.
#
# SMDA 4.8.0 bundles purepdb (a pure-Python PDB reader) and uses it in its own
# PdbSymbolProvider, so the parallel port we waited for has
# landed. Measured before switching: on all
# 14 ground-truth PDBs -- x64, i686, rustc 1.83 and 1.95, every profile
# variant -- purepdb returns EXACTLY what the llvm-pdbutil path returned from
# all three functions, dict and list equality including which alias wins at a
# shared address (publics are walked in GSI hash-record order for that; see
# _pp_publics), and does it ~3x faster with no subprocess. That takes
# llvm-pdbutil out of the distributable image.
#
# MATCHPLATE_PDB_BACKEND=llvm-pdbutil forces the old path, to reproduce an
# older result or to cross-check a PDB purepdb rejects; purepdb failing on a
# file also falls back automatically, and says so.
# ---------------------------------------------------------------------------

def _pdb_backend():
    return os.environ.get("MATCHPLATE_PDB_BACKEND", "purepdb")


def _pp_open(pdb_path):
    import purepdb
    return purepdb.PDB.open(pdb_path)


def _pp_va(base, secs, seg, off):
    return base + secs[seg - 1].virtual_address + off if 1 <= seg <= len(secs) else None


def _pp_publics(pdb_path, lief_binary):
    """Publics in GSI HASH-RECORD order -- the order llvm-pdbutil walks.

    Order matters because several names can share one address (identical-code
    folding, aliases) and the first one seen wins. purepdb's public_symbols()
    yields ascending-address order, which picked a DIFFERENT alias at 100-242
    addresses per binary on 12 of 14 ground-truth PDBs -- and publics override
    procedure records in collect(), so that would have renamed functions, and
    on folded code possibly moved them to another crate. Walking the hash
    records reproduces llvm-pdbutil exactly on all 14.

    Layout: PublicsStreamHeader (28 bytes), GSIHashHeader (signature
    0xFFFFFFFF, version, HrSize, NumBuckets), then HrSize/8 records of
    (Off + 1, CRef). A table that is malformed or does not cover every S_PUB32
    record raises, so _dispatch falls back to llvm-pdbutil rather than
    silently choosing aliases by address.
    """
    import struct
    from purepdb import codeview
    P = _pp_open(pdb_path)
    pubs = codeview.extract_publics(P.msf.read_stream(P.dbi.symrecord_stream_index))
    by_off = {p.record_offset: p for p in pubs}
    raw = P.msf.read_stream(P.dbi.public_stream_index)
    sig, _ver, hr_size, _nb = struct.unpack_from("<IIII", raw, 28)
    if sig != 0xFFFFFFFF:
        raise ValueError(f"GSI hash signature {sig:#x}, expected 0xffffffff")
    offs = [struct.unpack_from("<I", raw, 28 + 16 + 8 * i)[0] - 1
            for i in range(hr_size // 8)]
    seq = [by_off[o] for o in offs if o in by_off]
    if len(seq) != len(pubs):
        raise ValueError(f"hash table covers {len(seq)} of {len(pubs)} S_PUB32 records")
    base, secs = lief_binary.optional_header.imagebase, _sections(lief_binary)
    out = {}
    for p in seq:
        a = _pp_va(base, secs, p.segment, p.offset)
        if a is not None:
            out.setdefault(a, p.name)
    return out


def _pp_procs(pdb_path, lief_binary):
    base, secs = lief_binary.optional_header.imagebase, _sections(lief_binary)
    out = {}
    for p in _pp_open(pdb_path).module_procs():
        a = _pp_va(base, secs, p.segment, p.offset)
        if a is not None:
            out.setdefault(a, p.name)
    return out


def _pp_proc_ranges(pdb_path, lief_binary):
    base, secs = lief_binary.optional_header.imagebase, _sections(lief_binary)
    ranges = []
    for p in _pp_open(pdb_path).module_procs():
        a = _pp_va(base, secs, p.segment, p.offset)
        if a is not None:
            ranges.append((a, a + (p.code_size or 0), p.name))
    ranges.sort()
    return ranges


def _dispatch(pp_fn, llvm_fn, pdb_path, lief_binary, pdbutil):
    if not os.path.exists(pdb_path):
        return [] if pp_fn is _pp_proc_ranges else {}
    if _pdb_backend() != "llvm-pdbutil":
        try:
            return pp_fn(pdb_path, lief_binary)
        except Exception as exc:                                 # noqa: BLE001
            print(f"  purepdb failed on {os.path.basename(pdb_path)} "
                  f"({type(exc).__name__}: {exc}); falling back to llvm-pdbutil",
                  file=sys.stderr)
    return llvm_fn(pdb_path, lief_binary, pdbutil)


def pdb_publics(pdb_path, lief_binary, pdbutil="llvm-pdbutil"):
    """{virtual_address: name} from a PDB's public symbols."""
    return _dispatch(_pp_publics, _llvm_pdb_publics, pdb_path, lief_binary, pdbutil)


def pdb_procs(pdb_path, lief_binary, pdbutil="llvm-pdbutil"):
    """{virtual_address: name} from S_GPROC32/S_LPROC32 procedure records."""
    return _dispatch(_pp_procs, _llvm_pdb_procs, pdb_path, lief_binary, pdbutil)


def pdb_proc_ranges(pdb_path, lief_binary, pdbutil="llvm-pdbutil"):
    """[(start, end, name)] for every procedure record, sorted by start."""
    return _dispatch(_pp_proc_ranges, _llvm_pdb_proc_ranges, pdb_path, lief_binary, pdbutil)


def attribute_fragment(ranges, starts, offset):
    """Name for a function entry that has no symbol but lies inside a proc.

    Labelled `<parent>$+0x<delta>` where delta is relative to the parent's
    start, so the label is stable across builds (an absolute offset would
    differ per build and break MCRIT's (pic_hash, function_name) dedup).
    """
    import bisect

    i = bisect.bisect_right(starts, offset) - 1
    if i < 0:
        return None
    start, end, name = ranges[i]
    if start <= offset < end:
        return name if offset == start else f"{name}$+0x{offset - start:x}"
    return None


def collect(binary_path, pdb_path=None):
    """Merge both sources. COFF wins ties; PDB fills the rest."""
    import lief

    b = lief.parse(binary_path)
    if b is None:
        return {}, {}
    coff = coff_symbols(binary_path, b)
    if pdb_path is None:
        cand = os.path.splitext(binary_path)[0] + ".pdb"
        pdb_path = cand if os.path.exists(cand) else None
    pub = pdb_publics(pdb_path, b) if pdb_path else {}
    procs = pdb_procs(pdb_path, b) if pdb_path else {}
    # Preference order: COFF symtab (raw mangled, most complete where present),
    # then PDB publics (raw mangled), then proc records (pre-demangled, but they
    # cover functions publics omit).
    merged = dict(procs)
    merged.update(pub)
    merged.update(coff)
    ranges = pdb_proc_ranges(pdb_path, b) if pdb_path else []
    return merged, {"coff": len(coff), "pdb_publics": len(pub),
                    "pdb_procs": len(procs), "merged": len(merged),
                    "proc_ranges": ranges}


def label_report(report, symbols, proc_ranges=None):
    """Attach names to an SmdaReport in place.

    Returns (labelled_exact, labelled_fragment, already_named).
    """
    starts = [r[0] for r in proc_ranges] if proc_ranges else []
    exact = fragment = already = 0
    for fn in report.getFunctions():
        if fn.function_name and not RE_PLACEHOLDER.match(fn.function_name):
            already += 1
            continue
        name = symbols.get(fn.offset)
        if name:
            fn.function_name = name
            exact += 1
            continue
        if starts:
            frag = attribute_fragment(proc_ranges, starts, fn.offset)
            if frag:
                fn.function_name = frag
                fragment += 1
    return exact, fragment, already


def main(argv=None):
    ap = argparse.ArgumentParser(description="Recover PE function names for SMDA")
    ap.add_argument("binary")
    ap.add_argument("--pdb")
    ap.add_argument("--smda-out", help="write the labelled SMDA report here")
    args = ap.parse_args(argv)

    symbols, stats = collect(args.binary, args.pdb)
    print(f"symbols: coff={stats['coff']} pdb_publics={stats['pdb_publics']} "
          f"pdb_procs={stats['pdb_procs']} merged={stats['merged']} "
          f"proc_ranges={len(stats.get('proc_ranges') or [])}")

    from smda.Disassembler import Disassembler

    report = Disassembler().disassembleFile(args.binary)
    total = len(list(report.getFunctions()))
    before = sum(1 for f in report.getFunctions()
                 if f.function_name and not RE_PLACEHOLDER.match(f.function_name))
    exact, fragment, already = label_report(report, symbols, stats.get("proc_ranges"))
    after = before + exact + fragment
    matchable = sum(1 for f in report.getFunctions() if len(list(f.getInstructions())) > 10)
    named_matchable = sum(1 for f in report.getFunctions()
                          if len(list(f.getInstructions())) > 10
                          and f.function_name and not RE_PLACEHOLDER.match(f.function_name))
    print(f"functions: {total}   matchable (>10 ins): {matchable}")
    print(f"named by SMDA alone  : {before:5d}  ({100.0*before/total:5.1f}%)")
    print(f"named after injection: {after:5d}  ({100.0*after/total:5.1f}%)   "
          f"(+{exact} exact, +{fragment} fragments)")
    print(f"named among matchable: {named_matchable:5d}  "
          f"({100.0*named_matchable/matchable:5.1f}%)")
    if args.smda_out:
        report.toFile(args.smda_out)
        print(f"wrote {args.smda_out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

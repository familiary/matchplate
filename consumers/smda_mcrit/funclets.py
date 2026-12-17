#!/usr/bin/env python3
"""
Recognise EH cleanup funclets in a stripped binary, and tie each to its parent.

Why this exists: on windows-msvc, 57-60% of the matchable functions SMDA finds
are not functions in any useful sense. They are outlined exception-cleanup
chunks -- a funclet-ABI prologue, one instruction of real content, an epilogue --
and roughly 21 of 23 instructions are identical across unrelated crates. They
therefore match library code at score 100 regardless of whose function they came
from. Measured on two self-built targets, labelling them independently put
**68.4% (ripgrep) and 91.3% (hyperfine) of the target's own matchable code into
the "library, safe to skip" bucket**, and dropped precision on the product claim
to 81-85% (docs/EVALUATION.md).

The fix is not to discard them. A funclet has no independent identity, so it
should be filtered exactly when the function it belongs to is filtered:

    inherit:  label(funclet) := label(nearest preceding non-funclet)

Measured, that takes precision to 99.5% / 99.9% while keeping recall of library
functions at 72.4% / 88.4% -- against 35.7% / 38.4% for simply dropping them.

Two facts make it work on a binary with no symbols at all:

  * **Adjacency is exact.** For all 7008 fragments of the ripgrep msvc build,
    the procedure containing them is also the nearest preceding procedure start
    -- 7008/7008. Funclets are emitted immediately after their parent.
  * **Shape identifies them.** A hash of the first 4 instruction mnemonics,
    fitted on binaries we build and hold PDBs for, transfers to held-out
    binaries at 99.5-99.9% TPR / 0.0% FPR on x86_64 PE, 95.8% / 0.1% on i686 PE
    and 89.6% / 0.3% on ELF.

Do NOT raise k. Within one binary k=8 and k=12 look as good or better, but
across binaries they memorise: i686 falls 95.8% -> 53.4% and ELF 99.2% -> 84.3%
going from k=4 to k=8. The tables are per-architecture and do not cross --
x86_64 buckets score 0.1% on i686.

The tables were trained on symbol-carrying reference builds (k=4, matchable
functions only); the training script is not part of this repository.
"""

from __future__ import annotations

import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
TABLE_PATH = os.path.join(HERE, "..", "..", "data", "funclet_buckets.json")

_TABLE = None


def load_table(path=None):
    """{'k': int, 'arches': {arch: {'buckets': [...]}}}, cached."""
    global _TABLE
    if _TABLE is None:
        with open(path or TABLE_PATH) as fh:
            _TABLE = json.load(fh)
    return _TABLE


def arch_key(smda_report, binary_path=None):
    """'x86_64-pe' | 'i686-pe' | 'x86_64-elf' | None.

    SmdaReport carries `architecture` ('intel') and `bitness`, but NOT the
    container -- there is no `format` attribute, which an earlier version of
    this function assumed and which therefore returned None for everything and
    detected zero funclets. Container comes from the file's magic when a path is
    available, and from the filename as a last resort.
    """
    bits = getattr(smda_report, "bitness", None)
    container = None
    if binary_path and os.path.exists(binary_path):
        with open(binary_path, "rb") as fh:
            magic = fh.read(4)
        if magic[:2] == b"MZ":
            container = "pe"
        elif magic == b"\x7fELF":
            container = "elf"
    if container is None:
        name = (getattr(smda_report, "filename", "") or "").lower()
        if name.endswith((".exe", ".dll", ".sys")):
            container = "pe"
    if container is None or bits is None:
        return None
    if container == "pe":
        return "x86_64-pe" if bits == 64 else "i686-pe"
    return "x86_64-elf" if bits == 64 else None


def detect(smda_report, arch=None, table_path=None, binary_path=None, quiet=False):
    """Offsets of functions whose shape says "outlined cleanup chunk".

    Returns an empty set for an architecture with no fitted table, so a caller
    on an unsupported target degrades to today's behaviour rather than to
    something silently wrong -- but says so, because a silent zero here is
    indistinguishable from "this binary has no funclets", and on windows-msvc
    that would be a 57-60% error passed off as a clean answer.
    """
    import sys

    arch = arch or arch_key(smda_report, binary_path)
    table = load_table(table_path)
    entry = (table.get("arches") or {}).get(arch)
    if not entry:
        if not quiet:
            print(f"funclets: no fitted table for architecture {arch!r} "
                  f"(have: {sorted((table.get('arches') or {}))}) -- "
                  f"detecting none", file=sys.stderr)
        return set()
    k = table["k"]
    buckets = set(entry["buckets"])

    out = set()
    for fn in smda_report.getFunctions():
        mnems = []
        for ins in fn.getInstructions():
            mnems.append(ins.mnemonic)
            if len(mnems) == k:
                break
        if len(mnems) == k and "|".join(mnems) in buckets:
            out.add(fn.offset)
    return out


def parents(smda_report, funclet_offsets):
    """{funclet offset: parent offset} by nearest preceding non-funclet.

    Exact against the PDB on the target this was derived from (7008/7008), and
    the reason inheritance recovers recall instead of giving it up.
    """
    import bisect

    entries = sorted(fn.offset for fn in smda_report.getFunctions()
                     if fn.offset not in funclet_offsets)
    out = {}
    for off in sorted(funclet_offsets):
        i = bisect.bisect_right(entries, off) - 1
        if i >= 0:
            out[off] = entries[i]
    return out


def probe_drop_enabled():
    """The profile probes (run_sample.sh steps 3a/3b) ingest donors and the sample without
    EH cleanup funclets. On by default; MATCHPLATE_PROBE_FUNCLETS=keep turns it off.

    Why: on windows-msvc, funclets are about half of a binary's functions and are
    near-identical across binaries and profile cells, so they carry no profile signal but
    dominate MinHash candidate generation: every sample funclet becomes a candidate of every
    donor funclet. On a win.funksec sample with base64 as crate donor that was 96.6% of 202M
    candidate pairs, and an MCRIT 1.5.3 worker died of OOM. Pre-registered on the 22
    ground-truth targets (docs/EVALUATION.md): right on 22 of 22 (21 without the drop),
    a quarter of the MCRIT matching time, half the worker memory.
    """
    return os.environ.get("MATCHPLATE_PROBE_FUNCLETS", "drop") != "keep"


def drop_from_report(smda_report, binary_path=None):
    """Remove shape-detected funclets from `smda_report` in place; returns how many.

    Shape detection (not symbol labels) on purpose, so donors with PDBs and a stripped
    sample are treated the same way.
    """
    f = detect(smda_report, binary_path=binary_path, quiet=True)
    if f:
        smda_report.xcfg = {off: fn for off, fn in smda_report.xcfg.items() if off not in f}
        smda_report._sorted_functions = None    # same invalidation as merge.filter_report
    return len(f)


def inheritance_map(smda_report, arch=None, table_path=None, binary_path=None):
    """{funclet offset: parent offset}, or {} on an unsupported architecture."""
    f = detect(smda_report, arch, table_path, binary_path)
    return parents(smda_report, f) if f else {}


def is_fragment_label(name):
    """True for a reference function labelled as an outlined chunk.

    `merge.py` names them `<parent>$+0x<delta>` via
    symbols_pe.attribute_fragment. They are 43.5% of the msvc reference corpus
    and carry no discriminating information, so the reference side should drop
    them when inheritance is in use.
    """
    import re
    return bool(name) and bool(re.search(r"\$\+0x[0-9a-fA-F]+$", name))


if __name__ == "__main__":
    import sys
    t = load_table()
    print(f"k = {t['k']}")
    for a, v in sorted((t.get("arches") or {}).items()):
        print(f"  {a:12s} {len(v['buckets']):4d} buckets   fitted on {v['fitted_on']}")
    if len(sys.argv) > 1:
        import smda_cache
        rep = smda_cache.load(sys.argv[1])
        if rep is None:
            raise SystemExit(f"no usable SMDA report at {sys.argv[1]}")
        binary = sys.argv[2] if len(sys.argv) > 2 else None
        arch = arch_key(rep, binary)
        f = detect(rep, arch, binary_path=binary)
        total = len(list(rep.getFunctions()))
        print(f"\n{sys.argv[1]}: arch={arch}  {total} functions, "
              f"{len(f)} funclet-shaped ({100.0*len(f)/max(1,total):.1f}%)")

#!/usr/bin/env python3
"""
Ground-truth symbol extraction from a *sample* that still carries its own symbols.

Ten Malpedia Rust samples were shipped without stripping. Their symbol tables are the only thing in this project that can turn
a MinHash *score* into a verified true/false positive: at offset X the sample
itself says what the function is called, and we can check whether the reference
function matchplate matched there carries the same name.

This module is deliberately independent of SMDA. SMDA also parses these symbol
tables, but using it for both the ground truth and the thing under test would
make the check circular -- a shared bug would cancel out and read as agreement.
`readelf` (binutils) and the COFF/PDB reader in `consumers/smda_mcrit` are
separate implementations, and `verify_precision.py` cross-checks the two.

Output is `{virtual_address: raw_mangled_name}`; demangling stays downstream so
the raw symbol remains available.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys


def elf_symbols(path):
    """{vaddr: name} for defined FUNC/IFUNC symbols, via readelf.

    `.symtab` first; if a binary only has `.dynsym` readelf still prints it and
    we take what is there. Undefined (`ndx == UND`) and zero-address entries are
    dropped -- those are PLT-resolved imports, not code in this binary.
    """
    return _elf_read(path)[0]


def elf_ranges(path):
    """[(start, end, name)] from sized FUNC symbols, sorted by start.

    The ELF analogue of a PDB procedure record: a symbol's `size` field
    delimits the code that belongs to it, so an offset strictly inside the
    range is a fragment of that function rather than a function of its own.
    """
    return _elf_read(path)[1]


def _elf_read(path):
    """({vaddr: name}, [(start, end, name)]) from one readelf pass."""
    try:
        out = subprocess.run(["readelf", "-sW", path], capture_output=True,
                             text=True, check=True).stdout
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        raise RuntimeError(f"readelf failed on {path}: {exc}")

    syms, ranges = {}, []
    in_dynsym = False
    for line in out.splitlines():
        if line.startswith("Symbol table"):
            in_dynsym = "'.dynsym'" in line
            continue
        parts = line.split()
        # Num: Value Size Type Bind Vis Ndx Name
        if len(parts) < 8 or not parts[0].endswith(":"):
            continue
        if parts[3] not in ("FUNC", "IFUNC"):
            continue
        if parts[6] == "UND":
            continue
        try:
            value, size = int(parts[1], 16), int(parts[2])
        except ValueError:
            continue
        if not value:
            continue
        name = parts[7].split("@")[0]
        # `.symtab` is richer than `.dynsym`; when both define an address, keep
        # the first (readelf prints .symtab first in the binaries we handle) and
        # never let a dynsym alias overwrite it.
        if value not in syms or (in_dynsym is False and syms[value].startswith("_")):
            syms.setdefault(value, name)
        if size > 0 and not in_dynsym:
            ranges.append((value, value + size, name))
    ranges.sort()
    return syms, ranges


def pe_symbols(path):
    """{vaddr: name} from the COFF symbol table / PDB, reusing the consumer code."""
    here = os.path.dirname(os.path.abspath(__file__))
    sys.path.insert(0, os.path.join(here, "..", "consumers", "smda_mcrit"))
    from symbols_pe import collect
    syms, stats = collect(path)
    return syms


def extract(path):
    """{vaddr: raw name} for a PE or ELF sample. Empty dict if stripped."""
    return extract_both(path)[0]


def extract_both(path):
    """({vaddr: raw name}, [(start, end, name)]) for a PE or ELF sample.

    The second element is why this exists. A symbol map alone answers "what is
    the function that *starts* here", and on windows-msvc that is only half the
    question: MSVC-style codegen outlines EH cleanup into funclets and splits
    cold paths into their own chunks, and SMDA reports each chunk as its own
    function. Measured on our own ripgrep build (`classify_unnamed.py`): of
    14,004 functions, 6958 have a symbol at their entry and **7008 do not, of
    which 7006 lie inside a procedure's range** -- they are pieces of named
    functions, not anonymous code.

    Before this existed, `verify_precision.py` skipped every one of those, so
    69.6% of msvc identifications were never judged and every name-accuracy
    figure quoted for msvc rested on the other 30%. The ranges close that gap.

    Both readers stay independent of SMDA, as the module docstring requires.
    """
    with open(path, "rb") as fh:
        magic = fh.read(4)
    if magic[:2] == b"MZ":
        here = os.path.dirname(os.path.abspath(__file__))
        sys.path.insert(0, os.path.join(here, "..", "consumers", "smda_mcrit"))
        from symbols_pe import collect
        syms, stats = collect(path)
        return syms, (stats.get("proc_ranges") or [])
    if magic == b"\x7fELF":
        return _elf_read(path)
    raise RuntimeError(f"unsupported container (magic {magic!r}) for {path}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("sample")
    ap.add_argument("--out")
    args = ap.parse_args(argv)

    syms = extract(args.sample)
    print(f"{os.path.basename(args.sample)}: {len(syms)} defined function symbols")
    if not syms:
        # A suspicious zero is a defect until proven otherwise.
        print("  NO SYMBOLS -- this sample cannot serve as ground truth", file=sys.stderr)
        return 1
    for addr in sorted(syms)[:5]:
        print(f"  0x{addr:x}  {syms[addr][:100]}")
    if args.out:
        with open(args.out, "w") as fh:
            json.dump({f"0x{a:x}": n for a, n in sorted(syms.items())}, fh, indent=1)
        print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

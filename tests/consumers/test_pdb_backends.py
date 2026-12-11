#!/usr/bin/env python3
"""purepdb must reproduce the llvm-pdbutil path EXACTLY.

    .venv/bin/python tests/consumers/test_pdb_backends.py

symbols_pe.py switched its PDB backend from an llvm-pdbutil subprocess to
purepdb on 2026-09-23. The bar is exact
return-value equality, not agreement: where several names share an address the
first one seen wins, publics override procedure records in collect(), and a
different alias renames a function. That already happened once, in the first
version of the switch -- 12 of 14 PDBs picked different aliases until publics
were walked in GSI hash-record order.

Runs against the committed msvc fixture (fixtures/smda_pe_symbols/), plus every
build/qa_foss/*/truth/*.exe with a PDB that qa/build_target.sh has built locally. Needs
llvm-pdbutil as the reference and skips (exit 0, loudly) without it -- a box
without the reference cannot check the claim, and must not report that it did.
With MATCHPLATE_TEST_REQUIRE_TOOLS=1 (set in CI) a missing llvm-pdbutil fails instead.
"""
import glob
import os
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "consumers", "smda_mcrit"))
os.environ["PATH"] = os.path.expanduser("~/.cargo/bin") + os.pathsep + os.environ.get("PATH", "")

if not shutil.which("llvm-pdbutil"):
    if os.environ.get("MATCHPLATE_TEST_REQUIRE_TOOLS") == "1":
        print("FAIL: llvm-pdbutil not installed (MATCHPLATE_TEST_REQUIRE_TOOLS=1)")
        sys.exit(1)
    print("SKIP: llvm-pdbutil not installed -- the reference is unavailable, so "
          "equality cannot be checked here")
    sys.exit(0)

import lief                                                      # noqa: E402
import symbols_pe as sp                                          # noqa: E402

# The committed msvc fixture is always there; locally built qa/ targets are added when present.
targets = [os.path.join(ROOT, "fixtures/smda_pe_symbols/rust_pe_symbols_msvc.exe")]
targets += sorted(p for p in glob.glob(os.path.join(ROOT, "build/qa_foss/*/truth/*.exe"))
                  if os.path.exists(p[:-4] + ".pdb"))
if not targets:
    print("FAIL: no ground-truth PDBs found -- a pass over nothing is not a pass")
    sys.exit(1)


def run(backend, exe):
    os.environ["MATCHPLATE_PDB_BACKEND"] = backend
    pdb, lb = exe[:-4] + ".pdb", lief.parse(exe)
    merged, stats = sp.collect(exe, pdb)
    return {"publics": sp.pdb_publics(pdb, lb), "procs": sp.pdb_procs(pdb, lb),
            "ranges": sp.pdb_proc_ranges(pdb, lb), "collect": merged,
            "collect_ranges": stats["proc_ranges"]}


fails = 0
for exe in targets:
    name = exe.split("/qa_foss/")[1].split("/")[0] if "/qa_foss/" in exe else os.path.basename(exe)
    new, ref = run("purepdb", exe), run("llvm-pdbutil", exe)
    diff = [k for k in ref if new[k] != ref[k]]
    if not ref["procs"]:
        diff.append("reference is empty")
    fails += bool(diff)
    print(f"  {'FAIL' if diff else 'ok  '}  {name:22s} "
          f"{len(ref['collect'])} labels, {len(ref['ranges'])} ranges"
          + (f"  differs in: {', '.join(diff)}" if diff else ""))
os.environ.pop("MATCHPLATE_PDB_BACKEND", None)
print(f"\n{len(targets) - fails} of {len(targets)} PDBs exactly equal")
sys.exit(1 if fails else 0)

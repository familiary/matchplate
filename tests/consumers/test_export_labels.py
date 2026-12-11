#!/usr/bin/env python3
"""Regression tests for consumers/smda_mcrit/export_labels.py (step 8).

    .venv/bin/python tests/consumers/test_export_labels.py

Builds a tiny C program for PE32 and PE32+ (mingw) and for ELF x86_64 (host gcc, PIE) and
i386 (freestanding, gcc -m32), in three forms each (fully stripped; symbols but no DWARF; symbols and DWARF), labels its
functions through write_binary(), and checks the copy with binutils:

  - the DWARF parses and has one subprogram per label, at the right address; a sample that
    already has DWARF keeps its own, unchanged, and gets the COFF symbols only;
  - the debug sections keep their full names (objcopy alone cuts them to `.debug_i`);
  - a COFF symbol per label at the right address, plus the symbols an unstripped image had;
  - the original sections are byte-identical.

PE32 is the case the 2026-11-01 prototype got wrong: it read ImageBase as 8 bytes and wrote
8-byte DWARF addresses.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "consumers", "smda_mcrit"))
import export_labels as ex  # noqa: E402

SRC = r"""
#include <stdio.h>
__attribute__((noinline)) int alpha(int x) { return x * 3 + 1; }
__attribute__((noinline)) int bravo(int x) { return alpha(x) ^ 0x5a; }
__attribute__((noinline)) int a_rather_long_function_name(int x) { return bravo(x) + alpha(x); }
int main(int argc, char **argv) { printf("%d\n", a_rather_long_function_name(argc)); return 0; }
"""
FUNCS = ("alpha", "bravo", "a_rather_long_function_name")
# arch: (binutils prefix, compiler + flags, DWARF address size, image bases a parse may return)
TOOLCHAINS = {
    "pe-i686": ("i686-w64-mingw32-", ["i686-w64-mingw32-gcc"], 4, (0x400000,)),
    "pe-x86_64": ("x86_64-w64-mingw32-", ["x86_64-w64-mingw32-gcc"], 8, (0x140000000,)),
    "elf-x86_64": ("", ["gcc"], 8, None),
    "elf-i386": ("", ["gcc", "-m32", "-nostdlib", "-static", "-no-pie", "-fno-pie", "-Wl,-e,main"], 4, None),
}
ELF_SRC = SRC.replace("#include <stdio.h>", "").replace('printf("%d\\n", a_rather_long_function_name(argc)); return 0;',
                                                        "return a_rather_long_function_name(argc);")


def check(name, cond):
    print(("  PASS  " if cond else "  FAIL  ") + name)
    return bool(cond)


def run(*cmd):
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout


def func_addrs(prefix, exe):
    """{name: va} of FUNCS from the unstripped build (i686 COFF names carry a leading `_`)."""
    out = {}
    for line in run(prefix + "nm", exe).splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[1] in "Tt" and parts[2].lstrip("_") in FUNCS:
            out[parts[2].lstrip("_")] = int(parts[0], 16)
    return out


def section_bytes(prefix, exe):
    """{name: raw bytes} of the image's own sections, via objcopy -O binary per section."""
    out = {}
    hdr = run(prefix + "objdump", "-h", exe)
    names = re.findall(r"^\s*\d+\s+(\S+)\s", hdr, re.M)
    with tempfile.TemporaryDirectory() as td:
        for nm in names:
            if nm.startswith(".debug") or nm in (".symtab", ".strtab", ".shstrtab"):
                continue
            p = os.path.join(td, "s")
            subprocess.run([prefix + "objcopy", "-O", "binary", "--only-section", nm, exe, p],
                           check=True, capture_output=True)
            out[nm] = open(p, "rb").read() if os.path.exists(p) else b""
    return out


def one_case(arch, kind, td):
    prefix, cc, addr_size, bases = TOOLCHAINS[arch]
    elf = arch.startswith("elf")
    tag = "%s %s" % (arch, kind)
    src = os.path.join(td, "t_%s.c" % arch)
    open(src, "w").write(ELF_SRC if elf else SRC)
    full = os.path.join(td, "t_%s_full%s" % (arch, "" if elf else ".exe"))
    run(*cc, "-O1", "-g", "-o", full, src)
    addrs = func_addrs(prefix, full)
    ok = check("%s: found the test functions" % tag, set(addrs) == set(FUNCS))
    sample = full
    if kind != "dwarf":
        sample = os.path.join(td, "t_%s_%s" % (arch, kind))
        run(prefix + "strip", "--strip-all" if kind == "stripped" else "--strip-debug", "-o", sample, full)
    had_dwarf = ".debug_info" in run(prefix + "objdump", "-h", sample)
    ok &= check("%s: input %s DWARF" % (tag, "has" if had_dwarf else "has no"), had_dwarf == (kind == "dwarf"))
    info_before = run("objdump", "--dwarf=info", sample) if had_dwarf else None
    orig_syms = ex.elf_info(sample)[3] if elf else ex.PE(open(sample, "rb").read()).nsym

    labels = [{"va": "0x%x" % va, "size": 8, "name": "lib::%s" % nm, "mangled": "_ZN3lib%d%sE" % (len(nm), nm)}
              for nm, va in sorted(addrs.items())]
    out = os.path.join(td, "out_%s_%s" % (arch, kind))
    added, kept, wrote_dwarf = ex.write_binary(sample, out, labels, "t")

    if not elf:
        pe = ex.PE(open(out, "rb").read())
        ok &= check("%s: machine and image base parsed" % tag,
                    pe.machine == {"pe-i686": 0x14C, "pe-x86_64": 0x8664}[arch] and pe.imagebase in bases)
    ok &= check("%s: %d label symbols added, %d kept (image had %d)" % (tag, added, kept, orig_syms),
                added == len(labels) and kept == orig_syms)

    hdr = run(prefix + "objdump", "-h", out)
    ok &= check("%s: debug sections keep their full names" % tag,
                all(n in hdr for n in ex.DEBUG_SECTIONS) and ".debug_i " not in hdr)

    info = run("objdump", "--dwarf=info", out)
    if had_dwarf:
        ok &= check("%s: the sample's own DWARF kept unchanged, none added" % tag,
                    not wrote_dwarf and info.replace(out, "") == info_before.replace(sample, ""))
    else:
        subs = info.count("DW_TAG_subprogram")
        lows = {int(m, 16) for m in re.findall(r"DW_AT_low_pc\s*:\s*(0x[0-9a-f]+)", info)}
        ok &= check("%s: DWARF has %d subprograms at the labelled addresses" % (tag, subs),
                    wrote_dwarf and subs == len(labels) and set(addrs.values()) <= lows)
        ok &= check("%s: DWARF address size %d" % (tag, addr_size),
                    re.search(r"Pointer Size:\s*%d" % addr_size, info) is not None)

    nm = {}
    for line in run(prefix + "nm", out).splitlines():
        parts = line.split()
        if len(parts) == 3:
            nm.setdefault(parts[2], set()).add(int(parts[0], 16))
    found = sum(1 for l in labels if int(l["va"], 16) in nm.get(l["mangled"], ()))
    ok &= check("%s: every label is a COFF symbol at its address (%d/%d)" % (tag, found, len(labels)),
                found == len(labels))
    syms = "\n".join(nm)
    if kind != "stripped":
        ok &= check("%s: the image's own symbols survive" % tag,
                    all(re.search(r"\b_?%s\b" % f, syms) for f in FUNCS + ("main",)))

    a, b = section_bytes(prefix, sample), section_bytes(prefix, out)
    ok &= check("%s: original sections byte-identical (%d)" % (tag, len(a)), a and a == {k: b.get(k) for k in a})
    return ok


def main():
    for tool in ("i686-w64-mingw32-gcc", "x86_64-w64-mingw32-gcc", "gcc", "objdump"):
        if not shutil.which(tool):
            # MATCHPLATE_TEST_REQUIRE_TOOLS=1 (set in CI): a missing tool is a failure, so a
            # runner change cannot turn this test into a green no-op.
            if os.environ.get("MATCHPLATE_TEST_REQUIRE_TOOLS") == "1":
                print("  FAIL  %s not installed (MATCHPLATE_TEST_REQUIRE_TOOLS=1)" % tool)
                return 1
            print("  SKIP  %s not installed" % tool)
            return 0
    ok = True
    with tempfile.TemporaryDirectory() as td:
        for arch in TOOLCHAINS:
            for kind in ("stripped", "symbols", "dwarf"):
                ok &= one_case(arch, kind, td)
    print("OK" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

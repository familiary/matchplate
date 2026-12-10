#!/usr/bin/env python3
"""Step 8: export matchplate's labels so a disassembler shows them with no plugin.

usage: export_labels.py <sample> <candidates.json> <rerank.json> <outdir>
                        [--min-score 75] [--no-inherited]

Writes to <outdir>:
  <name>.matchplate.json     every label: va, size, demangled + mangled name, crate, score,
                             exact (PicHash) flag, low_confidence, tied alternatives
  <name>.matchplate<.ext>    a copy of the sample with the labels as DWARF (.debug_info,
                             .debug_abbrev, .debug_str; one DW_TAG_subprogram per label) and
                             as symbols (COFF symbol table for PE, .symtab for ELF). The
                             original sections stay byte-identical.

Formats: PE32+ and PE32 (x86_64, i686) and ELF (x86_64, i386). Anything else exits 3.
Measured: Ghidra 12.1.4 and IDA 9.4 both apply the names
on a plain import, for x86_64 windows-gnu and windows-msvc.

For PE, three details decide whether a reader finds the labels at all:
  1. objcopy places --add-section sections at VMA 0; they are moved after the last image section;
  2. a stripped image has no COFF string table, so objcopy cuts section names to `.debug_i`;
     the names are written as `/<offset>` into a string table, as mingw ld does;
  3. IDA's PE loader looks for DWARF only when NumberOfSymbols > 0, so a real symbol table
     (one external function symbol per label) is written. It is a naming channel of its own.
"""
from __future__ import annotations

import argparse
import collections
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import smda_cache  # noqa: E402
from merge import demangle, owning_crate, STD_NAMESPACES  # noqa: E402

EXIT_UNSUPPORTED = 3

PE_MACHINE = {0x14c: ("i686-w64-mingw32-objcopy", 4), 0x8664: ("x86_64-w64-mingw32-objcopy", 8)}
DEBUG_SECTIONS = (".debug_info", ".debug_abbrev", ".debug_str")
RE_LEGACY_HASH = re.compile(r"::h[0-9a-f]{16}$")
RE_FRAGMENT = re.compile(r"\$\+0x[0-9a-fA-F]+$")


# ------------------------------------------------------------------ names

def demangle_any(name):
    """Rust demangling, falling back to C++ for the C++ parts linked into std (libunwind)."""
    out = demangle(name)
    if out and out.startswith("_Z"):
        try:
            import pycxxfilt
            return pycxxfilt.demangle(out)
        except Exception:
            return out
    return out


def display(name):
    """Readable name: msvc picks can still be raw legacy symbols (_ZN...17h<hash>E). Measured on
    ripgrep msvc: without this, Ghidra showed 1,675 of 3,568 names half-demangled."""
    return RE_LEGACY_HASH.sub("", demangle_any(name) or name)


def crate_of(name):
    head = owning_crate(RE_FRAGMENT.sub("", name))
    if head is None:
        return None
    return "std" if head in STD_NAMESPACES else head.replace("-", "_").lower()


# ------------------------------------------------------------------ PE

class PE:
    def __init__(self, data):
        if data[:2] != b"MZ":
            raise ValueError("not a PE")
        self.pe = pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe:pe + 4] != b"PE\0\0":
            raise ValueError("not a PE")
        self.machine, self.nsec = struct.unpack_from("<HH", data, pe + 4)
        self.symptr, self.nsym = struct.unpack_from("<II", data, pe + 12)
        self.optsize = struct.unpack_from("<H", data, pe + 20)[0]
        opt = pe + 24
        magic = struct.unpack_from("<H", data, opt)[0]
        if magic == 0x10B:      # PE32: ImageBase is 4 bytes at +28
            self.imagebase = struct.unpack_from("<I", data, opt + 28)[0]
        elif magic == 0x20B:    # PE32+: ImageBase is 8 bytes at +24
            self.imagebase = struct.unpack_from("<Q", data, opt + 24)[0]
        else:
            raise ValueError("unknown optional header magic 0x%x" % magic)
        self.sh = opt + self.optsize
        self.sections = []      # (name8, vsize, rva)
        for i in range(self.nsec):
            off = self.sh + 40 * i
            nm = bytes(data[off:off + 8])
            vsize, rva = struct.unpack_from("<II", data, off + 8)
            self.sections.append((nm, vsize, rva))

    def old_strtab(self, data):
        """The existing COFF string table (bytes incl. its 4-byte size), or None."""
        if not self.symptr:
            return None
        at = self.symptr + 18 * self.nsym
        if at + 4 > len(data):
            return None
        size = struct.unpack_from("<I", data, at)[0]
        return bytes(data[at:at + size]) if size >= 4 else None

    def section_names(self, data):
        """Full section names, with `/<n>` long names resolved through the string table."""
        tab = self.old_strtab(data)
        out = []
        for nm8, _, _ in self.sections:
            nm = nm8.rstrip(b"\0").decode(errors="replace")
            if nm.startswith("/") and nm[1:].isdigit() and tab:
                off = int(nm[1:])
                end = tab.find(b"\0", off)
                nm = tab[off:end if end >= 0 else None].decode(errors="replace")
            out.append(nm)
        return out


def coff_tables(path, funcs):
    """Rewrite the COFF symbol + string table of `path` (objcopy's output).

    - section names: `.debug_i` etc. (cut by objcopy) and any existing `/<n>` long names are
      written into a new string table as `/<offset>`;
    - symbols the image already had are kept, with long-name offsets moved to the new table;
    - one external function symbol per label is appended (value section-relative).
    """
    b = bytearray(open(path, "rb").read())
    pe = PE(b)
    old = pe.old_strtab(b)
    strs = bytearray()

    def sref(s):
        o = 4 + len(strs)
        strs.extend(s.encode() + b"\0")
        return o

    def old_str(off):
        if not old or off >= len(old):
            return None
        end = old.find(b"\0", off)
        return old[off:end if end >= 0 else None].decode(errors="replace")

    cut = {n[:8]: n for n in DEBUG_SECTIONS}
    for i, (nm8, _, _) in enumerate(pe.sections):
        nm = nm8.rstrip(b"\0").decode(errors="replace")
        full = None
        if nm.startswith("/") and nm[1:].isdigit():
            full = old_str(int(nm[1:]))
        elif nm in cut:
            full = cut[nm]
        if full:
            off = pe.sh + 40 * i
            b[off:off + 8] = ("/%d" % sref(full)).encode().ljust(8, b"\0")

    syms = bytearray()
    n = 0
    if pe.symptr and pe.nsym:   # keep what the image already carried
        i = 0
        while i < pe.nsym:
            rec = bytearray(b[pe.symptr + 18 * i: pe.symptr + 18 * (i + 1)])
            naux = rec[17]
            if rec[:4] == b"\0\0\0\0":
                s = old_str(struct.unpack_from("<I", rec, 4)[0])
                struct.pack_into("<I", rec, 4, sref(s or ""))
            syms += rec + b[pe.symptr + 18 * (i + 1): pe.symptr + 18 * (i + 1 + naux)]
            n += 1 + naux
            i += 1 + naux
    kept = n
    for va, name in funcs:
        rva = va - pe.imagebase
        idx = next((j for j, (_, vs, sva) in enumerate(pe.sections) if sva <= rva < sva + max(vs, 1)), None)
        if idx is None:
            continue
        raw = name.encode()
        nm8 = raw.ljust(8, b"\0") if len(raw) <= 8 else struct.pack("<II", 0, sref(name))
        syms += nm8 + struct.pack("<IhHBB", rva - pe.sections[idx][2], idx + 1, 0x20, 2, 0)
        n += 1
    # drop the old tables when they sit at the end of the file (objcopy puts them there)
    end = len(b)
    if pe.symptr and old is not None and pe.symptr + 18 * pe.nsym + len(old) == len(b):
        end = pe.symptr
    del b[end:]
    struct.pack_into("<II", b, pe.pe + 12, len(b), n)   # PointerToSymbolTable, NumberOfSymbols
    open(path, "wb").write(bytes(b) + syms + struct.pack("<I", 4 + len(strs)) + strs)
    return n - kept, kept


# ------------------------------------------------------------------ DWARF 4

def uleb(n):
    out = bytearray()
    while True:
        c = n & 0x7F
        n >>= 7
        out.append(c | (0x80 if n else 0))
        if not n:
            return bytes(out)


def dwarf(labels, cu_name, addr_size):
    """(.debug_info, .debug_abbrev, .debug_str): one CU, one subprogram per label."""
    strtab, stroff = bytearray(), {}

    def strp(s):
        if s not in stroff:
            stroff[s] = len(strtab)
            strtab.extend(s.encode() + b"\0")
        return struct.pack("<I", stroff[s])

    A = "<I" if addr_size == 4 else "<Q"
    abbrev = bytes([
        1, 0x11, 1, 0x25, 0x08, 0x13, 0x05, 0x03, 0x08, 0x11, 0x01, 0x12, 0x07, 0, 0,   # CU
        2, 0x2E, 0, 0x03, 0x0E, 0x6E, 0x0E, 0x11, 0x01, 0x12, 0x06, 0x3F, 0x19, 0, 0,   # subprogram + mangled
        3, 0x2E, 0, 0x03, 0x0E, 0x11, 0x01, 0x12, 0x06, 0x3F, 0x19, 0, 0,               # subprogram
        0])
    lo = min(int(l["va"], 16) for l in labels)
    hi = max(int(l["va"], 16) + (l["size"] or 1) for l in labels)
    body = bytearray(uleb(1) + b"matchplate (MCRIT-matched library labels)\0" + struct.pack("<H", 0x1C)
                     + cu_name.encode() + b"\0" + struct.pack(A, lo) + struct.pack("<Q", hi - lo))
    for l in labels:
        va, sz = int(l["va"], 16), l["size"] or 1
        if l["mangled"]:
            body += uleb(2) + strp(l["name"]) + strp(l["mangled"]) + struct.pack(A, va) + struct.pack("<I", sz)
        else:
            body += uleb(3) + strp(l["name"]) + struct.pack(A, va) + struct.pack("<I", sz)
    body += b"\0"
    hdr = struct.pack("<HIB", 4, 0, addr_size)
    return struct.pack("<I", len(hdr) + len(body)) + hdr + body, abbrev, bytes(strtab)


def symbol_name(label):
    """The symbol-table name of a label: its mangled name, else the demangled one made
    parseable (no spaces; ',' and '=' would split objcopy's --add-symbol argument)."""
    return label["mangled"] or re.sub(r"[ ,=]", "_", label["name"])


def write_binary(sample, out_bin, labels, cu_name):
    """Copy `sample` to `out_bin` with the labels as DWARF + a symbol table entry each.

    `labels`: dicts with va (hex str), size, name, mangled.
    Returns (symbols added, symbols kept, DWARF written). A sample that already carries DWARF
    (an unstripped build) keeps its own and gets the symbols only: its DWARF is better than
    ours, and objcopy cannot add a second .debug_info."""
    with open(sample, "rb") as fh:
        magic = fh.read(4)
    if magic == b"\x7fELF":
        return write_elf(sample, out_bin, labels, cu_name)
    return write_pe(sample, out_bin, labels, cu_name)


def write_pe(sample, out_bin, labels, cu_name):
    data = open(sample, "rb").read()
    pe = PE(data)
    objcopy, addr_size = PE_MACHINE[pe.machine]
    funcs = [(int(l["va"], 16), symbol_name(l)) for l in labels]
    if set(pe.section_names(data)) & set(DEBUG_SECTIONS):
        shutil.copyfile(sample, out_bin)
        return coff_tables(out_bin, funcs) + (False,)
    secs = dict(zip(DEBUG_SECTIONS, dwarf(labels, cu_name, addr_size)))
    nxt = max(rva + max(vs, 1) for _, vs, rva in pe.sections)
    nxt = (nxt + 0xFFF) & ~0xFFF
    with tempfile.TemporaryDirectory() as td:
        cmd = [objcopy]
        for nm, blob in secs.items():
            p = os.path.join(td, nm.lstrip("."))
            open(p, "wb").write(blob)
            cmd += ["--add-section", "%s=%s" % (nm, p), "--set-section-flags", "%s=readonly,debug" % nm,
                    "--change-section-address", "%s=0x%x" % (nm, pe.imagebase + nxt)]
            nxt = (nxt + len(blob) + 0xFFF) & ~0xFFF
        subprocess.run(cmd + [sample, out_bin], check=True)
    return coff_tables(out_bin, funcs) + (True,)


# ------------------------------------------------------------------ ELF
#
# DWARF is native to ELF, so none of the PE details apply: the debug sections are plain
# non-allocated sections (no address to fix), names need no string-table trick, and readers
# look for DWARF without being told to. Symbols go into .symtab with objcopy --add-symbol,
# section-relative, so a stripped binary gets a .symtab it did not have.

def elf_info(path):
    import lief as _lief
    b = _lief.ELF.parse(path)
    if b is None:
        raise ValueError("lief cannot parse this ELF")
    machine = b.header.machine_type
    sizes = {_lief.ELF.ARCH.X86_64: 8, _lief.ELF.ARCH.I386: 4}
    if machine not in sizes:
        raise ValueError("ELF machine %s is not supported" % machine)
    alloc = _lief.ELF.Section.FLAGS.ALLOC
    secs = [(s.name, s.virtual_address, s.size) for s in b.sections
            if s.has(alloc) and s.virtual_address and s.size and s.type != _lief.ELF.Section.TYPE.NOBITS]
    names = {s.name for s in b.sections}
    return sizes[machine], secs, names, len(list(b.symtab_symbols))


def _quote(arg):
    """One argument for objcopy's @response file (libiberty buildargv rules)."""
    return '"%s"' % arg.replace("\\", "\\\\").replace('"', '\\"')


def write_elf(sample, out_bin, labels, cu_name):
    addr_size, secs, names, kept = elf_info(sample)
    have_dwarf = bool(names & set(DEBUG_SECTIONS))
    args = []
    added = 0
    for l in labels:
        va = int(l["va"], 16)
        sec = next(((n, a) for n, a, sz in secs if a <= va < a + sz), None)
        if sec is None:
            continue
        args += ["--add-symbol", "%s=%s:0x%x,function,global" % (symbol_name(l), sec[0], va - sec[1])]
        added += 1
    with tempfile.TemporaryDirectory() as td:
        if not have_dwarf:
            for nm, blob in zip(DEBUG_SECTIONS, dwarf(labels, cu_name, addr_size)):
                p = os.path.join(td, nm.lstrip("."))
                open(p, "wb").write(blob)
                args += ["--add-section", "%s=%s" % (nm, p), "--set-section-flags", "%s=readonly,debug" % nm]
        rsp = os.path.join(td, "args.rsp")
        with open(rsp, "w") as fh:
            fh.write("\n".join(_quote(x) for x in args) + "\n")
        subprocess.run(["objcopy", "@" + rsp, sample, out_bin], check=True)
    return added, kept, not have_dwarf


# ------------------------------------------------------------------ labels

def ref_symbols(path):
    """{va: raw symbol} of a reference binary: COFF/PDB for PE, .symtab for ELF."""
    with open(path, "rb") as fh:
        if fh.read(4) == b"\x7fELF":
            import lief
            b = lief.ELF.parse(path)
            return {s.value: s.name for s in b.symtab_symbols if s.is_function and s.value and s.name}
    from symbols_pe import collect
    return collect(path)[0]


def collect_labels(cand, rr, min_score, include_inherited):
    smda = smda_cache.load(cand["sample_smda"])
    # Size = SMDA's extent, capped at the next function start. SMDA's extent runs to the last
    # instruction it attributes to the function, which can be a chunk far past the entry; as a
    # DWARF range that covers other functions, and Ghidra then removes them as "bad body"
    # (thanatos, 2026-11-14: 31 ranges held another function's start, 71 extra removals).
    import bisect
    fns = list(smda.getFunctions())
    starts = sorted(f.offset for f in fns)
    size = {}
    for f in fns:
        end = max((i.offset + len(i.bytes) // 2 for i in f.getInstructions()), default=f.offset + 1)
        j = bisect.bisect_right(starts, f.offset)
        if j < len(starts):
            end = min(end, starts[j])
        size[f.offset] = max(end - f.offset, 1)

    ref_syms = {}

    def mangled(ref_id, ref_off):
        if ref_id not in ref_syms:
            path = (cand["refs"].get(str(ref_id)) or {}).get("path")
            syms = {}
            if path and os.path.exists(path):
                try:
                    syms = ref_symbols(path)
                except Exception:
                    syms = {}
            ref_syms[ref_id] = syms
        return ref_syms[ref_id].get(ref_off)

    def top_score(k):
        return max((c[3] for c in cand["functions"].get(k) or []), default=0.0)

    parent_of = {int(k, 16): int(v, 16) for k, v in (cand.get("funclet_parent") or {}).items()}
    labels = []
    for k, v in sorted(rr.items(), key=lambda kv: int(kv[0], 16)):
        if not v.get("name"):
            continue
        va = int(k, 16)
        cands = cand["functions"].get(k) or []
        top = top_score(k)
        inherited = False
        if top < min_score:
            # an msvc EH funclet inherits its parent's label in the pipeline; more than half
            # of what the pipeline names on msvc (ripgrep: 3,855 of 7,422)
            par = parent_of.get(va)
            if not (include_inherited and par is not None and top_score("0x%x" % par) >= min_score):
                continue
            inherited, top = True, top_score("0x%x" % par)
        pick = v["pick"]
        flags = next((c[4] for c in cands if c[0] == pick[0] and c[1] == pick[1]), 0)
        nm = display(v["name"])
        labels.append({
            "va": "0x%x" % va, "size": size.get(va), "name": nm + ("$funclet" if inherited else ""),
            "mangled": None if inherited else mangled(pick[0], pick[2]), "crate": crate_of(nm),
            "score": round(top, 1), "exact": bool(flags & 2) and not inherited,
            "low_confidence": v.get("low_confidence", False), "inherited_from_parent": inherited,
            "alternatives": [display(x) for x in v.get("alternatives", []) if x != v["name"]],
        })
    return labels


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("sample")
    ap.add_argument("candidates")
    ap.add_argument("rerank")
    ap.add_argument("outdir")
    ap.add_argument("--min-score", type=float, default=75.0)
    ap.add_argument("--no-inherited", action="store_true",
                    help="leave out msvc EH funclets that inherit their parent's label")
    a = ap.parse_args(argv)

    data = open(a.sample, "rb").read()
    try:
        if data[:4] == b"\x7fELF":
            elf_info(a.sample)
        else:
            pe = PE(data)
            if pe.machine not in PE_MACHINE:
                raise ValueError("PE machine 0x%x is not supported" % pe.machine)
    except ValueError as e:
        print("export: %s; labels stay in the rerank JSON" % e, file=sys.stderr)
        return EXIT_UNSUPPORTED

    cand = json.load(open(a.candidates))
    rr = json.load(open(a.rerank))["functions"]
    labels = collect_labels(cand, rr, a.min_score, not a.no_inherited)
    if not labels:
        print("export: no labels at score >= %g, nothing written" % a.min_score, file=sys.stderr)
        return 1

    os.makedirs(a.outdir, exist_ok=True)
    stem, ext = os.path.splitext(os.path.basename(a.sample))
    meta = {"sample": os.path.basename(a.sample), "min_score": a.min_score, "labels": len(labels),
            "inherited_funclets": sum(l["inherited_from_parent"] for l in labels),
            "by_crate": collections.Counter(l["crate"] for l in labels).most_common(),
            "note": "a label means library code; an unlabelled function is not necessarily the sample's own"}
    out_json = os.path.join(a.outdir, stem + ".matchplate.json")
    with open(out_json, "w") as fh:
        json.dump({"meta": meta, "labels": labels}, fh, indent=1)

    out_bin = os.path.join(a.outdir, stem + ".matchplate" + ext)
    added, kept, wrote_dwarf = write_binary(a.sample, out_bin, labels, stem)

    print("  labels: %d (%d inherited funclets, %d with mangled names)"
          % (len(labels), meta["inherited_funclets"], sum(1 for l in labels if l["mangled"])))
    print("  %s  (%s%d symbols%s)" % (
        out_bin, "DWARF + " if wrote_dwarf else "the sample's own DWARF kept, ", added,
        ", %d kept from the sample" % kept if kept else ""))
    print("  %s" % out_json)
    return 0


if __name__ == "__main__":
    sys.exit(main())

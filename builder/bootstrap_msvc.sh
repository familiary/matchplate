#!/bin/bash
# Populate build/msvc/ so *-pc-windows-msvc can be linked on Linux.
#
#   ./builder/bootstrap_msvc.sh [outdir]      default: <repo>/build/msvc
#
# `build/` is gitignored, so a fresh clone has none of this and every msvc build
# fails at link time. builder/build_crates.sh and
# profile/donor_profile_probe.sh both expect:
#
#   build/msvc/lib64/*.lib + msvc_compat.obj      x86_64-pc-windows-msvc
#   build/msvc/lib32/*.lib + msvc_compat.obj      i686-pc-windows-msvc
#
# Two ingredients, neither of them Microsoft-licensed:
#
#  1. Import libraries from mingw-w64 (ZPL-2.1). A COFF import library is the
#     same container for both toolchains, so lld-link reads mingw's directly.
#     They contain only import descriptors -- a symbol name and the DLL it lives
#     in -- not Microsoft code.
#  2. CRT / vcruntime stand-ins we assemble ourselves from
#     builder/msvc/msvc_compat*.s. These are the only symbols MSVC's own CRT
#     would supply, they are all glue rather than Rust code, and the binaries
#     exist to be disassembled rather than executed.
#
# The whole mingw lib directory is converted rather than a hand-picked list:
# which import libraries a crate's dependency tree needs is not knowable up
# front, the conversion is a rename, and the result is ~40 MB.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
OUT="${1:-$ROOT/build/msvc}"
P2_1="$ROOT/builder/msvc"

command -v clang >/dev/null || { echo "clang not found (apt install clang)" >&2; exit 1; }

n_ok=0
for pair in "x86_64:lib64" "i686:lib32"; do
    arch="${pair%%:*}"; sub="${pair##*:}"
    src="/usr/${arch}-w64-mingw32/lib"
    if [ ! -d "$src" ]; then
        echo "MISSING $src -- apt install gcc-mingw-w64-${arch//_/-}" >&2
        exit 1
    fi
    mkdir -p "$OUT/$sub"
    n=0
    # libfoo.a -> foo.lib. Same COFF container, the name is what lld-link looks
    # up when std's link line says /defaultlib:kernel32.
    for a in "$src"/lib*.a; do
        base="$(basename "$a")"; base="${base#lib}"; base="${base%.a}"
        cp -u "$a" "$OUT/$sub/$base.lib" && n=$((n+1))
    done
    echo "  $sub: $n import libraries from $src"
    n_ok=$((n_ok+n))
done

# std's link line ends in /defaultlib:msvcrt, so msvcrt.lib must exist.
for sub in lib64 lib32; do
    [ -f "$OUT/$sub/msvcrt.lib" ] || { echo "$sub/msvcrt.lib missing" >&2; exit 1; }
done

# Verified 2026-08-11: this reproduces the directory originally built by
# hand -- identical file lists (875 / 406 entries) and the compat objects differ
# only in the COFF TimeDateStamp at bytes 4-7, which clang stamps from the wall
# clock. Zero those four bytes and the objects are byte-identical. The stamp does
# not reach the linked binary's code, so it does not affect pic_hash.
# legacy_stdio_definitions.lib: rustc's windows-msvc link line referenced this
# real MSVC library up to about 1.80, and mingw ships nothing by that name, so
# EVERY msvc build on an older toolchain died with "could not open
# 'legacy_stdio_definitions.lib'" -- 122 occurrences across our logs, and the
# reason old-toolchain reference sets appeared to fail wholesale on MSRV grounds
# when they were really failing at the link. An empty archive satisfies the
# linker: the symbols it would supply are legacy stdio shims that msvcrt.lib
# already provides, and nothing here is executed anyway.
for a in lib64 lib32; do
    rm -f "$OUT/$a/legacy_stdio_definitions.lib"
    llvm-ar rc "$OUT/$a/legacy_stdio_definitions.lib" 2>/dev/null \
        || ar rcs "$OUT/$a/legacy_stdio_definitions.lib"
done

clang --target=x86_64-pc-windows-msvc -c "$P2_1/msvc_compat.s"      -o "$OUT/lib64/msvc_compat.obj"
clang --target=i686-pc-windows-msvc   -c "$P2_1/msvc_compat_i686.s" -o "$OUT/lib32/msvc_compat.obj"
echo "  compat objects built for both architectures"
echo "done: $n_ok import libraries in $OUT"

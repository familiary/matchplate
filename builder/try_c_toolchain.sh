#!/bin/bash
# Can we build C-dependent crates for windows-msvc with a licence-clean toolchain?
#
#   ./try_c_toolchain.sh                 # smoke test only
#   ./try_c_toolchain.sh --sweep         # smoke test, then the blocked crates
#
# WHY THIS EXISTS, AND WHY IT IS A SCRIPT RATHER THAN A NOTE. 42 of the 69
# family-crate pairs still lost to reference-set construction sit behind a single
# missing capability: a C compiler that can target windows-msvc.
# The affected crates are reqwest, zip, bzip2, zstd, zstd-safe,
# xz2 and itoa, blocked by bzip2-sys, lzma-sys, zstd-sys, alloca and aws-lc-sys.
#
# mingw-w64 ships a free `windows.h`, so no Microsoft material is needed.
#
# CORRECTED 2026-08-24, and the correction is the point of this comment. An
# earlier version blamed clang 14 and told the operator clang 15 was the fix. It
# is not: the identical error appears on 15, and the operator installed it on the
# strength of that advice.
#
#   /usr/lib/llvm-{14,15}/.../mmintrin.h: error: passing '__v2si' (aka 'int') to
#   parameter of incompatible type '...vector_size(2*sizeof(int))) int'
#
# The tell is "aka 'int'" -- the vector attribute was DROPPED, which is a parsing
# mode, not a codegen bug. Targeting *-windows-msvc makes clang define _MSC_VER,
# mingw's winnt.h then takes an MSVC path, and clang's own mmintrin.h is parsed
# inconsistently. The clang version is irrelevant; both 14 and 15 fail this way
# and both succeed the other way.
#
# The fix: compile the C for **x86_64-w64-mingw32**, the mode mingw's headers
# expect, while Rust keeps targeting windows-msvc. On x86_64 Windows both use the
# Microsoft x64 calling convention, so the objects link. What remains is GNU
# runtime glue msvcrt lacks -- ___chkstk_ms -- stubbed in
# builder/msvc/msvc_compat*.s alongside the other stand-ins, and mingw's
# printf redirection, switched off with -D__USE_MINGW_ANSI_STDIO=0 (see below).
#
# Verified on clang 14 and clang 15: windows.h compiles, and bzip2 0.5.2 builds a
# reference binary where it previously produced nothing.
#
# If the smoke test passes, --sweep rebuilds the blocked crates and prints what
# came back. Nothing here is destructive and nothing touches MCRIT.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
TARGET="${TARGET:-x86_64-pc-windows-msvc}"
RUSTC="${RUSTC:-1.95.0}"
SWEEP=0
[ "${1:-}" = "--sweep" ] && SWEEP=1
MINGW_INC="${MINGW_INC:-/usr/x86_64-w64-mingw32/include}"
case "$TARGET" in i686-*) MINGW_INC="${MINGW_INC_32:-/usr/i686-w64-mingw32/include}";; esac

say() { echo; echo "=== $* ==="; }

say "candidate compilers (any version will do -- see the header)"
BEST=""; BESTV=0
for c in clang-20 clang-19 clang-18 clang-17 clang-16 clang-15 clang-14 clang; do
    command -v "$c" >/dev/null 2>&1 || continue
    v=$("$c" --version 2>/dev/null | sed -n '1s/.*version \([0-9]*\).*/\1/p')
    [ -z "$v" ] && continue
    printf "  %-10s major %s\n" "$c" "$v"
    if [ "$v" -gt "$BESTV" ]; then BEST="$c"; BESTV="$v"; fi
done
if [ -z "$BEST" ]; then echo "no clang found" >&2; exit 2; fi
echo "  -> using $BEST (major $BESTV)"
# No version gate: the mmintrin.h/winnt.h clash is a target-mode problem, not a
# compiler-age problem, and clang 14 handles the mingw target as well as 15 does.
[ -d "$MINGW_INC" ] || { echo "no mingw headers at $MINGW_INC" >&2; exit 2; }

# The C target is deliberately NOT $TARGET. See the header.
CTARGET="x86_64-w64-mingw32"
case "$TARGET" in i686-*) CTARGET="i686-w64-mingw32";; esac

say "smoke test: compile mingw's windows.h as $CTARGET (C) for a $TARGET build"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
printf '#include <windows.h>\nint probe(void){return (int)sizeof(HANDLE);}\n' > "$TMP/t.c"
if "$BEST" --target="$CTARGET" -isystem "$MINGW_INC" -c "$TMP/t.c" -o "$TMP/t.o" 2> "$TMP/err"; then
    echo "  PASS -- windows.h compiles, $(stat -c%s "$TMP/t.o") byte object"
else
    echo "  FAIL -- first errors:"
    grep -m5 -E 'error' "$TMP/err" | sed 's/^/     /'
    echo
    echo "  Unexpected: the mingw target is the configuration that works. If the"
    echo "  errors are inside clang's own headers the C target has slipped back to"
    echo "  *-windows-msvc; if inside mingw's, the header set itself is broken."
    exit 1
fi

# cc-crate variables are keyed on the RUST target, but the flags aim the
# compiler at the mingw target -- that split is the whole fix.
export CC_${TARGET//-/_}="$BEST"
# __USE_MINGW_ANSI_STDIO=0: mingw stdio.h redirects fprintf to __mingw_vfprintf,
# which lives in libmingwex.a and is absent from an msvcrt link. That single
# undefined symbol was the whole of the zstd/zstd-safe failure.
export CFLAGS_${TARGET//-/_}="--target=$CTARGET -isystem $MINGW_INC -D__USE_MINGW_ANSI_STDIO=0"
command -v llvm-ar >/dev/null 2>&1 && export AR_${TARGET//-/_}=llvm-ar
echo "  cc env: CC_${TARGET//-/_}=$BEST"

say "smoke test 2: a crate whose build script compiles C (bzip2-sys via bzip2)"
LIST="$TMP/one.txt"; echo "bzip2 0.5.2" > "$LIST"
PROFILE_OPT=3 PROFILE_LTO=off timeout 1800 "$ROOT/builder/build_crates.sh" \
    "$LIST" "$RUSTC" "$TARGET" "$TMP/out" 2>&1 \
    | grep -E '^  (OK|SALVAGE|EMPTY|BUILD-FAIL)|^built|windows\.h|error:' | head -8

if [ "$SWEEP" != "1" ]; then
    echo
    echo "Smoke tests done. Rerun with --sweep to rebuild all the C-blocked crates."
    exit 0
fi

say "sweep: the crates blocked on a C toolchain (data/c_blocked_crates.txt)"
BLOCKED="$ROOT/data/c_blocked_crates.txt"
cat > "$BLOCKED" <<'EOS'
reqwest 0.12.28
zip 2.4.2
bzip2 0.5.2
zstd 0.13.3
zstd-safe 7.2.4
xz2 0.1.7
itoa 1.0.18
EOS
OUT="$ROOT/build/refs/ctoolchain-$RUSTC-$TARGET"
timeout 10800 "$ROOT/builder/build_crates.sh" "$BLOCKED" "$RUSTC" "$TARGET" "$OUT" \
    > "$ROOT/logs/c_toolchain_sweep.log" 2>&1
grep -E '^  (OK|SALVAGE|EMPTY|BUILD-FAIL)|^built|dropped dev-dep|fixture' \
    "$ROOT/logs/c_toolchain_sweep.log"
echo
echo "Full log: logs/c_toolchain_sweep.log"

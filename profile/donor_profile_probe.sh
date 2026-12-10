#!/bin/bash
# Comparative profile inference, tested cheaply.
#
# Earlier experiments showed that predicting a build profile from features of the sample alone
# does not generalise across programs. The recommendation was to make inference
# COMPARATIVE instead: build candidate profiles and pick whichever reference
# matches the sample best. Testing that on whole crate sets is expensive.
#
# This tests it on the cheapest possible proxy: the **std donor**. std is the
# single largest block of library code in any Rust binary (44% of the msvc
# reference corpus), the donor is a tiny program, and its std code is compiled
# with whatever profile we choose. So building one small program per profile
# cell and asking which one matches the sample's std best is a direct, cheap
# read on the sample's profile.
#
#   ./donor_profile_probe.sh <rustc> <target> [outdir]
#
# DONOR_SRC selects the donor program. The default std_donor.rs is deliberately
# tiny (27 lines, 366-646 functions depending on cell). std_donor_broad.rs pulls
# in far more of std, which exists to separate two explanations of why a CRATE
# donor reads the opt-level axis better: because we compile the crate
# code ourselves, or merely because a crate donor carries 5-10x more functions.
# A broad std donor is big AND still linked against the prebuilt std.
set -euo pipefail

RUSTC="${1:?usage: donor_profile_probe.sh <rustc> <target> [outdir]}"
TARGET="${2:?}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT="$(cd "$HERE/.." && pwd -P)"
OUT="${3:-$ROOT/build/donor_probe/$RUSTC-$TARGET}"
MSVC="$ROOT/build/msvc"

export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_INCREMENTAL=0
export SOURCE_DATE_EPOCH=1700000000

TGT_ENV=$(echo "$TARGET" | tr 'a-z-' 'A-Z_')
# kernel32.lib is passed explicitly because rustc did not always declare it.
# Modern rustc lists it three times on the msvc link line; rustc 1.43 lists
# advapi32, ws2_32, userenv and msvcrt and NOT kernel32, relying on link.exe's
# default library list, which lld-link does not reproduce. Every msvc link on an
# old toolchain therefore failed on Win32 symbols -- CloseHandle,
# DeleteCriticalSection, FreeEnvironmentStringsW -- which is why old-toolchain
# reference sets appeared to fail on MSRV grounds when they were failing at the
# link. Harmless where rustc already passes it; a duplicate library is not an
# error for lld-link.
case "$TARGET" in
  *windows-msvc)
    LIBDIR="$MSVC/lib64"; EXTRA=""
    case "$TARGET" in i686-*) LIBDIR="$MSVC/lib32"; EXTRA=" -C link-arg=/SAFESEH:NO";; esac
    # Old rustc passed system libraries GNU-style (-ladvapi32) on the msvc link
    # line and lld-link in link mode rejects -l outright, so those toolchains
    # cannot link without a translating wrapper. The switch to MSVC-style names
    # is NOT at 1.42 as first assumed -- 1.42.0 still emits -l and failed while
    # 1.39 through 1.41.1 succeeded with the shim. Rather than keep guessing the
    # boundary, the shim is used for every msvc build: it rewrites -lNAME and
    # forwards everything else untouched, so it is a no-op on modern flag styles.
    export CARGO_TARGET_${TGT_ENV}_LINKER="$ROOT/builder/lld_link_shim.sh"
    export CARGO_TARGET_${TGT_ENV}_RUSTFLAGS="-C debuginfo=2 -L native=$LIBDIR -C link-arg=$LIBDIR/msvc_compat.obj -C link-arg=kernel32.lib$EXTRA"
    ;;
  *windows-gnu)
    # builder/mingw_crt_shim.sh: mingw gcc, but with the system's crt2.o/dllcrt2.o instead of the ones old
    # toolchains bundle (1.39.0's no longer link against current mingw)
    export MINGW_TRIPLE="x86_64-w64-mingw32"
    case "$TARGET" in i686-*) export MINGW_TRIPLE="i686-w64-mingw32";; esac
    export CARGO_TARGET_${TGT_ENV}_LINKER="$ROOT/builder/mingw_crt_shim.sh"
    export CARGO_TARGET_${TGT_ENV}_RUSTFLAGS="-C debuginfo=2"
    ;;
  *) export RUSTFLAGS="-C debuginfo=2" ;;
esac

rm -rf "$OUT"; mkdir -p "$OUT"
WORK=$(mktemp -d)
cd "$WORK" && cargo new -q --bin donor && cd donor
# The edition must match the toolchain: cargo cannot parse edition 2021 before
# 1.56 and fails with a manifest error, which is what stopped every donor build
# below that version. 2018 needs 1.31.
ED=2021
case "$RUSTC" in
  1.[0-9].*|1.[0-4][0-9].*|1.5[0-5].*) ED=2018 ;;
esac
sed -i "s/^edition = .*/edition = \"$ED\"/" Cargo.toml
echo "edition: $ED"
SRC_NAME="${DONOR_SRC:-std_donor.rs}"
cp "$HERE/$SRC_NAME" src/main.rs
echo "donor source: $SRC_NAME"

for o in 2 3 s z; do
  # `thin` is a real cargo setting and a real gap: the grid was
  # {opt2,opt3,opts,optz} x {off,fat} with nothing between, while a measured
  # reference has 703/632/526 FUNC symbols across off/thin/fat -- so a
  # thin sample matched neither extreme and read as two mediocre cells.
  # Twelve cells now instead of eight; that is 50% more probe build time.
  for l in off thin fat; do
    python3 - "$o" "$l" <<'PY'
import sys, re, pathlib
o, l = sys.argv[1], sys.argv[2]
p = pathlib.Path("Cargo.toml")
t = re.sub(r"\n\[profile\.release\][\s\S]*$", "", p.read_text()).rstrip()
lvl = o if o in "0123" else f'"{o}"'
t += f'\n\n[profile.release]\nopt-level = {lvl}\nlto = "{l}"\ndebug = 2\n'
p.write_text(t)
PY
    # Keep each cell's build output: it used to go to /dev/null, so a chain
    # failure (rust-lld duplicate __CxxFrameHandler3 on all 12
    # cells) reached the user only as "NO std donor built".
    mkdir -p "$OUT/build_logs"; blog="$OUT/build_logs/opt${o}_lto${l}.log"
    if timeout 900 rustup run "$RUSTC" cargo build --release --target "$TARGET" >"$blog" 2>&1; then
      src=$(find "target/$TARGET/release" -maxdepth 1 -type f \( -name 'donor' -o -name 'donor.exe' \) | head -1)
      dst="$OUT/opt${o}_lto${l}"; mkdir -p "$dst"
      cp "$src" "$dst/"
      pdb="${src%.exe}.pdb"; [ -f "$pdb" ] && cp "$pdb" "$dst/"
      echo "  opt$o lto$l -> $(stat -c%s "$src") bytes"
    else
      echo "  opt$o lto$l BUILD FAILED: $(grep -m1 -E '^error|error:' "$blog" | cut -c1-160) (log: $blog)"
    fi
  done
done
rm -rf "$WORK"
echo "donor probes in $OUT"

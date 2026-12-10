#!/bin/bash
# Build a FOSS Rust project as a QA target with full symbols.
#
#   ./build_target.sh <targets/NAME.sh> [workdir]
#
# Why this exists: the four symbol-carrying Malpedia samples give a real
# precision number but a negative class of 3-11 functions, because malware is
# 97-99% library code by named function. A project we build ourselves gives a
# large, exactly delimited negative class -- ripgrep 14.1.1 yields 2178 own-code
# functions -- plus the ability to vary the build profile deliberately, and it is
# the ONLY way to validate windows-msvc at all: none of the nine symbol-carrying
# corpus samples is msvc, and msvc is 82.7% of the Rust corpus.
#
# The trick that makes the analogy exact: cargo rewrites `path` dependencies to
# registry dependencies only when publishing, so a workspace built from its own
# git tree embeds its members as local paths. rustfp recovers crates from
# `index.crates.io-<hash>/<name>-<ver>/`, so it lists the third-party
# dependencies and NOT the project's own crates -- exactly as with malware. The
# reference set therefore covers the dependencies, and the project's own code is
# the negative class.
#
# Emits, under <workdir>/<name>/:
#   sample/<bin>       the binary alone -- this is what goes through the pipeline
#   truth/<bin>[.pdb]  the same bytes plus symbols -- this is the ground truth
#
# For windows-msvc no stripping is needed: symbols live in the companion PDB, so
# the .exe is already symbol-free and the PDB is held aside. For ELF the sample
# copy is stripped.
set -euo pipefail

SPEC="${1:?usage: build_target.sh <targets/NAME.sh> [workdir]}"
# Absolute: the script cd-s into the source tree, so a relative workdir broke every path
# written after that.
WORK="$(realpath -m "${2:-/tmp/qa_foss}")"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_INCREMENTAL=0          # incremental builds change codegen
export SOURCE_DATE_EPOCH=1700000000

# The spec sets NAME/REPO/TAG/RUSTC/TARGET/PROFILE_OPT/PROFILE_LTO/BIN and may
# define prepare(), which is where per-project patching lives. Patching is
# unavoidable and must be visible: see targets/ripgrep.sh for two real cases.
prepare() { :; }
# shellcheck disable=SC1090
source "$SPEC"
: "${NAME:?} ${REPO:?} ${TAG:?} ${RUSTC:?} ${TARGET:?} ${BIN:?}"
PROFILE_OPT="${PROFILE_OPT:-3}"
PROFILE_LTO="${PROFILE_LTO:-off}"

SRC="$WORK/$NAME/src"
OUT="$WORK/$NAME"
mkdir -p "$OUT"

say() { printf '\n=== %s ===\n' "$*"; }

say "$NAME $TAG  rustc $RUSTC  $TARGET  opt=$PROFILE_OPT lto=$PROFILE_LTO"

if [ ! -d "$SRC" ]; then
    git clone -q --depth 1 --branch "$TAG" "$REPO" "$SRC"
fi
cd "$SRC"

rustup toolchain install "$RUSTC" --profile minimal 2>&1 | tail -1
rustup target add --toolchain "$RUSTC" "$TARGET" 2>&1 | tail -1

say "prepare"
prepare

# Apply the requested release profile, replacing whatever the project ships.
"$ROOT/.venv/bin/python" - "$SRC/Cargo.toml" "$PROFILE_OPT" "$PROFILE_LTO" <<'PYPROF'
import sys, re, pathlib
mf, o, l = sys.argv[1], sys.argv[2], sys.argv[3]
p = pathlib.Path(mf); t = p.read_text()
t = re.sub(r"\n\[profile\.release\][^\n]*(?:\n(?![ \t]*\[)[^\n]*)*", "\n", t)  # line-anchored: an array value is not a table (T19)
lvl = o if o in "0123" else f'"{o}"'
p.write_text(t.rstrip() + f'\n\n[profile.release]\nopt-level = {lvl}\nlto = "{l}"\ndebug = 2\n')
PYPROF

# Same linker wiring as builder/build_crates.sh, so the QA target is produced by
# the same machinery as the reference binaries it will be matched against.
MSVC="$ROOT/build/msvc"
TGT_ENV=$(echo "$TARGET" | tr 'a-z-' 'A-Z_')
case "$TARGET" in
  *windows-msvc)
    [ -d "$MSVC/lib64" ] || { echo "run builder/bootstrap_msvc.sh first" >&2; exit 1; }
    LIBDIR="$MSVC/lib64"; EXTRA=""
    case "$TARGET" in i686-*) LIBDIR="$MSVC/lib32"; EXTRA=" -C link-arg=/SAFESEH:NO";; esac
    export CARGO_TARGET_${TGT_ENV}_LINKER="rust-lld"
    export CARGO_TARGET_${TGT_ENV}_RUSTFLAGS="-C debuginfo=2 -L native=$LIBDIR -C link-arg=$LIBDIR/msvc_compat.obj$EXTRA"
    # C build scripts (ring, for rustls targets like xh): same wiring as
    # builder/build_crates.sh -- C compiled for mingw, Rust on
    # msvc, msvcrt's own stdio kept. Pure-Rust targets never invoke CC.
    CTARGET="x86_64-w64-mingw32"; MINGW_INC="/usr/x86_64-w64-mingw32/include"
    case "$TARGET" in
      i686-*) CTARGET="i686-w64-mingw32"; MINGW_INC="/usr/i686-w64-mingw32/include";;
    esac
    CC_VAR="CC_${TARGET//-/_}"; CFLAGS_VAR="CFLAGS_${TARGET//-/_}"
    AR_VAR="AR_${TARGET//-/_}"
    if [ -z "${!CC_VAR:-}" ] && [ -d "$MINGW_INC" ]; then
        for c in clang-20 clang-19 clang-18 clang-17 clang-16 clang-15 clang-14 clang; do
            command -v "$c" >/dev/null 2>&1 || continue
            export "$CC_VAR=$c"
            export "$CFLAGS_VAR=--target=$CTARGET -isystem $MINGW_INC -D__USE_MINGW_ANSI_STDIO=0"
            command -v llvm-ar >/dev/null 2>&1 && export "$AR_VAR=llvm-ar"
            break
        done
    fi
    ;;
  *windows-gnu)
    GNULINK="x86_64-w64-mingw32-gcc"
    case "$TARGET" in i686-*) GNULINK="i686-w64-mingw32-gcc";; esac
    export CARGO_TARGET_${TGT_ENV}_LINKER="$GNULINK"
    export CARGO_TARGET_${TGT_ENV}_RUSTFLAGS="-C debuginfo=2"
    ;;
  *)
    export RUSTFLAGS="-C debuginfo=2"
    ;;
esac

say "build"
# Keep the FULL cargo output. `| tail -3` here cost two diagnoses on
# 2026-08-13: a link failure reports the undefined symbol many lines above
# cargo's final "could not compile", so tailing three lines showed only that
# something failed and never what. Tail for the console, keep everything on disk.
BUILD_LOG="$OUT/build.log"
mkdir -p "$OUT"
if ! rustup run "$RUSTC" cargo build --release --target "$TARGET" > "$BUILD_LOG" 2>&1; then
    echo "BUILD FAILED -- full log at $BUILD_LOG"
    grep -iE "^error|undefined symbol|unresolved external" "$BUILD_LOG" | sort -u | head -20
    exit 1
fi
tail -3 "$BUILD_LOG"

ART="$SRC/target/$TARGET/release/$BIN"
[ -f "$ART" ] || { echo "no artifact at $ART" >&2; exit 1; }

say "emit sample and ground truth"
rm -rf "$OUT/sample" "$OUT/truth"; mkdir -p "$OUT/sample" "$OUT/truth"
cp "$ART" "$OUT/truth/"
if [ -f "${ART%.exe}.pdb" ]; then
    cp "${ART%.exe}.pdb" "$OUT/truth/"
    cp "$ART" "$OUT/sample/"          # PE: symbols are in the PDB, exe is clean
else
    cp "$ART" "$OUT/sample/"
    strip "$OUT/sample/$BIN"          # ELF: strip the copy the pipeline sees
fi
ls -la "$OUT/sample" "$OUT/truth"

say "own-code namespaces (the negative class)"
"$ROOT/.venv/bin/python" "$ROOT/qa/own_crates.py" "$SRC" | tee "$OUT/own_crates.txt"

cat <<EOF

next:
  $ROOT/run_sample.sh $OUT/sample/$BIN qa.$NAME
  $ROOT/.venv/bin/python $ROOT/qa/verify_precision.py \\
      $OUT/truth/$BIN \\
      --refdir $ROOT/build/refs/$RUSTC-$TARGET-opt$PROFILE_OPT-lto$PROFILE_LTO \\
      --own-crates \$(cat $OUT/own_crates.txt)
EOF

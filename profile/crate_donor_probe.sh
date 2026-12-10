#!/bin/bash
# Comparative profile inference with a CRATE donor instead of a std donor.
#
#   ./crate_donor_probe.sh <crate> <version> <rustc> <target> [outdir]
#
# Why this exists. The std donor reads the `lto` axis decisively (6-9x in
# PicHash between off and fat) and the `opt-level` axis barely at all: +0.2% on
# win.blackcat, flat across 2/3/s/z on win.rustonotto. The mechanism proposed in
# the problem is that std ships as a PREBUILT rust-std rlib compiled by the Rust
# project, so our opt-level only touches our own crate code and the generics
# instantiated into it, while lto re-optimises across that prebuilt boundary.
#
# If that is right, a donor whose code WE compile at the chosen opt-level should
# read the axis the std donor cannot. A crate from the sample's own dependency
# list is exactly such a donor, and rustfp already recovers that list.
#
# The confound this cannot avoid, and which the scorer must handle: a crate
# donor statically links std too, so a per-donor match count is dominated by std
# code that is identical across cells. probe_optlevel.py therefore attributes
# every match to an owning namespace and scores the crate-owned subset. Without
# that split this measures the std donor again, more expensively.
set -euo pipefail

CRATE="${1:?usage: crate_donor_probe.sh <crate> <version> <rustc> <target> [outdir]}"
VERSION="${2:?}"
RUSTC="${3:?}"
TARGET="${4:?}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
OUT="${5:-$ROOT/build/crate_probe/$CRATE-$VERSION-$RUSTC-$TARGET}"

mkdir -p "$OUT"
LIST="$OUT/crates.txt"
echo "$CRATE $VERSION" > "$LIST"

for o in 2 3 s z; do
  # `thin` is a real cargo setting and a real gap: the grid was
  # {opt2,opt3,opts,optz} x {off,fat} with nothing between, while a measured
  # reference has 703/632/526 FUNC symbols across off/thin/fat -- so a
  # thin sample matched neither extreme and read as two mediocre cells.
  # Twelve cells now instead of eight; that is 50% more probe build time.
  for l in off thin fat; do
    cell="opt${o}_lto${l}"
    if [ -d "$OUT/$cell" ] && find "$OUT/$cell" -name '*.exe' -o -name 'donor' 2>/dev/null | grep -q .; then
      echo "  $cell already built"
      continue
    fi
    echo "=== $cell ==="
    PROFILE_OPT="$o" PROFILE_LTO="$l" \
      "$ROOT/builder/build_crates.sh" "$LIST" "$RUSTC" "$TARGET" "$OUT/$cell" \
      2>&1 | tail -4
  done
done

echo
echo "=== inventory: every cell must carry the same binaries ==="
# A cell that built fewer binaries than its neighbours scores lower for a reason
# that has nothing to do with the profile, which would read as a clean result.
for d in "$OUT"/opt*; do
  n=$(find "$d" -type f \( -name '*.exe' -o -perm -u+x -not -name '*.pdb' \) \
      -not -name '*.smda' -not -name '*.pdb' 2>/dev/null | wc -l)
  printf "  %-14s %3d binaries\n" "$(basename "$d")" "$n"
done
echo "crate donors in $OUT"

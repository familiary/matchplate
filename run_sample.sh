#!/bin/bash
# matchplate, end to end, for one sample.
#
#   ./run_sample.sh <sample-path> [family]
#
#   1. fingerprint          rustfp.py -> rustc, target, crates
#   2. toolchain            rustup install + target add
#   3. profile inference    build std donors across a profile matrix, ask which
#                           one the sample matches best  <-- do NOT skip this
#   4. build                each crate's own tests/examples at the inferred
#                           rustc x target x profile
#   5. merge                (pic_hash, function_name) dedup + lib.rust.std split
#   6. match                report how much of the sample is library code
#   7. re-rank              names among tied candidates, low_confidence flag
#   8. export               labels as DWARF + symbols in a copy of the sample
#
# Step 3 is not optional. Measured on three real samples, building at cargo's
# default release profile instead of the inferred one cost roughly half the
# achievable coverage:
#
#   elf.krustyloader   26.1% -> 47.3% of matchable functions   (PicHash x8.3)
#   win.geckostealer   19.9% -> 38.9%                          (PicHash x4.7)
#   win.blackcat       default happened to be correct          (61.5%)
#
# Every sample tested so far was a min-size (opt-level=z) build. The cargo
# default is the wrong prior for malware.
set -euo pipefail

SAMPLE="${1:?usage: run_sample.sh <sample-path> [family]}"
FAMILY="${2:-unknown.sample}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
PY="$ROOT/.venv/bin/python"
export PATH="$HOME/.cargo/bin:$PATH"
# Core budget: nproc-2. Exported so the donor probe in
# step 3, which runs cargo without -j, honours it as well as step 4.
NPROC=$(nproc 2>/dev/null || echo 4)
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-$(( NPROC > 2 ? NPROC - 2 : 1 ))}"

# logs/ and out/ are gitignored, so a fresh clone has neither; step 3
# writes into logs/ under set -e.
mkdir -p "$ROOT/logs" "$ROOT/out"

say() { printf '\n\033[1m=== %s ===\033[0m\n' "$*"; }
STAMP=$(date -Iseconds)
say "matchplate $STAMP"
echo "sample: $SAMPLE"
# Output id: the first 8 hex digits of the sample's SHA-256 (family + sha8 is the only
# identifier that may appear in results). It used to be the first 8 characters of the
# file name, which for `<family>_<sha8>.bin` names is the family prefix, so two samples of
# one family overwrote each other's results. Malpedia files are named
# by their hash, so their ids are unchanged.
SID=$(sha256sum "$SAMPLE" | cut -c1-8)
echo "id:     $SID"

# ---------------------------------------------------------------- 1. fingerprint
say "1. fingerprint"
FP=$("$PY" "$ROOT/rustfp.py" "$SAMPLE")
read -r RUSTC TARGET NCRATES <<<"$(echo "$FP" | "$PY" -c '
import json,sys
d=json.load(sys.stdin)
print(d.get("rustc_version") or "?", d.get("target_triple") or "?", len(d.get("crates") or []))')"
echo "  rustc=$RUSTC  target=$TARGET  crates=$NCRATES"
# A stripped sample has no commit hash; its version can still come from the version
# YARA rules or rustfp's bracket. RUSTC_VERSION supplies it, only when rustfp found none,
# and says so -- everything downstream is then built for that assumption.
if [ "$RUSTC" = "?" ] && [ -n "${RUSTC_VERSION:-}" ]; then
    RUSTC="$RUSTC_VERSION"
    echo "  !! rustc $RUSTC is ASSUMED (RUSTC_VERSION), not recovered from the sample" >&2
fi
[ "$RUSTC" = "?" ] && { echo "no rustc version recovered; cannot proceed (set RUSTC_VERSION if you know it, e.g. from the version YARA rules)" >&2; exit 1; }
# TARGET_TRIPLE supplies the triple only when rustfp found none, the same way RUSTC_VERSION
# does for the compiler version, and says so.
if [ "$TARGET" = "?" ] && [ -n "${TARGET_TRIPLE:-}" ]; then
    TARGET="$TARGET_TRIPLE"
    echo "  !! target $TARGET is ASSUMED (TARGET_TRIPLE), not recovered from the sample" >&2
fi
[ "$TARGET" = "?" ] && { echo "no target triple recovered; cannot proceed (set TARGET_TRIPLE if you know it, e.g. x86_64-pc-windows-msvc)" >&2; exit 1; }
# The donor grid is opt{2,3,s,z} x lto{off,thin,fat}: it has no dev (opt-level 0)
# cell, so a debug build gets the nearest wrong profile and a near-empty result
#. rustfp's "dev" only means both the
# overflow-check and debug-assertion panic strings are present, which an optimised
# release with checks enabled also has.
# So step 1 only hints; the verdict comes after step 3, where a real dev build shows
# as tied, near-empty donor cells (myth_stealer: +0.0%).
CPROF=$(echo "$FP" | "$PY" -c 'import json,sys; print((json.load(sys.stdin).get("profile") or {}).get("likely_cargo_profile") or "")')
if [ "$CPROF" = "dev" ]; then
    echo "  note: overflow checks and debug assertions are compiled in -- a dev build, or" >&2
    echo "        a release with checks enabled. Step 3 decides." >&2
fi

CRATES=$(mktemp)
echo "$FP" | "$PY" -c '
import json,sys
for c in (json.load(sys.stdin).get("crates") or []): print(c["name"], c["version"])' > "$CRATES"

# ---------------------------------------------------------------- 2. toolchain
say "2. toolchain"
rustup toolchain install "$RUSTC" --profile minimal 2>&1 | tail -1
rustup target add --toolchain "$RUSTC" "$TARGET" 2>&1 | tail -1

# ---------------------------------------------------------------- 3. profile
# The probe compares donors against each other, so they must be on equal terms.
# A donor already in the corpus was ingested by merge.py -- deduped on
# (pic_hash, name), funclets dropped -- and carries far fewer functions than a
# freshly ingested one, which loses it the comparison for a reason that has
# nothing to do with the profile. Measured live: the opt3_ltooff cell scored 478
# against 2855 in a clean corpus, and the std arm then chose opt2 for a sample
# built at opt3. Step 5 replaces the corpus with this sample's reference set
# anyway, so resetting here costs nothing this run wanted to keep.
if [ "${PROBE_RESET:-1}" = "1" ]; then
    say "3. reset corpus so the donors are compared on equal terms"
    # `| tail -1` used to be the whole of this, and it threw away the one line
    # that mattered. corpus.py's settle budget was a fixed 180s; a 648-sample
    # reset (what an 81-version marker sweep leaves behind) needs an hour, so it
    # gave up with 550 samples still present, warned on stderr, and `tail -1`
    # kept only the subsequent "remaining: 550" -- which reads like a count, not
    # like a failure. The comparison below then ran against a corpus holding 550
    # foreign donors, which is exactly the contamination this reset exists to
    # prevent. Keep the whole output, and check the corpus is actually empty.
    RESET_LOG="$ROOT/logs/reset_$SID.log"
    "$PY" "$ROOT/deploy/corpus.py" reset --yes > "$RESET_LOG" 2>&1 || true
    grep -E 'about to delete|remaining:|NOT SETTLED|already empty' "$RESET_LOG" | tail -3 || true
    LEFT=$("$PY" "$ROOT/deploy/corpus.py" status 2>/dev/null \
           | sed -n 's/^\([0-9]*\) samples on .*/\1/p' | head -1)
    if [ -n "${LEFT:-}" ] && [ "$LEFT" -gt 0 ]; then
        echo "  corpus still holds $LEFT sample(s) after the reset. Profile" >&2
        echo "  inference compares donors against whatever is in the corpus, so" >&2
        echo "  a number produced now would be measuring the leftovers." >&2
        echo "  Wait for the queue to drain (deploy/corpus.py status), then" >&2
        echo "  re-run. PROBE_RESET=0 skips the reset deliberately." >&2
        exit 6
    fi
fi

DONORS="$ROOT/build/donor_probe/$RUSTC-$TARGET"
# PROFILE_OPT + PROFILE_LTO, both set, pin the profile and skip inference (3a/3b). The
# corpus is still reset above. Meant for re-running a sample whose profile an earlier
# run already inferred, and for
# the ALLOW_NO_DONOR case below, whose message told operators to set these while the
# script went on to overwrite them with the opt3/lto=off default.
PINNED=0
[ -n "${PROFILE_OPT:-}" ] && [ -n "${PROFILE_LTO:-}" ] && PINNED=1
if [ "$PINNED" = "1" ]; then
    say "3a/3b. profile pinned: opt-level=$PROFILE_OPT lto=$PROFILE_LTO (not inferred)"
    OPT="$PROFILE_OPT"; LTO="$PROFILE_LTO"
else
say "3a. profile inference (std donor: fallback when no donor crate links)"
# Count the CELLS, not the directory. `[ -d ]` treated an empty directory left
# behind by a probe that failed every cell as "donors ready", so win.sepsys at
# 1.39.0 skipped the re-probe, silently fell through to the opt3/ltooff default
# and built its whole reference set at an unmeasured profile. The probe itself
# exits 0 when every cell fails, so its exit code cannot be
# trusted either -- only artifacts on disk can.
donor_cells() {
    find "$DONORS" -mindepth 1 -maxdepth 1 -type d -name 'opt*' 2>/dev/null \
        | while read -r d; do
              find "$d" -maxdepth 1 -type f \
                  ! -name '*.pdb' ! -name '*.smda' ! -name '*.smda.gz' \
                  -print -quit 2>/dev/null
          done | grep -c . || true
}
# 12 since the `thin` cell was added (4 opt-levels x off/thin/fat). Donor sets
# built before 2026-08-25 hold 8 and will be rebuilt once by this check -- that
# is the intended cost of widening the grid, not a bug.
CELLS_EXPECTED="${CELLS_EXPECTED:-12}"
if [ "$(donor_cells)" -lt "$CELLS_EXPECTED" ]; then
    echo "  donor cells on disk: $(donor_cells)/$CELLS_EXPECTED -- (re)running the probe"
    "$ROOT/profile/donor_profile_probe.sh" "$RUSTC" "$TARGET" >/dev/null || true
fi
HAVE_CELLS=$(donor_cells)
echo "  donor cells with a binary: $HAVE_CELLS/$CELLS_EXPECTED"
if [ "$HAVE_CELLS" -eq 0 ]; then
    FIRSTERR=$(cat "$DONORS"/build_logs/*.log 2>/dev/null | grep -m3 -E 'error' | cut -c1-200 || true)
    [ -n "$FIRSTERR" ] && { echo "  first build errors (all logs: $DONORS/build_logs/):" >&2; echo "$FIRSTERR" | sed 's/^/    /' >&2; }
    echo "  NO std donor built at all for $RUSTC/$TARGET. Profile inference cannot" >&2
    echo "  run, and building a reference set at the opt3/lto=off default would" >&2
    echo "  produce a coverage number at an unmeasured profile. Refusing." >&2
    echo "  Fix the donor build first (logs above), or set ALLOW_NO_DONOR=1 and" >&2
    echo "  PROFILE_OPT/PROFILE_LTO to state the profile deliberately." >&2
    [ "${ALLOW_NO_DONOR:-0}" = "1" ] || exit 4
fi
# The probes wait on MCRIT jobs; a job whose worker died stops them with exit 8 and a
# reason (consumers/smda_mcrit/mcrit_wait.py). Show that reason instead of exiting silently.
probe_failed() {
    echo "  profile probe failed (exit $1):" >&2
    printf '%s\n' "$2" | tail -8 | sed 's/^/    /' >&2
    exit "$1"
}
PROBE=$("$PY" "$ROOT/profile/score_donors.py" --donors "$DONORS" --sample "$SAMPLE" 2>&1) \
    || probe_failed $? "$PROBE"
echo "$PROBE" | grep '^  funclets removed' || true
echo "$PROBE" | tail -14
INFERRED=$(echo "$PROBE" | sed -n 's/.*INFERRED PROFILE: \([a-z0-9sz_]*\).*/\1/p' | head -1)
OPT=$(echo "$INFERRED" | sed -n 's/^opt\([0-9sz]\)_lto.*/\1/p')
LTO=$(echo "$INFERRED" | sed -n 's/^opt[0-9sz]_lto\(.*\)$/\1/p')

# ---------------------------------------------------------------- 3b. crate donor
# The crate donor decides BOTH axes, ranked on all its exact matches; the std
# donor (3a) is the fallback when no donor crate links. Measured on 22
# ground-truth targets: the old split --
# opt-level from the crate donor's crate-owned matches, lto from the std donor --
# was right on 12; the crate donor on exact_all on 22 (21 clear, one opt2/opt3
# tie). With EH funclets dropped from both probes (MATCHPLATE_PROBE_FUNCLETS,
# default) it is 22 of 22 on MCRIT 1.16.0, where keeping them got 21: funclets
# are near-identical across cells, add no signal and most of the MinHash pairs.
# An earlier 5/5 for the crate-owned column did not hold once
# thin-LTO cells and other donor crates (anstream) were in play; the std donor
# misreads fat/thin LTO. A margin under 2% is reported as weak.
#
# Donor crate choice is by LINKED ARTIFACTS, which is the whole trick -- serde_json
# and indicatif build fine and link nothing, so a crate is only usable as a donor
# if its eight cells actually produce binaries. Candidates are tried in the
# fingerprint's order and the first that yields binaries in every cell wins.
say "3b. profile inference (crate donor: decides both axes)"
CRATE_PROBE=""
if [ "${SKIP_CRATE_DONOR:-0}" != "1" ]; then
  tries=0
  while read -r cname cver; do
    [ -z "$cname" ] && continue
    [ "$tries" -ge "${CRATE_DONOR_TRIES:-3}" ] && break
    tries=$((tries+1))
    CDIR="$ROOT/build/crate_probe/$cname-$cver-$RUSTC-$TARGET"
    echo "  building crate donor $cname $cver in $CELLS_EXPECTED profile cells ($(date +%H:%M); several minutes, silent)"
    "$ROOT/profile/crate_donor_probe.sh" "$cname" "$cver" "$RUSTC" "$TARGET" \
        "$CDIR" >/dev/null 2>&1
    cells=$(find "$CDIR" -mindepth 1 -maxdepth 1 -type d -name 'opt*' 2>/dev/null | wc -l)
    # ELF binaries carry no extension: count any extensionless executable too, or
    # every Linux donor reads as "0/12 cells linked something" and the crate arm
    # never runs (found 2026-09-30 on a held-out target).
    withbin=$(for d in "$CDIR"/opt*; do
                 find "$d" -type f \( -name '*.exe' -o -name 'donor' -o \( -perm -u+x ! -name '*.*' \) \) 2>/dev/null \
                   | head -1; done | grep -c . || true)
    if [ "$cells" -ge "$CELLS_EXPECTED" ] && [ "$withbin" -ge "$CELLS_EXPECTED" ]; then
        echo "  donor crate: $cname $cver ($withbin/$CELLS_EXPECTED cells carry a binary)"
        CRATE_PROBE="$CDIR"; CRATE_NAME="$cname"; break
    fi
    echo "  $cname $cver unusable as a donor ($withbin/$CELLS_EXPECTED cells linked something)"
  done < "$CRATES"
fi

if [ -n "$CRATE_PROBE" ]; then
    # No `head` in this pipeline: closing the pipe early SIGPIPEs the probe, which
    # then tears down asynchronously and interleaves its buffered output into the
    # log after the next step has started. Capture it all, then read the line.
    PROBE_OUT="$ROOT/logs/probe_$SID.log"
    echo "  ingesting and scoring the donor cells against the sample ($(date +%H:%M); log: logs/probe_$SID.log)"
    "$PY" -u "$ROOT/profile/probe_optlevel.py" --sample "$SAMPLE" \
        --std-donors "$DONORS" --crate-donors "$CRATE_PROBE" --crate "$CRATE_NAME" \
        --emit-profile > "$PROBE_OUT" 2>&1 || probe_failed $? "$(cat "$PROBE_OUT")"
    tail -24 "$PROBE_OUT"
    COMBINED=$(sed -n 's/^INFERRED_PROFILE \([a-z0-9sz_]*\).*/\1/p' "$PROBE_OUT" | tail -1)
    # A donor crate that links binaries can still be a bad donor: base64 passed
    # the artifact test on win.spank_rat and then matched almost none of the
    # sample's code, so its arm ranked on ~zero and was discarded. Say that
    # plainly rather than reporting a confident-looking profile from one arm.
    if grep -q 'only the std arm scored' "$PROBE_OUT"; then
        echo "  NOTE: donor crate $CRATE_NAME linked binaries but matched almost"
        echo "  nothing in this sample -- opt-level rests on the std donor, which is"
        echo "  its weak axis. Consider CRATE_DONOR_TRIES=5 or a different crate."
    fi
    if [ -n "$COMBINED" ] && [ "$COMBINED" != "none" ]; then
        OPT=$(echo "$COMBINED" | sed -n 's/^opt\([0-9sz]\)_lto.*/\1/p')
        LTO=$(echo "$COMBINED" | sed -n 's/^opt[0-9sz]_lto\(.*\)$/\1/p')
    else
        echo "  crate donor scored nothing -- keeping the std donor's answer"
    fi
else
    echo "  no usable donor crate -- std donor only (opt-level is the weak axis; "
    echo "  expect a correct-but-low-margin pick, see OPTLEVEL.md)"
fi
fi   # PINNED

: "${OPT:=3}"; : "${LTO:=off}"
# One verdict, with the rule that applies (three notions of
# "weak" were printed). Crate arm decides: weak under 2%, no information at a tie.
# Std arm only: its own bar, 10%.
CONF="clear"
if [ "$PINNED" = "1" ]; then
    CONF="pinned (PROFILE_OPT/PROFILE_LTO)"
elif [ -n "$CRATE_PROBE" ] && [ -n "${COMBINED:-}" ] && [ "$COMBINED" != "none" ]; then
    IPL=$(grep '^INFERRED_PROFILE' "$PROBE_OUT" | tail -1)
    case "$IPL" in
        *"no information"*) CONF="NO INFORMATION (cells tied; the profile is a guess)" ;;
        *"(weak:"*) CONF="weak (crate arm under 2%)" ;;
    esac
    case "$IPL" in *"arms disagree"*) CONF="$CONF; std arm disagreed" ;; esac
else
    echo "$PROBE" | grep -q 'std-arm margin under 10%' && CONF="weak (std arm only, under 10%)"
fi
echo "  -> building references at opt-level=$OPT lto=$LTO   [profile confidence: $CONF]"
case "$CONF" in NO\ INFORMATION*)
    if [ "$CPROF" = "dev" ]; then
        echo "  !! checks compiled in AND no profile signal: most likely a dev (opt-level 0)" >&2
        echo "     build, which the grid cannot represent. Expect a poor result (myth_stealer:" >&2
        echo "     1.5%); stop now unless you want that number." >&2
    fi ;;
esac

# PROFILE_ONLY=1 stops here. Useful on its own -- the inferred profile is what a
# human usually wants to know before committing an hour of builds -- and it is how
# the inference gets tested without running the whole pipeline.
[ "${PROFILE_ONLY:-0}" = "1" ] && { echo "PROFILE_ONLY: stopping after inference"; exit 0; }

# ---------------------------------------------------------------- 4. build
say "4. build reference binaries"
# The crates in data/crate_features_default.tsv are built with their features. Their
# default builds hold none of their own code (tokio `default = []`: 0 own functions on
# win.cloudhaze), so the reference carries the harness and std only. A crate that fails
# with its features is rebuilt at default features below, so this can never build fewer
# crates than without it. On by default since it passed its pre-registered evaluation
# (coverage +1.63 points mean over 4 samples, precision guard unchanged);
# MATCHPLATE_FEATURES_DEFAULT=0 turns it off. When a listed crate is present, the
# reference directory gets a -feat suffix: build_crates.sh keys its cache on
# name-version only, so a cached default build would otherwise be reused silently.
FEATSFX=""
if [ "${MATCHPLATE_FEATURES_DEFAULT:-1}" != "0" ]; then
    FEATSET=$("$PY" - "$ROOT/data/crate_features_default.tsv" "$CRATES" <<'PYFD'
import sys
table = dict(l.rstrip("\n").split("\t")[:2] for l in open(sys.argv[1])
             if l.strip() and not l.startswith("#"))
rows = [l.split() for l in open(sys.argv[2]) if l.strip()]
hit = []
with open(sys.argv[2], "w") as f:
    for r in rows:
        if len(r) == 2 and r[0] in table:
            r = r + [table[r[0]]]; hit.append(f"{r[0]} [{r[2]}]")
        f.write(" ".join(r) + "\n")
print(" ".join(hit))
PYFD
)
    echo "  with features: ${FEATSET:-none of the listed crates}"
    # No listed crate: the build is the same as without features, and so is its cache.
    [ -n "$FEATSET" ] && FEATSFX="-feat"
fi
# MATCHPLATE_REFDIR: build the references somewhere other than the shared cache
# (an experiment arm that must not reuse, or leave behind, cached builds).
REFDIR="${MATCHPLATE_REFDIR:-$ROOT/build/refs/$RUSTC-$TARGET-opt$OPT-lto$LTO$FEATSFX}"
PROFILE_OPT="$OPT" PROFILE_LTO="$LTO" CARGO_BUILD_JOBS="$CARGO_BUILD_JOBS" \
    "$ROOT/builder/build_crates.sh" "$CRATES" "$RUSTC" "$TARGET" "$REFDIR" | tail -4

if [ -n "$FEATSFX" ]; then
    FBACK=$(mktemp)
    awk 'NF==3 {print $1, $2}' "$CRATES" | while read -r n v; do
        [ -n "$(ls -A "$REFDIR/out/$n-$v" 2>/dev/null)" ] || echo "$n $v"; done > "$FBACK"
    if [ -s "$FBACK" ]; then
        echo "  failed with features, rebuilding at default features: $(awk '{print $1}' "$FBACK" | tr '\n' ' ')"
        while read -r n v; do rm -rf "$REFDIR/out/$n-$v"; done < "$FBACK"
        PROFILE_OPT="$OPT" PROFILE_LTO="$LTO" CARGO_BUILD_JOBS="$CARGO_BUILD_JOBS" MATCHPLATE_LOG_APPEND=1 \
            "$ROOT/builder/build_crates.sh" "$FBACK" "$RUSTC" "$TARGET" "$REFDIR" | grep -E "^  (OK|SALVAGE|BUILD-FAIL|EMPTY)" || true
        # The "built N crates, M failed" line above predates this rebuild; recount.
        echo "  after the fallback: $(awk '{print $1"-"$2}' "$CRATES" | while read -r k; do
            [ -n "$(ls -A "$REFDIR/out/$k" 2>/dev/null)" ] && echo; done | wc -l) of $(grep -c . "$CRATES") crates have reference binaries"
    fi
    rm -f "$FBACK"
fi

# Feature retry: a crate that failed only because it builds nothing without a feature
# (i-slint-backend-winit: "Please select a feature ... renderer-software ...", win.cloudhaze)
# gets one more pass with the feature from data/crate_features.tsv, chosen by which
# companion crate the sample itself carries. Only failed crates are retried.
FRETRY=$(mktemp)
"$PY" - "$ROOT/data/crate_features.tsv" "$CRATES" "$REFDIR/build.log" > "$FRETRY" <<'PYF'
import re, sys
table = [l.rstrip("\n").split("\t") for l in open(sys.argv[1]) if l.strip() and not l.startswith("#")]
crates = [l.split() for l in open(sys.argv[2]) if l.strip()]
have = {c[0] for c in crates}
failed = set(re.findall(r"^  BUILD-FAIL\s+(\S+)", open(sys.argv[3]).read(), re.M))
for c in crates:
    if len(c) == 2 and f"{c[0]}-{c[1]}" in failed:
        for row in table:
            if row[0] == c[0] and (len(row) < 3 or row[2] in have):
                print(c[0], c[1], row[1]); break
PYF
if [ -s "$FRETRY" ]; then
    echo "  retrying with features: $(awk '{print $1" ["$3"]"}' "$FRETRY" | tr '\n' ' ')"
    PROFILE_OPT="$OPT" PROFILE_LTO="$LTO" CARGO_BUILD_JOBS="$CARGO_BUILD_JOBS" MATCHPLATE_LOG_APPEND=1 \
        "$ROOT/builder/build_crates.sh" "$FRETRY" "$RUSTC" "$TARGET" "$REFDIR" | grep -E "^  (OK|BUILD-FAIL)"
fi
rm -f "$FRETRY"

# The std donor must share the reference set's profile.
DONOR=$(find "$DONORS/opt${OPT}_lto${LTO}" -maxdepth 1 -type f ! -name '*.pdb' ! -name '*.smda' ! -name '*.smda.gz' 2>/dev/null | head -1 || true)
[ -n "$DONOR" ] && echo "  std donor: $(basename "$DONOR")" || echo "  WARNING: no std donor for this profile"

# ---------------------------------------------------------------- 5. merge
# Drop the profile probes FIRST. They are ingested with is_library=True
#, and match_sample.py
# counts a match against any is_library sample as library code -- so a sample
# function that matches only a probe, and nothing in the reference set, still
# counts. That is a coverage figure inflated by our own scaffolding.
#
# The crate probe is the one that matters: it is built from one of the SAMPLE'S
# OWN crates at all eight profile cells, so it carries real crate code at
# profiles the reference set does not have. The std probes are less dangerous
# because the reference set already contains a std donor that subsumes them --
# measured on win.sepsys, dropping all 15 probe families moved coverage 0.0
# points, and its probe crate happened to be a thin reference contributing
# nothing of its own.
#
# Operators used to do this by hand ("corpus.py drop probe.std.*" after a run);
# while it was not in the script, every run was matched with its own probes present.
say "5a. drop profile probes before measuring"
# Asked of MCRIT directly rather than scraped from `corpus.py status`: that
# output has TWO sections of the same shape ("by build point" and "by family"),
# so a regex over it can match the wrong one and silently return nothing.
PROBE_FAMS=$("$PY" - <<'PYPROBE'
from mcrit.client.McritClient import McritClient
import os
c = McritClient(mcrit_server=os.environ.get("MCRIT_SERVER", "http://127.0.0.1:8010"))
s = c.getSamples()
rows = list(s.values()) if isinstance(s, dict) else list(s)
rows = [r.toDict() if hasattr(r, "toDict") else r for r in rows]
# "sample.under.test" is the probes' own copy of the sample. It was ingested with
# EH funclets removed (MATCHPLATE_PROBE_FUNCLETS), so step 6 must not reuse it:
# dropping it here makes match_sample.py ingest the whole sample.
fams = sorted({r.get("family") for r in rows
               if str(r.get("family") or "").startswith("probe.")
               or r.get("family") == "sample.under.test"})
print(" ".join(fams))
PYPROBE
)
if [ -n "${PROBE_FAMS// /}" ]; then
    echo "  dropping: $(echo "$PROBE_FAMS" | wc -w) probe families (incl. the probes' copy of the sample)"
    "$PY" "$ROOT/deploy/corpus.py" drop $PROBE_FAMS --yes 2>&1 | tail -1
else
    echo "  none present"
fi

say "5. dedup + lib.rust.std split + ingest"
"$PY" "$ROOT/consumers/smda_mcrit/merge.py" \
    --refdir "$REFDIR" ${DONOR:+--std-donor "$DONOR"} \
    --sample-crates "$CRATES" \
    --component "$RUSTC-$TARGET-opt$OPT-lto$LTO" \
    --report "$ROOT/out/${SID}_attribution.json" \
    | grep -E "=== attribution|distinct|kept|binaries|!!|functions of its own|harness filter" | awk 'NR<=16'

# ---------------------------------------------------------------- 6. match
say "6. match"
"$PY" "$ROOT/consumers/smda_mcrit/match_sample.py" "$SAMPLE" \
    --family "$FAMILY" \
    --out "$ROOT/out/${SID}_match.json"

# ---------------------------------------------------------------- 7. re-rank ties
# Break MCRIT's top-score ties with call-graph, layout and neighbour-name context
# (consumers/smda_mcrit/rerank.py, names@ties). It only chooses among candidates MCRIT
# tied at the top score, so the identified set and precision cannot change. Measured
#: full names 82.8% -> 89.0% and crates 93.3% -> 95.2% on
# four Malpedia symbol samples; +446 / +123 names on ripgrep / hyperfine. RERANK=0 skips it.
if [ "${RERANK:-1}" = "1" ]; then
    say "7. re-rank top-score ties (names@ties)"
    E2E="$ROOT/out/$SID"
    if "$PY" "$ROOT/consumers/smda_mcrit/dump_candidates.py" "$SAMPLE" --refdir "$REFDIR" \
           ${DONOR:+--std-donor "$DONOR"} --out "${E2E}_candidates.json" 2>"$ROOT/logs/rerank_$SID.log" | tail -2 \
       && "$PY" "$ROOT/consumers/smda_mcrit/rerank.py" "${E2E}_candidates.json" "${E2E}_rerank.json" \
           --variant names@ties 2>>"$ROOT/logs/rerank_$SID.log"; then
        echo "  labels: ${E2E}_rerank.json (pick, MCRIT's baseline pick, tied alternatives, low_confidence)"
        RERANK_OK=1
    else
        echo "  re-ranking failed -- MCRIT's own picks stand (match result above is unchanged):" >&2
        tail -3 "$ROOT/logs/rerank_$SID.log" 2>/dev/null | sed 's/^/    /' >&2
        WARNINGS="${WARNINGS:-}  WARNING: step 7 (re-ranking) failed, so step 8 (export) did not run: see logs/rerank_$SID.log\n"
    fi
fi

# ---------------------------------------------------------------- 8. export labels
# A copy of the sample with the labels as DWARF + COFF symbols, which Ghidra and IDA apply on a
# plain import with no plugin, plus a JSON with the full label record
# (docs/EVALUATION.md, Label export). The sample itself is never modified. PE (x86_64, i686)
# and ELF (x86_64, i386); other formats are skipped with a note. EXPORT=0 skips it.
if [ "${EXPORT:-1}" = "1" ]; then
    say "8. export labels for Ghidra / IDA"
    if [ "${RERANK_OK:-0}" != "1" ]; then
        echo "  skipped: needs step 7's output"
    else
        set +e
        "$PY" "$ROOT/consumers/smda_mcrit/export_labels.py" "$SAMPLE" \
            "${E2E}_candidates.json" "${E2E}_rerank.json" "$ROOT/out/${SID}_export" \
            2>"$ROOT/logs/export_$SID.log"
        rc=$?
        set -e
        if [ "$rc" = "3" ]; then
            sed 's/^/  /' "$ROOT/logs/export_$SID.log"
        elif [ "$rc" != "0" ]; then
            echo "  export failed (labels are still in ${E2E}_rerank.json):" >&2
            tail -3 "$ROOT/logs/export_$SID.log" | sed 's/^/    /' >&2
            WARNINGS="${WARNINGS:-}  WARNING: step 8 (export) failed: see logs/export_$SID.log\n"
        fi
    fi
fi

rm -f "$CRATES"
# A failed step 7 or 8 does not fail the run (the match result stands), so repeat it here,
# where it can't scroll past unnoticed.
if [ -n "${WARNINGS:-}" ]; then
    printf '%b' "$WARNINGS" >&2
fi
say "done $(date -Iseconds)"

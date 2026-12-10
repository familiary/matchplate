# shellcheck shell=bash disable=SC2034
# A target spec: sourced by qa/build_target.sh, which reads the variables it sets.
# QA target: Mythic thanatos -- a REAL Rust C2 agent, built INERT.
#
# Why this target exists. ripgrep/hyperfine/fd/tokei are one dependency family:
# regex, clap, crossbeam, file walking. Malware leans on a different mix --
# async networking and crypto -- and nothing with ground truth exercised it.
# thanatos (github.com/MythicAgents/thanatos) is an actual Windows/Linux C2
# implant whose dependency set is exactly that neighbourhood: tokio (net,
# rt-multi-thread, process), aes/block-modes/hmac/sha2, rand/rand_chacha,
# rustls/ring, ssh2, chrono, serde_json, netstat2. It is the honest test of
# whether our tokio/crypto reference coverage labels real implant code.
#
# INERT BY CONSTRUCTION. Every C2 parameter in thanatos is injected at COMPILE
# time through env!() macros (see agent_code/src/payloadvars.rs): UUID,
# callback_host, callback_port, AESPSK, get_uri/post_uri, headers, intervals.
# We set placeholders only -- callback_host=https://example.invalid, a zero
# UUID, AESPSK value "none", encrypted_exchange_check=F. The compiled binary
# therefore contains the same *code* (the crate functions we measure) pointed at
# nothing real: it cannot and does not phone home. This mirrors how an analyst
# builds a benign test sample, and how JPCERT/RIFT validate against real Rust
# malware (s4killer). Nothing operational is produced, committed, or deployed.
#
# NOT build_target.sh-compatible. thanatos lives in a workspace subdirectory and
# needs the env!() config to compile at all, so it does not fit the generic
# clone-and-build flow. This script is the whole recipe; run it directly. It
# emits, like the other targets, a symboled truth copy and a stripped sample:
#   build/qa_foss/thanatos/truth/thanatos    ground truth (DWARF symbols)
#   build/qa_foss/thanatos/sample/thanatos   what the pipeline sees (stripped)
#
# The agent SOURCE and the built BINARY are never committed (build/ is
# gitignored; the clone lives outside the repo). Only this recipe, the crate
# list and the results are tracked. Re-running reproduces the measurement.
#
# Build point: rustc 1.95.0, x86_64-unknown-linux-gnu, opt-level 3, lto off,
# debug=2. Chosen to reuse the existing 1.95.0 linux std donor
# (build/donor_probe/1.95.0-x86_64-unknown-linux-gnu/opt3_ltooff/). Linux, not
# msvc, because thanatos pulls vendored OpenSSL + libssh2 (C), which our
# licence-clean msvc toolchain cannot compile but native gcc can. Measured
# 2026-09-25.
set -euo pipefail

REPO="https://github.com/MythicAgents/thanatos.git"
RUSTC=1.95.0
TARGET=x86_64-unknown-linux-gnu
PROFILE_OPT=3
PROFILE_LTO=off
BIN=thanatos

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
WORK="${1:-$ROOT/build/thanatos_src}"          # outside the repo tree
OUT="$ROOT/build/qa_foss/thanatos"
AGENT="$WORK/Payload_Type/thanatos/thanatos/agent_code"
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_INCREMENTAL=0

say() { printf '\n=== %s ===\n' "$*"; }

# Pinned 2026-11-01. The original build (2026-09-25) cloned HEAD unpinned and recorded no
# hash; upstream later moved agent_code/ -> agent/ (c84e54f, 2026-10-18), so HEAD no longer
# builds. 28302d3 (2026-09-23) is the last commit before the build date: INFERRED, not the
# recorded one. The repo commits no Cargo.lock, so dependency versions are pinned separately by
# thanatos.Cargo.lock next to this file, which resolves exactly the 32 crate versions of the
# 2026-09-25 build's fingerprint; without it cargo picks newer serde_json / smallvec / tokio.
REV=28302d3
LOCK="$ROOT/qa/targets/thanatos.Cargo.lock"

say "clone at $REV"
[ -d "$WORK/.git" ] || git clone -q "$REPO" "$WORK"
git -C "$WORK" -c advice.detachedHead=false checkout -q "$REV"
cd "$AGENT"
cp "$LOCK" Cargo.lock

say "inert C2 config (placeholders only -- nothing operational)"
export UUID="00000000-0000-0000-0000-000000000000"
export callback_host="https://example.invalid"
export callback_port="443"
export callback_interval="10"
export callback_jitter="23"
export connection_retries="1"
export encrypted_exchange_check="F"
export get_uri="index"
export post_uri="data"
export headers="[]"
export AESPSK='{"value":"none","enc_key":null,"dec_key":null}'
export working_hours="00:00-23:59"

say "install toolchain"
rustup toolchain install "$RUSTC" --profile minimal 2>&1 | tail -1
rustup target add --toolchain "$RUSTC" "$TARGET" 2>&1 | tail -1

say "build ($RUSTC $TARGET opt=$PROFILE_OPT lto=$PROFILE_LTO debug=2, inert)"
# Profile overridden via env so the checked-out source is untouched. The repo's
# release profile sets strip="symbols"; we need symbols for ground truth.
CARGO_PROFILE_RELEASE_DEBUG=2 CARGO_PROFILE_RELEASE_STRIP=none \
CARGO_PROFILE_RELEASE_OPT_LEVEL="$PROFILE_OPT" \
CARGO_PROFILE_RELEASE_LTO=false \
  rustup run "$RUSTC" cargo build --release --target "$TARGET"

ART="target/$TARGET/release/$BIN"
[ -f "$ART" ] || { echo "no artifact at $ART" >&2; exit 1; }

say "emit sample and ground truth"
rm -rf "$OUT/truth" "$OUT/sample"; mkdir -p "$OUT/truth" "$OUT/sample"
cp "$ART" "$OUT/truth/$BIN"                     # DWARF symbols = ground truth
cp "$ART" "$OUT/sample/$BIN"; strip "$OUT/sample/$BIN"
echo "  truth $(nm "$OUT/truth/$BIN" 2>/dev/null | grep -c ' [tT] ') text symbols; sample stripped"

cat <<EOF

next (all matchplate's own code, ungated):
  # reference set for the crates rustfp extracts from the sample
  $ROOT/.venv/bin/python $ROOT/rustfp.py --json $OUT/sample/$BIN | ... > $ROOT/logs/thanatos.crates
  PROFILE_OPT=$PROFILE_OPT PROFILE_LTO=$PROFILE_LTO $ROOT/builder/build_crates.sh \\
      $ROOT/logs/thanatos.crates $RUSTC $TARGET \\
      $ROOT/build/refs/thanatos-$RUSTC-$TARGET
  # then: prewarm -> reset -> merge -> match_sample -> verify_precision
  # (see logs/thanatos_measure.sh)
EOF

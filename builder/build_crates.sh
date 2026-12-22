#!/bin/bash
# Build reference binaries for a list of crate@version, using each crate's OWN
# tests/examples/benches as the driver.
#
#   ./build_crates.sh <crates.txt> <rustc-version> <target> [workdir]
#
# crates.txt: one "name version [features]" per line (as rustfp emits, plus an
# optional third column of comma-separated cargo features -- see FEATURES below).
#
# Why the crate's own tests: an .rlib retains only non-generic, non-#[inline]
# items -- measured, itoa 1.0.11 yields a 624-byte object -- so it misses
# exactly the monomorphised generics Rust produces most of. The crate authors
# already wrote code that exercises their API with concrete types, so building
# their test/example/bench targets instantiates those generics for free, as
# real linked binaries SMDA can read today.
#
# Everything is pinned for determinism: CARGO_INCREMENTAL=0 (a
# stray =1 measured 312 -> 193 instructions on the same function), fixed
# SOURCE_DATE_EPOCH, debuginfo=2 (free -- it does not change release codegen).
set -uo pipefail

# PROFILE_OPT / PROFILE_LTO select the cargo release-profile knobs. Defaults are
# cargo's own release defaults. Use the values that comparative profile
# inference reports for the sample -- a
# profile mismatch is expensive: on win.geckostealer, building at the default
# opt-level=3 against a sample built at opt-level=z was the leading suspect for
# coverage of only 19.9%.
PROFILE_OPT="${PROFILE_OPT:-3}"
PROFILE_LTO="${PROFILE_LTO:-off}"

LIST="${1:?usage: build_crates.sh <crates.txt> <rustc> <target> [workdir]}"
RUSTC_VER="${2:?}"
TARGET="${3:?}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
PROFILE_TAG="opt${PROFILE_OPT}-lto${PROFILE_LTO}"
WORK="${4:-$ROOT/build/refs/$RUSTC_VER-$TARGET-$PROFILE_TAG}"

export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_INCREMENTAL=0
export SOURCE_DATE_EPOCH=1700000000
MSVC="$ROOT/build/msvc"

# Linker/flags for Windows targets are passed as CARGO_TARGET_<TRIPLE>_* env
# vars, NOT via a .cargo/config.toml written next to the crate: cargo reads its
# config from the CURRENT DIRECTORY hierarchy, not from --manifest-path, so a
# config dropped in the crate dir is silently ignored and the build fails with
# "linker `link.exe` not found".
# The generic RUSTFLAGS var is avoided for these targets because it REPLACES
# CARGO_TARGET_<T>_RUSTFLAGS rather than merging, which would drop -L/link-arg.
# LINTS ARE CAPPED AT WARN (2026-09-23). A crate's own test suite is built as
# the LOCAL package, so its `#![deny(...)]` attributes are live -- unlike when
# the sample's author compiled the same crate as a dependency, where cargo caps
# lints at allow. Every lint a newer rustc adds then fails our build of code
# that compiled fine in the sample: memchr 2.7.4 at 1.95.0 died on "missing
# documentation for a macro". Lints never change codegen, so capping them costs
# nothing in fidelity. MATCHPLATE_CAP_LINTS= (empty) restores the old behaviour.
LINTCAP="${MATCHPLATE_CAP_LINTS---cap-lints warn}"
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
    # bcrypt.lib, always. The C here is compiled for mingw (below), which ignores
    # `#pragma comment(lib, "bcrypt.lib")`, and aws-lc-sys adds bcrypt itself only for
    # mingw targets. Under mingw's headers (_WIN32_WINNT 0x502) aws-lc takes its Win7
    # path and calls BCryptGenRandom, so every msvc link of rustls/aws-lc code depended
    # on some other crate putting bcrypt on the link line. Until 2026-12-08 schannel did
    # (via windows-sys 0.61); schannel 0.1.31 dropped that, and hyper-rustls, rustls and
    # rustls-webpki stopped linking: xh lost rustls from its references (coverage 70.6%
    # -> 58.1%). An import lib only resolves symbols that are otherwise undefined: with
    # and without it, 17 binaries (memchr, bytes, hyper-rustls) had identical .text and
    # imports.
    EXTRA="$EXTRA -C link-arg=bcrypt.lib"
    # MATCHPLATE_EXTRA_LINK_ARGS (space-separated): further import libs for
    # mingw-compiled C that references Win32 without a /defaultlib directive.
    for a in ${MATCHPLATE_EXTRA_LINK_ARGS:-}; do EXTRA="$EXTRA -C link-arg=$a"; done
    export CARGO_TARGET_${TGT_ENV}_RUSTFLAGS="-C debuginfo=2 -L native=$LIBDIR -C link-arg=$LIBDIR/msvc_compat.obj -C link-arg=kernel32.lib$EXTRA $LINTCAP"

    # C build scripts. This lived only in builder/try_c_toolchain.sh until
    # 2026-08-24, which means the 35-of-42 family-crate-pair recovery it achieved
    # applied ONLY when that script was run by hand:
    # run_sample.sh calls this script directly, so every production reference set
    # built since still lost reqwest (16 families), zip, bzip2, xz2 and itoa to a
    # missing `windows.h`. Moved here so the pipeline gets it.
    #
    # The C target is deliberately NOT $TARGET: targeting
    # *-windows-msvc makes clang define _MSC_VER, mingw's winnt.h takes an MSVC
    # path, and clang's own mmintrin.h then fails. Compile the C for mingw, keep
    # Rust on windows-msvc -- same MS x64 calling convention, so the objects link.
    #
    # __USE_MINGW_ANSI_STDIO=0 is the other half, and without it zstd-sys cannot
    # link. mingw's stdio.h redirects the whole printf/scanf family to its own
    # C99-conformant helpers (`fprintf` -> `__mingw_vfprintf`), which live in
    # libmingwex.a and are absent from an msvcrt link -- the exact failure that
    # left zstd/zstd-safe as the last 7 blocked pairs. Setting it to 0 keeps
    # msvcrt's own fprintf, which our import libs do export. Same class as
    # ___chkstk_ms, fixed at the source instead of by another stub.
    #
    # Both are only set if the caller has not already: try_c_toolchain.sh exports
    # its own choice of compiler and must keep winning.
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
    export CARGO_TARGET_${TGT_ENV}_RUSTFLAGS="-C debuginfo=2 $LINTCAP"
    ;;
  *)
    export RUSTFLAGS="-C debuginfo=2 $LINTCAP"
    ;;
esac

# EXPERIMENTAL, off by default. A crate built here is
# the LOCAL package, so cargo hands rustc relative paths and its panic Location
# strings read `src/lib.rs`; the same crate in a sample was a registry
# dependency and reads `<CARGO_HOME>/registry/src/index.crates.io-<h>/<name>-<ver>/src/lib.rs`.
# MATCHPLATE_REMAP_LOCAL=<that registry prefix> rewrites the relative paths to
# the sample's absolute form, per crate.
RF_VAR=RUSTFLAGS; case "$TARGET" in *windows-msvc|*windows-gnu) RF_VAR="CARGO_TARGET_${TGT_ENV}_RUSTFLAGS";; esac
RF_BASE="${!RF_VAR}"

# crates.io's data-access policy requires a User-Agent identifying the client
# and a contact; without one the API returns a JSON error body instead of the
# tarball, which then fails to unpack. Policy also asks for ~1 request/second.
UA="matchplate (+https://github.com/familiary/matchplate)"
FETCH_DELAY="${FETCH_DELAY:-1}"

mkdir -p "$WORK"/{src,out}
LOG="$WORK/build.log"
[ -n "${MATCHPLATE_LOG_APPEND:-}" ] || : > "$LOG"      # the unpinned retry appends
PINFAIL="$WORK/.pinned_failures"; [ -n "${MATCHPLATE_PIN_FROM:-}" ] && : > "$PINFAIL"

# The toolchain AND the target's std, here rather than only in run_sample.sh step 2.
# A caller that invoked this script directly on a 1.64.0 installed without the
# x86_64-pc-windows-msvc std saw all 31 of win.cargobay's crates fail with
# E0463 "can't find crate for core", which reads like 31 build failures. Stop instead.
if [ -z "${MATCHPLATE_LOG_APPEND:-}" ]; then
    rustup toolchain install "$RUSTC_VER" --profile minimal >/dev/null 2>&1 || true
    rustup target add --toolchain "$RUSTC_VER" "$TARGET" >/dev/null 2>&1 || true
    SYSROOT=$(rustup run "$RUSTC_VER" rustc --print sysroot 2>/dev/null || true)
    if [ ! -d "$SYSROOT/lib/rustlib/$TARGET/lib" ]; then
        echo "no std for $TARGET in rustc $RUSTC_VER (rustup target add failed); nothing built" | tee -a "$LOG" >&2
        exit 7
    fi
fi

# `cargo update --precise WANT -p SPEC` with the sample's own toolchain. Unless
# MATCHPLATE_ALLOW_YANKED=0 (it is on by default), a pin the old cargo refuses is retried with
# stable cargo: since ~1.77 `--precise` accepts a YANKED version, and an old cargo
# builds a yanked version once it is in Cargo.lock. Needed because upstream yanks
# remove exactly the era releases an old graph needs -- futures-util 0.3.20-0.3.29
# are all yanked, so hyper 0.14.27 at rustc 1.70 cannot resolve.
# Stable cargo keeps the existing lockfile version, so the old cargo can still read it.
precise_pin() {   # <crate dir> <want> <spec>
    timeout 120 rustup run "$RUSTC_VER" cargo update --manifest-path "$1/Cargo.toml" \
        --precise "$2" -p "$3" >>"$LOG" 2>&1 && return 0
    [ "${MATCHPLATE_ALLOW_YANKED:-1}" != "0" ] || return 1
    # Stable cargo rewrites the lock as format v4, which old cargo cannot parse. For a
    # registry-only graph v3 and v4 differ only in the header, so a v3 lock is set back
    # to v3; older formats (v1/v2, no or another header) are not touched.
    grep -qx 'version = 3' "$1/Cargo.lock" 2>/dev/null || return 1
    grep -q '^source = "git+' "$1/Cargo.lock" && return 1
    if timeout 120 rustup run stable cargo update --manifest-path "$1/Cargo.toml" \
            --precise "$2" -p "$3" >>"$LOG" 2>&1; then
        sed -i 's/^version = 4$/version = 3/' "$1/Cargo.lock"
        echo "    (pinned $3 -> $2 with stable cargo; MATCHPLATE_ALLOW_YANKED)" >>"$LOG"
        return 0
    fi
    return 1
}

say() { echo "$*" | tee -a "$LOG"; }
say "rustc $RUSTC_VER  target $TARGET  profile opt=$PROFILE_OPT lto=$PROFILE_LTO  work $WORK"

ok=0; fail=0
while read -r name version features; do
    [ -z "$name" ] && continue
    key="$name-$version"
    # FEATURES, third column of crates.txt (optional, comma-separated).
    #
    # Why this exists. A crate whose library is entirely feature-gated builds a
    # full set of test binaries at `default = []` that contain NONE of its own
    # code -- only the libtest harness and std. It is not an EMPTY verdict and
    # not a build failure: the ladder reports OK with a healthy binary count and
    # the reference set gains nothing. Measured on tokio 1.29.0 at rustc 1.70.0:
    # 61 linked binaries, 0 functions in the `tokio` namespace, 0.0 points of
    # coverage on elf.krustyloader. tokio 1.28.2 in win.deltastealer's set has
    # the same shape at 86 binaries. `tokio`'s manifest says `default = []` and
    # puts the whole runtime behind `full`.
    #
    # The only thing that caught it was merge.py's thin-crate detector printing
    # `tokio: 0 functions of its own namespace`. READ THAT REPORT before
    # concluding a crate is built.
    FEAT_ARGS=()
    [ -n "${features:-}" ] && FEAT_ARGS=(--features "$features")
    dir="$WORK/src/$key"
    if [ -n "${MATCHPLATE_REMAP_LOCAL:-}" ]; then
        RMP=""; for sub in src tests benches examples; do
            RMP="$RMP --remap-path-prefix=$sub=$MATCHPLATE_REMAP_LOCAL/$key/$sub"; done
        export "$RF_VAR=$RF_BASE$RMP"
    fi

    # Resumable: skip a crate whose artifacts are already collected.
    if [ -d "$WORK/out/$key" ] && [ -n "$(ls -A "$WORK/out/$key" 2>/dev/null)" ]; then
        say "  SKIP  $key (already built)"
        ok=$((ok+1)); continue
    fi

    if [ ! -d "$dir" ]; then
        url="https://crates.io/api/v1/crates/$name/$version/download"
        sleep "$FETCH_DELAY"
        # -f: an HTTP error (403 for a version crates.io doesn't have) must fail here, not
        # be saved as the .crate and surface later as UNPACK-FAIL
        if ! curl -fsSL --retry 3 -A "$UA" -o "$WORK/src/$key.crate" "${url//+/%2B}"; then
            rm -f "$WORK/src/$key.crate"
            say "  FETCH-FAIL  $key"; fail=$((fail+1)); continue
        fi
        mkdir -p "$dir"
        tar -xzf "$WORK/src/$key.crate" -C "$dir" --strip-components=1 2>>"$LOG" || {
            say "  UNPACK-FAIL  $key"; fail=$((fail+1)); continue; }
        rm -f "$WORK/src/$key.crate"
    fi

    # A crate published with a Cargo.lock pinned to newer deps can fail on an
    # old rustc; removing it lets the resolver pick something buildable.
    rm -f "$dir/Cargo.lock"

    # Apply the requested release profile to the crate's own manifest.
    python3 - "$dir/Cargo.toml" "$PROFILE_OPT" "$PROFILE_LTO" <<'PYPROF'
import sys, re, pathlib
mf, o, l = sys.argv[1], sys.argv[2], sys.argv[3]
p = pathlib.Path(mf); t = p.read_text()
t = re.sub(r"\n\[profile\.release\][^\n]*(?:\n(?![ \t]*\[)[^\n]*)*", "\n", t)  # line-anchored: an array value is not a table (T19)
lvl = o if o in "0123" else f'"{o}"'
t = t.rstrip() + f'\n\n[profile.release]\nopt-level = {lvl}\nlto = "{l}"\ndebug = 2\n'
p.write_text(t)
PYPROF

    # Two independent failure modes, handled as nested ladders:
    #
    #  1. --benches requires NIGHTLY for most crates: #[bench] needs
    #     #![feature(test)], so on a stable toolchain it fails with
    #     "E0554: `#![feature]` may not be used on the stable release channel".
    #     The plan was --tests --examples --benches; that is only
    #     right on nightly. Fall back through progressively smaller target sets.
    #
    #  2. Old toolchains + a non-MSRV-aware resolver: cargo picks a dev-dep that
    #     then refuses to build ("requires rustc 1.71 or newer"). Retry,
    #     downgrading offenders via the sparse index (builder/msrv_pin.py).
    # PROACTIVE MSRV SWEEP, for old toolchains only.
    #
    # The reactive path below pins whatever cargo complains about, but cargo
    # reports one offender at a time, so an old toolchain becomes whack-a-mole:
    # win.deltastealer at 1.69.0 spent all six attempts on six different packages
    # -- proc-macro2, serde_derive, quote, serde_json, rayon, zmij -- and never
    # built anything. Sweeping the lockfile once pins them all up front.
    #
    # Gated on the toolchain age because it costs one sparse-index request per
    # locked package, and crates.io asks for restraint. Modern toolchains almost
    # never hit this, and when they do the reactive path is enough.
    case "$RUSTC_VER" in
        1.[0-9].*|1.[0-6][0-9].*|1.7[0-9].*|1.8[0-4].*)  # <1.85: edition-2024 deps need the sweep (2026-09-28, rg-1.83)
            if timeout 300 rustup run "$RUSTC_VER" cargo generate-lockfile \
                    --manifest-path "$dir/Cargo.toml" >>"$LOG" 2>&1 \
               && [ -f "$dir/Cargo.lock" ]; then
                # Repeated to a fixed point: each `cargo update
                # --precise` re-resolves part of the graph, so one sweep can leave
                # packages that only become too new -- or only appear -- after the
                # pins it made (hyper 0.14.27 at 1.70.0: bytes ^1.5, mio ^1.2, ...).
                # Stop when nothing needs pinning or a round changes nothing.
                prev_sweep=""
                for round in 1 2 3 4; do
                sweep=$("$ROOT/.venv/bin/python" "$ROOT/builder/msrv_pin.py" \
                        --rustc "$RUSTC_VER" --lockfile "$dir/Cargo.lock" --era 2>>"$LOG")
                [ -z "$sweep" ] && break
                if [ "$sweep" = "$prev_sweep" ]; then
                    say "    MSRV sweep: round $round would repeat round $((round-1)); stopping"
                    break
                fi
                prev_sweep="$sweep"
                if [ -n "$sweep" ]; then
                    say "    MSRV sweep round $round: pinning $(echo "$sweep" | wc -w) package(s) up front"
                    # Two passes, and each -p is version-qualified. Both are needed:
                    #  * `-p syn` is AMBIGUOUS once a tree holds syn 1.x and 3.x, so
                    #    cargo refuses; `-p syn@3.0.3` names one package.
                    #  * pins interact. serde 1.0.229 requires serde_derive =1.0.229,
                    #    so pinning the child alone is unsatisfiable until the parent
                    #    moves too, and a package can vanish from the lock entirely as
                    #    an earlier pin re-resolves it. A second pass converges what
                    #    the first could not, and both tolerate failures.
                    for _ in 1 2; do
                        for pin in $sweep; do
                            # `name@have@want`: msrv_pin emits ONE PIN PER LOCKED
                            # OCCURRENCE, so `have` is the exact version to move
                            # and is never guessed from the lockfile again. It
                            # used to be resolved with `head -1`, which picks an
                            # arbitrary one when a graph locks several majors of
                            # the same crate -- tokio at `--features full` locks
                            # syn 1.0.109, 2.0.119 AND 3.0.6 -- so the pin either
                            # named the wrong package or fell through to a bare
                            # `-p syn` that cargo rejects as ambiguous. Neither
                            # moved the offender. Crate names and semver versions
                            # cannot contain `@`, so this split is unambiguous.
                            want="${pin##*@}"; rest="${pin%@*}"
                            have="${rest##*@}"; pname="${rest%@*}"
                            [ "$pname" = "$rest" ] && continue   # malformed: no have field
                            [ "$have" = "$want" ] && continue   # already there
                            grep -q "^version = \"$have\"$" "$dir/Cargo.lock" 2>/dev/null \
                                || continue                     # occurrence gone from the lock
                            # Package ID spec syntax is toolchain-dependent:
                            # `name@version` only exists from cargo ~1.61, and
                            # cargo 1.39 rejects it with "invalid package ID
                            # specification" -- which silently discarded EVERY pin
                            # for the 1.39.0 sample. `name:version` is the old
                            # spelling; bare name is the last resort and risks the
                            # ambiguity error, which is better than no pin at all.
                            for spec in "$pname@$have" "$pname:$have" "$pname"; do
                                if precise_pin "$dir" "$want" "$spec"; then
                                    break
                                fi
                            done
                        done
                    done
                fi
                done
            fi
            ;;
    esac

    # SAMPLE-VERSION PINNING (opt-in: MATCHPLATE_PIN_FROM=<crates.txt>).
    #
    # Without it every crate's tests resolve their dependencies fresh, so hyper
    # 1.8.1's reference binaries link bytes 1.12.1 / http 1.5.0 / h2 0.4.19
    # while the sample linked bytes 1.11.0 / http 1.4.0 / h2 0.4.12 -- and code
    # that inlines its dependencies compiles to different bytes under the SAME
    # name, generic or not (measured on xh: 38-45% of hyper/http/
    # h2 functions on xh). Pin every locked package the sample's own crate list
    # names to the sample's version. Semver-incompatible pins fail and are
    # skipped; two passes for the same interaction reasons as the MSRV sweep.
    npin=0
    if [ -n "${MATCHPLATE_PIN_FROM:-}" ] && [ -f "$MATCHPLATE_PIN_FROM" ]; then
        [ -f "$dir/Cargo.lock" ] || timeout 300 rustup run "$RUSTC_VER" cargo generate-lockfile \
            --manifest-path "$dir/Cargo.toml" >>"$LOG" 2>&1
        npin=0
        for _ in 1 2; do              # two passes: a pin can expose another
            pins=$(python3 - "$dir/Cargo.lock" "$MATCHPLATE_PIN_FROM" <<'PYPIN'
import re, sys
lock = open(sys.argv[1]).read() if __import__("os").path.exists(sys.argv[1]) else ""
want = {}
for line in open(sys.argv[2]):
    f = line.split()
    if len(f) >= 2:
        want.setdefault(f[0], set()).add(f[1])
def compat(a, b):  # same semver-compatible series (cargo's caret rule)
    pa, pb = a.split("."), b.split(".")
    if pa[0] != pb[0]: return False
    return pa[0] != "0" or pa[1:2] == pb[1:2]
for m in re.finditer(r'\[\[package\]\]\nname = "([^"]+)"\nversion = "([^"]+)"\nsource = "registry', lock):
    n, have = m.groups()
    for w in want.get(n, ()):
        if w != have and compat(w, have):
            print(f"{n}@{have}@{w}")
PYPIN
)
            for pin in $pins; do
                # pname, not name: $name is the crate being built and is used below
                want="${pin##*@}"; rest="${pin%@*}"; have="${rest##*@}"; pname="${rest%@*}"
                # Same spec fallback as the MSRV sweep: `name@version` only exists from
                # cargo ~1.61, and older cargo rejects it ("invalid package ID
                # specification"), which made pinning a silent no-op on every crate at
                # rustc 1.59/1.61.
                for spec in "$pname@$have" "$pname:$have" "$pname"; do
                    if precise_pin "$dir" "$want" "$spec"; then
                        npin=$((npin+1)); break
                    fi
                done
            done
        done
        say "    sample pin: $npin package(s) moved to the sample's versions"
    fi

    # How many linked executables a rung actually produced. A rung that builds
    # NOTHING still exits 0 -- `--examples` on a crate shipping no examples/ is a
    # no-op success -- and the ladder used to accept that, marking the crate
    # "built" with zero artifacts and stopping before trying anything else.
    # Measured cost: log-0.4.22 and regex-automata-0.4.7 both fell through to the
    # vacuous --examples rung and were recorded EMPTY, when the rungs above them
    # had failed for reasons worth reporting instead.
    artifact_count() {
        find "$dir/target/$TARGET/release" -maxdepth 2 -type f -executable \
             ! -name '*.so' ! -name '*.d' 2>/dev/null | wc -l
    }

    built=0
    for targets in "--tests --examples --benches" "--tests --examples" "--tests" "--examples"; do
        before="$(artifact_count)"
        prev_pins=""; pruned=""
        for attempt in 1 2 3 4 5 6; do
            tmplog="$dir/.build-attempt.log"
            if timeout 900 rustup run "$RUSTC_VER" cargo build --release --target "$TARGET" \
                    $targets "${FEAT_ARGS[@]}" --manifest-path "$dir/Cargo.toml" >"$tmplog" 2>&1; then
                cat "$tmplog" >> "$LOG"
                now="$(artifact_count)"
                if [ "$now" -eq 0 ]; then
                    say "    ($targets succeeded but linked nothing -- next rung)"
                    break     # nothing to gain from more pin attempts on this rung
                fi
                if [ "$now" -le "$before" ]; then
                    # The rung added nothing; what is on disk was left by an
                    # earlier rung that failed AFTER linking some of its targets.
                    # Worth keeping (it is real crate code) but it must not be
                    # reported as though this rung produced it.
                    say "    ($targets added nothing; salvaging $now from an earlier rung)"
                fi
                built=1
                [ "$targets" != "--tests --examples --benches" ] && \
                    say "    (built with: $targets)"
                break
            fi
            cat "$tmplog" >> "$LOG"
            # A nightly-only feature will never resolve by pinning: drop targets.
            if grep -q "E0554" "$tmplog"; then break; fi
            # Missing test FIXTURES: `include_bytes!("../test/cert.der")` fails
            # when the file is generated rather than committed (schannel's certs
            # come from an update_test_cert.ps1 we cannot run) or excluded from
            # the package (regex-automata's testdata). include_bytes only needs
            # bytes to COMPILE, and these binaries are never executed, so an
            # empty placeholder is enough to get the crate's own code linked.
            #
            # This fabricates input data, so be clear about what it means: the
            # resulting binary is not test evidence and must never be run. The
            # crate's LIBRARY functions -- the only thing we match on -- are
            # unaffected; what changes is the constant a test embeds.
            # Two spellings of the same thing. `couldn't read` is a missing
            # include_bytes!/include_str! target; `can't find <kind> at path` is a
            # manifest declaring a test/example whose FILE the package omitted --
            # log 0.4.22 declares [[test]] integration and macros and ships
            # neither, which is unbuildable at every toolchain. An empty .rs
            # compiles to an empty test binary, which still carries the crate's
            # library code, and that is what we are after.
            missing=$( { grep -oE "couldn't read \`[^\`]+\`" "$tmplog" \
                           | sed "s/.*\`\(.*\)\`/\1/"
                         grep -oE "can't find [a-z-]+ \`[^\`]+\` at path \`[^\`]+\`" "$tmplog" \
                           | sed "s/.*at path \`\(.*\)\`/\1/"; } | sort -u)
            if [ -n "$missing" ]; then
                made=0
                for f in $missing; do
                    # cargo reports include_bytes! paths relative to the crate but
                    # manifest target paths absolute. Accept an absolute path only
                    # when it is inside this crate's directory -- the check is
                    # there to stop us writing anywhere else, not to reject a
                    # spelling.
                    case "$f" in
                        "$dir"/*) tgt="$f" ;;
                        /*)       continue ;;
                        *)        tgt="$dir/$f" ;;
                    esac
                    if [ ! -e "$tgt" ]; then
                        mkdir -p "$(dirname "$tgt")" 2>/dev/null && : > "$tgt" && made=$((made+1))
                    fi
                done
                if [ "$made" -gt 0 ]; then
                    say "    attempt $attempt: created $made empty test fixture(s) (never executed)"
                    continue
                fi
            fi
            # A dev-dependency we cannot build takes the crate's own tests down
            # with it. serde_json -- 21 of 58 families -- was blocked entirely by
            # `stacker`, whose build script compiles windows.c and needs a
            # Windows SDK; `serde_stacker` pulls it in and appears in serde_json
            # only inside doc comments. Dropping it yields 8 test binaries.
            # Only dev-dependencies are ever touched: a real dependency that will
            # not build is a genuine coverage gap, not something to paper over.
            offender=$(grep -oE 'failed to run custom build command for `[A-Za-z0-9_.+-]+' \
                       "$tmplog" | head -1 | sed 's/.*`//')
            if [ -n "$offender" ] && ! echo " $pruned " | grep -q " $offender "; then
                dropped=$("$ROOT/.venv/bin/python" "$ROOT/builder/prune_devdeps.py" \
                          --manifest "$dir/Cargo.toml" --offender "$offender" \
                          --apply 2>>"$LOG")
                if [ -n "$dropped" ]; then
                    say "    attempt $attempt: dropped dev-dep $dropped (cannot build $offender)"
                    pruned="$pruned $offender"
                    continue
                fi
            fi
            # RESOLUTION failures, not just build-script failures. The trigger
            # above only matches "failed to run custom build command", so on an
            # old toolchain pruning was unreachable -- and that is exactly where
            # it is needed. rustc/cargo 1.39 cannot PARSE a modern crate's
            # manifest ("supported edition values are 2015 or 2018, but 2021 is
            # unknown"), so it cannot download the package it would have to pin,
            # `cargo metadata` fails for the same reason, and prune_devdeps had no
            # resolve graph to walk. Measured on base64 0.11.0 at rustc 1.39.0:
            # criterion 0.3 -> rayon 1.5.3 -> crossbeam-deque 0.8.3 ->
            # crossbeam-utils 0.8.22, whose edition-2021 manifest cargo 1.39
            # cannot read. criterion is bench-only; dropping it takes the whole
            # modern subtree with it. The chain is in cargo's own error text, so
            # --from-log reads it there instead of from a graph that cannot be
            # built. Dev-dependencies only -- prune_devdeps refuses anything it
            # cannot find under [dev-dependencies] and says which.
            if grep -qE 'failed to select a version|supported edition values are' \
                    "$tmplog"; then
                # BOTH logs. The chain is printed by `cargo update` during the
                # pin sweep and lands in $LOG; the failing rung's own attempt log
                # carries only "failed to download / failed to parse the edition
                # key" and no chain at all, so passing just $tmplog found nothing
                # on base64 0.11.0 even though the chain was sitting in $LOG.
                # Safe to read a shared log: a chain is only used when its root is
                # the crate currently being built.
                dropped=$("$ROOT/.venv/bin/python" "$ROOT/builder/prune_devdeps.py" \
                          --manifest "$dir/Cargo.toml" \
                          --from-log "$tmplog" --from-log "$LOG" \
                          --apply 2>>"$LOG")
                if [ -n "$dropped" ] && ! echo " $pruned " | grep -q " $dropped "; then
                    say "    attempt $attempt: dropped dev-dep $dropped (its subtree cannot resolve on $RUSTC_VER)"
                    pruned="$pruned $dropped"
                    # The lock still pins the subtree we just removed.
                    rm -f "$dir/Cargo.lock"
                    continue
                fi
            fi
            # --era on old toolchains, so this agrees with the up-front sweep
            # instead of undoing it (see msrv_pin.py).
            ERA_FLAG=""
            case "$RUSTC_VER" in
                1.[0-9].*|1.[0-6][0-9].*|1.7[0-9].*|1.8[0-4].*) ERA_FLAG="--era" ;;
            esac
            pins=$("$ROOT/.venv/bin/python" "$ROOT/builder/msrv_pin.py" \
                   --rustc "$RUSTC_VER" --log "$tmplog" $ERA_FLAG 2>>"$LOG") || break
            [ -z "$pins" ] && break
            # The pin can be impossible to apply: msrv_pin picks the newest
            # version below the offender, but if the *requirement* is `^0.4.0`
            # and every 0.4.x is too new for this cargo, `cargo update --precise`
            # refuses and the next attempt re-derives the identical pin. Measured
            # on time-0.3.30 at 1.74.0: six attempts, six identical pins, six
            # full build timeouts burnt for nothing. Same pin twice means no
            # progress is possible on this rung -- drop to the next target set.
            if [ "$pins" = "$prev_pins" ]; then
                # Pinning has stalled. On an old toolchain that usually means the
                # tree cannot be made era-consistent at all: a modern dev-dep hard
                # requires modern deps (`serde = "^1.0.220"`, `syn ^3`), so no
                # version of the child satisfies both it and the compiler. Pinning
                # preserves the harness and is tried first; when it cannot work,
                # dropping the dev-dep that drags the modern subtree in is the
                # mechanism that already unlocked serde_json and h2.
                msrv_off=$(grep -oE 'package `[A-Za-z0-9_.+-]+ v[0-9][^`]*` cannot be built' \
                           "$tmplog" | head -1 | sed -E 's/package `([^ ]+) .*/\1/')
                if [ -n "$msrv_off" ] && ! echo " $pruned " | grep -q " $msrv_off "; then
                    dropped=$("$ROOT/.venv/bin/python" "$ROOT/builder/prune_devdeps.py" \
                              --manifest "$dir/Cargo.toml" --offender "$msrv_off" \
                              --apply 2>>"$LOG")
                    if [ -n "$dropped" ]; then
                        say "    attempt $attempt: pinning stalled; dropped dev-dep $dropped (needs a newer rustc than $RUSTC_VER)"
                        pruned="$pruned $msrv_off"
                        prev_pins=""
                        continue
                    fi
                fi
                say "    attempt $attempt: pin unchanged ($pins) -- no progress, next rung"
                break
            fi
            prev_pins="$pins"
            say "    attempt $attempt: pinning $pins"
            for pin in $pins; do
                # `name@have@want`. -p must be name@version when several versions
                # coexist, else cargo errors "the specification `syn` is
                # ambiguous" -- which this loop's comment asked for while the code
                # passed the bare name, because the old two-field format had no
                # `have` to qualify it with. Same spec ladder as the sweep: the
                # `name@version` spelling does not exist before cargo ~1.61.
                rwant="${pin##*@}"; rrest="${pin%@*}"
                rhave="${rrest##*@}"; rname="${rrest%@*}"
                [ "$rname" = "$rrest" ] && continue
                for rspec in "$rname@$rhave" "$rname:$rhave" "$rname"; do
                    if precise_pin "$dir" "$rwant" "$rspec"; then
                        break
                    fi
                done
            done
        done
        [ "$built" = "1" ] && break
    done
    # A crate whose every rung failed can still have linked SOME of its targets
    # before the failing one -- regex-automata 0.4.7 links its lib test and fails
    # its integration test, which is 2.99 MB of real crate code either way. That
    # was being thrown away.
    if [ "$built" != "1" ] && [ "$(artifact_count)" -gt 0 ]; then
        say "    (every rung failed, but $(artifact_count) binaries linked -- salvaging)"
        built=salvage
    fi
    if [ "$built" = "1" ] || [ "$built" = "salvage" ]; then
        mkdir -p "$WORK/out/$key"
        n=0
        while IFS= read -r f; do
            cp "$f" "$WORK/out/$key/$(basename "$f")" && n=$((n+1))
            # A .pdb is NOT executable, so it is not caught by the find below.
            # Without it, symbols_pe.py has no PDB to read and every msvc
            # reference function stays unnamed -- which silently drops the whole
            # binary at merge time. Copy the companion explicitly.
            pdb="${f%.exe}.pdb"
            [ -f "$pdb" ] && cp "$pdb" "$WORK/out/$key/$(basename "$pdb")"
        done < <(find "$dir/target/$TARGET/release" -maxdepth 2 -type f -executable \
                      ! -name '*.so' ! -name '*.d' 2>/dev/null)
        # Recount from the DESTINATION rather than trusting the copy counter.
        # `n` counted cp invocations, and OLD CARGO emits the same basename at two
        # depths, so both got copied to one destination -- the second overwriting
        # the first while n counted both. Reproduced on a four-target crate:
        # cargo 1.39.0 leaves 6 executables with 4 distinct basenames
        # (deps/it-<hash>.exe AND it-<hash>.exe, examples/ex.exe AND
        # examples/ex-<hash>.exe), while 1.45.0, 1.55.0, 1.69.0, 1.83.0 and 1.95.0
        # all leave 3 with 3. That is why the doubling only ever showed up on the
        # 1.39.0 reference set -- every per-crate count at 1.95.0 was already
        # right. Side effect worth knowing: the uplifted copy has no matching
        # .pdb, so a few collected exes arrive unnamed and merge.py drops them.
        n=$(find "$WORK/out/$key" -maxdepth 1 -type f \
                 ! -name '*.pdb' ! -name '*.smda' ! -name '*.smda.gz' 2>/dev/null | wc -l)
        if [ "$n" -gt 0 ] && [ "$built" = "salvage" ]; then
            say "  SALVAGE $key  -> $n binaries (partial build; some targets failed)"
            ok=$((ok+1))
        elif [ "$n" -gt 0 ]; then
            say "  OK    $key  -> $n binaries"; ok=$((ok+1))
        else
            say "  EMPTY $key  (built, no linked artifacts)"; fail=$((fail+1))
            [ "$npin" -gt 0 ] && echo "$name $version${features:+ $features}" >> "$PINFAIL"
        fi
        # Source trees dominate disk; the artifacts are what we keep.
        rm -rf "$dir/target"
    else
        say "  BUILD-FAIL  $key  (see $LOG)"; fail=$((fail+1))
        [ "$npin" -gt 0 ] && echo "$name $version${features:+ $features}" >> "$PINFAIL"
    fi
done < "$LIST"

# UNPINNED RETRY. Pinning a crate's dependencies to the sample's versions can
# make it unbuildable where a fresh resolve builds -- measured on rg-1.83: six
# crates (regex-automata, bstr, serde_json ...) failed pinned at rustc 1.83 and
# had built unpinned, so pinning LOST them. A
# pinned reference beats an unpinned one, but an unpinned one beats none: every
# crate that failed after pins were applied is rebuilt once without them.
if [ -n "${MATCHPLATE_PIN_FROM:-}" ] && [ -s "$PINFAIL" ]; then
    say ""
    say "  unpinned retry for $(wc -l < "$PINFAIL") crate(s) that failed pinned: $(cut -d' ' -f1 "$PINFAIL" | tr '\n' ' ')"
    retry="$WORK/.pinned_failures.retry"; cp "$PINFAIL" "$retry"
    for k in $(awk '{print $1"-"$2}' "$retry"); do rm -rf "$WORK/out/$k"; done
    MATCHPLATE_PIN_FROM="" MATCHPLATE_LOG_APPEND=1 "$0" "$retry" "$RUSTC_VER" "$TARGET" "$WORK"
    recovered=$(awk '{print $1"-"$2}' "$retry" | while read -r k; do
        [ -n "$(ls -A "$WORK/out/$k" 2>/dev/null)" ] && echo "$k"; done | wc -l)
    say "  unpinned retry recovered $recovered of $(wc -l < "$retry")"
    ok=$((ok+recovered)); fail=$((fail-recovered))
fi

say ""
say "built $ok crates, $fail failed"
# Executables and debug info counted SEPARATELY. This said `find -type f` and
# called the total "binaries", which on msvc is exactly 2x the truth because
# every .exe is collected with its .pdb: the C-toolchain sweep logged
# "artifacts: 26 binaries" for 13 executables and the zstd fix logged 18 for 9.
# Any volume figure quoted from an msvc build log before 2026-08-24 is doubled.
say "artifacts: $(find "$WORK/out" -type f ! -name '*.pdb' ! -name '*.smda' ! -name '*.smda.gz' | wc -l) linked binaries ($(find "$WORK/out" -name '*.pdb' | wc -l) pdb) in $WORK/out"

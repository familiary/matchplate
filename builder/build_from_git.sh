#!/bin/bash
# Build a crate's reference binaries from its git repository, not its tarball.
#
#   ./build_from_git.sh <crates.txt> <rustc> <target> [workdir]
#
# WHY. Two of the four causes of "crate contributes no reference code"
# are properties of the crates.io *package* rather than
# of the crate:
#
#   * `log 0.4.22` declares `[[test]] integration` and `macros` in its manifest
#     and ships neither file, because the package excludes tests/. Cargo fails
#     with "can't find integration-test at path tests/integration.rs" at every
#     toolchain -- an unbuildable manifest by construction.
#   * `regex-automata 0.4.7`'s integration tests read
#     `tests/../../testdata/anchored.toml`, which lives at the workspace root of
#     rust-lang/regex and cannot be inside a per-crate tarball.
#
# The repository has both. Measured on log 0.4.22: a shallow clone at tag 0.4.22
# builds 3 binaries in 6.0 s where the tarball builds none.
#
# THE CORRECTNESS PROBLEM, AND WHAT WE DO ABOUT IT. A git tag is not guaranteed
# to be what was published: a release can be cut from a tree that later moved, or
# the packaged Cargo.toml can differ from the repository one (cargo rewrites path
# dependencies on publish, which is exactly the property the qa/ targets rely on
# elsewhere). Our reference has to be the code the SAMPLE compiled, so this
# script overlays the tarball's `src/` onto the checkout: library code exactly as
# crates.io shipped it, tests and testdata from git. Any file that differs is
# reported rather than silently accepted, so a divergence shows up as a warning
# instead of as a mysterious drop in match rate.
#
# What it still cannot control: the repository's own Cargo.lock may pin
# dependency versions the sample did not use, which affects generics inlined
# from those dependencies into this crate's code. The crate's own bodies are
# unaffected. Stated rather than fixed.
set -uo pipefail

LIST="${1:?usage: build_from_git.sh <crates.txt> <rustc> <target> [workdir]}"
RUSTC_VER="${2:?}"
TARGET="${3:?}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
WORK="${4:-$ROOT/build/refs/git-$RUSTC_VER-$TARGET}"

export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_INCREMENTAL=0            # incremental builds change codegen
export SOURCE_DATE_EPOCH=1700000000
MSVC="$ROOT/build/msvc"
UA="matchplate (+https://github.com/familiary/matchplate)"
LOG="$WORK/build.log"
mkdir -p "$WORK/src" "$WORK/out"
: > "$LOG"

say() { echo "$*" | tee -a "$LOG"; }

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
    # bcrypt.lib always, MATCHPLATE_EXTRA_LINK_ARGS on top: same as build_crates.sh.
    EXTRA="$EXTRA -C link-arg=bcrypt.lib"
    for a in ${MATCHPLATE_EXTRA_LINK_ARGS:-}; do EXTRA="$EXTRA -C link-arg=$a"; done
    export CARGO_TARGET_${TGT_ENV}_RUSTFLAGS="-C debuginfo=2 -L native=$LIBDIR -C link-arg=$LIBDIR/msvc_compat.obj -C link-arg=kernel32.lib$EXTRA $LINTCAP"

    # C BUILD SCRIPTS, ported from build_crates.sh 2026-09-21. This script had
    # the linker setup and none of the C toolchain, so any crate with a C build
    # script died here while building fine through the tarball path -- the same
    # asymmetry as the MSRV sweep above. Measured: win.aurastealer's itoa failed
    # with `cc-rs: failed to find tool "lib.exe"` and win.spank_rat's ureq failed
    # compiling ring's C with the host cc.
    #
    # The C target is deliberately NOT $TARGET: targeting
    # *-windows-msvc makes clang define _MSC_VER, mingw's winnt.h takes an MSVC
    # path, and clang's own mmintrin.h then fails. Compile the C for mingw and
    # keep Rust on windows-msvc -- same MS x64 convention, so the objects link.
    #
    # __USE_MINGW_ANSI_STDIO=0 is the other half: mingw's stdio.h redirects the
    # printf/scanf family to helpers in libmingwex.a that an msvcrt link cannot
    # resolve (zstd-sys died on exactly `__mingw_vfprintf`). Setting it to 0
    # keeps msvcrt's own fprintf, which our import libs export.
    #
    # Only set if the caller has not: try_c_toolchain.sh exports its own choice
    # and must keep winning.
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
  *) export RUSTFLAGS="-C debuginfo=2 $LINTCAP" ;;
esac

say "rustc $RUSTC_VER  target $TARGET  work $WORK"
ok=0; fail=0

while read -r name version features || [ -n "${name:-}" ]; do
    [ -z "${name:-}" ] && continue
    case "$name" in \#*) continue;; esac
    key="$name-$version"
    [ -d "$WORK/out/$key" ] && [ -n "$(ls -A "$WORK/out/$key" 2>/dev/null)" ] && {
        say "  SKIP  $key (already built)"; continue; }

    tarball="$WORK/src/$key.crate"
    tardir="$WORK/src/tar-$key"
    gitdir="$WORK/src/git-$key"
    rm -rf "$tardir" "$gitdir"; mkdir -p "$tardir"

    # 1. the published package, for its src/ and its repository URL
    if [ ! -f "$tarball" ]; then
        curl -sSL --retry 3 -A "$UA" -o "$tarball" \
            "https://crates.io/api/v1/crates/$name/$version/download" || {
            say "  FETCH-FAIL $key"; fail=$((fail+1)); continue; }
        sleep 1        # crates.io asks for ~1 request/second
    fi
    tar -xzf "$tarball" -C "$tardir" --strip-components=1 2>>"$LOG" || {
        say "  UNPACK-FAIL $key"; fail=$((fail+1)); continue; }

    repo=$(grep -m1 -E '^\s*repository\s*=' "$tardir/Cargo.toml.orig" 2>/dev/null \
           || grep -m1 -E '^\s*repository\s*=' "$tardir/Cargo.toml" 2>/dev/null)
    # A manifest's `repository` is often a browse URL rather than a clone URL:
    # regex-automata gives https://github.com/rust-lang/regex/tree/master/regex-automata,
    # which git cannot clone. Strip the /tree/... and /blob/... suffixes; the
    # member search below finds the subdirectory anyway.
    repo=$(echo "$repo" | sed -E 's/.*=\s*"([^"]+)".*/\1/; s#/(tree|blob)/.*$##; s#/*$##; s#\.git$##')
    if [ -z "$repo" ]; then say "  NO-REPO $key"; fail=$((fail+1)); continue; fi

    # 2. shallow clone at whichever tag spelling this project uses
    got=""
    for tag in "$version" "v$version" "$name-$version" "$name-v$version" "$name@$version"; do
        if timeout 300 git clone -q --depth 1 --branch "$tag" "$repo" "$gitdir" >>"$LOG" 2>&1; then
            got="$tag"; break
        fi
        rm -rf "$gitdir"
    done
    if [ -z "$got" ]; then say "  NO-TAG $key ($repo)"; fail=$((fail+1)); continue; fi
    say "  $key  tag $got  $repo"

    # 3. locate the member directory: a workspace repo (rust-lang/regex) holds
    #    the crate in a subdirectory, and the root manifest is a different crate
    member=""
    while IFS= read -r mf; do
        if grep -qE "^\s*name\s*=\s*\"$name\"" "$mf"; then member="$(dirname "$mf")"; break; fi
    done < <(find "$gitdir" -maxdepth 3 -name Cargo.toml -not -path '*/target/*' | sort)
    if [ -z "$member" ]; then say "  NO-MEMBER $key"; fail=$((fail+1)); continue; fi
    [ "$member" != "$gitdir" ] && say "    workspace member: ${member#$gitdir/}"

    # 4. overlay the PUBLISHED src/ so the library code is what the sample used,
    #    and report any file that differs rather than accepting it silently
    if [ -d "$tardir/src" ] && [ -d "$member/src" ]; then
        diffs=$(diff -rq "$tardir/src" "$member/src" 2>/dev/null | wc -l)
        if [ "$diffs" -gt 0 ]; then
            say "    !! $diffs src file(s) differ between tag and package -- using the package's"
            diff -rq "$tardir/src" "$member/src" 2>/dev/null | head -5 | sed 's/^/       /' | tee -a "$LOG"
        fi
        rm -rf "$member/src"; cp -r "$tardir/src" "$member/src"
    fi

    # 5. the profile must go in the WORKSPACE ROOT manifest: cargo ignores
    #    [profile.*] in a member and warns, which would silently build at the
    #    default profile and make every measurement wrong
    wsroot="$gitdir"
    grep -qE '^\s*\[workspace\]' "$gitdir/Cargo.toml" 2>/dev/null || wsroot="$member"
    python3 - "$wsroot/Cargo.toml" "${PROFILE_OPT:-3}" "${PROFILE_LTO:-off}" <<'PYPROF'
import sys, re, pathlib
mf, o, l = sys.argv[1], sys.argv[2], sys.argv[3]
p = pathlib.Path(mf); t = p.read_text()
t = re.sub(r"\n\[profile\.release\][^\n]*(?:\n(?![ \t]*\[)[^\n]*)*", "\n", t)  # line-anchored: an array value is not a table (T19)
lvl = o if o in "0123" else f'"{o}"'
p.write_text(t.rstrip() + f'\n\n[profile.release]\nopt-level = {lvl}\nlto = "{l}"\ndebug = 2\n')
PYPROF

    # 5b. PROACTIVE MSRV SWEEP, ported from build_crates.sh -- without it this
    #     script works only on the newest toolchain.
    #
    #     Measured 2026-09-18: the git path recovered regex-automata and log at
    #     1.95.0, then recovered ZERO of 20 failing crates across seven corpus
    #     rows, every one of which is on an older toolchain. win.deltastealer at
    #     1.69.0 failed with "requires rustc 1.71.0 / 1.73 / 1.80" -- dev-deps
    #     newer than the compiler. build_crates.sh has solved this since August
    #     (its own comment names that exact sample); this script inherited none
    #     of it, because a git checkout resolves its own dependency tree and the
    #     tarball path's pinning never ran.
    #
    #     Gated on toolchain age for the same reason as the original: it costs a
    #     sparse-index request per locked package and crates.io asks for
    #     restraint.
    case "$RUSTC_VER" in
        1.[0-9].*|1.[0-6][0-9].*|1.7[0-9].*|1.8[0-4].*)  # <1.85: edition-2024 deps need the sweep (2026-09-28, rg-1.83)
            if timeout 300 rustup run "$RUSTC_VER" cargo generate-lockfile \
                    --manifest-path "$member/Cargo.toml" >>"$LOG" 2>&1 \
               && { [ -f "$gitdir/Cargo.lock" ] || [ -f "$member/Cargo.lock" ]; }; then
                lock="$gitdir/Cargo.lock"; [ -f "$lock" ] || lock="$member/Cargo.lock"
                sweep=$("$ROOT/.venv/bin/python" "$ROOT/builder/msrv_pin.py" \
                        --rustc "$RUSTC_VER" --lockfile "$lock" --era 2>>"$LOG")
                if [ -n "$sweep" ]; then
                    say "    MSRV sweep: pinning $(echo "$sweep" | wc -w) package(s)"
                    # Two passes and version-qualified specs, for the reasons
                    # build_crates.sh documents: `-p syn` is ambiguous once a tree
                    # holds two majors, pins interact (serde requires an exact
                    # serde_derive), and `name@version` does not exist before
                    # cargo ~1.61 -- which silently discarded every pin at 1.39.
                    for _ in 1 2; do
                        for pin in $sweep; do
                            # `name@have@want` -- one pin per locked occurrence.
                            # See build_crates.sh for why `have` is no longer
                            # guessed from the lockfile with `head -1`.
                            want="${pin##*@}"; rest="${pin%@*}"
                            have="${rest##*@}"; pname="${rest%@*}"
                            [ "$pname" = "$rest" ] && continue
                            [ "$have" = "$want" ] && continue
                            grep -q "^version = \"$have\"$" "$lock" 2>/dev/null || continue
                            for spec in "$pname@$have" "$pname:$have" "$pname"; do
                                if timeout 120 rustup run "$RUSTC_VER" cargo update \
                                        --manifest-path "$member/Cargo.toml" \
                                        --precise "$want" -p "$spec" >>"$LOG" 2>&1; then
                                    break
                                fi
                            done
                        done
                    done
                fi
            fi
            ;;
    esac

    # 5c. SAMPLE-VERSION PINNING (opt-in MATCHPLATE_PIN_FROM), as in build_crates.sh.
    #     This is also the fix for the caveat in the header: a repository's own
    #     Cargo.lock pins dependency versions the sample did not use.
    if [ -n "${MATCHPLATE_PIN_FROM:-}" ] && [ -f "$MATCHPLATE_PIN_FROM" ]; then
        timeout 300 rustup run "$RUSTC_VER" cargo generate-lockfile \
            --manifest-path "$member/Cargo.toml" >>"$LOG" 2>&1
        lock="$gitdir/Cargo.lock"; [ -f "$lock" ] || lock="$member/Cargo.lock"
        npin=0
        for _ in 1 2; do              # two passes: a pin can expose another
            pins=$(python3 - "$lock" "$MATCHPLATE_PIN_FROM" <<'PYPIN'
import re, sys, os
lock = open(sys.argv[1]).read() if os.path.exists(sys.argv[1]) else ""
want = {}
for line in open(sys.argv[2]):
    f = line.split()
    if len(f) >= 2:
        want.setdefault(f[0], set()).add(f[1])
def compat(a, b):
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
                want="${pin##*@}"; rest="${pin%@*}"; have="${rest##*@}"; pname="${rest%@*}"
                timeout 120 rustup run "$RUSTC_VER" cargo update --manifest-path "$member/Cargo.toml" \
                    --precise "$want" -p "$pname@$have" >>"$LOG" 2>&1 && npin=$((npin+1))
            done
        done
        say "    sample pin: $npin package(s) moved to the sample's versions"
    fi
    FEAT_ARGS=()
    [ -n "${features:-}" ] && FEAT_ARGS=(--features "$features")

    # 6. same rung ladder as build_crates.sh, same reason: --benches needs nightly
    built=0
    for targets in "--tests --examples --benches" "--tests --examples" "--tests" "--examples"; do
        if timeout 1800 rustup run "$RUSTC_VER" cargo build --release --target "$TARGET" \
                $targets "${FEAT_ARGS[@]}" --manifest-path "$member/Cargo.toml" >>"$LOG" 2>&1; then
            n=$(find "$gitdir" -path "*/target/$TARGET/release/*" -maxdepth 6 -type f -executable \
                     ! -name '*.so' ! -name '*.d' 2>/dev/null | wc -l)
            [ "$n" -eq 0 ] && continue
            built=1
            [ "$targets" != "--tests --examples --benches" ] && say "    (built with: $targets)"
            break
        fi
    done
    # salvage a partial build, as build_crates.sh does: a linked lib test is real
    # crate code even when a sibling target failed to compile
    n=$(find "$gitdir" -path "*/target/$TARGET/release/*" -maxdepth 6 -type f -executable \
             ! -name '*.so' ! -name '*.d' 2>/dev/null | wc -l)
    if [ "$built" = "0" ] && [ "$n" -gt 0 ]; then
        say "    (every rung failed, salvaging $n binaries)"; built=salvage
    fi

    if [ "$built" = "0" ]; then
        say "  BUILD-FAIL  $key (see $LOG)"; fail=$((fail+1))
    else
        mkdir -p "$WORK/out/$key"; c=0
        while IFS= read -r f; do
            cp "$f" "$WORK/out/$key/$(basename "$f")" && c=$((c+1))
            pdb="${f%.exe}.pdb"; [ -f "$pdb" ] && cp "$pdb" "$WORK/out/$key/"
        done < <(find "$gitdir" -path "*/target/$TARGET/release/*" -maxdepth 6 -type f -executable \
                      ! -name '*.so' ! -name '*.d' 2>/dev/null)
        if [ "$built" = "salvage" ]; then
            say "  SALVAGE $key  -> $c binaries (partial build)"
        else
            say "  OK    $key  -> $c binaries"
        fi
        ok=$((ok+1))
    fi
    # the clone dominates disk once target/ is gone; artifacts are what we keep
    rm -rf "$gitdir" "$tardir"
done < "$LIST"

say ""
say "built $ok crates, $fail failed"
say "artifacts: $(find "$WORK/out" -type f 2>/dev/null | wc -l) files in $WORK/out"

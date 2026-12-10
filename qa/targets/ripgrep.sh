# shellcheck shell=bash disable=SC2034
# A target spec: sourced by qa/build_target.sh, which reads the variables it sets.
# QA target: ripgrep 14.1.1
#
# Chosen because its dependency shape matches the corpus: regex-automata,
# aho-corasick, memchr, bstr, crossbeam, walkdir, termcolor, serde_json -- the
# same neighbourhood as elf.akira and win.cicada3301. It is pure Rust with default features (pcre2, the only C
# dependency, is opt-in), so it builds for windows-msvc with no Microsoft
# material, and it has nine workspace crates plus the binary, which is what
# makes the negative class large: 2178 own-code functions.
NAME=ripgrep
REPO=https://github.com/BurntSushi/ripgrep.git
TAG=14.1.1
RUSTC=1.95.0
TARGET=x86_64-pc-windows-msvc
PROFILE_OPT=3
PROFILE_LTO=off
BIN=rg.exe

prepare() {
    # Two upstream build settings have to go, and both are worth recording
    # because a malware sample could carry either.
    #
    # 1. `.cargo/config.toml` forces `+crt-static` on msvc, which links
    #    `libcmt.lib` -- Microsoft's *static* CRT. Our licence-clean environment
    #    supplies the dynamic CRT only (std's link line ends /defaultlib:msvcrt,
    #    which mingw's import library satisfies); there is no unencumbered
    #    substitute for libcmt. So a sample built with crt-static cannot be
    #    reproduced by this toolchain today -- a real limitation of the msvc
    #    chain, and worth checking the corpus for.
    #    Note this is also a config-directory pitfall:
    #    cargo reads .cargo/config.toml from the CURRENT directory, so it applies
    #    the moment we cd into the source tree.
    if [ -f .cargo/config.toml ]; then
        mv .cargo/config.toml .cargo/config.toml.matchplate-disabled
        echo "  disabled .cargo/config.toml (+crt-static -> needs libcmt.lib)"
    fi

    # 2. build.rs embeds a Windows application manifest with /MANIFEST:EMBED,
    #    which makes rust-lld shell out to mt.exe. The manifest only enables
    #    long-path support at runtime and has no effect on any function body, so
    #    dropping it does not change what we match.
    python3 - <<'PY'
import pathlib
p = pathlib.Path("build.rs")
t = p.read_text()
for s in ("/MANIFEST:EMBED", "/MANIFESTINPUT:"):
    t = "\n".join(
        ("    // matchplate qa: needs mt.exe, irrelevant to disassembly\n    // " + ln.strip())
        if s in ln and not ln.strip().startswith("//") else ln
        for ln in t.splitlines())
p.write_text(t + "\n")
PY
    echo "  disabled /MANIFEST:EMBED in build.rs"
}

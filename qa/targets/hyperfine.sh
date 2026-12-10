# shellcheck shell=bash disable=SC2034
# A target spec: sourced by qa/build_target.sh, which reads the variables it sets.
# QA target 2: hyperfine.
#
# Chosen as a deliberate contrast to ripgrep rather than a second sample of it.
# ripgrep's tree is regex-automata / aho-corasick / memchr / bstr -- table-driven
# automata code with very little error handling. hyperfine's is clap / serde /
# rand / statistical, which is argument parsing, deserialisation and float maths,
# and it carries `rand` -- the crate most common among Rust ransomware in
# Malpedia (10 families).
#
# The point of the contrast: everything measured about EH funclets so far comes
# from one binary. Funclet density is a function of how many droppable values
# are held across fallible calls, so a project whose control flow is dominated
# by Result-returning parse and I/O paths should sit at a different point than
# one dominated by automata stepping. If the funclet share is similar across the
# two, that is evidence it is a property of Rust-on-msvc rather than of ripgrep.
#
# Pure Rust on Windows at default features: the Windows-specific bits go through
# windows-sys, which ships its own import libraries (the msvc chain covers it).
NAME=hyperfine
REPO=https://github.com/sharkdp/hyperfine.git
TAG=v1.19.0
RUSTC=1.95.0
TARGET=x86_64-pc-windows-msvc
PROFILE_OPT=3
PROFILE_LTO=off
BIN=hyperfine.exe

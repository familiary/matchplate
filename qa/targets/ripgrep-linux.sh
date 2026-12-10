# shellcheck shell=bash disable=SC2034
# A target spec: sourced by qa/build_target.sh, which reads the variables it sets.
# QA target: ripgrep 14.1.1 on x86_64-unknown-linux-gnu
#
# The same source and version as targets/ripgrep.sh, deliberately. Every
# precision figure with a large negative class so far comes from windows-msvc
# (99.0% is-library, 4.5% of own code misfiltered), and the four ELF numbers we
# have come from malware whose own-code class is 3-5 functions. Building the
# same project for ELF is the only way to tell whether those msvc figures are a
# property of the pipeline or of the container -- MSVC PDB names carry
# monomorphisation in the path while legacy ELF names collapse every
# instantiation onto one string, which is the leading suspect for msvc's lower
# name accuracy (71.1% vs 77-91%).
#
# No prepare() needed: the crt-static and manifest settings in .cargo/config.toml
# and build.rs are both msvc-only, so the Linux build takes them as upstream
# ships them.
NAME=ripgrep-linux
REPO=https://github.com/BurntSushi/ripgrep.git
TAG=14.1.1
RUSTC=1.95.0
TARGET=x86_64-unknown-linux-gnu
PROFILE_OPT=3
PROFILE_LTO=off
BIN=rg

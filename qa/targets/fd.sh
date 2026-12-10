# shellcheck shell=bash disable=SC2034
# A target spec: sourced by qa/build_target.sh, which reads the variables it sets.
# QA target 3. Needed because every fitted funclet table is derived from
# ripgrep alone; testing a multi-project fit requires a project held out of it.
# fd is close to ripgrep in dependency shape (ignore/regex/globset) which makes
# it the conservative choice -- if a multi-project fit does not help here, it is
# unlikely to help on something more distant either.
NAME=fd
REPO=https://github.com/sharkdp/fd.git
TAG=v10.2.0
RUSTC=1.95.0
TARGET=x86_64-pc-windows-msvc
PROFILE_OPT=3
PROFILE_LTO=off
BIN=fd.exe

# shellcheck shell=bash disable=SC2034
# A target spec: sourced by qa/build_target.sh, which reads the variables it sets.
# QA target 4: serde/rayon/term, a different neighbourhood again, and a
# deliberately more distant test than fd for the multi-project fit.
NAME=tokei
REPO=https://github.com/XAMPPRocky/tokei.git
TAG=v12.1.2
RUSTC=1.95.0
TARGET=x86_64-pc-windows-msvc
PROFILE_OPT=3
PROFILE_LTO=off
BIN=tokei.exe

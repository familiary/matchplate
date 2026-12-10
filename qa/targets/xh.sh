# shellcheck shell=bash disable=SC2034
# A target spec: sourced by qa/build_target.sh, which reads the variables it sets.
# QA target: xh -- an HTTP client on the reqwest/hyper/tokio/rustls stack.
#
# Corroborates thanatos on the async+crypto neighbourhood malware leans
# on, but on windows-msvc -- 82.7% of the Rust corpus -- where thanatos had to be
# ELF. xh's tree is reqwest 0.12 -> hyper 1.x -> tokio, plus rustls over ring,
# i.e. the exact crates the mcrit-data feature refresh (tokio 0 -> 12,447 own
# symbols) was about.
#
# v0.25.3, not the latest: 0.26 moves to reqwest 0.13, whose `rustls` feature
# pulls aws-lc-rs/aws-lc-sys (a CMake C build we have never cross-compiled for
# msvc). 0.25.3's lockfile has ring 0.17.14 and no aws-lc; ring's C is known to
# build through the mingw-C / msvc-Rust split (build_target.sh).
#
# Benign FOSS: nothing to neuter. 1.95.0 opt3 ltooff reuses the existing msvc
# std donor and the build point of the ripgrep/hyperfine QA targets.
NAME=xh
REPO=https://github.com/ducaale/xh.git
TAG=v0.25.3
RUSTC=1.95.0
TARGET=x86_64-pc-windows-msvc
PROFILE_OPT=3
PROFILE_LTO=off
BIN=xh.exe

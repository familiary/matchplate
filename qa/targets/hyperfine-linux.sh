# shellcheck shell=bash disable=SC2034
# A target spec: sourced by qa/build_target.sh, which reads the variables it sets.
# Second ELF point, for the same reason.
source "$(dirname "${BASH_SOURCE[0]}")/hyperfine.sh"
NAME=hyperfine-linux
TARGET=x86_64-unknown-linux-gnu
BIN=hyperfine

# shellcheck shell=bash disable=SC2034
# A target spec: sourced by qa/build_target.sh, which reads the variables it sets.
# Second i686 point, so i686 classifier transfer can be tested at all: fitting
# and testing on the same binary measures separability, not portability.
source "$(dirname "${BASH_SOURCE[0]}")/hyperfine.sh"
NAME=hyperfine-i686
TARGET=i686-pc-windows-msvc

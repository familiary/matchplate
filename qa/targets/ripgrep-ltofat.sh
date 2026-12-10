# shellcheck shell=bash disable=SC2034
# A target spec: sourced by qa/build_target.sh, which reads the variables it sets.
# ripgrep at lto=fat. Tests whether the funclet share and the crate-locality
# result survive cross-crate LTO -- more inlining should cut the funclet count,
# and cross-crate optimisation should be the thing most likely to break the
# 92.2% layout locality.
source "$(dirname "${BASH_SOURCE[0]}")/ripgrep.sh"
NAME=ripgrep-ltofat
PROFILE_LTO=fat

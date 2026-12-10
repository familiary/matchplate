# shellcheck shell=bash disable=SC2034
# A target spec: sourced by qa/build_target.sh, which reads the variables it sets.
# hyperfine at lto=fat -- the fat control for the same program, so the off /
# thin / fat comparison is within-program rather than across ripgrep only.
source "$(dirname "${BASH_SOURCE[0]}")/hyperfine.sh"
NAME=hyperfine-ltofat
PROFILE_LTO=fat

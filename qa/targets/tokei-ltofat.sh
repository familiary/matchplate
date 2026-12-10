# shellcheck shell=bash disable=SC2034
# A target spec: sourced by qa/build_target.sh, which reads the variables it sets.
# Held-out profile-inference target (pre-registered 2026-09-30).
source "$(dirname "${BASH_SOURCE[0]}")/tokei.sh"
NAME=tokei-ltofat
PROFILE_LTO=fat

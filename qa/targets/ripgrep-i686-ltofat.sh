# shellcheck shell=bash disable=SC2034
# A target spec: sourced by qa/build_target.sh, which reads the variables it sets.
# Second i686 point for the classifier-transfer test. hyperfine-i686 could not
# serve: SMDA found only 1167 functions there against 2656 PDB symbols and 3001
# procedure ranges, and 100% of what it found had a symbol -- i.e. gap scanning
# contributed nothing, so the binary has no fragment population to test against.
# Recorded as an anomaly in UNNAMED.md; a different profile of the SAME project
# sidesteps it.
source "$(dirname "${BASH_SOURCE[0]}")/ripgrep.sh"
NAME=ripgrep-i686-ltofat
TARGET=i686-pc-windows-msvc
PROFILE_LTO=fat

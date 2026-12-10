# shellcheck shell=bash disable=SC2034
# A target spec: sourced by qa/build_target.sh, which reads the variables it sets.
# opt-level=z point for hyperfine, built for the profile-inference tests.
#
# The opt-level finding so far comes from one program: ripgrep, whose crate
# donor was aho-corasick. A second program with a different donor crate is what
# separates "crate donors read the opt-level axis" from "aho-corasick happens to
# suit ripgrep". optz is the cell where the axis separated most strongly, so it
# is the one worth reproducing.
source "$(dirname "${BASH_SOURCE[0]}")/hyperfine.sh"
NAME=hyperfine-optz
PROFILE_OPT=z

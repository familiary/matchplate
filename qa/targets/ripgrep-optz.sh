# shellcheck shell=bash disable=SC2034
# A target spec: sourced by qa/build_target.sh, which reads the variables it sets.
# opt-level=z point. The transfer test covered project, lto and rustc version
# but NOT opt-level -- and win.geckostealer, the one malware sample built at
# optz, is also the one where funclet detection found almost nothing (3.9% vs
# ~56%). That is either a property of min-size codegen or a detector that does
# not survive the opt-level axis, and those have opposite consequences.
source "$(dirname "${BASH_SOURCE[0]}")/ripgrep.sh"
NAME=ripgrep-optz
PROFILE_OPT=z

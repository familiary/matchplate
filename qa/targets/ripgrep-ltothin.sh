# shellcheck shell=bash disable=SC2034
# A target spec: sourced by qa/build_target.sh, which reads the variables it sets.
# ripgrep at lto=thin -- the cell nothing has ever measured.
#
# The profile grid has 12 cells (4 opt x 3 lto), but every donor set built
# before then carried 8: `thin` was added 2026-08-25 and no donor has been rebuilt
# since. So every lto marker we have was derived from off-vs-fat only, and the
# question this target exists to answer is what such a marker does when the
# sample is neither.
#
# Three outcomes, all informative:
#   fires the fat markers    -> the axis is really "LTO on/off" and thin is
#                               covered for free
#   fires the off markers    -> thin resembles no-LTO, same conclusion inverted
#   fires neither            -> the markers are cell-specific, thin is a blind
#                               spot, and donors must be rebuilt at 12 cells
#
# Ground truth by construction: we choose the profile, so unlike with malware
# samples there is nothing to infer.
source "$(dirname "${BASH_SOURCE[0]}")/ripgrep.sh"
NAME=ripgrep-ltothin
PROFILE_LTO=thin

# shellcheck shell=bash disable=SC2034
# A target spec: sourced by qa/build_target.sh, which reads the variables it sets.
# Held-out profile-inference target (pre-registered 2026-09-30): another rustc, non-default opt.
source "$(dirname "${BASH_SOURCE[0]}")/fd.sh"
NAME=fd-1.87-opts
RUSTC=1.87.0
PROFILE_OPT=s

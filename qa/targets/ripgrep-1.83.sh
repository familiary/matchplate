# shellcheck shell=bash disable=SC2034
# A target spec: sourced by qa/build_target.sh, which reads the variables it sets.
# ripgrep at rustc 1.83.0 -- win.funksec's toolchain, and old enough to test
# whether the funclet population is a property of recent rustc codegen.
source "$(dirname "${BASH_SOURCE[0]}")/ripgrep.sh"
NAME=ripgrep-1.83
RUSTC=1.83.0

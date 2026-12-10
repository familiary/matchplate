# hyperfine at lto=fat -- the fat control for the same program, so the off /
# thin / fat comparison is within-program rather than across ripgrep only.
source "$(dirname "${BASH_SOURCE[0]}")/hyperfine.sh"
NAME=hyperfine-ltofat
PROFILE_LTO=fat

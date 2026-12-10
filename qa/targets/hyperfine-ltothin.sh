# hyperfine at lto=thin. Second program for the thin measurement: ripgrep
# alone is n=1, and the whole point of that issue is that one program cannot
# support a rate.
source "$(dirname "${BASH_SOURCE[0]}")/hyperfine.sh"
NAME=hyperfine-ltothin
PROFILE_LTO=thin

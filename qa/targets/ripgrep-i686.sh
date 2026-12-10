# ripgrep for i686-pc-windows-msvc. THE hole in everything measured so far:
# i686 windows SEH is a different mechanism with no x64 funclet ABI, and i686 is
# 38% of the PE corpus).
source "$(dirname "${BASH_SOURCE[0]}")/ripgrep.sh"
NAME=ripgrep-i686
TARGET=i686-pc-windows-msvc

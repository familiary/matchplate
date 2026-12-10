# Second i686 point, so i686 classifier transfer can be tested at all: fitting
# and testing on the same binary measures separability, not portability.
source "$(dirname "${BASH_SOURCE[0]}")/hyperfine.sh"
NAME=hyperfine-i686
TARGET=i686-pc-windows-msvc

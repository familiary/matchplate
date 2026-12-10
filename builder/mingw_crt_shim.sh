#!/bin/bash
# Link with mingw-w64 gcc, but replace the startup objects rustc bundles in rustlib/<target>/lib (crt2.o, dllcrt2.o)
# with this system's own. Old toolchains (1.39.0 at least) bundle a crt2.o from an older mingw that references
# symbols the system's libmingw32/libmsvcrt no longer export (`_encode_pointer`, `__mingw_init_ehandler`, ...).
# Startup code is C runtime, never std, so it cannot carry or hide a std version marker.
#   CARGO_TARGET_<T>_LINKER=builder/mingw_crt_shim.sh   MINGW_TRIPLE=x86_64-w64-mingw32 | i686-w64-mingw32
T="${MINGW_TRIPLE:-x86_64-w64-mingw32}"; SYS="/usr/$T/lib"; args=()
for a in "$@"; do
  case "$a" in
    */rustlib/*-pc-windows-gnu/lib/crt2.o)    args+=("$SYS/crt2.o") ;;
    */rustlib/*-pc-windows-gnu/lib/dllcrt2.o) args+=("$SYS/dllcrt2.o") ;;
    *) args+=("$a") ;;
  esac
done
exec "$T-gcc" "${args[@]}"

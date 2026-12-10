#!/bin/bash
# Translate GNU-style -l flags for lld-link, so pre-1.42 rustc can link msvc.
#
# rustc up to 1.41 passed system libraries GNU-style on the windows-msvc link
# line -- `-ladvapi32 -lws2_32 -luserenv` -- because it drove link.exe through a
# gcc-like interface. lld-link in `-flavor link` mode does not accept `-l` at all
# and fails with "unable to find library -ladvapi32", so every msvc build on
# 1.39 through 1.42 dies at the link regardless of what the crates do. rustc
# switched to MSVC-style `advapi32.lib` around 1.42.
#
# This wrapper rewrites `-lNAME` to `NAME.lib` and forwards everything else
# unchanged. Used only for old toolchains, via CARGO_TARGET_<T>_LINKER.
#
# Nothing built through this is executed -- like the rest of the msvc
# stand-ins, it exists so the linker produces an image we can disassemble.
set -uo pipefail

args=()
for a in "$@"; do
    case "$a" in
        -l*)
            name="${a#-l}"
            case "$name" in
                *.lib) args+=("$name") ;;
                *)     args+=("${name}.lib") ;;
            esac
            ;;
        *) args+=("$a") ;;
    esac
done
exec rust-lld -flavor link "${args[@]}"

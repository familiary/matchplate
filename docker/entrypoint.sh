#!/bin/bash
# Prepare the runtime volumes, then run the command.
set -e
cd /opt/matchplate
for d in build logs out; do
    mkdir -p "$d" 2>/dev/null || true
    if ! [ -w "$d" ]; then
        echo "entrypoint: $PWD/$d is not writable by uid $(id -u). A bind mount" >&2
        echo "  must be owned by uid 1000 (or run with --user \$(id -u):\$(id -g))." >&2
        exit 1
    fi
done
# build/ is usually a volume. Seed the msvc support tree into it on first use;
# every windows-msvc link needs it, and without it they all fail.
# Checked after the copy, not assumed: an earlier version printed "seeded" when
# the copy had failed, because set -e does not fire inside an && chain.
if [ ! -f build/msvc/lib64/msvcrt.lib ]; then
    mkdir -p build/msvc
    cp -r .msvc-seed/. build/msvc/
    if [ ! -f build/msvc/lib64/msvcrt.lib ] || [ ! -f build/msvc/lib32/msvc_compat.obj ]; then
        echo "entrypoint: seeding build/msvc FAILED -- every msvc link would fail" >&2
        exit 1
    fi
    echo "entrypoint: seeded build/msvc from the image" >&2
fi
exec "$@"

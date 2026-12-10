#!/usr/bin/env python3
"""
Drop dev-dependencies that cannot be built, so the crate's own tests still can.

    prune_devdeps.py --manifest <dir>/Cargo.toml --offender stacker [--apply]
    prune_devdeps.py --manifest <dir>/Cargo.toml --from-log build.log --apply

## Why this exists

`msrv_pin.py` handles an old toolchain resolving a too-new dependency. This is a
different failure that looks the same from outside: the crate's *test harness*
pulls something we cannot build at all, and the crate's own code is collateral.

Measured case. `serde_json 1.0.128` -- carried by **21 of 58 Malpedia families**,
and contributing nothing at 10 of 11 build points -- has a dev-dependency on
`serde_stacker`, which pulls `stacker`, whose build script compiles
`src/arch/windows.c` and needs `windows.h`. There is no Windows SDK here, so the
whole test suite failed and the crate produced no reference code.

`serde_stacker` appears in serde_json exactly twice, both times in a **doc
comment**. Removing it yields **8 test binaries, ~9.5 MB** of serde_json
reference code.

## Why this is legitimate

The crate's library source is untouched: what changes is only which test harness
gets linked. That is already the project's stance elsewhere -- `merge.py` carries
a deny-list for harness crates (`libtest`, `criterion`, `proptest`, `trybuild`)
so their code never enters a reference family. Pruning a dev-dep we cannot build
is the same policy applied one step earlier.

What it does NOT do: touch `[dependencies]` or `[build-dependencies]`. A real
dependency that fails to build is a genuine gap in coverage for that crate, not
something to paper over -- removing it would change the crate's own code.

## How the offender is traced

Cargo resolves dev-dependencies for the whole package, not per test target, so
selecting individual tests does not avoid them (verified: every one of
serde_json's seven test targets failed while `stacker` was present). The direct
dev-dep responsible is therefore found from `cargo metadata`'s resolve graph, by
walking dev edges from the root package and asking which subtrees reach the
offender.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys


def metadata(manifest):
    out = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--manifest-path", manifest],
        capture_output=True, text=True)
    if out.returncode != 0:
        print("cargo metadata failed: %s" % out.stderr.strip().splitlines()[:1],
              file=sys.stderr)
        return None
    return json.loads(out.stdout)


def culprits(md, offender):
    """Direct dev-dependency names of the root whose subtree contains `offender`."""
    nodes = {n["id"]: n for n in (md.get("resolve") or {}).get("nodes", [])}
    pkgs = {p["id"]: p for p in md.get("packages", [])}
    roots = [m for m in md.get("workspace_members", [])]
    name_of = lambda pid: pkgs.get(pid, {}).get("name", "")

    def reaches(start, target, seen=None):
        seen = seen or set()
        if start in seen:
            return False
        seen.add(start)
        if name_of(start) == target:
            return True
        for d in nodes.get(start, {}).get("deps", []):
            if reaches(d["pkg"], target, seen):
                return True
        return False

    found = set()
    for root in roots:
        for d in nodes.get(root, {}).get("deps", []):
            kinds = {k.get("kind") for k in d.get("dep_kinds", [])}
            if "dev" not in kinds:
                continue          # never touch normal or build dependencies
            if reaches(d["pkg"], offender):
                found.add(name_of(d["pkg"]))
    return sorted(found)


def dev_dep_names(text):
    """Names declared under [dev-dependencies] (either spelling), and only those.

    strip_entries' inline-form regex matches `name = ...` ANYWHERE in the file, so
    it would happily delete a [dependencies] entry. The cargo-metadata path never
    handed it one, because culprits() filters on dep_kinds. The log path below has
    no resolve graph to filter with, so the guard has to live here: a real
    dependency that will not build is a genuine coverage gap, and removing it
    would change the crate's own code.
    """
    names, cur = set(), None
    for line in text.splitlines():
        s = line.strip()
        m = re.match(r"^\[([^\]]+)\]\s*$", s)
        if m:
            cur = m.group(1)
            # [dev-dependencies.foo] declares foo itself
            dm = re.match(r"^(?:[\w.-]+\.)?dev-dependencies\.([\w.-]+)$", cur)
            if dm:
                names.add(dm.group(1))
            continue
        if cur and re.match(r"^(?:[\w.-]+\.)?dev-dependencies$", cur):
            km = re.match(r'^([\w.-]+|"[^"]+")\s*=', s)
            if km:
                names.add(km.group(1).strip('"'))
    return names


def culprits_from_log(log_text, root_name):
    """Direct dependencies of the root, read out of cargo's own error chain.

    On an old toolchain `cargo metadata` is not available for this: cargo 1.39
    cannot PARSE a modern crate's manifest at all -- `supported edition values are
    2015 or 2018, but 2021 is unknown` -- so it cannot build a resolve graph that
    contains one, and culprits() returns nothing exactly where it is needed most.

    But cargo prints the chain itself:

        required by package `crossbeam-deque v0.8.3`
          ... which is depended on by `rayon v1.5.3`
          ... which is depended on by `criterion v0.3.0`
          ... which is depended on by `base64 v0.11.0 (/path/to/base64-0.11.0)`

    The last entry is the root; the one immediately above it is the root's direct
    dependency -- here `criterion`, a bench-only dev-dep whose whole modern
    subtree disappears with it. A chain of length one means the offender is itself
    a direct dependency.
    """
    pkg = re.compile(r"`([A-Za-z0-9_.+-]+) v[^`]*`")
    # The unsatisfiable requirement is named on the error line ABOVE the chain:
    #   error: failed to select a version for the requirement `crossbeam-utils = "^0.8"`
    # It is what we need when the chain has length one -- i.e. when the root
    # itself is the only package listed, so the requirement is a DIRECT
    # dependency and there is no intermediary to name. Without this a length-one
    # chain yielded the root's own name, which is never a dev-dep of itself:
    # measured on aes-gcm-siv 0.3.0 at 1.39.0, traced as "aes-gcm-siv" and
    # correctly refused by the dev-dep guard, but the real answer was `aes`.
    reqre = re.compile(r"failed to select a version for the requirement "
                       r"`([A-Za-z0-9_.+-]+)")
    chains, cur, req, cur_req = [], [], None, None

    def close():
        if cur:
            chains.append((cur, cur_req))

    for line in log_text.splitlines():
        s = line.strip()
        rm = reqre.search(s)
        if rm:
            req = rm.group(1)
        if s.startswith("required by package"):
            close()
            m = pkg.search(s)
            cur = [m.group(1)] if m else []
            cur_req = req
        elif s.startswith("... which is depended on by") and cur:
            m = pkg.search(s)
            if m:
                cur.append(m.group(1))
        elif cur and s and not s.startswith("..."):
            close()
            cur, cur_req = [], None
    close()

    found = set()
    for ch, ch_req in chains:
        if not ch:
            continue
        # Trust the printed root only if it is the crate we are building; a chain
        # that never reaches it tells us nothing about which of OUR deps to drop.
        if ch[-1] != root_name:
            continue
        if len(ch) >= 2:
            found.add(ch[-2])
        elif ch_req:
            found.add(ch_req)
    return sorted(found)


def strip_entries(text, names):
    """Remove `name = ...` lines and `[dev-dependencies.name]` tables."""
    removed = []
    for n in names:
        esc = re.escape(n)
        # table form: [dev-dependencies.serde_stacker] ... up to the next table
        # up to the next line that OPENS a table -- not the next `[`, which may be an inline
        # array (`features = [...]`): that left a bare array behind and corrupted clap 3.1.3's
        # manifest
        new = re.sub(r"\n\[dev-dependencies\.%s\][^\n]*(?:\n(?![ \t]*\[)[^\n]*)*" % esc, "\n", text)
        if new != text:
            removed.append(n)
            text = new
            continue
        # inline form, inside a [dev-dependencies] block: name = "1.0" / { ... }
        new = re.sub(r"(?m)^\s*%s\s*=\s*(\{[^\n]*\}|\"[^\"]*\"|[^\n]*)\n" % esc, "", text)
        if new != text:
            removed.append(n)
            text = new
    return text, removed


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--offender",
                    help="package that will not build, e.g. stacker")
    ap.add_argument("--from-log", action="append", default=None, metavar="FILE",
                    help="cargo output to read the dependency chain out of, for "
                         "old toolchains where `cargo metadata` cannot parse a "
                         "modern manifest and so has no resolve graph to walk. "
                         "Repeatable, and usually needs to be: the chain is "
                         "printed by `cargo update` during the pin sweep and "
                         "lands in the run log, while the failing rung's own "
                         "attempt log carries only the download error. Reading "
                         "several is safe because a chain is only used when its "
                         "root is the crate being built.")
    ap.add_argument("--apply", action="store_true",
                    help="rewrite the manifest; otherwise just report")
    args = ap.parse_args(argv)
    if not args.offender and not args.from_log:
        ap.error("give --offender, --from-log, or both")

    text = open(args.manifest).read()
    declared = dev_dep_names(text)
    root_name = None
    rm = re.search(r'(?m)^\s*name\s*=\s*"([^"]+)"', text)
    if rm:
        root_name = rm.group(1)

    names = []
    if args.offender:
        md = metadata(args.manifest)
        if md is not None:
            names = culprits(md, args.offender)
        if not names and args.offender in declared:
            names = [args.offender]      # a direct dev-dep with no intermediary
    if not names and args.from_log and root_name:
        chunks = []
        for path in args.from_log:
            try:
                chunks.append(open(path, errors="replace").read())
            except OSError as e:
                print("cannot read %s: %s" % (path, e), file=sys.stderr)
        if not chunks:
            return 2
        traced = culprits_from_log("\n".join(chunks), root_name)
        # ONLY dev-dependencies, and say what was refused rather than dropping it
        names = [n for n in traced if n in declared]
        refused = [n for n in traced if n not in declared]
        if refused:
            print("not dev-dependencies, left alone: %s" % " ".join(refused),
                  file=sys.stderr)
    if not names:
        print("no dev-dependency to drop (offender=%s, logs=%s)"
              % (args.offender, ",".join(args.from_log or [])), file=sys.stderr)
        return 1

    new, removed = strip_entries(text, names)
    if not removed:
        print("found %s but could not edit the manifest" % ", ".join(names),
              file=sys.stderr)
        return 1
    if args.apply:
        open(args.manifest, "w").write(new)
    print(" ".join(removed))
    return 0


if __name__ == "__main__":
    sys.exit(main())

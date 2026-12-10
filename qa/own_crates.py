#!/usr/bin/env python3
"""
Derive a QA target's *own* crate namespaces from its workspace manifest.

`verify_precision.py --own-crates` needs the list of namespaces that are the
target's own code rather than a third-party dependency. On malware that list is
found by hand (`akira_v2`, `random_survivor`, `win_enc`). On a project we build
ourselves it is written down: the root package plus every workspace member.

Why this makes a self-built target worth the trouble: cargo rewrites `path`
dependencies to registry dependencies only when *publishing*, so a workspace
built from its own git tree embeds its members as local paths, and `rustfp` --
which recovers crates from `index.crates.io-<hash>/<name>-<ver>/` paths -- does
not list them. That is exactly what happens with malware's own crates, so the
reference set covers the third-party dependencies and nothing else, and the
project's own code becomes a large, exactly delimited negative class.

Measured on ripgrep 14.1.1: 2178 own-code functions against 5-11 in the four
symbol-carrying Malpedia samples.
"""

from __future__ import annotations

import argparse
import glob
import os
import sys


def _package_name(manifest_path):
    """[package] name = "..." without requiring a TOML parser on the path."""
    in_package = False
    for line in open(manifest_path, encoding="utf-8", errors="replace"):
        s = line.strip()
        if s.startswith("["):
            in_package = s.startswith("[package]")
            continue
        if in_package and s.startswith("name"):
            _, _, val = s.partition("=")
            return val.strip().strip('"\'')
    return None


def own_crates(root):
    """{namespace} for the root package and every workspace member."""
    names = set()
    root_manifest = os.path.join(root, "Cargo.toml")
    n = _package_name(root_manifest)
    if n:
        names.add(n)

    # [workspace] members = [ "crates/foo", ... ], possibly with globs.
    members, in_members = [], False
    for line in open(root_manifest, encoding="utf-8", errors="replace"):
        s = line.strip()
        if s.startswith("members"):
            in_members = True
            s = s.partition("=")[2].strip()
        elif s.startswith("[") and in_members:
            in_members = False
        if not in_members:
            continue
        for tok in s.replace("[", " ").replace("]", " ").split(","):
            tok = tok.strip().strip('"\'')
            if tok:
                members.append(tok)
            if "]" in s:
                in_members = False

    for m in members:
        for path in glob.glob(os.path.join(root, m, "Cargo.toml")):
            n = _package_name(path)
            if n:
                names.add(n)

    # A binary target's namespace is the *target* name, not the package name:
    # ripgrep's `rg` binary compiles as `rg::…`, not `ripgrep::…`. Take every
    # [[bin]] name too, and the src/bin/*.rs stems.
    for line in open(root_manifest, encoding="utf-8", errors="replace"):
        s = line.strip()
        if s.startswith("name") and "=" in s:
            names.add(s.partition("=")[2].strip().strip('"\''))
    for p in glob.glob(os.path.join(root, "src", "bin", "*.rs")):
        names.add(os.path.splitext(os.path.basename(p))[0])

    return {n.replace("-", "_").lower() for n in names if n}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("root", help="path to the target's source tree")
    args = ap.parse_args(argv)
    names = sorted(own_crates(args.root))
    if not names:
        print("no own crates derived -- check the manifest", file=sys.stderr)
        return 1
    print(",".join(names))
    return 0


if __name__ == "__main__":
    sys.exit(main())

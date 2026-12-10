#!/usr/bin/env python3
"""
Ingest reference binaries into MCRIT with the matchplate naming scheme, then
optionally match a sample against them.

Naming:
    family    lib.rust.<crate>        (lib.rust.std for the toolchain)
    version   crate semver
    component <rustc>-<triple>-<profile>
    is_library True

Per-crate families keep `filterToFamilyCount` meaningful while making
toolchain/target/profile a filterable component rather than a family explosion.

Expects the layout produced by builder/build_crates.sh:
    <refdir>/out/<crate>-<version>/<binaries...>
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

RE_CRATE_DIR = re.compile(r"^(?P<name>.+)-(?P<version>\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.]+)?)$")


def iter_refs(refdir):
    out = os.path.join(refdir, "out")
    for d in sorted(os.listdir(out)):
        m = RE_CRATE_DIR.match(d)
        if not m:
            continue
        cdir = os.path.join(out, d)
        for f in sorted(os.listdir(cdir)):
            fp = os.path.join(cdir, f)
            # Companion PDBs and cached SMDA reports sit alongside the binaries;
            # only yield things that are actually loadable images, or SMDA tries
            # to disassemble a .pdb and logs an error per file.
            if f.endswith((".pdb", ".smda", ".smda.gz", ".part", ".d")):
                continue
            try:
                with open(fp, "rb") as fh:
                    magic = fh.read(4)
            except OSError:
                continue
            if not (magic[:2] == b"MZ" or magic == b"\x7fELF"):
                continue
            yield m.group("name"), m.group("version"), fp


def ingest(client, refdir, component, limit=0, verbose=True):
    from symbols_pe import collect, label_report, RE_PLACEHOLDER
    from smda.Disassembler import Disassembler

    dis = Disassembler()
    stats = {"submitted": 0, "skipped": 0, "failed": 0, "functions": 0, "named": 0}
    for i, (crate, version, path) in enumerate(iter_refs(refdir), 1):
        if limit and stats["submitted"] >= limit:
            break
        family = f"lib.rust.{crate}"
        try:
            data = open(path, "rb").read()
            sha = hashlib.sha256(data).hexdigest()
            if client.getSampleBySha256(sha) is not None:
                stats["skipped"] += 1
                continue
            report = dis.disassembleFile(path)
            # PE needs post-hoc naming; ELF is handled by SMDA itself.
            if data[:2] == b"MZ":
                syms, sstats = collect(path)
                label_report(report, syms, sstats.get("proc_ranges"))
            report.family = family
            report.version = version
            report.is_library = True
            n_fns = len(list(report.getFunctions()))
            n_named = sum(1 for f in report.getFunctions()
                          if f.function_name and not RE_PLACEHOLDER.match(f.function_name))
            # addReport's annotation says Tuple[SampleEntry, Optional[str]] but
            # addBinarySample with the same annotation returns a bare job-id str,
            # so accept either shape rather than trusting the signature.
            res = client.addReport(report)
            job = res[1] if isinstance(res, tuple) and len(res) == 2 else res
            if isinstance(job, str):
                client.awaitResult(job)
            smp = client.getSampleBySha256(sha)
            if smp is None:
                stats["failed"] += 1
                continue
            client.modifySample(smp.sample_id, family_name=family, version=version,
                                component=component, is_library=True)
            stats["submitted"] += 1
            stats["functions"] += n_fns
            stats["named"] += n_named
            if verbose:
                print(f"  [{i}] {family:28s} {version:10s} "
                      f"{os.path.basename(path)[:28]:30s} fns={n_fns:5d} named={n_named:5d}",
                      flush=True)
        except Exception as exc:
            stats["failed"] += 1
            print(f"  [{i}] {path}: FAILED {type(exc).__name__}: {exc}", file=sys.stderr)
    return stats


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", default=os.environ.get("MCRIT_SERVER", "http://127.0.0.1:8010"))
    ap.add_argument("--refdir", required=True)
    ap.add_argument("--component", required=True,
                    help="<rustc>-<triple>-<profile>, e.g. 1.70.0-x86_64-unknown-linux-gnu-release")
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args(argv)

    from mcrit.client.McritClient import McritClient
    from mcrit_wait import guard  # awaitResult with stall/timeout limits
    client = guard(McritClient(mcrit_server=args.server))

    print(f"=== ingesting {args.refdir} as component {args.component} ===")
    st = ingest(client, args.refdir, args.component, args.limit)
    print(json.dumps(st, indent=2))
    return 0


if __name__ == "__main__":
    from mcrit_wait import exit_on_stall
    sys.exit(exit_on_stall(main)())

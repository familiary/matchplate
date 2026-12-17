#!/usr/bin/env python3
"""
Score each profile-variant std donor against a sample: comparative profile inference.

Ingests every donor as its own family (`probe.std.<opt>_<lto>`), matches the
sample once, and reports how many of the sample's functions each donor claims.
The best-scoring donor's profile is the inferred profile.

This is the method that was adopted after the threshold approach failed to
generalise. It is inherently program-relative -- it compares the sample against
alternative builds of the *same* code -- which is exactly the property the
feature-threshold approach lacked.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys

RE_CELL = re.compile(r"^opt[23sz]_lto(off|thin|fat)$")    # probe_optlevel.CELLS
NOT_BINARY = (".pdb", ".smda", ".smda.gz", ".log")


def donor_cells(root):
    """[(cell, binary path)] for the std donor dir, one binary per profile cell.

    Only profile-cell directories count: the donor dir also holds build_logs/, whose
    first .log file was once disassembled as a "probe.std.build_logs" donor. Within a
    cell, SMDA caches (.smda.gz), PDBs and logs are skipped, and the choice is sorted so
    it does not depend on directory order.
    """
    out = []
    for cell in sorted(os.listdir(root)):
        d = os.path.join(root, cell)
        if not RE_CELL.match(cell) or not os.path.isdir(d):
            continue
        binaries = sorted(f for f in os.listdir(d)
                          if not f.endswith(NOT_BINARY) and os.path.isfile(os.path.join(d, f)))
        if binaries:
            out.append((cell, os.path.join(d, binaries[0])))
    return out

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "consumers", "smda_mcrit"))


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--donors", required=True, help="dir of <profile>/<binary> probes")
    ap.add_argument("--sample", required=True)
    ap.add_argument("--server", default=os.environ.get("MCRIT_SERVER", "http://127.0.0.1:8010"))
    ap.add_argument("--component", default="donor-probe")
    args = ap.parse_args(argv)

    from mcrit.client.McritClient import McritClient
    from smda.Disassembler import Disassembler
    from symbols_pe import collect, label_report, RE_PLACEHOLDER

    from mcrit_wait import guard  # awaitResult with stall/timeout limits
    import funclets
    client = guard(McritClient(mcrit_server=args.server))
    dis = Disassembler()
    drop_funclets = funclets.probe_drop_enabled()
    dropped = []        # funclets removed per donor ingested here

    print("=== ingesting donor probes ===")
    for prof, path in donor_cells(args.donors):
        data = open(path, "rb").read()
        sha = hashlib.sha256(data).hexdigest()
        family = f"probe.std.{prof}"
        if client.getSampleBySha256(sha) is not None:
            print(f"  {family:28s} already present")
            continue
        report = dis.disassembleFile(path)
        if data[:2] == b"MZ":
            syms, st = collect(path)
            label_report(report, syms, st.get("proc_ranges"))
        if drop_funclets:
            dropped.append(funclets.drop_from_report(report, path))
        report.family, report.version, report.is_library = family, prof, True
        res = client.addReport(report)
        job = res[1] if isinstance(res, tuple) and len(res) == 2 else res
        if isinstance(job, str):
            client.awaitResult(job)
        smp = client.getSampleBySha256(sha)
        if smp:
            client.modifySample(smp.sample_id, family_name=family, version=prof,
                                component=args.component, is_library=True)
        n = len(list(report.getFunctions()))
        named = sum(1 for f in report.getFunctions()
                    if f.function_name and not RE_PLACEHOLDER.match(f.function_name))
        print(f"  {family:28s} {n:5d} fns, {named:5d} named")

    data = open(args.sample, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    smp = client.getSampleBySha256(sha)
    if smp is None:
        report = dis.disassembleFile(args.sample)
        if drop_funclets:
            print("  funclets removed: %d from the sample, %d from %d donor(s) ingested here"
                  " (MATCHPLATE_PROBE_FUNCLETS=keep keeps them)"
                  % (funclets.drop_from_report(report, args.sample), sum(dropped), len(dropped)))
        report.family, report.version, report.is_library = "sample.under.test", "0", False
        res = client.addReport(report)
        job = res[1] if isinstance(res, tuple) and len(res) == 2 else res
        if isinstance(job, str):
            client.awaitResult(job)
        smp = client.getSampleBySha256(sha)
    elif drop_funclets and dropped:
        print("  funclets removed: %d from %d donor(s) ingested here (sample already present)"
              % (sum(dropped), len(dropped)))

    print(f"\n=== matching sample {sha[:8]}… (id {smp.sample_id}) ===")
    job = client.requestMatchesForSample(smp.sample_id, force_recalculation=True)
    res = client.awaitResult(job)
    rd = res.toDict() if hasattr(res, "toDict") else res

    rows = []
    for s in ((rd.get("matches") or {}).get("samples") or []):
        fam = s.get("family") or ""
        if not fam.startswith("probe.std."):
            continue
        mt = (s.get("matched") or {}).get("functions") or {}
        by = (s.get("matched") or {}).get("bytes") or {}
        rows.append((fam.replace("probe.std.", ""), mt.get("library", 0),
                     mt.get("pichashes", 0), by.get("unweighted", 0)))
    # Rank by PicHash, not by MinHash function count. PicHash is byte-faithful,
    # so it is far more profile-sensitive: on elf.krustyloader the function count
    # separated the best cell from the worst by only 370 vs 289 (+28%), while
    # PicHash separated lto=fat from lto=off by 242 vs 38 -- a factor of six.
    # MinHash's fuzziness, which makes it good at matching, makes it a poor
    # discriminator here.
    rows.sort(key=lambda r: (-r[2], -r[1]))
    print(f"\n  {'profile':14s} {'pichash':>9s} {'fns matched':>12s} {'bytes':>12s}")
    for prof, fns, pic, byt in rows:
        print(f"  {prof:14s} {pic:9d} {fns:12d} {byt:12.0f}")
    if rows:
        best = rows[0]
        print(f"\n  INFERRED PROFILE: {best[0]}  "
              f"({best[2]} pichash / {best[1]} minhash matches)")
        if len(rows) > 1:
            margin = 100.0 * (rows[0][2] - rows[1][2]) / max(rows[1][2], 1)
            print(f"  PicHash margin over runner-up ({rows[1][0]}): {margin:+.1f}%")
            if margin < 10:
                # The std arm's own bar (10%); the final verdict uses the crate arm's 2%
                # when a crate donor links (run_sample.sh step 3b).
                print("  -> std-arm margin under 10%: low confidence on this arm alone")
        # The lto axis is usually the crisper of the two; report it separately.
        fat = max((r[2] for r in rows if r[0].endswith("ltofat")), default=0)
        off = max((r[2] for r in rows if r[0].endswith("ltooff")), default=0)
        if fat and off:
            ratio = fat / off if off else 0
            axis = "fat" if fat > off else "off"
            print(f"  lto axis: best fat={fat} vs best off={off} "
                  f"-> lto={axis} ({ratio:.1f}x)")
    return 0


if __name__ == "__main__":
    from mcrit_wait import exit_on_stall
    sys.exit(exit_on_stall(main)())

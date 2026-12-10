#!/usr/bin/env python3
"""
Read and write cached SMDA reports, transparently gzipped.

SMDA reports are JSON and compress about **9.1x** at `gzip -6` (measured on an
81 MB report: 1.3 s to compress, 0.31 s to read back, against ~13 s to
disassemble the binary it describes). They are also the bulk of this project's
disk: 28.4 GB across 1792 reports before this landed, against 7.7 GB of actual
reference binaries.

`gzip -9` was measured too and rejected -- 9.7x for five times the CPU.

## Why a shared module

Five call sites had grown the same three lines independently (`merge.py`,
`match_sample.py`, `verify_precision.py`, `propagate_crates.py`,
`corpus_funclets.py`, plus `probe_optlevel.py`), each computing `path + ".smda"`
and calling `SmdaReport.fromFile`. Compression has to be transparent at every one
of them or a stale plain-text cache silently shadows a compressed one.

## Compatibility

`load()` accepts either form and prefers whichever exists, so caches written
before 2026-08-20 keep working and no rebuild is needed. `save()` always writes
`.gz`. `deploy/compress_caches.py` converts an existing tree.
"""

from __future__ import annotations

import gzip
import json
import os
import sys

_STALE_SEEN = 0
LEVEL = 6


def suffixes(path):
    """The plain and gzipped names for a nominal cache path, in that order.

    Accepts a path given either way, so `--smda-cache foo.smda` still finds
    `foo.smda.gz` and vice versa.
    """
    plain = path[:-3] if path.endswith(".gz") else path
    return plain, plain + ".gz"


def resolve(path):
    """The cache file that actually exists for this nominal path, or None.

    Prefers the compressed form: after a migration both may briefly coexist, and
    the compressed one is the current truth.
    """
    plain, gz = suffixes(path)
    if os.path.exists(gz):
        return gz
    if os.path.exists(plain):
        return plain
    return None


def sample_cache(sample_path):
    """Nominal cache path for a SAMPLE's report: build/sample_smda/<sha8>.smda.

    Never next to the sample: that put derived files beside malware, in a directory
    meant to be read-only. Reference
    binaries keep theirs beside them, under build/. An existing cache beside the sample,
    from before this rule, is still read.
    """
    import hashlib
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    with open(sample_path, "rb") as fh:
        sha8 = hashlib.sha256(fh.read()).hexdigest()[:8]
    d = os.path.join(root, "build", "sample_smda")
    os.makedirs(d, exist_ok=True)
    new = os.path.join(d, sha8 + ".smda")
    legacy = sample_path + ".smda"
    if resolve(new) is None and resolve(legacy) is not None:
        return legacy
    return new


def _running_smda_version():
    try:
        import importlib.metadata as md
        return md.version("smda")
    except Exception:                              # noqa: BLE001
        return None


def load(path, require_version=True):
    """SmdaReport from a cache in either form, or None if absent, corrupt or STALE.

    Corruption is treated as absence on purpose: a report killed mid-write is
    unreadable, and the caller's fallback is to disassemble again, which is
    correct and only costs time.

    A cache written by a DIFFERENT SMDA is treated the same way, and that is the
    important part. Every report already records `smda_version`; this function
    simply never looked at it, so after the 4.4.4 -> 4.5.0 bump on 2026-09-08
    every one of 3637 cached reports would have been served as current while
    carrying hashes SMDA no longer produces. That is not hypothetical: 4.5.0's
    jump-table fix (smda#247) changes `pic_hash` for 3.5-14.9% of x86_64 and
    13.5% of i686 functions, because 4.4.4 absorbed a spurious trailing
    instruction into many bodies. Mixing hash generations is silent
    corruption, and the escaper version does not detect it.

    Ignoring a stale cache costs one re-disassembly and makes the staleness
    self-healing, which is why this is preferred to remembering to delete caches
    after a bump. Set MATCHPLATE_ALLOW_STALE_CACHE=1 (or pass
    require_version=False) to read an old cache deliberately -- forensic
    comparison across versions needs exactly that.
    """
    from smda.common.SmdaReport import SmdaReport

    found = resolve(path)
    if found is None:
        return None
    try:
        if found.endswith(".gz"):
            with gzip.open(found, "rt", encoding="utf-8") as fh:
                report = SmdaReport.fromDict(json.load(fh))
        else:
            report = SmdaReport.fromFile(found)
    except Exception as exc:
        print("  (unreadable cache %s: %s)" % (os.path.basename(found), exc),
              file=sys.stderr)
        return None

    if require_version and os.environ.get("MATCHPLATE_ALLOW_STALE_CACHE") != "1":
        running = _running_smda_version()
        cached = getattr(report, "smda_version", None)
        if running and cached and str(cached) != str(running):
            global _STALE_SEEN
            _STALE_SEEN += 1
            if _STALE_SEEN <= 3:
                print("  (cache %s written by smda %s, running %s -- ignoring, "
                      "will re-disassemble)"
                      % (os.path.basename(found), cached, running), file=sys.stderr)
            elif _STALE_SEEN == 4:
                print("  (further stale-cache notices suppressed)", file=sys.stderr)
            return None
    return report


def stale_seen():
    """How many caches this process skipped as version-mismatched."""
    return _STALE_SEEN


def save(report, path):
    """Write `report` compressed, atomically. Returns the path written or None.

    Atomic because merge.py already carried a comment about corrupt caches from
    being killed mid-write: writing to a sibling temp file and renaming means a
    kill leaves either the old cache or the new one, never half of one.
    """
    _plain, gz = suffixes(path)
    tmp = gz + ".part"
    try:
        with gzip.open(tmp, "wt", encoding="utf-8", compresslevel=LEVEL) as fh:
            json.dump(report.toDict(), fh)
        os.replace(tmp, gz)
    except OSError as exc:
        print("  (cache write failed for %s: %s)" % (os.path.basename(path), exc),
              file=sys.stderr)
        try:
            os.unlink(tmp)
        except OSError:
            pass
        return None
    return gz

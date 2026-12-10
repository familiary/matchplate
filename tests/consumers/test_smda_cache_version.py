#!/usr/bin/env python3
"""The SMDA cache must not serve a report written by a different SMDA.

    .venv/bin/python tests/consumers/test_smda_cache_version.py

Every cached report has always carried `smda_version`; `load()` simply never
looked at it. So the 4.4.4 -> 4.5.0 bump on 2026-09-08 would have served all 3637
cached reports as current while carrying hashes SMDA no longer produces -- 4.5.0's
jump-table fix changes pic_hash for 3.5-14.9% of x86_64 and 13.5% of i686
functions. Mixing hash generations is silent corruption, and
the escaper-version constant does not detect it.
"""
import gzip
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__)))), "consumers", "smda_mcrit"))
import smda_cache  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


REAL = ("build/donor_probe_broad/1.80.1-x86_64-pc-windows-msvc/"
        "opts_ltooff/donor.exe.smda")


def write_cache(dirpath, version):
    """A cache tagged with `version`, derived from a REAL report.

    Hand-writing the dict does not work -- SmdaReport.fromDict rejects an
    incomplete one with "serialized report is incomplete", and then load()
    returns None for the WRONG REASON, which made the stale-cache assertion pass
    while proving nothing. Round-tripping a real report keeps it complete.
    """
    import gzip as _gz, json as _json
    src = os.path.join(ROOT, REAL)
    r = smda_cache.load(src, require_version=False)
    if r is None:
        return None
    d = r.toDict()
    d["smda_version"] = version
    p = os.path.join(dirpath, "x.exe.smda")
    with _gz.open(p + ".gz", "wt", encoding="utf-8") as fh:
        _json.dump(d, fh)
    return p


def check(name, cond):
    print(("  PASS  " if cond else "  FAIL  ") + name)
    return bool(cond)


def main():
    import importlib.metadata as md
    running = md.version("smda")
    ok = True
    d = tempfile.mkdtemp()

    same = write_cache(d, running)
    if same is None:
        print("  SKIP  no real cache at %s -- cannot build fixtures" % REAL)
        return 0
    ok &= check("a cache from the RUNNING version is served",
                smda_cache.load(same) is not None)

    d2 = tempfile.mkdtemp()
    other = write_cache(d2, "0.0.1-not-a-real-version")
    os.environ.pop("MATCHPLATE_ALLOW_STALE_CACHE", None)
    ok &= check("a cache from a DIFFERENT version is refused",
                smda_cache.load(other) is None)
    ok &= check("require_version=False reads it anyway (forensics)",
                smda_cache.load(other, require_version=False) is not None)

    os.environ["MATCHPLATE_ALLOW_STALE_CACHE"] = "1"
    ok &= check("MATCHPLATE_ALLOW_STALE_CACHE=1 reads it anyway",
                smda_cache.load(other) is not None)
    os.environ.pop("MATCHPLATE_ALLOW_STALE_CACHE")

    ok &= check("an absent cache is still None",
                smda_cache.load(os.path.join(d, "nope.smda")) is None)
    ok &= check("skipped caches are counted", smda_cache.stale_seen() >= 1)

    print("\n" + ("all checks passed" if ok else "FAILURES ABOVE"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

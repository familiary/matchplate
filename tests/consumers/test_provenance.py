#!/usr/bin/env python3
"""Regression tests for consumers/smda_mcrit/provenance.py.

    .venv/bin/python tests/consumers/test_provenance.py

The stamp exists so a result can be audited without re-running it. Three
properties have to hold, and the third is the one that makes it safe to add to
every writer: a provenance block that cannot be built must never lose the
measurement it describes.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__)))), "consumers", "smda_mcrit"))
import provenance  # noqa: E402


class Stub:
    def __init__(self, rows): self.rows = rows
    def getSamples(self): return self.rows


class Boom:
    def getSamples(self): raise RuntimeError("server down")


def check(name, cond):
    print(("  PASS  " if cond else "  FAIL  ") + name)
    return bool(cond)


def main():
    ok = True
    dirty = Stub([{"family": "lib.rust.std", "is_library": True},
                  {"family": "probe.std.opt3_ltooff", "is_library": True},
                  {"family": "probe.crate.base64.optz_ltofat", "is_library": True},
                  {"family": "win.sample", "is_library": False}])
    s = provenance.stamp(dirty)
    ok &= check("counts probe samples", s["corpus"]["probe_samples"] == 2)
    ok &= check("names the probe families",
                set(s["corpus"]["probe_families"]) ==
                {"probe.std.opt3_ltooff", "probe.crate.base64.optz_ltofat"})
    ok &= check("warns when probes are present", "WARNING" in s)
    ok &= check("the warning says the figure is inflated",
                "INFLATED" in s.get("WARNING", ""))
    ok &= check("separates library from non-library families",
                len(s["corpus"]["library_families"]) == 3
                and "win.sample" not in s["corpus"]["library_families"])
    ok &= check("records total samples", s["corpus"]["samples"] == 4)

    clean = provenance.stamp(Stub([{"family": "lib.rust.std", "is_library": True}]))
    ok &= check("no warning on a clean corpus", "WARNING" not in clean)
    ok &= check("clean corpus still records composition",
                clean["corpus"]["samples"] == 1)

    ok &= check("records the tool versions that produced the pic_hashes",
                set(provenance.stamp()["tools"]) >=
                {"smda", "mcrit", "intel_pic_hash_escape_version"})
    ok &= check("stamps a timestamp", "measured_at" in provenance.stamp())

    b = provenance.stamp(Boom())
    ok &= check("a dead server degrades to an error, does not raise",
                "error" in b["corpus"])
    ok &= check("tools survive a dead server", "tools" in b)

    print("\n" + ("all checks passed" if ok else "FAILURES ABOVE"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

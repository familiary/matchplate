"""What corpus, and what tool versions, was this number measured against?

Every result this project writes depends on invisible global state: which samples
happened to be in MCRIT, and which SMDA/MCRIT the pic_hashes came from. Neither
was recorded anywhere, and both bit us.

  * On 2026-08-24 the profile probes -- our own scaffolding, ingested with
    is_library=True -- turned out to be counted as library code in EIGHT of the
    nine Malpedia samples measured. Median coverage fell 42.5% -> 32.9% once they were dropped,
    worst row -19.3 points. Detecting it took a full re-measure; scoping it took a
    second one, because logs/ had been overwritten. Had the corpus composition
    been in the result files, both would have been a diff.
  * Mixing hash generations makes the SMDA version corpus-wide load-bearing: SmdaFunction
    recomputes pic_hash on import when the report's escaper version predates
    INTEL_PIC_HASH_ESCAPE_VERSION, so mixing generations is silent corruption.
    A result that does not say which SMDA produced it cannot be compared with one
    produced after a bump.

`stamp(client)` returns a dict to embed under "provenance". It never raises: a
provenance block that fails to build must not lose the measurement it describes,
so every field degrades to an error string instead.
"""

from __future__ import annotations

import collections
import datetime
import os


def _versions():
    out = {}
    for pkg in ("smda", "mcrit"):
        try:
            import importlib.metadata as md
            out[pkg] = md.version(pkg)
        except Exception as e:                     # noqa: BLE001 - recorded, not swallowed
            out[pkg] = "unknown (%s)" % e.__class__.__name__
    try:
        from smda.common.SmdaFunction import INTEL_PIC_HASH_ESCAPE_VERSION as v
        out["intel_pic_hash_escape_version"] = list(v)
    except Exception as e:                         # noqa: BLE001
        out["intel_pic_hash_escape_version"] = "unknown (%s)" % e.__class__.__name__
    return out


def corpus_composition(client):
    """Families and sample counts currently in MCRIT, plus what looks like ours."""
    try:
        s = client.getSamples()
        rows = list(s.values()) if isinstance(s, dict) else list(s)
        rows = [r.toDict() if hasattr(r, "toDict") else r for r in rows]
        fams = collections.Counter(r.get("family") for r in rows)
        libs = collections.Counter(r.get("family") for r in rows if r.get("is_library"))
        probes = {f: n for f, n in fams.items() if str(f or "").startswith("probe.")}
        return {
            "samples": len(rows),
            "families": dict(sorted(fams.items())),
            "library_families": dict(sorted(libs.items())),
            # Called out rather than left to be spotted: these are OUR scaffolding
            # and any nonzero value means the number alongside is inflated.
            "probe_families": dict(sorted(probes.items())),
            "probe_samples": sum(probes.values()),
        }
    except Exception as e:                          # noqa: BLE001
        return {"error": "%s: %s" % (e.__class__.__name__, e)}


def stamp(client=None, **extra):
    p = {
        "measured_at": datetime.datetime.now(datetime.timezone.utc)
                       .replace(microsecond=0).isoformat(),
        "tools": _versions(),
    }
    if client is not None:
        p["corpus"] = corpus_composition(client)
        n = p["corpus"].get("probe_samples")
        if n:
            p["WARNING"] = (
                "%d profile-probe sample(s) were in the corpus when this was "
                "measured. Probes are ingested is_library=True and count as "
                "library code, so any coverage figure here is INFLATED. See "
                "measured 2026-08-24." % n)
    p.update(extra)
    return p

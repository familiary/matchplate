#!/usr/bin/env python3
"""
Infer crates a Rust binary links but leaves no source path for.

rustfp recovers crates from `index.crates.io-<hash>/<name>-<ver>/` strings, which
survive only where a crate's code can panic with a source location. Crates whose
code never panics leave nothing: on xh, `serde`, `serde_core` and `bincode` are
linked (hundreds of functions in ground truth) and absent from the fingerprint,
so their functions are never matched against a reference.

A crate's *required* dependencies are linked whenever it is, so the gap can be
closed from the crates.io sparse index alone: for every detected crate@version,
add its dependencies that are normal (not dev/build), apply to the sample's
platform, and are either non-optional or switched on by the crate's default
features. Iterate to a fixpoint. The version of an inferred crate is the newest
release that satisfies every requirement on it and was published no later than
the newest detected crate -- a stand-in for the date the sample's lockfile was
written. Dates come from the crates.io API (the index has none), one request per
package, cached.

Assumed, and measured rather than trusted: that parents keep default features
on. A parent that sets `default-features = false` (xh does, for reqwest) makes
this over-infer; the false-addition rate below is the price.

    infer_deps.py <crates.txt> [--triple x86_64-pc-windows-msvc] [--out FILE]
Emits the input lines followed by plain `name version` lines for the inferred
crates (a third column would be read as cargo features by build_crates.sh), and
with --out also writes <out>.inferred naming which lines were inferred.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from msrv_pin import versions, vtuple, UA                   # noqa: E402

CACHE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                     "build", "infer_deps_cache.json")


# ----------------------------------------------------------------- semver reqs
def _parse(v):
    parts = [int(x) if x.isdigit() else 0 for x in re.split(r"[-+]", v)[0].split(".")]
    return parts


def _one(op, v):
    """A predicate for one comparator of a Cargo version requirement."""
    p = _parse(v)
    n = len(p)
    p3 = (p + [0, 0, 0])[:3]
    lo = tuple(p3)
    if op in ("", "^"):
        if p3[0] > 0 or n == 1:
            hi = (p3[0] + 1, 0, 0)
        elif p3[1] > 0 or n == 2:
            hi = (0, p3[1] + 1, 0)
        else:
            hi = (0, 0, p3[2] + 1)
        return lambda t: lo <= t < hi
    if op == "~":
        hi = (p3[0] + 1, 0, 0) if n == 1 else (p3[0], p3[1] + 1, 0)
        return lambda t: lo <= t < hi
    if op == "=":
        return lambda t: t[:n] == tuple(p3[:n])
    if op == ">=":
        return lambda t: t >= lo
    if op == ">":
        return lambda t: t > lo
    if op == "<":
        return lambda t: t < lo
    if op == "<=":
        return lambda t: t <= lo
    return lambda t: True


def matches(req, ver):
    if not req or req.strip() == "*":
        return True
    t = tuple(vtuple(ver)[:3])
    for part in req.split(","):
        m = re.match(r"\s*(\^|~|=|>=|<=|>|<)?\s*([0-9][0-9A-Za-z.*+-]*)\s*$", part)
        if not m:
            continue
        v = m.group(2).replace(".*", "")
        if v == "*":
            continue
        if not _one(m.group(1) or "", v)(t):
            return False
    return True


# ------------------------------------------------------------------ platforms
def applies(target_cfg, triple):
    """Does a dependency's `target` field apply to this triple? Conservative."""
    if not target_cfg:
        return True
    c = target_cfg
    if c == triple:
        return True
    win = "windows" in triple
    fam = {"windows": win, "unix": not win, "wasm": False}
    tos = "windows" if win else "linux"
    env = triple.rsplit("-", 1)[-1]
    arch = triple.split("-", 1)[0]
    vendor = triple.split("-")[1] if triple.count("-") >= 2 else "unknown"
    ptr = "32" if arch in ("i686", "i586", "x86") else "64"

    def atom(a):
        a = a.strip()
        m = re.fullmatch(r'target_(os|family|env|arch|pointer_width|vendor)\s*=\s*"([^"]+)"', a)
        if m:
            k, v = m.groups()
            return {"os": v == tos, "family": fam.get(v, False) if v in fam else False,
                    "env": v == env, "arch": v == arch or (v == "x86" and arch == "i686"),
                    "pointer_width": v == ptr, "vendor": v == vendor}[k]
        if a in fam:
            return fam[a]
        return False            # unknown cfg (feature flags, custom) -> not assumed

    def ev(s):
        s = s.strip()
        m = re.fullmatch(r"(all|any|not)\((.*)\)", s, re.S)
        if not m:
            return atom(s)
        op, inner = m.groups()
        args, depth, cur = [], 0, ""
        for ch in inner:
            if ch == "," and depth == 0:
                args.append(cur); cur = ""; continue
            depth += ch == "("; depth -= ch == ")"; cur += ch
        if cur.strip():
            args.append(cur)
        vals = [ev(a) for a in args]
        return all(vals) if op == "all" else any(vals) if op == "any" else not vals[0]

    m = re.fullmatch(r"cfg\((.*)\)", c, re.S)
    return ev(m.group(1)) if m else False


# ---------------------------------------------------------------- index + API
class Registry:
    def __init__(self):
        try:
            self.cache = json.load(open(CACHE))
        except Exception:
            self.cache = {"dates": {}}
        self.index = {}

    def entries(self, name):
        if name not in self.index:
            self.index[name] = {e["vers"]: e for e in versions(name) if e.get("vers")}
        return self.index[name]

    def dates(self, name):
        d = self.cache["dates"]
        if name not in d:
            url = f"https://crates.io/api/v1/crates/{name}/versions"
            try:
                req = urllib.request.Request(url, headers={"User-Agent": UA})
                with urllib.request.urlopen(req, timeout=30) as r:
                    body = json.load(r)
                d[name] = {v["num"]: (v.get("created_at") or "")[:10]
                           for v in body.get("versions", [])}
            except Exception:
                d[name] = {}
            time.sleep(1.0)                    # crates.io: about one request a second
            os.makedirs(os.path.dirname(CACHE), exist_ok=True)
            json.dump(self.cache, open(CACHE, "w"))
        return d[name]


def enabled_optional(entry):
    """Optional deps the crate's `default` feature set switches on (transitively)."""
    feats = dict(entry.get("features") or {})
    feats.update(entry.get("features2") or {})
    on, stack, seen = set(), ["default"], set()
    while stack:
        f = stack.pop()
        if f in seen:
            continue
        seen.add(f)
        for item in feats.get(f, []):
            if item.startswith("dep:"):
                on.add(item[4:])
            elif "/" in item:
                dep = item.split("/", 1)[0].rstrip("?")
                if not item.split("/", 1)[0].endswith("?"):
                    on.add(dep)
            elif item in feats:
                stack.append(item)
            else:
                on.add(item)                   # implicit feature of an optional dep
    return on


def infer(detected, triple, reg, log=print):
    known = dict(detected)                      # name -> version (detected wins)
    reqs = {}                                   # inferred name -> [req, ...]
    frontier = list(detected.items())
    cutoff = max((reg.dates(n).get(v, "") for n, v in detected.items()), default="")
    log(f"  lock-date proxy (newest detected crate): {cutoff or 'unknown'}")
    inferred, skipped = {}, {}
    while frontier:
        nxt = []
        for name, ver in frontier:
            e = reg.entries(name).get(ver)
            if not e:
                continue
            opt_on = enabled_optional(e)
            for d in e.get("deps") or []:
                if (d.get("kind") or "normal") != "normal":
                    continue
                dn = d.get("package") or d["name"]
                if d.get("optional") and d["name"] not in opt_on:
                    continue
                if not applies(d.get("target"), triple):
                    continue
                if dn in detected:
                    continue
                reqs.setdefault(dn, []).append(d.get("req", "*"))
                if dn not in known:
                    known[dn] = None
                    nxt.append(dn)
        # choose versions for the newly reached names, then expand them
        frontier = []
        for dn in nxt:
            dates = reg.dates(dn)
            cands = [v for v, x in reg.entries(dn).items()
                     if not x.get("yanked") and not re.search(r"[-+]", v)
                     and all(matches(r, v) for r in reqs[dn])
                     and (not cutoff or not dates.get(v) or dates[v] <= cutoff)]
            if not cands:
                continue
            v = max(cands, key=vtuple)
            known[dn] = v
            if is_build_time(dn, reg.entries(dn)[v]):
                skipped[dn] = v                  # proc-macro: never linked, not expanded
                continue
            inferred[dn] = v
            frontier.append((dn, v))
    log(f"  skipped as proc-macro / build-time: {' '.join(sorted(skipped)) or '-'}")
    return inferred


# Proc-macro crates run inside the compiler and are never linked into the target,
# nor is anything reached only through them. The index does not record a crate's
# lib type, so this is a heuristic: a crate that depends non-optionally on
# proc-macro2 is a proc-macro (serde_derive, tracing-attributes, displaydoc, syn,
# quote ...), plus proc-macro2 and unicode-ident themselves.
BUILD_TIME = {"proc-macro2", "unicode-ident"}


def is_build_time(name, entry):
    if name in BUILD_TIME:
        return True
    return any((d.get("package") or d["name"]) == "proc-macro2" and not d.get("optional")
               and (d.get("kind") or "normal") == "normal" for d in entry.get("deps") or [])


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("crates")
    ap.add_argument("--triple", default="x86_64-pc-windows-msvc")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    lines = [l.rstrip("\n") for l in open(a.crates) if l.strip()]
    det = {}
    for l in lines:
        f = l.split()
        if len(f) >= 2:
            det[f[0]] = f[1]
    reg = Registry()
    inf = infer(det, a.triple, reg, log=lambda s: print(s, file=sys.stderr))
    out = lines + [f"{n} {v}" for n, v in sorted(inf.items())]
    text = "\n".join(out) + "\n"
    if a.out:
        open(a.out, "w").write(text)
        open(a.out + ".inferred", "w").write("".join(f"{n} {v}\n" for n, v in sorted(inf.items())))
    else:
        sys.stdout.write(text)
    print(f"  {len(det)} detected, {len(inf)} inferred", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())

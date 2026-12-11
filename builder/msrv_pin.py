#!/usr/bin/env python3
"""
Pin dependencies to versions an old rustc can actually build.

Malware is built with old toolchains -- Malpedia's Rust samples use 46 distinct
rustc versions, most of them years old -- so building a crate's own test suite
with the *matching* toolchain constantly hits:

    error: package `serde_json v1.0.151` cannot be built because it requires
           rustc 1.71 or newer, while the currently active rustc version is 1.70.0

Cargo's resolver is not MSRV-aware on these old versions, so it happily picks
the newest dependency and then refuses to build it. This module reads the
sparse crates.io index, finds the newest version of each offending package whose
`rust_version` the active toolchain satisfies, and emits `cargo update --precise`
arguments for it.

Deliberately uses the sparse index (index.crates.io) rather than the API: it is
the documented bulk-access path, needs no API policy exemption, and returns one
JSON object per version including `rust_version`.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

INDEX = "https://index.crates.io"
UA = "matchplate (+https://github.com/familiary/matchplate)"

# error: package `serde_json v1.0.151` cannot be built because it requires rustc 1.71 or newer
RE_MSRV_FAIL = re.compile(
    r"package `(?P<name>[A-Za-z0-9_.-]+) v(?P<version>[0-9][0-9A-Za-z.+-]*)` cannot be built "
    r"because it requires rustc (?P<needs>[0-9.]+)")
# Newer cargo (seen at 1.85.1, 2026-10-13) lists the offenders
# under one header instead, which RE_MSRV_FAIL never matched:
#   error: rustc 1.85.1 is not supported by the following packages:
#     icu_collections@2.3.0 requires rustc 1.88
RE_MSRV_LIST = re.compile(
    r"^\s+(?P<name>[A-Za-z0-9_.-]+)@(?P<version>[0-9][0-9A-Za-z.+-]*) requires rustc (?P<needs>[0-9.]+)",
    re.M)
# A dependency too new for the toolchain does not always announce itself with
# the message above. If its Cargo.toml uses a manifest feature the old cargo
# does not know (a newer edition, a new schema key), the failure is instead:
#   failed to parse manifest at `.../registry/src/index.crates.io-*/NAME-VERS/Cargo.toml`
# Same cause, same remedy, so treat it identically.
RE_MANIFEST_FAIL = re.compile(
    r"failed to parse manifest at `[^`]*?/(?P<name>[A-Za-z0-9_.-]+?)"
    r"-(?P<version>[0-9][0-9A-Za-z.+-]*)/Cargo\.toml`")


_NET_CHECKED = False


def _open(req, timeout=30):
    """urlopen, but give up on IPv6 once if it is configured yet dead.

    With a v6 route and no v6 connectivity,
    every request first waits out its timeout on the AAAA address and only then
    falls back to IPv4 -- no error, just ~30 s per lookup across hundreds of lookups.
    One 3 s probe decides; MATCHPLATE_IPV4=1 forces IPv4 outright.
    """
    global _NET_CHECKED
    if not _NET_CHECKED:
        _NET_CHECKED = True
        import socket
        v4_only = os.environ.get("MATCHPLATE_IPV4") == "1"
        if not v4_only:
            try:
                host = urllib.parse.urlsplit(INDEX).hostname
                addrs = socket.getaddrinfo(host, 443, socket.AF_INET6, socket.SOCK_STREAM)
                with socket.create_connection((addrs[0][4][0], 443), timeout=3):
                    pass
            except socket.gaierror:
                pass                    # no AAAA at all: nothing to avoid
            except OSError:
                v4_only = True
                print("  IPv6 unreachable: using IPv4 only for the index", file=sys.stderr)
        if v4_only:
            orig = socket.getaddrinfo
            socket.getaddrinfo = lambda host, port, family=0, *a, **k: orig(host, port, socket.AF_INET, *a, **k)
    return urllib.request.urlopen(req, timeout=timeout)


def index_path(name: str) -> str:
    n = name.lower()
    if len(n) == 1:
        return f"1/{n}"
    if len(n) == 2:
        return f"2/{n}"
    if len(n) == 3:
        return f"3/{n[0]}/{n}"
    return f"{n[:2]}/{n[2:4]}/{n}"


def versions(name: str):
    url = f"{INDEX}/{index_path(name)}"
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with _open(req) as r:
            body = r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError:
        return []
    out = []
    for line in body.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out


def vtuple(v: str):
    """Sortable key; prereleases sort below their release."""
    core = re.split(r"[-+]", v)[0]
    parts = []
    for p in core.split("."):
        try:
            parts.append(int(p))
        except ValueError:
            parts.append(0)
    while len(parts) < 3:
        parts.append(0)
    return (*parts[:3], 0 if "-" in v else 1)


def satisfies(rust_version: str | None, target: tuple) -> bool:
    if not rust_version:
        return True          # no declared MSRV -> assume buildable
    return vtuple(rust_version)[:3] <= target


def compat_key(ver):
    """The cargo-compatibility class of a version.

    Cargo treats `^1.2.3` as "any 1.x", `^0.2.3` as "any 0.2.x" and `^0.0.3` as
    exactly 0.0.3. Two versions are interchangeable to a dependent only if they
    share this key -- which is why a pin must never cross it. Pinning `syn 3.0.6`
    down to `2.0.114` does not satisfy a dependent that asked for `^3`, and
    pinning it to satisfy one that asked for `^1.0.87` is simply a different
    package as far as resolution is concerned.
    """
    a, b, c = (vtuple(ver) + (0, 0, 0))[:3]
    if a:
        return (a,)
    if b:
        return (0, b)
    return (0, 0, c)


def is_prerelease(v: str) -> bool:
    """A `-` in the version core is a prerelease; `+...` is build metadata, which is not.

    The old test `[-+]` also threw away every `1.0.5+spec-1.0.0`-style release, so
    toml_parser (which publishes all of 1.0.5..1.1.x that way) offered only 1.0.4 at
    rustc 1.83 and anything needing `^1.0.5` could not be satisfied (anyhow, 2026-09-27).
    """
    return "-" in v.split("+", 1)[0]


def best_version(name: str, target: tuple, below: str | None = None,
                 compat_with: str | None = None):
    """Newest non-yanked version whose MSRV the toolchain satisfies.

    `compat_with` restricts candidates to the cargo-compatibility class of that
    version (see compat_key). Required whenever the pin targets one specific
    locked occurrence rather than "this crate" in the abstract.
    """
    want_key = compat_key(compat_with) if compat_with else None
    cands = []
    for v in versions(name):
        if v.get("yanked"):
            continue
        ver = v.get("vers")
        if not ver or is_prerelease(ver):        # skip prereleases (build metadata is fine)
            continue
        if below and vtuple(ver) >= vtuple(below):
            continue
        if want_key is not None and compat_key(ver) != want_key:
            continue
        if satisfies(v.get("rust_version"), target):
            cands.append(ver)
    if not cands:
        return None
    return max(cands, key=vtuple)


def rustc_release_date(version, db_path):
    """Release date of a stable rustc, from RIFT's channel-manifest DB."""
    try:
        with open(db_path) as fh:
            rows = json.load(fh).get("rustc_hashes", [])
    except (OSError, ValueError):
        return None
    days = [r.get("ts") for r in rows
            if r.get("version_short") == version and r.get("ts")
            and "stable" in (r.get("channel_name") or "")]
    return min(days) if days else None


def api_versions(name):
    """[(version, created_at_date, yanked)] from the crates.io API.

    The sparse index carries no dates, so this is the one thing that needs the
    API. One request per package, and the caller is gated to old toolchains for
    exactly that reason.
    """
    url = "https://crates.io/api/v1/crates/%s/versions" % name
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with _open(req) as r:
            body = json.load(r)
    except Exception:
        return []
    out = []
    for v in body.get("versions", []):
        num, created = v.get("num"), (v.get("created_at") or "")[:10]
        if num and created:
            out.append((num, created, bool(v.get("yanked"))))
    return out


def era_version(name, cutoff, compat_with=None):
    """Newest non-yanked release published on or before `cutoff` (YYYY-MM-DD).

    `compat_with` restricts to that version's cargo-compatibility class, for the
    same reason as best_version.
    """
    want_key = compat_key(compat_with) if compat_with else None
    rel = [(vtuple(n), n, yanked) for n, created, yanked in api_versions(name)
           if created <= cutoff and not is_prerelease(n)
           and (want_key is None or compat_key(n) == want_key)]
    time.sleep(1.0)                # crates.io asks for about one request a second
    cands = [(t, n) for t, n, y in rel if not y]
    # When every era release in the class has been yanked upstream (futures-util
    # 0.3.20-0.3.29), take the newest yanked one; build_crates.sh applies it with stable
    # cargo, which can lock a yanked version. On by default since it passed its
    # evaluation (EVALUATION.md); MATCHPLATE_ALLOW_YANKED=0 turns it off.
    if not cands and os.environ.get("MATCHPLATE_ALLOW_YANKED", "1") != "0":
        cands = [(t, n) for t, n, _y in rel]
        if cands:
            print("  %s: every era release is yanked; using %s (MATCHPLATE_ALLOW_YANKED)"
                  % (name, max(cands)[1]), file=sys.stderr)
    return max(cands)[1] if cands else None


def lock_packages(path):
    """[(name, version)] from a Cargo.lock, without a TOML dependency.

    The format is stable and trivial for this purpose: [[package]] stanzas with
    `name = "x"` and `version = "1.2.3"`. Parsed directly so this stays runnable
    on the system interpreter, which has no tomllib before 3.11.
    """
    out, name = [], None
    for line in open(path, errors="replace"):
        line = line.strip()
        if line == "[[package]]":
            name = None
        elif line.startswith("name = "):
            name = line.split("=", 1)[1].strip().strip('"')
        elif line.startswith("version = ") and name:
            out.append((name, line.split("=", 1)[1].strip().strip('"')))
            name = None
    return out


def sweep_lockfile(path, target, cutoff=None):
    """Pins for every locked package too new for `target` (MSRV, then era).

    Emits `name@have@want`, ONE PIN PER LOCKED OCCURRENCE, not one per name.

    Why the occurrence and not the name. A single graph can lock several majors
    of the same crate -- tokio 1.50.0 with `--features full` at rustc 1.70.0
    pulls syn 1.0.109, 2.0.119 AND 3.0.6. Emitting one pin per name meant the
    caller had to guess which occurrence it meant, resolved it with `head -1`
    over Cargo.lock, and so either named the wrong package or fell back to a bare
    `-p syn`, which cargo rejects as ambiguous. Neither ever moved the offender,
    and the build failed with the crate's own features turned off -- the whole
    reason `tokio` contributed no reference code.

    Each pin also stays inside its occurrence's cargo-compatibility class
    (compat_key), because a dependent asking for `^1.0.87` is not served by
    2.0.114 and one asking for `^3` is not served by either. Without that, a
    per-occurrence pin just relocates the failure.
    """
    pins, checked = [], 0
    for name, ver in lock_packages(path):
        entries = versions(name)
        if not entries:
            continue                      # path/git dependency, or not on crates.io
        checked += 1
        this = next((e for e in entries if e.get("vers") == ver), None)
        msrv_alt = era_alt = None
        if this is not None and not satisfies(this.get("rust_version"), target):
            msrv_alt = best_version(name, target, compat_with=ver)
        # Both rules, and the OLDER pick wins. The MSRV branch used to `continue`, so a
        # package pinned by its declared MSRV skipped the era rule and landed on a release
        # years newer than the toolchain, which then demanded a newer version of something
        # the era rule had pinned down (e.g. serde_bytes 0.11.19 -> 0.11.16
        # by MSRV, a 2024 release requiring serde ^1.0.166, while serde sat at its 2022
        # era pin -- serde_json 1.0.85 at rustc 1.64 never built). One date for the whole
        # graph is what keeps it mutually consistent.
        if cutoff:
            era_alt = era_version(name, cutoff, compat_with=ver)
        picks = [(a, why) for a, why in ((msrv_alt, "msrv"), (era_alt, "era"))
                 if a and vtuple(a) < vtuple(ver)]
        if picks:
            alt, why = min(picks, key=lambda p: vtuple(p[0]))
            pins.append("%s@%s@%s" % (name, ver, alt))
            if why == "msrv":
                print("  %s %s declares rustc %s -> %s" %
                      (name, ver, this.get("rust_version"), alt), file=sys.stderr)
            else:
                print("  %s %s postdates rustc's release -> %s (<= %s)" %
                      (name, ver, alt, cutoff), file=sys.stderr)
    print("  swept %d crates.io packages, %d need pinning" % (checked, len(pins)),
          file=sys.stderr)
    return pins


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Emit 'cargo update --precise' args for MSRV-incompatible deps")
    ap.add_argument("--rustc", required=True, help="active rustc version, e.g. 1.70.0")
    ap.add_argument("--log", help="cargo build log to scan (default: stdin)")
    ap.add_argument("--era", action="store_true",
                    help="with --lockfile, also pin any package published AFTER the "
                         "active rustc was released, regardless of what MSRV it "
                         "declares. Needed because the MSRV check only sees crates "
                         "that are honest about it: syn and serde_derive break on "
                         "rustc 1.69 while declaring an MSRV it satisfies, so no "
                         "amount of MSRV-driven pinning reaches them. Release dates "
                         "come from data/rustc_hashes.json, offline.")
    ap.add_argument("--lockfile",
                    help="sweep a Cargo.lock instead of a build log, and emit a pin "
                         "for EVERY locked package whose declared MSRV the active "
                         "toolchain cannot meet. The log-driven path is reactive and "
                         "cargo reports one offender at a time, so an old toolchain "
                         "turns into whack-a-mole: win.deltastealer at 1.69.0 spent "
                         "all six attempts on six different packages -- proc-macro2, "
                         "serde_derive, quote, serde_json, rayon, zmij -- and never "
                         "got to build anything. One sweep replaces that.")
    args = ap.parse_args(argv)

    if args.lockfile:
        target = vtuple(args.rustc)[:3]
        cutoff = None
        if args.era:
            db = os.path.join(os.path.dirname(os.path.dirname(
                os.path.abspath(__file__))), "data", "rustc_hashes.json")
            cutoff = rustc_release_date(args.rustc, db)
            if cutoff:
                print("  rustc %s released %s -- pinning to what existed then"
                      % (args.rustc, cutoff), file=sys.stderr)
            else:
                print("  no release date for rustc %s; MSRV-only sweep"
                      % args.rustc, file=sys.stderr)
        print(" ".join(sweep_lockfile(args.lockfile, target, cutoff)))
        return 0

    target = vtuple(args.rustc)[:3]
    text = open(args.log, encoding="utf-8", errors="replace").read() if args.log \
        else sys.stdin.read()

    # With --era the reactive path must use the SAME cutoff as the sweep, or the
    # two fight and the reactive one wins because it runs last: on httparse at
    # 1.69.0 the sweep pinned serde_derive down to a 2023 release and this loop
    # promptly re-pinned it to 1.0.228, which declares an MSRV of 1.69 and still
    # does not compile there. A declared MSRV is a claim; the publication date is
    # a fact.
    cutoff = None
    if args.era:
        db = os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), "data", "rustc_hashes.json")
        cutoff = rustc_release_date(args.rustc, db)

    seen, out = set(), []
    for m in (list(RE_MSRV_FAIL.finditer(text)) + list(RE_MSRV_LIST.finditer(text))
              + list(RE_MANIFEST_FAIL.finditer(text))):
        name, cur = m.group("name"), m.group("version")
        if (name, cur) in seen:          # per occurrence, not per name
            continue
        seen.add((name, cur))
        # compat_with=cur for the same reason as the sweep: cargo's error names
        # ONE package version, and a pin that crosses its compatibility class
        # cannot satisfy the dependent that pulled it in.
        pick = era_version(name, cutoff, compat_with=cur) if cutoff else None
        if pick and vtuple(pick) >= vtuple(cur):
            pick = None          # not a downgrade; fall back to the MSRV rule
        if not pick:
            pick = best_version(name, target, below=cur, compat_with=cur)
        if pick:
            out.append(f"{name}@{cur}@{pick}")
            print(f"  {name} {cur} -> {pick}", file=sys.stderr)
        else:
            print(f"  {name} {cur} -> no MSRV-compatible version found", file=sys.stderr)

    # stdout is consumed by the shell caller; keep it machine-readable
    print(" ".join(out))
    return 0 if out else 1


if __name__ == "__main__":
    sys.exit(main())

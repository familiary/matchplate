#!/usr/bin/env python3
"""
rustfp -- Rust build fingerprinter.

Given a binary (PE / ELF / Mach-O), recover everything needed to reproduce its
build environment:

    rustc version + git commit          target triple
    crate dependencies with versions    build-profile hints
    cargo era                           mangling era
    dependency imphash                  confidence + evidence trail

Output is a RustBuildFingerprint JSON document -- the input contract for the
build stage.

Design notes
------------
* Works on raw bytes.  No `strings` subprocess (RIFT shells out to
  strings.exe and then applies `re.match`, which anchors at offset 0 of each
  string and silently misses any path buried >250 chars into a blob).
* No mandatory third-party dependency.  yara-python is used when present but
  is not required; PE/ELF/Mach-O headers are parsed by hand rather than via
  LIEF so this runs anywhere.
* Everything it emits carries provenance, because the consumer needs to know
  whether the rustc version came from a commit hash (authoritative) or from a
  vendored-dependency tuple (heuristic).

Prior art this borrows from (both permissively licensed, credit them):
  RIFT (MIT, Microsoft)          -- rustc_hashes.json dataset, ENV_STRINGS idea
  rustbininfo (N0fix)            -- the four crate-path regexes, imphash idea
  JPCERT/CC Rust research        -- the build-profile marker strings
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from dataclasses import dataclass, field, asdict

__version__ = "0.1.0"

# ---------------------------------------------------------------------------
# Patterns
# ---------------------------------------------------------------------------

RE_COMMIT = re.compile(rb"rustc[/\\]([0-9a-f]{40})[/\\]")
RE_VERSION_BANNER = re.compile(
    rb"rustc version (1\.\d{1,3}\.\d{1,3}(?:-(?:nightly|beta)(?:\.\d+)?)?)"
    rb"(?: \(([0-9a-f]{7,10}) (\d{4}-\d{2}-\d{2})\))?"
)
RE_RMETA_BANNER = re.compile(
    rb"#rustc (1\.\d{1,3}\.\d{1,3}(?:-(?:nightly|beta))?) \(([0-9a-f]{7,10}) (\d{4}-\d{2}-\d{2})\)"
)
RE_REGISTRY_ID = re.compile(rb"index\.crates\.io-([0-9a-f]{16})")
RE_REGISTRY_GIT = re.compile(rb"github\.com-1ecc6299db9ec823")

# rustbininfo's four complementary crate-path regexes, union of results.
# `+` is SemVer build metadata (bzip2-sys-0.1.11+1.0.8, zstd-safe-5.0.2+zstd.1.5.2): part of
# the published version, so it must be kept -- cut at the `+`, the version 403s on crates.io
#.
RE_CRATES = [
    re.compile(rb"index\.crates\.io.[^\\/]+.([a-zA-Z0-9_-]+-[0-9][a-zA-Z0-9._+-]*)"),
    re.compile(rb"registry.src.[^\\/]+.([a-zA-Z0-9_-]+-[0-9][a-zA-Z0-9._+-]*)"),
    re.compile(rb"rust.deps.([a-zA-Z0-9_-]+-[0-9][a-zA-Z0-9._+-]*)"),
    re.compile(rb"\x00([a-z0-9_-]+-[0-9][0-9.]*(?:-[a-zA-Z0-9._-]+)?)[\\/][a-z]"),
]
RE_SEMVER_TAIL = re.compile(r"^(?P<name>.+?)-(?P<version>\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.]+)?)$")

# Crates that ship *inside* std -- never user dependencies.
STD_VENDORED = {
    "addr2line", "gimli", "miniz_oxide", "object", "hashbrown", "std_detect",
    "unwind", "rustc-demangle", "adler", "adler2", "compiler_builtins",
    "panic_unwind", "panic_abort", "rustc-std-workspace-core",
    "rustc-std-workspace-alloc", "rustc-std-workspace-std", "libc", "cfg-if",
    "memchr", "getopts", "unicode-width", "allocator-api2", "windows-targets",
    "r-efi", "r-efi-alloc", "wasi", "fortanix-sgx-abi", "dlmalloc",
}

# ---------------------------------------------------------------------------
# Marker tables
# ---------------------------------------------------------------------------

# Any single one of these implies "compiled from Rust".
STRONG_RUST = [
    b"__rust_begin_short_backtrace",
    b"__rust_end_short_backtrace",
    b"note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace",
    b"note: Some details are omitted, run with `RUST_BACKTRACE=full` for a verbose backtrace.",
    b"fatal runtime error: Rust panics must be rethrown",
    b"thread caused non-unwinding panic. aborting.",
]
WEAK_RUST = [
    b"called `Option::unwrap()` on a `None` value",
    b"called `Result::unwrap()` on an `Err` value",
    b"index out of bounds: the len is ",
    b"slice index starts at ",
    b"capacity overflow",
    b"internal error: entered unreachable code",
    b"Box<dyn Any>",
    b"already mutably borrowed",
    b"RUST_BACKTRACE",
    b"RUST_MIN_STACK",
]
OTHER_RUNTIME = {
    "go": [b"go.buildid", b"runtime.gopanic", b"runtime.morestack"],
    "dotnet": [b"mscoree.dll", b"System.Private.CoreLib", b"_CorExeMain"],
    "nim": [b"nimFrame", b"NimMainModule"],
}

# Build-profile evidence.  Presence/absence maps to cargo profile settings.
# Derived from JPCERT/CC's Detect_* rules.
PROFILE_MARKERS = {
    "overflow_checks": {
        "on_if_any": [
            b"attempt to add with overflow", b"attempt to subtract with overflow",
            b"attempt to multiply with overflow", b"attempt to divide with overflow",
            b"attempt to negate with overflow", b"attempt to shift left with overflow",
            b"attempt to shift right with overflow",
            b"attempt to calculate the remainder with overflow",
        ],
    },
    "debug_assertions": {
        "on_if_any": [
            b"unsafe precondition(s) violated:",
            b"misaligned pointer dereference: address must be a multiple of ",
        ],
    },
    # NOTE: inverted.  The *absence* of these means panic=abort, because these
    # strings live in panic_unwind, which is not linked under panic=abort.
    "panic_unwind": {
        "on_if_any": [
            b"fatal runtime error: Rust panics must be rethrown",
            b"fatal runtime error: Rust cannot catch foreign exceptions",
            b"Rust panics cannot be copied",
        ],
    },
    "location_detail_none": {
        "on_if_any": [b"<redacted>"],
    },
}

# Target-env discriminators.  Only meaningful in combination with the container
# format -- see the note in rust_detect.yar.
ENV_PE = {
    "msvc": [b"_CxxThrowException", b"__CxxFrameHandler3", b"VCRUNTIME140.dll",
             b"api-ms-win-crt-runtime-l1-1-0.dll"],
    "gnu": [b"Mingw-w64 runtime failure:", b"__gxx_personality_seh0",
            b"libgcc_s_seh-1.dll", b"libwinpthread-1.dll"],
}
ENV_ELF = {
    "musl": [b"/lib/ld-musl-x86_64.so.1", b"/lib/ld-musl-aarch64.so.1",
             b"/lib/ld-musl-i386.so.1"],
    "gnu": [b"/lib64/ld-linux-x86-64.so.2", b"GLIBC_2.", b"__libc_start_main",
            b"/lib/ld-linux.so.2"],
}

# Mangling / internals era -> rustc version bracket.
ERA_MARKERS = [
    (b"__rust_no_alloc_shim_is_unstable_v2", ">=1.89", "alloc shim v2 (PR 141061)"),
    (b"7___rustc", ">=1.87", "__rustc internals namespace (PR 127173)"),
    # v1 is a prefix of v2: match it only when not followed by "_v2"
    (re.compile(rb"__rust_no_alloc_shim_is_unstable(?!_v2)"), ">=1.71,<1.89", "alloc shim v1"),
    (b"unsafe precondition(s) violated:", ">=1.78", "requires debug-assertions"),
    # "fatal runtime error:" was dropped: present in every std back to 1.39.0
    # (checked against build/donor_probe_broad, 4 windows targets, 2026-10-13)
]

RE_MANGLE_LEGACY = re.compile(rb"_ZN[0-9]{1,3}[A-Za-z_$.][A-Za-z0-9_$.]{0,150}17h[0-9a-f]{16}E")
RE_MANGLE_V0 = re.compile(rb"_RN[vtxYCIBSA][A-Za-z0-9_$.]{6,}")

# ELF e_machine / PE IMAGE_FILE_MACHINE -> rust arch token
ELF_MACHINE = {0x03: "i686", 0x3E: "x86_64", 0x28: "arm", 0xB7: "aarch64",
               0x08: "mips", 0xF3: "riscv64", 0x15: "powerpc64", 0x16: "s390x"}
PE_MACHINE = {0x014C: "i686", 0x8664: "x86_64", 0x01C0: "arm", 0x01C4: "thumbv7a",
              0xAA64: "aarch64", 0xA641: "arm64ec"}


# ---------------------------------------------------------------------------
# Result container
# ---------------------------------------------------------------------------

@dataclass
class Fingerprint:
    path: str = ""
    sha256: str = ""
    size: int = 0
    file_format: str = "unknown"          # PE | ELF | MACHO | unknown
    arch: str = "unknown"
    bitness: int = 0
    is_rust: bool = False
    rust_confidence: str = "none"         # high | medium | low | none
    other_runtime: str | None = None      # go | dotnet | nim, if detected
    rustc_commit: str | None = None
    rustc_version: str | None = None
    rustc_version_source: str | None = None   # commit_hash | comment | rmeta | vendored_tuple
    rustc_date: str | None = None
    rustc_channel: str | None = None      # stable | beta | nightly
    version_bracket: list = field(default_factory=list)
    cargo_registry_id: str | None = None
    cargo_era: str | None = None
    target_env: str | None = None         # msvc | gnu | musl | uefi
    target_triple: str | None = None
    target_guessed: bool = False          # target_env defaulted (PE with no marker), not read
    mangling: list = field(default_factory=list)   # legacy | v0
    crates: list = field(default_factory=list)     # [{name, version}]
    std_vendored: list = field(default_factory=list)   # [{name, version, source}] -- std's own copies
    std_named_deps: list = field(default_factory=list) # std-vendored names from the user's registry; not in crates
    dependency_imphash: str | None = None
    profile: dict = field(default_factory=dict)
    evidence: list = field(default_factory=list)
    notes: list = field(default_factory=list)


# ---------------------------------------------------------------------------
# Container parsing (hand-rolled: no LIEF dependency)
# ---------------------------------------------------------------------------

def parse_container(data: bytes) -> tuple[str, str, int]:
    """Return (file_format, arch, bitness)."""
    if len(data) < 0x40:
        return "unknown", "unknown", 0

    if data[:4] == b"\x7fELF":
        bitness = 64 if data[4] == 2 else 32
        endian = "little" if data[5] == 1 else "big"
        machine = int.from_bytes(data[0x12:0x14], endian)
        return "ELF", ELF_MACHINE.get(machine, f"unknown(0x{machine:x})"), bitness

    if data[:2] == b"MZ":
        e_lfanew = int.from_bytes(data[0x3C:0x40], "little")
        if e_lfanew + 6 <= len(data) and data[e_lfanew:e_lfanew + 4] == b"PE\0\0":
            machine = int.from_bytes(data[e_lfanew + 4:e_lfanew + 6], "little")
            arch = PE_MACHINE.get(machine, f"unknown(0x{machine:x})")
            bitness = 64 if arch in ("x86_64", "aarch64", "arm64ec") else 32
            return "PE", arch, bitness
        return "PE", "unknown", 0

    magic = int.from_bytes(data[:4], "little")
    if magic in (0xFEEDFACE, 0xCEFAEDFE):
        return "MACHO", "unknown", 32
    if magic in (0xFEEDFACF, 0xCFFAEDFE):
        return "MACHO", "unknown", 64
    if magic in (0xBEBAFECA, 0xCAFEBABE):
        return "MACHO", "fat", 0

    return "unknown", "unknown", 0


# ---------------------------------------------------------------------------
# rustc hash database
# ---------------------------------------------------------------------------

class RustcHashDb:
    """Offline rustc commit-hash -> version index.

    Source dataset: RIFT's data/rustc_hashes.json (MIT, Microsoft), scraped from
    https://static.rust-lang.org/dist/<date>/channel-rust-*.toml
    Regenerate with RIFT's update_rustc_hashes.sh (needs the AWS CLI).

    RIFT looks this up with a linear scan over ~5k entries per query; we build
    two dicts once.  Duplicates exist (the same build appears under
    channel-rust-1.96.toml, -1.96.0.toml and -stable.toml), so prefer the entry
    whose channel_name is a concrete version over the floating channel.
    """

    def __init__(self, path: str | None = None):
        self.by_full: dict[str, dict] = {}
        self.by_short: dict[str, dict] = {}
        self.loaded_from: str | None = None
        if path and os.path.exists(path):
            self._load(path)

    def _load(self, path: str) -> None:
        with open(path, "r", encoding="utf-8") as fh:
            blob = json.load(fh)
        entries = blob.get("rustc_hashes", blob if isinstance(blob, list) else [])

        def better(new: dict, old: dict) -> bool:
            # A concrete "channel-rust-1.96.0.toml" beats "channel-rust-stable.toml".
            floating = ("stable", "beta", "nightly")
            new_float = any(f"channel-rust-{f}." in (new.get("channel_name") or "") for f in floating)
            old_float = any(f"channel-rust-{f}." in (old.get("channel_name") or "") for f in floating)
            return old_float and not new_float

        for e in entries:
            full, short = e.get("git_commit_hash"), e.get("hash_short")
            if full:
                if full not in self.by_full or better(e, self.by_full[full]):
                    self.by_full[full] = e
            if short:
                if short not in self.by_short or better(e, self.by_short[short]):
                    self.by_short[short] = e
        self.loaded_from = path

    def lookup(self, commit: str) -> dict | None:
        return self.by_full.get(commit) or self.by_short.get(commit[:9])


def default_hashdb_path() -> str | None:
    for cand in (
        os.environ.get("RUSTC_HASHES_JSON"),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "rustc_hashes.json"),
        "/opt/matchplate/data/rustc_hashes.json",
    ):
        if cand and os.path.exists(cand):
            return cand
    return None


# ---------------------------------------------------------------------------
# Extraction
# ---------------------------------------------------------------------------

def split_crate(token: str) -> tuple[str, str] | None:
    """'aho-corasick-1.1.5' -> ('aho-corasick', '1.1.5').

    Crate names legitimately contain '-', so split at the LAST '-' that is
    followed by something SemVer-shaped, then validate.
    """
    m = RE_SEMVER_TAIL.match(token)
    if not m:
        return None
    name, version = m.group("name"), m.group("version")
    if not name or name[0].isdigit():
        return None
    if len(name) > 64 or len(version) > 32:
        return None
    return name, version


def detect_language(data: bytes, fp: Fingerprint) -> None:
    for runtime, markers in OTHER_RUNTIME.items():
        if sum(1 for m in markers if m in data) >= 2:
            fp.other_runtime = runtime
            fp.notes.append(f"another runtime detected ({runtime}); Rust verdict may be a mixed sample")

    strong = [m for m in STRONG_RUST if m in data]
    weak = [m for m in WEAK_RUST if m in data]
    if strong:
        fp.is_rust, fp.rust_confidence = True, "high"
        fp.evidence.append(f"strong std markers: {len(strong)}")
    elif len(weak) >= 4:
        fp.is_rust, fp.rust_confidence = True, "medium"
        fp.evidence.append(f"weak std markers: {len(weak)}")
    elif weak:
        fp.rust_confidence = "low"
        fp.evidence.append(f"weak std markers: {len(weak)} (below threshold)")


def extract_version(data: bytes, fp: Fingerprint, db: RustcHashDb) -> None:
    # 1. commit hash from /rustc/<40hex>/ path strings -- authoritative
    m = RE_COMMIT.search(data)
    if m:
        fp.rustc_commit = m.group(1).decode()
        fp.evidence.append("rustc commit hash from sysroot path")
        hit = db.lookup(fp.rustc_commit)
        if hit:
            fp.rustc_version = hit.get("version_short") or hit.get("version")
            fp.rustc_date = hit.get("ts")
            fp.rustc_version_source = "commit_hash"
            fp.evidence.append(f"hash resolved via {os.path.basename(db.loaded_from or '?')}")
        else:
            fp.notes.append("commit hash not in local rustc_hashes.json -- refresh the dataset")

    # 2. .comment / rmeta banner -- exact, and survives strip --strip-all on ELF
    if not fp.rustc_version:
        for regex, src in ((RE_VERSION_BANNER, "comment"), (RE_RMETA_BANNER, "rmeta")):
            b = regex.search(data)
            if b:
                fp.rustc_version = b.group(1).decode()
                fp.rustc_version_source = src
                groups = b.groups()
                if len(groups) >= 3 and groups[2]:
                    fp.rustc_date = groups[2].decode()
                if len(groups) >= 2 and groups[1] and not fp.rustc_commit:
                    fp.evidence.append(f"short hash {groups[1].decode()} from {src} banner")
                fp.evidence.append(f"version banner in .{src}")
                break

    if fp.rustc_version:
        v = fp.rustc_version
        fp.rustc_channel = "nightly" if "nightly" in v else "beta" if "beta" in v else "stable"

    # 3. version bracket from era markers -- always computed, cheap corroboration
    for marker, bracket, why in ERA_MARKERS:
        if (marker.search(data) if isinstance(marker, re.Pattern) else marker in data):
            fp.version_bracket.append({"bracket": bracket, "evidence": why})


RE_RUST_DEPS = re.compile(rb"rust[/\\]deps[/\\]$")
RE_CI_REGISTRY = re.compile(rb"(?:^|[^.\w])cargo[/\\]registry[/\\]src[/\\][^/\\]+[/\\]$")
RE_USER_REGISTRY = re.compile(rb"\.cargo[/\\]registry[/\\]src[/\\][^/\\]+[/\\]$")


def semver_key(v: str) -> tuple:
    """'0.14.30' < '1.4.1'; pre-release tails sort after their numeric prefix -- deterministic, not exact SemVer."""
    head = re.match(r"[0-9.]*", v).group(0).strip(".")
    return tuple(int(x) for x in head.split(".") if x) + ((v[len(head):],) if v[len(head):] else ())


def crate_provenance(data: bytes, m: re.Match, file_format: str = "unknown") -> str:
    """Where a `<crate>-<version>` token's path says it was built from (see extract_crates)."""
    ctx = data[max(0, m.start(1) - 96):m.start(1)]
    if RE_RUST_DEPS.search(ctx):
        return "rust/deps"
    # Known gap, fix not adopted: pre-1.75
    # windows std embeds C:\Users\{runneradmin,VssAdministrator}\.cargo paths and lands
    # in user-registry; /cargo on a PE is an author's container, not std.
    if RE_USER_REGISTRY.search(ctx):
        return "user-registry"
    if RE_CI_REGISTRY.search(ctx):
        return "ci-registry"
    return "unverified"


class StdVendoredTable:
    """data/std_vendored.json: stable tag -> versions of std's vendored crates."""

    def __init__(self, path: str | None = None):
        path = path or os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "std_vendored.json")
        try:
            self.tags = json.load(open(path))
        except OSError:
            self.tags = {}

    def bracket(self, observed: dict[str, str]) -> list[str]:
        """Tags whose std ships every observed (crate, version), in release order."""
        def key(t):
            return tuple(int(x) for x in t.split("."))
        return sorted((t for t, r in self.tags.items()
                       if all(v in r["crates"].get(n, []) for n, v in observed.items())), key=key)


STD_TABLE = StdVendoredTable()


def _tuple_admits(tags: list[str], version: str) -> bool:
    """Is a std-vendored tag bracket compatible with an exact rustc version?

    The table holds stable tags only. A X.Y.0-nightly/beta std sits between the
    X.(Y-1) and X.Y stable locks, so it is admitted when the bracket reaches either
   .
    """
    if version in tags:
        return True
    m = re.match(r"(\d+)\.(\d+)\.\d+-(?:nightly|beta)", version or "")
    if not m:
        return False
    major, minor = int(m.group(1)), int(m.group(2))
    return any(t.startswith((f"{major}.{minor}.", f"{major}.{minor - 1}.")) for t in tags)


def extract_crates(data: bytes, fp: Fingerprint) -> None:
    # token -> provenance: "rust/deps" or "ci-registry" (std's own build), "user-registry"
    # (a program's dependency), or "unverified" (no path context). A std-vendored NAME is
    # not enough: rustc-demangle and hashbrown are common direct dependencies too, and
    # win.rusty_claw carries rustc-demangle from the developer's own registry.
    tokens: dict[str, set[str]] = {}
    for regex in RE_CRATES:
        for m in regex.finditer(data):
            try:
                tok = m.group(1).decode("utf-8", "strict")
            except UnicodeDecodeError:
                continue
            tokens.setdefault(tok, set()).add(crate_provenance(data, m, fp.file_format))

    user, vendored, std_named = {}, {}, {}
    for tok, provs in tokens.items():
        split = split_crate(tok)
        if not split:
            continue
        name, version = split
        if name not in STD_VENDORED:
            # every version: a binary can carry a crate twice (win.splinter: hyper 0.14 and 1.4),
            # and run_sample.sh builds each listed version
            user[(name, version)] = True
        elif provs == {"user-registry"}:
            # A real dependency of the program, but kept OUT of `crates` for now: adding it would
            # change the reference sets run_sample.sh builds, an unmeasured default change.
            std_named[name] = version
        else:
            src = next((s for s in ("rust/deps", "ci-registry") if s in provs), "unverified")
            vendored[(name, version)] = src

    fp.crates = [{"name": n, "version": v} for n, v in sorted(user, key=lambda nv: (nv[0], semver_key(nv[1])))]
    fp.std_named_deps = [{"name": n, "version": v} for n, v in sorted(std_named.items())]
    # Every (name, version) is kept: a binary can link two std copies (win.tetra_loader carries
    # rustc-demangle 0.1.23 AND 0.1.24 under rust/deps), and keeping one would bracket the wrong release.
    fp.std_vendored = [{"name": n, "version": v, "source": s} for (n, v), s in sorted(vendored.items())]

    if fp.crates:
        joined = ",".join(f"{c['name']}-{c['version']}" for c in fp.crates)
        fp.dependency_imphash = hashlib.md5(joined.encode()).hexdigest()

    m = RE_REGISTRY_ID.search(data)
    if m:
        fp.cargo_registry_id = m.group(1).decode()
        fp.cargo_era = {
            "1949cf8c6b5b557f": ">=1.85 (stable cross-platform hash, PR 14917)",
            "6f17d22bba15001f": "1.68..1.84, 64-bit unix host",
        }.get(fp.cargo_registry_id, "1.68+ (unrecognised registry id -- record it)")
    elif RE_REGISTRY_GIT.search(data):
        fp.cargo_registry_id = "github.com-1ecc6299db9ec823"
        fp.cargo_era = "<1.68 (git index)"


def extract_target(data: bytes, fp: Fingerprint) -> None:
    if b"std/src/sys/alloc/uefi.rs" in data:
        fp.target_env = "uefi"
    elif fp.file_format == "PE":
        scores = {env: sum(1 for m in markers if m in data) for env, markers in ENV_PE.items()}
        if any(scores.values()):
            fp.target_env = max(scores, key=scores.get)
            fp.evidence.append(f"PE target env scores: {scores}")
        else:
            fp.target_env = "msvc"
            fp.target_guessed = True
            fp.notes.append("no PE target-env marker found; defaulted to msvc -- VERIFY")
    elif fp.file_format == "ELF":
        scores = {env: sum(1 for m in markers if m in data) for env, markers in ENV_ELF.items()}
        fp.target_env = max(scores, key=scores.get) if any(scores.values()) else "gnu"
        fp.evidence.append(f"ELF target env scores: {scores}")

    # Assemble the triple.  Unlike RIFT, refuse to emit impossible combinations
    # (RIFT can produce 'x86_64-unknown-linux-msvc').
    arch = fp.arch if fp.arch and not fp.arch.startswith("unknown") else None
    if arch and fp.target_env:
        if fp.file_format == "PE" and fp.target_env in ("msvc", "gnu"):
            fp.target_triple = f"{arch}-pc-windows-{fp.target_env}"
        elif fp.file_format == "ELF" and fp.target_env in ("gnu", "musl"):
            fp.target_triple = f"{arch}-unknown-linux-{fp.target_env}"
        elif fp.target_env == "uefi":
            fp.target_triple = f"{arch}-unknown-uefi"
        elif fp.file_format == "MACHO":
            fp.target_triple = f"{arch}-apple-darwin"
        else:
            fp.notes.append(
                f"refusing to synthesise a triple from format={fp.file_format} env={fp.target_env}"
            )


def extract_profile(data: bytes, fp: Fingerprint) -> None:
    prof = {}
    for key, spec in PROFILE_MARKERS.items():
        hits = [m for m in spec["on_if_any"] if m in data]
        prof[key] = {"present": bool(hits), "hits": len(hits)}

    fp.profile = {
        "overflow_checks": prof["overflow_checks"]["present"],
        "debug_assertions": prof["debug_assertions"]["present"],
        # panic=abort is inferred from ABSENCE, and only trustworthy when we are
        # confident std is linked at all.
        "panic": "unwind" if prof["panic_unwind"]["present"] else "abort?",
        "location_detail_none": prof["location_detail_none"]["present"],
    }
    # Cargo's dev profile turns both on; release turns both off.  This is a
    # coarse first cut -- proper opt-level/lto inference needs the disassembly
    #
    if fp.profile["overflow_checks"] and fp.profile["debug_assertions"]:
        fp.profile["likely_cargo_profile"] = "dev"
    elif not fp.profile["overflow_checks"] and not fp.profile["debug_assertions"]:
        fp.profile["likely_cargo_profile"] = "release-or-minsize"
    else:
        fp.profile["likely_cargo_profile"] = "custom"

    if fp.profile["location_detail_none"]:
        fp.notes.append(
            "'<redacted>' present: -Zlocation-detail=none was used. Nightly-only "
            "flag => deliberate metadata stripping. Crate recovery will be poor."
        )


def extract_mangling(data: bytes, fp: Fingerprint) -> None:
    if RE_MANGLE_LEGACY.search(data):
        fp.mangling.append("legacy")
    if RE_MANGLE_V0.search(data):
        fp.mangling.append("v0")
    if fp.mangling == ["v0"]:
        fp.notes.append("v0-only mangling: rustc >=1.97 default, or -Csymbol-mangling-version=v0")


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------

def fingerprint(path: str, db: RustcHashDb) -> Fingerprint:
    with open(path, "rb") as fh:
        data = fh.read()
    return fingerprint_data(data, path, db)


def fingerprint_data(data: bytes, path: str, db: RustcHashDb) -> Fingerprint:
    """Fingerprint an already-read buffer.

    Split out from fingerprint() so a corpus scan can read each file once and
    share the buffer with a YARA pass, instead of reading 15 GB twice.
    """
    fp = Fingerprint(path=path, size=len(data), sha256=hashlib.sha256(data).hexdigest())
    fp.file_format, fp.arch, fp.bitness = parse_container(data)

    detect_language(data, fp)
    if not fp.is_rust and fp.rust_confidence == "none":
        return fp

    extract_version(data, fp, db)
    extract_crates(data, fp)
    extract_target(data, fp)
    extract_profile(data, fp)
    extract_mangling(data, fp)

    # The std-vendored tuple brackets the release. It is NOT unique
    # per release -- 58 distinct tuples over 88 tags -- so it never sets rustc_version.
    pairs = {(c["name"], c["version"]) for c in fp.std_vendored if c.get("source") != "unverified"}
    verified = dict(pairs)
    if len(verified) < len(pairs):
        fp.notes.append("std-vendored crates in two versions -- more than one std linked in; no tuple bracket")
    elif verified:
        tags = STD_TABLE.bracket(verified)
        if tags and fp.rustc_version_source == "commit_hash" and not _tuple_admits(tags, fp.rustc_version):
            # The commit hash is exact; a tuple that excludes it rests on crates of the
            # wrong origin (win.deltastealer: two /cargo crates said 1.71 for a 1.66.1
            # build). Report the conflict instead of a bracket.
            fp.notes.append(f"std-vendored tuple says {tags[0]}..{tags[-1]}, commit hash says "
                            f"{fp.rustc_version}; tuple ignored ("
                            + ",".join(f"{n}-{v}" for n, v in sorted(verified.items())) + ")")
        elif tags:
            fp.version_bracket.append({
                "bracket": tags[0] if len(tags) == 1 else f"{tags[0]}..{tags[-1]}",
                "evidence": "std-vendored tuple " + ",".join(f"{n}-{v}" for n, v in sorted(verified.items())),
                "tags": tags})
        elif STD_TABLE.tags:
            fp.notes.append("std-vendored tuple matches no stable tag -- nightly/beta, or refresh data/std_vendored.json")
    return fp


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Rust build fingerprinter")
    ap.add_argument("paths", nargs="+", help="binaries or directories to scan")
    ap.add_argument("-r", "--recursive", action="store_true")
    ap.add_argument("--hashdb", default=default_hashdb_path(),
                    help="path to rustc_hashes.json (default: ./data/, $RUSTC_HASHES_JSON)")
    ap.add_argument("--jsonl", action="store_true", help="one JSON object per line")
    ap.add_argument("--only-rust", action="store_true", help="suppress non-Rust results")
    ap.add_argument("-q", "--quiet", action="store_true", help="one summary line per file")
    args = ap.parse_args(argv)

    db = RustcHashDb(args.hashdb)
    if not db.loaded_from:
        print("warning: no rustc_hashes.json -- commit hashes will not resolve to versions",
              file=sys.stderr)

    targets = []
    for p in args.paths:
        if os.path.isdir(p):
            walker = os.walk(p) if args.recursive else [(p, [], os.listdir(p))]
            for root, _dirs, files in walker:
                targets += [os.path.join(root, f) for f in files
                            if os.path.isfile(os.path.join(root, f))]
        else:
            targets.append(p)

    results = []
    for t in targets:
        try:
            fp = fingerprint(t, db)
        except Exception as exc:  # noqa: BLE001 -- a corpus scan must not abort
            print(f"error: {t}: {exc}", file=sys.stderr)
            continue
        if args.only_rust and not fp.is_rust:
            continue
        if args.quiet:
            print(f"{fp.rust_confidence:6s} {fp.target_triple or '-':32s} "
                  f"{fp.rustc_version or '-':18s} {len(fp.crates):3d} crates  {t}")
        elif args.jsonl:
            print(json.dumps(asdict(fp), separators=(",", ":")))
        else:
            results.append(asdict(fp))

    if results:
        print(json.dumps(results if len(results) > 1 else results[0], indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

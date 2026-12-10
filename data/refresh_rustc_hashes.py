#!/usr/bin/env python3
"""
Refresh data/rustc_hashes.json without the AWS CLI.

RIFT's updater shells out to
    aws --no-sign-request s3 ls s3://static-rust-lang-org/dist/ --recursive
which needs the AWS CLI and lists the whole bucket. A plain HTTPS walk of
    https://static.rust-lang.org/dist/<YYYY-MM-DD>/channel-rust-<channel>.toml
gets the same information with no extra dependency, and can run incrementally.

Default mode is incremental: it starts the day after the newest entry already
in the dataset and walks to today, so a routine refresh is a few hundred
requests rather than tens of thousands.

Usage:
    refresh_rustc_hashes.py                    # incremental to today
    refresh_rustc_hashes.py --since 2026-01-01
    refresh_rustc_hashes.py --since 2016-01-01 --workers 32   # full rebuild
    refresh_rustc_hashes.py --check            # report coverage, fetch nothing
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import datetime as dt
import json
import os
import re
import sys
import urllib.error
import urllib.request

BASE = "https://static.rust-lang.org/dist"
CHANNELS = ("stable", "beta", "nightly")
HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_PATH = os.path.join(HERE, "rustc_hashes.json")

# [pkg.rust]\n version = "1.97.1 (8bab26f4f 2026-07-14)"
RE_VERSION = re.compile(
    r'^\s*version\s*=\s*"(?P<full>(?P<short>1\.\d+\.\d+(?:-(?:nightly|beta)(?:\.\d+)?)?)'
    r'(?:\s+\((?P<hash>[0-9a-f]{7,40})\s+(?P<date>\d{4}-\d{2}-\d{2})\))?)"',
    re.MULTILINE,
)
RE_COMMIT = re.compile(r'^\s*git_commit_hash\s*=\s*"(?P<hash>[0-9a-f]{40})"', re.MULTILINE)


def daterange(start: dt.date, end: dt.date):
    d = start
    while d <= end:
        yield d
        d += dt.timedelta(days=1)


def fetch(url: str, timeout: int = 20) -> str | None:
    req = urllib.request.Request(url, headers={"User-Agent": "matchplate (+https://github.com/familiary/matchplate)"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        if e.code in (403, 404):
            return None  # no release published that day on that channel
        raise
    except Exception:
        return None


def parse_manifest(text: str, url: str) -> dict | None:
    """Pull the rust package's version + commit out of a channel manifest."""
    idx = text.find("[pkg.rust]")
    if idx == -1:
        return None
    window = text[idx: idx + 4000]
    mv = RE_VERSION.search(window)
    if not mv:
        return None
    mc = RE_COMMIT.search(window)
    return {
        "url": url,
        "ts": mv.group("date"),
        "version": mv.group("full"),
        "version_short": mv.group("short"),
        "git_commit_hash": mc.group("hash") if mc else None,
        "hash_short": mv.group("hash"),
        "channel_name": url.rsplit("/", 1)[-1],
    }


def load(path: str) -> list:
    if not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8") as fh:
        blob = json.load(fh)
    return blob.get("rustc_hashes", blob if isinstance(blob, list) else [])


def newest_date(entries: list) -> dt.date | None:
    ds = [e.get("ts") for e in entries if e.get("ts")]
    if not ds:
        return None
    try:
        return dt.date.fromisoformat(max(ds))
    except ValueError:
        return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Refresh the rustc commit->version dataset")
    ap.add_argument("--path", default=DEFAULT_PATH)
    ap.add_argument("--since", help="YYYY-MM-DD (default: day after the newest entry)")
    ap.add_argument("--until", help="YYYY-MM-DD (default: today)")
    ap.add_argument("--workers", type=int, default=16)
    ap.add_argument("--check", action="store_true", help="report coverage and exit")
    args = ap.parse_args(argv)

    entries = load(args.path)
    have_full = {e["git_commit_hash"] for e in entries if e.get("git_commit_hash")}
    have_short = {e["hash_short"] for e in entries if e.get("hash_short")}
    newest = newest_date(entries)
    print(f"existing entries : {len(entries)}")
    print(f"distinct commits : {len(have_full)} full, {len(have_short)} short")
    print(f"newest entry     : {newest}")
    if args.check:
        return 0

    today = dt.date.fromisoformat(args.until) if args.until else dt.date.today()
    start = (dt.date.fromisoformat(args.since) if args.since
             else (newest + dt.timedelta(days=1) if newest else dt.date(2016, 1, 1)))
    if start > today:
        print("already up to date")
        return 0

    urls = [f"{BASE}/{d.isoformat()}/channel-rust-{c}.toml"
            for d in daterange(start, today) for c in CHANNELS]
    print(f"fetching {len(urls)} manifests ({start} .. {today}) with {args.workers} workers")

    found, errors = [], 0
    with cf.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futures = {ex.submit(fetch, u): u for u in urls}
        for i, fut in enumerate(cf.as_completed(futures), 1):
            u = futures[fut]
            try:
                text = fut.result()
            except Exception:
                errors += 1
                continue
            if not text:
                continue
            rec = parse_manifest(text, u)
            if rec:
                found.append(rec)
            if i % 200 == 0:
                print(f"  {i}/{len(urls)}  new={len(found)}  errors={errors}",
                      file=sys.stderr, flush=True)

    added = 0
    for rec in found:
        h, s = rec.get("git_commit_hash"), rec.get("hash_short")
        if (h and h in have_full) or (not h and s and s in have_short):
            continue
        entries.append(rec)
        if h:
            have_full.add(h)
        if s:
            have_short.add(s)
        added += 1

    print(f"manifests parsed : {len(found)}")
    print(f"new entries added: {added}  (errors: {errors})")
    if added:
        entries.sort(key=lambda e: (e.get("ts") or "", e.get("channel_name") or ""))
        tmp = args.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"rustc_hashes": entries}, fh)
        os.replace(tmp, args.path)   # atomic: a killed run never truncates the dataset
        print(f"wrote {args.path} ({len(entries)} entries)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

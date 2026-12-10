#!/usr/bin/env python3
"""Regression tests for builder/prune_devdeps.py's log-based tracer.

    .venv/bin/python tests/builder/test_prune_devdeps.py

Run with the pinned interpreter. No pytest dependency --
these are asserts and a summary, so they run anywhere the venv does.

WHY THESE EXIST. --from-log EDITS A MANIFEST from untrusted text, on the strength
of a regex over cargo's error output. Two things must hold no matter what the log
says: it must never touch anything outside [dev-dependencies], and a dry run must
never write. Both are asserted below, including the case that motivated the
guard -- a chain whose culprit is a real dependency.
"""
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PRUNE = os.path.join(ROOT, "builder", "prune_devdeps.py")
PY = sys.executable

MANIFEST = """[package]
name = "victim"
version = "1.0.0"

[dependencies]
libc = "0.2"
serde = { version = "1.0", features = ["derive"] }

[dev-dependencies]
criterion = "0.3"
doc-comment = "0.3"
"""

# base64 0.11.0 uses the table form, which is a separate code path in
# strip_entries and is what the real 1.39.0 failure exercised.
MANIFEST_TABLE = """[package]
name = "base64"
version = "0.11.0"

[dev-dependencies.criterion]
version = "0.3"

[dev-dependencies.rand]
version = "0.6.1"
"""

# Verbatim shape of what cargo 1.39 prints, from the win.sepsys 1.39.0 build log.
CHAIN_DEV = """error: failed to select a version for the requirement `crossbeam-utils = "^0.8"`
  candidate versions found which didn't match: 0.7.0
  location searched: crates.io index
required by package `crossbeam-deque v0.8.3`
    ... which is depended on by `rayon v1.5.3`
    ... which is depended on by `criterion v0.3.0`
    ... which is depended on by `base64 v0.11.0 (/some/path/base64-0.11.0)`
"""
CHAIN_REAL_DEP = """error: failed to select a version for the requirement `cc = "^1.0"`
required by package `libc v0.2.189`
    ... which is depended on by `victim v1.0.0 (/tmp/victim)`
"""
CHAIN_LEN1_DEV = """error: failed to select a version for the requirement `criterion = "^0.3"`
  candidate versions found which didn't match: 0.2.0
required by package `victim v1.0.0 (/tmp/victim)`
"""
CHAIN_LEN1_REAL = """error: failed to select a version for the requirement `serde = "^1.0"`
required by package `victim v1.0.0 (/tmp/victim)`
"""
CHAIN_OTHER_CRATE = """error: failed to select a version for the requirement `clap = "^2.34"`
required by package `rayon v1.5.3`
    ... which is depended on by `criterion v0.3.0`
    ... which is depended on by `somebody-else v9.9.9 (/other/crate)`
"""
# The real base64 failure split its evidence across two files: the chain came
# from the pin sweep's `cargo update` into the run log, while the rung's own
# attempt log held only the download error.
ATTEMPT_ONLY = """error: failed to download `crossbeam-utils v0.8.22`

Caused by:
  failed to parse the `edition` key

Caused by:
  supported edition values are `2015` or `2018`, but `2021` is unknown
"""


def run(manifest_text, logs, apply_=False):
    d = tempfile.mkdtemp()
    mpath = os.path.join(d, "Cargo.toml")
    with open(mpath, "w") as fh:
        fh.write(manifest_text)
    args = [PY, PRUNE, "--manifest", mpath]
    for i, text in enumerate(logs):
        lp = os.path.join(d, "log%d.txt" % i)
        with open(lp, "w") as fh:
            fh.write(text)
        args += ["--from-log", lp]
    if apply_:
        args.append("--apply")
    p = subprocess.run(args, capture_output=True, text=True)
    with open(mpath) as fh:
        after = fh.read()
    return p.returncode, p.stdout.strip(), p.stderr.strip(), after


def check(name, cond, detail=""):
    print(("  PASS  " if cond else "  FAIL  ") + name + (("  -- " + detail) if detail and not cond else ""))
    return bool(cond)


def main():
    ok = True

    rc, out, err, after = run(MANIFEST_TABLE, [CHAIN_DEV], apply_=True)
    ok &= check("table form: criterion traced and removed", rc == 0 and out == "criterion", out)
    ok &= check("table form: criterion gone", "criterion" not in after)
    ok &= check("table form: rand kept", "[dev-dependencies.rand]" in after)

    rc, out, err, after = run(MANIFEST, [CHAIN_LEN1_DEV], apply_=True)
    ok &= check("length-1 chain: requirement name used, not the root",
                rc == 0 and out == "criterion", out)
    ok &= check("length-1 chain: doc-comment kept", "doc-comment" in after)

    # The two safety properties.
    rc, out, err, after = run(MANIFEST, [CHAIN_REAL_DEP], apply_=True)
    ok &= check("real dependency refused (multi-hop)", rc == 1 and out == "", out)
    ok &= check("real dependency: manifest byte-identical", after == MANIFEST)
    ok &= check("real dependency: says which it refused", "libc" in err, err)

    rc, out, err, after = run(MANIFEST, [CHAIN_LEN1_REAL], apply_=True)
    ok &= check("real dependency refused (length-1)", rc == 1 and out == "", out)
    ok &= check("real dependency length-1: manifest byte-identical", after == MANIFEST)

    rc, out, err, after = run(MANIFEST, [CHAIN_OTHER_CRATE], apply_=True)
    ok &= check("chain rooted at another crate is ignored", rc == 1 and out == "", out)
    ok &= check("other crate: manifest byte-identical", after == MANIFEST)

    # Dry run must never write.
    rc, out, err, after = run(MANIFEST_TABLE, [CHAIN_DEV], apply_=False)
    ok &= check("dry run reports the name", rc == 0 and out == "criterion", out)
    ok &= check("dry run does not write", after == MANIFEST_TABLE)

    # Evidence split across two logs, as it really arrives.
    rc, out, err, after = run(MANIFEST_TABLE, [ATTEMPT_ONLY, CHAIN_DEV], apply_=True)
    ok &= check("chain found when it is in the second log only",
                rc == 0 and out == "criterion", out)

    rc, out, err, after = run(MANIFEST_TABLE, [ATTEMPT_ONLY], apply_=True)
    ok &= check("attempt log alone yields nothing (documents why both are passed)",
                rc == 1 and out == "", out)

    print("\n" + ("all checks passed" if ok else "FAILURES ABOVE"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

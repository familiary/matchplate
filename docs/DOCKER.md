# Running matchplate in Docker

This is the recommended way to run matchplate. The image holds everything a run needs:
- Python with pinned SMDA and MCRIT versions;
- the C toolchains;
- the windows-msvc link chain;
- rustup.

Compilers for each sample are downloaded into a volume on first use. Nothing is installed on your system beyond Docker, and samples are mounted read-only and never executed.

For a native install, e.g. for development, see [`SETUP.md`](SETUP.md).

## Quick start

You need Docker with Compose v2, about 16 GB of RAM and 20 GB of free disk. From an empty directory:

```bash
git clone https://github.com/familiary/matchplate && cd matchplate
git clone https://github.com/danielplohmann/docker-mcrit ../docker-mcrit   # MCRIT's build files
git -C ../docker-mcrit checkout 30a2763                                    # MCRIT 1.16.0, tested
docker/build.sh                                                            # get the image
mkdir -m 777 -p out && SAMPLES_DIR=/path/to/samples OUT_DIR=$PWD/out \
  docker compose -f docker/compose.standalone.yml run --rm matchplate ./run_sample.sh /samples/<file> <family>
```

The first run builds MCRIT's images and installs the sample's compiler. Expect anywhere from 20 minutes to well over an hour, depending on the sample.

The results land in `out/`:

| file | what it is |
|---|---|
| `<sha8>_export/<name>.matchplate[.exe]` | **the sample with its labels**: open it in Ghidra or IDA with a plain import |
| `<sha8>_export/<name>.matchplate.json` | per label: name, crate, score, exact-match flag, `low_confidence`, tied alternatives |
| `<sha8>_match.json` | coverage: how much of the sample was identified as library code |
| `<sha8>_rerank.json`, `_candidates.json` | the label table before export, and every candidate MCRIT considered |
| `<sha8>_attribution.json` | which crates the labels came from, and which references were thin |

`<sha8>` is the first 8 hex digits of the sample's SHA-256.

**Opening the export.** Load the `.matchplate` file like any binary. Ghidra's DWARF analyzer and IDA's PE loader apply the names on their own, with no plugin or script. The original sections are byte-identical to the sample's. Details (funclets, IDA's renaming, crate hashes in names): [`SETUP.md`](SETUP.md), *Opening the labels*. What a label does and doesn't mean: [`LIMITS.md`](LIMITS.md).

## Getting the image

```bash
docker/build.sh            # -> matchplate:<short-rev> and matchplate:latest
```

The build context is `git archive HEAD`, so only committed files enter the image; local changes aren't in it until committed. The script refuses to build if `docker/` has uncommitted changes. Don't run `docker build .` directly: `build/` and `out/` in a working tree hold reference binaries and results that don't belong in an image.

## Which setup?

matchplate always needs an MCRIT server:

| you have | use | MCRIT comes from |
|---|---|---|
| **no MCRIT** (recommended) | `docker/compose.standalone.yml` | started for you, in this compose project, with its own database |
| an MCRIT started with matchplate's `deploy/mcrit.sh` | `docker/compose.yml` | the running `matchplate-mcrit` project |
| an MCRIT elsewhere | `docker run` with `MCRIT_SERVER` | wherever you point it |

> **Step 3 of every run deletes everything in the MCRIT corpus.** The profile comparison needs an empty corpus, so every run resets it. The standalone setup has its own database, so this is harmless there. When you attach to an MCRIT, it has to be one that is dedicated to matchplate. **Never point matchplate at an MCRIT instance whose data you want to keep.**

### Standalone

The quick start above. mongodb, mcrit-server and mcrit-worker start automatically, and matchplate waits until MCRIT answers. They keep running between samples.

- `docker compose -f docker/compose.standalone.yml down` stops them and keeps all data.
- `down -v` also deletes the volumes: compilers, reference sets and MCRIT's database.
- Nothing is exposed on the host. For MCRIT's web UI, start with `--profile web up -d` and open `http://127.0.0.1:5000`.

Optional settings (environment):

| variable | default | meaning |
|---|---|---|
| `SAMPLES_DIR` | `../samples`: the repo's `samples/` | directory with samples, mounted read-only at `/samples` |
| `OUT_DIR` | `../out`: the repo's `out/` | results; must be writable by uid 1000. Relative paths resolve against `docker/`, so an absolute path is safest |
| `MCRIT_DIR` | `../docker-mcrit` next to the checkout | the docker-mcrit checkout used to build MCRIT |
| `MCRIT_TAG` / `MCRIT_BRANCH` | `1.16.0` / `v1.16.0` | MCRIT server version to build; keep `MCRIT_DIR` at the matching docker-mcrit commit, its `config/` is mounted into the server |
| `MONGO_TAG` | `5.0` | MongoDB version. A newer major version may not open an older volume; the corpus is reset at every run, so removing `matchplate-standalone-mongo` loses nothing |
| `MCRITWEB_PORT` | `5000` | web UI port (profile `web`) |

### Attach to an existing matchplate MCRIT

If MCRIT runs as matchplate's own compose project (`deploy/mcrit.sh up`, see [`SETUP.md`](SETUP.md) §6), `docker/compose.yml` joins its network:

```bash
SAMPLES_DIR=/path/to/samples OUT_DIR=$PWD/out \
  docker compose -f docker/compose.yml run --rm matchplate ./run_sample.sh /samples/<file> <family>
```

### MCRIT elsewhere

```bash
for v in rustup build cargo-registry cargo-git; do docker volume create matchplate-$v; done
docker run --rm --network host -e MCRIT_SERVER=http://127.0.0.1:8010 \
  -v matchplate-rustup:/opt/rustup -v matchplate-build:/opt/matchplate/build \
  -v matchplate-cargo-registry:/opt/cargo/registry -v matchplate-cargo-git:/opt/cargo/git \
  -v "$PWD/out":/opt/matchplate/out -v /path/to/samples:/samples:ro \
  matchplate:latest ./run_sample.sh /samples/<file> <family>
```

## Checking matchplate against ground truth

`qa/` builds FOSS projects with their symbols held aside, and scores matchplate's labels against those symbols. In the container:

```bash
mkdir -m 777 -p out qa-build
export OUT_DIR=$PWD/out
C="docker compose -f docker/compose.standalone.yml run --rm -v $PWD/qa-build:/truth matchplate"
$C qa/build_target.sh qa/targets/ripgrep.sh /truth                   # ripgrep 14.1.1, windows-msvc
$C ./run_sample.sh /truth/ripgrep/sample/rg.exe qa.ripgrep
$C .venv/bin/python qa/verify_precision.py /truth/ripgrep/truth/rg.exe \
     --refdir build/refs/1.95.0-x86_64-pc-windows-msvc-opt3-ltooff \
     --own-crates "$(cat qa-build/ripgrep/own_crates.txt)" --reuse-match
```

`build_target.sh` prints the run_sample and verify commands for its target. `--refdir` is the reference set step 4 built (its path is printed in step 4). `--reuse-match` reuses the match run_sample just made instead of asking MCRIT to calculate it again. It's only valid while the corpus is unchanged, i.e. right after run_sample. Expect precision 99.3%, crate 96.8%, full names 64.7% and recall 90.3%: the figures in [`EVALUATION.md`](EVALUATION.md).

## Volumes and what persists

| volume | holds | why keep it |
|---|---|---|
| `rustup` | rustc toolchains, about 1 GB each | the next sample with the same compiler skips the download |
| `build` | reference sets (1–2 GB per compiler × target × profile), profile donors, SMDA caches, the msvc support files | the next sample at the same build point reuses donors and crates |
| `cargo-registry`, `cargo-git` | downloaded crate sources | no re-download of crates |
| `mongo` (standalone) | MCRIT's database | reset at every run anyway; keeping it only saves startup |
| bind `/samples` | your samples, read-only | |
| bind `/opt/matchplate/out` | results | |

The container runs as uid 1000. A bind-mounted `out/` must be writable by that user (`chmod a+rwx out`, or `chown 1000 out`). The container refuses an unwritable mount at start rather than failing halfway through.

## Resources

- **Memory:** 16 GB or more. MCRIT's worker can exhaust memory on large samples during profile inference. One sample with about 190k functions needed more than a 31 GB host had. See [`SETUP.md`](SETUP.md), *Memory*, for the workarounds.
- **Disk:** the matchplate image is about 3 GB and the MCRIT images come on top. Add about 1 GB per compiler version and 1–2 GB per reference set; both persist in the volumes until `down -v`.
- **CPU:** builds use `nproc − 2` cores. Set `-e CARGO_BUILD_JOBS=<n>` (or in the compose environment) to change that.
- **Network:** rustup, crates.io and its sparse index are needed during a run.

## Options

Pass them with `-e NAME=value` on `docker compose run` / `docker run`. The full list is in [`SETUP.md`](SETUP.md), *Environment switches*. The most useful:

| variable | effect |
|---|---|
| `RUSTC_VERSION=<x.y.z>` | the compiler version, when the sample carries none (e.g. from `rules/`) |
| `TARGET_TRIPLE=<triple>` | the target triple, when the sample carries none or only a guessed one (a PE with no msvc or gnu marker) |
| `PROFILE_OPT` + `PROFILE_LTO` | pin the profile and skip inference |
| `SKIP_CRATE_DONOR=1` | profile inference from the std donor only: less memory, less certainty |
| `MATCHPLATE_ALLOW_YANKED=0` | don't let old compilers use yanked era releases of dependencies (on by default) |
| `MATCHPLATE_PROBE_FUNCLETS=keep` | keep EH cleanup funclets in profile inference (dropped by default: less MCRIT memory and time) |
| `MATCHPLATE_FEATURES_DEFAULT=1` | build tokio, hyper and similar crates with their features |
| `MATCHPLATE_MCRIT_STALL` | seconds a started MCRIT job may show no progress (default 7200) |

## When a run stops with exit code 8

An MCRIT job started and then made no progress for `MATCHPLATE_MCRIT_STALL` seconds. Almost always, the MCRIT worker was killed for lack of memory in the middle of a large match. Docker restarts the worker, but the job is lost, so matchplate stops with a message instead of waiting forever.

Check the worker log for `Killed`:

```bash
docker compose -f docker/compose.standalone.yml logs mcrit-worker | grep -i killed
```

Then free memory, or rerun with `-e SKIP_CRATE_DONOR=1`, or pin the profile.

A job also sits at 100% progress while MCRIT writes a large result. Keep the stall limit well above that; below about 10 minutes you will see false stops.

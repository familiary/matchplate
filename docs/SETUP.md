# matchplate: native setup and first run

> **Docker is the recommended route:** see [`DOCKER.md`](DOCKER.md). This document is the native install, for development or hosts without Docker. It still needs Docker, for the MCRIT server.

matchplate labels the library code in a Rust binary. It works in three stages:

1. It fingerprints the binary: the rustc version, the target and the crates it uses.
2. It builds reference binaries of those crates with the same toolchain and profile.
3. It matches the sample's functions against those references with SMDA and MCRIT.

Everything runs on Linux. Windows targets are built without any Microsoft software.

## 1. Requirements

- Linux x86_64 with Docker and Compose v2. Tested on Ubuntu 22.04 and 26.04.
- 16 GB RAM or more; large samples need more, see **Memory** below. Plan about 1–2 GB of disk per reference set, plus about 1 GB per rustc toolchain.
- Network access to static.rust-lang.org, crates.io, PyPI and GitHub.
- **Core budget:** the scripts use `nproc − 2` cores by default. Set `CARGO_BUILD_JOBS` to change that.

## 2. System packages (the only step that needs an admin)

Check what is already there; install only what is missing:

```bash
dpkg-query -W -f='${Package} ${Status}\n' build-essential clang lld llvm binutils \
    gcc-mingw-w64-x86-64 gcc-mingw-w64-i686 pkg-config libssl-dev cmake nasm git curl 7zip p7zip-full 2>&1 \
    | grep -v "install ok installed"
```

Ubuntu 22.04:

```bash
sudo apt-get update && sudo apt-get install -y build-essential clang lld llvm binutils p7zip-full \
    gcc-mingw-w64-x86-64 gcc-mingw-w64-i686 pkg-config libssl-dev cmake nasm git curl
```

Ubuntu 26.04 (`p7zip-full` no longer exists there):

```bash
sudo apt-get update && sudo apt-get install -y build-essential clang lld llvm binutils 7zip \
    gcc-mingw-w64-x86-64 gcc-mingw-w64-i686 pkg-config libssl-dev cmake nasm git curl
```

## 3. Python (uv-managed 3.12; the system Python is not used)

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
uv python install 3.12
uv venv --python 3.12 .venv                        # in the repo root
uv pip install --python .venv/bin/python -r docker/requirements.txt
```

The pins in `docker/requirements.txt` are the tested set. Don't upgrade SMDA or MCRIT on your own: different versions hash functions differently.

## 4. Rust

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o /tmp/rustup-init.sh
sh /tmp/rustup-init.sh -y --profile minimal --no-modify-path
export PATH="$HOME/.cargo/bin:$PATH"      # add this to your shell rc too
```

`run_sample.sh` installs each toolchain it needs (`--profile minimal`) on first use. Don't install `rust-src`, because it changes the paths std embeds.

## 5. The Windows (msvc) chain

Run this once per clone:

```bash
./builder/bootstrap_msvc.sh               # -> build/msvc/{lib64,lib32}
```

The script:

- converts mingw-w64's import libraries;
- assembles small CRT stand-ins (`builder/msvc/msvc_compat*.s`), so that `rust-lld` can link `*-windows-msvc` binaries.

The resulting binaries are for disassembly only: they don't run.

## 6. MCRIT server

matchplate uses MCRIT's docker deployment from upstream. It generates its own compose file and listens on loopback only:

| service | port |
|---|---|
| server | 127.0.0.1:8010 |
| mongo | 127.0.0.1:27117 |
| web | 127.0.0.1:5010 |

```bash
git clone https://github.com/danielplohmann/docker-mcrit ~/docker-mcrit
git -C ~/docker-mcrit checkout 30a2763   # MCRIT 1.16.0, MCRITweb 1.6.0: the tested versions
```

The MCRIT server version comes from that checkout's `.env` (`MCRIT_TAG`, `MCRIT_BRANCH`). Tested with servers 1.5.3, 1.15.0 and 1.16.0 against client 1.8.1; 1.16.0 is the recommended one. Servers from 1.7.0 on cap the MinHash candidate pairs per batch, which keeps the worker's memory bounded on large MSVC samples: a 1.5.3 worker was OOM-killed on one, where 1.16.0 finished at 8.7 GiB. The checkout's `config/` is mounted over the server's own config, so keep the checkout and the server version together (the commit above). If the `.env` names a version not on that list, set `MCRIT_TAG=1.16.0` and `MCRIT_BRANCH=v1.16.0` there. The client pin in `docker/requirements.txt` is the hard one: client and server versions can differ, but SMDA and the MCRIT client must not.

**Required on Linux ≥ 6.19** (check `uname -r`): mongo 8 does not start there, so pin 7.0.
`mcrit.sh up` refuses to start otherwise.

```bash
echo "MONGO_TAG=7.0" >> deploy/mcrit.local.env
```

`deploy/mcrit.local.env` is per host and untracked. Other optional settings:
`UPSTREAM_DIR=/path/to/docker-mcrit` (default `~/docker-mcrit`) and
`MCRIT_DATA_DIR=/path/to/data` (default `build/mcrit-data`).

```bash
./deploy/mcrit.sh gen      # writes deploy/docker-compose.mcrit.yml for this host
./deploy/mcrit.sh build
./deploy/mcrit.sh up
.venv/bin/python deploy/corpus.py status   # expect: 0 samples on http://127.0.0.1:8010
```

- The web UI isn't needed. It restarts in a loop unless its data dir belongs to uid 10001 (`sudo chown -R 10001:10001 <data dir>/mcritweb`); otherwise run `./deploy/mcrit.sh stop mcritweb`.
- **`mcrit.sh build` fails with "Temporary failure in name resolution":** the Docker build sandbox got more DNS servers than glibc reads (3), and the first three don't answer containers. Build each image with the host's network, using the tags and build args from `~/docker-mcrit/.env`, then `up`:
  `docker build --network host -t mcrit:<MCRIT_TAG> --build-arg MCRIT_TAG=<…> --build-arg MCRIT_BRANCH=<…> ~/docker-mcrit/docker/mcrit/` (and the same for `mcritweb`). Setting `dns` in Docker's `daemon.json` also works but affects every stack on the host.
- A data directory written by a different mongo major version can't be opened. Start the new version on an empty directory.

## 7. Run one sample

```bash
./run_sample.sh /path/to/sample [family-label]
```

Samples are only read, never executed. Keep them outside the repo, readable but not executable.

| step | what happens | output |
|---|---|---|
| 1 fingerprint | `rustfp.py`: rustc, target, crates. Stops if either rustc or target is missing. | stdout |
| 2 toolchain | rustup install + target | |
| 3 profile | Builds std "donors" at 12 profiles (opt 2/3/s/z × lto off/thin/fat), then a crate donor, and asks which one matches the sample. | `build/donor_probe/`, `logs/` |
| 4 build | Builds each fingerprinted crate's tests/examples/benches at that rustc × target × profile. | `build/refs/<rustc>-<target>-opt<O>-lto<L>[-feat]/` (`-feat` when a feature-gated crate is built with its features) |
| 5 merge | Dedups references and ingests them into MCRIT. | `out/<id>_attribution.json` |
| 6 match | Matches the sample. | `out/<id>_match.json` |
| 7 rerank | Picks names among tied candidates and flags `low_confidence` labels. | `out/<id>_rerank.json`, `_candidates.json` |
| 8 export | Writes a copy of the sample with the labels as DWARF + symbols, plus a JSON with the full label record. PE and ELF, x86 32- and 64-bit; other formats are skipped with a note. | `out/<id>_export/` |

`<id>` is the first 8 hex digits of the sample's SHA-256. The sample's SMDA report is cached under `build/sample_smda/`, never next to the sample.

**Step 3 resets the MCRIT corpus.** That is intended: the profile comparison needs a clean corpus.

**Environment switches:**

| variable | effect |
|---|---|
| `CARGO_BUILD_JOBS` | cargo jobs (default `nproc − 2`) |
| `MCRIT_SERVER` | server URL (default `http://127.0.0.1:8010`) |
| `PROBE_RESET=0` | don't reset the corpus in step 3 |
| `SKIP_CRATE_DONOR=1` | std donor only |
| `RERANK=0` | skip step 7 (and so step 8) |
| `EXPORT=0` | skip step 8 |
| `PROFILE_OPT` + `PROFILE_LTO` (both) | pin the profile and skip inference (e.g. `z` and `fat`); the corpus is still reset |
| `ALLOW_NO_DONOR=1` | continue when no std donor builds (pin the profile too) |
| `PROFILE_ONLY=1` | stop after step 3 |
| `RUSTC_VERSION=<x.y.z>` | the rustc version, when step 1 finds none (e.g. from the rules in `rules/`); the run marks it as assumed |
| `TARGET_TRIPLE=<triple>` | the target triple, when step 1 finds none; the run marks it as assumed |
| `MATCHPLATE_ALLOW_YANKED=0` | don't let old toolchains use yanked era releases of dependencies (on by default since it passed its evaluation) |
| `MATCHPLATE_PROBE_FUNCLETS=keep` | keep EH cleanup funclets in the profile probes (step 3). They are dropped by default since that passed its evaluation: same or better profiles, a quarter of the MCRIT matching work |
| `MATCHPLATE_FEATURES_DEFAULT=0` | build known feature-gated crates (tokio, hyper, …) at default features only. They get their features by default since that passed its evaluation: coverage +1.6 points on average, precision unchanged |
| `MATCHPLATE_MCRIT_STALL` / `MATCHPLATE_MCRIT_TIMEOUT` | seconds before a stalled / unfinished MCRIT job stops the run (defaults 7200 / none) |

### Opening the labels in Ghidra or IDA

Load `out/<id>_export/<name>.matchplate[.exe]` like any binary: a plain import, no plugin and no script.
Ghidra's DWARF analyzer and IDA's PE loader pick the names up by themselves.
The original sections are byte-identical to the sample's; only debug sections and symbols (a COFF symbol table, or `.symtab` on ELF) are added.

- A label means library code. An unnamed function is not necessarily the sample's own code.
- `<name>.matchplate.json` carries what DWARF cannot: score, PicHash (exact) flag, `low_confidence` and tied alternatives.
- msvc EH funclets carry their parent's name with a `$funclet` suffix.
- IDA rewrites characters it does not allow in names (`<>,` become `_`) and numbers duplicates (`_0`, `_1`).
- Names carry the reference build's crate hashes (`aes[8958a39138b3232a]::…` in IDA), not the sample's.
- A sample that already has DWARF keeps its own; only the symbol table is added.

## 8. Results that look fine but aren't

- **Fewer than 12 donor cells.** Some profiles failed to build. The per-cell build logs are in `build/donor_probe/<rustc>-<target>/build_logs/`.
- **Profile confidence other than "clear".** Only the line `-> building references at … [profile confidence: …]` at the end of step 3 counts: "weak" (crate donor under 2%, or std donor alone under 10%) means the opt-level may be off; "NO INFORMATION" means the cells tied and the profile is a guess. The per-arm tables above it can disagree with each other; that is expected.
- **"Checks compiled in" note in step 1, then "NO INFORMATION" in step 3.** Most likely a dev (opt-level 0) build, which the grid cannot represent: expect a very low result. The step-1 note alone is not evidence; release builds with checks enabled show it too.
- **Step 5 lists "thin" crates.** A crate built but contributed almost none of its own code. Typically its features are disabled by default, as with tokio. Thin references attract wrong matches.
- **Crate build failures in step 4.** Often a dependency needs a newer rustc than the sample's. The builder pins older versions automatically; check `build/refs/.../build.log`.

### Memory

MCRIT's worker holds a match's candidate pairs in memory. Their number grows with the sample's function count times the number of near-identical reference functions. Step 3b is the peak: it matches the sample against 12 builds of one donor crate plus the std donors.

Measured case: win.funksec (5.5 MB, about 190k functions in the match cache) produced 139 million MinHash candidates in step 3b. On a 31 GB host the kernel's OOM killer ended the worker mid-match. Docker restarts the worker, but the job is lost.

- **The pipeline does not hang on this.** A job that has started and then shows no progress for 2 hours stops the step with exit 8 and a message pointing at `docker logs matchplate-mcrit-worker`. Tune with `MATCHPLATE_MCRIT_STALL` (seconds; 0 disables) and `MATCHPLATE_MCRIT_TIMEOUT` (overall limit; default none). A job also sits at progress 1.0 while MCRIT writes a large result, without further updates; keep the stall limit well above that (the default is generous; below about 10 minutes, expect false stops on big matches).
- **If it happens:** look for `Killed` in the worker log. Then free memory or give the host more, or skip the crate donor (`SKIP_CRATE_DONOR=1`; the std donor decides the profile, with less certainty) or pin the profile (`PROFILE_OPT`/`PROFILE_LTO`, both set).
- **Don't run other memory-heavy services** on the same host during a large sample.

## 9. Ground-truth check with a FOSS target

```bash
qa/build_target.sh qa/targets/ripgrep.sh "$PWD/build/qa_foss"
```

This builds ripgrep 14.1.1 for x86_64-pc-windows-msvc. The symbols go to a held-aside PDB, and the stripped `rg.exe` becomes the sample. The script prints the two follow-up commands:

- `run_sample.sh` on the sample;
- `qa/verify_precision.py` against the PDB truth, which reports how many labels are right and how many are wrong.

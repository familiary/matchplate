# matchplate

matchplate labels the library code in a stripped Rust binary.

Rust malware is mostly library code: in the samples measured, 86–98% of the functions that can be matched at all belong to std or a crate, and a stripped binary names none of them. matchplate does three things:
1. It reads the build fingerprint the Rust compiler leaves in the binary.
2. It rebuilds the crates the sample was linked against, with the same compiler, target and build profile.
3. It matches the sample against those rebuilt references with [SMDA](https://github.com/danielplohmann/smda) and [MCRIT](https://github.com/danielplohmann/mcrit).

The functions it labels are library code. What remains unlabelled is where the analyst should look.

- **Linux only, for every target.** That includes windows-msvc targets: no Windows VM, no IDA, no Microsoft-licensed material.
- **Samples are only read,** never executed.
- **The output opens in Ghidra or IDA** as a plain import, with no plugin.

## How it works

`./run_sample.sh <sample> [family]` runs eight steps:

| step | what happens |
|---|---|
| 1 fingerprint | `rustfp.py` reads the rustc version, target and crate list from the binary |
| 2 toolchain | rustup installs that exact rustc and the target's std |
| 3 profile | small "donor" programs are built in 12 profile cells (opt-level 2/3/s/z × LTO off/thin/fat); the cell that matches the sample best decides the profile |
| 4 build | each crate's tests, examples and benches are built at that rustc × target × profile, so its generic code gets instantiated |
| 5 merge | references are deduplicated and ingested into MCRIT |
| 6 match | the sample is matched at MinHash score ≥ 75 |
| 7 rerank | tied candidates are re-ranked by their neighbours' names; short trait-method picks get a `low_confidence` flag |
| 8 export | a copy of the sample with the labels added as DWARF and symbols, plus a JSON record per label |

[`docs/APPROACH.md`](docs/APPROACH.md) explains each step and why it is there.

Results land in `out/<sha8>_*.json`, and the binary to open in a disassembler is in `out/<sha8>_export/`. Steps 3 and 4 dominate the run time: 17 minutes to about 1 h 20 min per sample on 3 cores. Each reference set needs 1–2 GB of disk.

## What to expect

Measured against ground truth: FOSS projects built here with their symbols held aside, and Malpedia samples that kept their symbols. Details, method and caveats are in [`docs/EVALUATION.md`](docs/EVALUATION.md).

- **A label is almost always library code.**
  - 99.3% of labels on ripgrep (windows-msvc) are library code: three runs of the current pipeline on two hosts.
  - None of 6,489 labels on four symbol-carrying Malpedia samples was the malware's own code.
- **The build profile matters most.** Building at the sample's inferred profile instead of cargo's default roughly doubles coverage (elf.krustyloader: 26.1% → 47.3%). The profile is inferred correctly on 22 of 22 targets of known profile.
- **Names are mostly right, crates almost always.** On four Malpedia samples, 89.0% of labels carry exactly the right function name and 95.2% the right crate. On a large FOSS target like ripgrep, full names are lower (64.7%; 84.8% ignoring generic parameters), while 96.8% have the right crate. See [`docs/EVALUATION.md`](docs/EVALUATION.md).
- **Coverage is limited by what can be rebuilt.** Clean builds reach 63–69% of matchable functions; samples whose crates partly fail to build reach 30–42%. Of the library functions missed, 43–63% are absent from the references altogether, mostly generic instances the crates' own tests never create.

## Quick start (Docker)

Docker is the recommended way to run matchplate: nothing to install natively, its own MCRIT server, and samples mounted read-only. You need Docker with Compose v2, about 16 GB of RAM and 20 GB of disk.

```bash
git clone https://github.com/familiary/matchplate && cd matchplate
git clone https://github.com/danielplohmann/docker-mcrit ../docker-mcrit   # MCRIT's build files
git -C ../docker-mcrit checkout 30a2763                                    # MCRIT 1.16.0, tested
docker/build.sh                                                            # get the image
mkdir -m 777 -p out && SAMPLES_DIR=/path/to/samples OUT_DIR=$PWD/out \
  docker compose -f docker/compose.standalone.yml run --rm matchplate ./run_sample.sh /samples/<file> <family>
```

The labelled sample is `out/<sha8>_export/<name>.matchplate[.exe]`: open it in Ghidra or IDA with a plain import, and the library functions carry their names. `out/<sha8>_match.json` says how much of the sample was identified. A first run takes from 20 minutes to over an hour.

[`docs/DOCKER.md`](docs/DOCKER.md) covers the other setups, volumes, resources, options and troubleshooting.

**Step 3 of every run resets the MCRIT corpus.** The standalone setup has its own MCRIT. If you attach matchplate to another MCRIT, use one whose data you don't need.

**Native install,** for development or if you can't use Docker: [`docs/SETUP.md`](docs/SETUP.md).

## Other tools in the repo

| path | what it is |
|---|---|
| `rustfp.py` | the build fingerprinter on its own: `rustfp.py -r --jsonl <dir>` |
| `rust_detect.yar` | Rust toolchain detection and build-metadata rules, for unpacked samples |
| `rules/matchplate_rustc_<target>.yar` | rustc version rules from std's own code, for samples that carry no compiler commit hash. Available for windows-msvc and windows-gnu, x86 and x86-64. The maintainers re-mine them after each Rust release |
| `qa/` | builds FOSS targets (ripgrep, hyperfine, xh, …) with their symbols held aside, and scores matchplate's labels against them |

## Layout

```
run_sample.sh   the pipeline
rustfp.py       step 1
builder/        steps 2 and 4: toolchains, crate builds, MSRV pinning, linker shims, msvc chain
profile/        step 3: donor builds and profile scoring
consumers/      steps 5-8: SMDA/MCRIT ingest, matching, re-ranking, export
deploy/         MCRIT deployment and corpus management
docker/         container image
data/           rustc hash table, feature lists, std-vendored crate table
rules/          rustc version YARA rules
qa/             ground-truth targets and the precision checker
docs/           approach, evaluation, Docker, native setup, limits
tests/          unit tests: `pytest tests`, or each file with .venv/bin/python
build/ out/     generated, not tracked
```

## Tests

```bash
uv pip install --python .venv/bin/python pytest   # pytest is not in docker/requirements.txt
.venv/bin/python -m pytest tests
```

Without pytest, run each file directly: `.venv/bin/python tests/<dir>/<file>.py`.

## Limits

The main ones:
- packed samples and samples without build metadata stop at step 1;
- debug builds score very low;
- a statically linked msvc C runtime stays unlabelled;
- feature-gated crates contribute little unless built with their features.

Full list: [`docs/LIMITS.md`](docs/LIMITS.md).

## Credits

The idea comes from Microsoft's [RIFT](https://github.com/microsoft/RIFT). Crate-path extraction in `rustfp.py` derives from [rustbinsign](https://github.com/N0fix/rustbinsign). Build-profile markers follow [JPCERT/CC's Rust binary analysis research](https://github.com/JPCERTCC/rust-binary-analysis-research-en). Licences and what was reused: [`NOTICE`](NOTICE).

Licence: GPL-3.0, see [`LICENSE`](LICENSE).

Author: Daniel Plohmann, Fraunhofer FKIE.

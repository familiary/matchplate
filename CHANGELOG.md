# Changelog

All notable changes to matchplate are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- Known feature-gated crates (tokio, hyper, hyper-util, mio, reqwest, time, tower, tokio-util;
  `data/crate_features_default.tsv`) are now built with their features by default. At default
  features they compile almost none of their own code. A crate that fails with its features is
  rebuilt at default features. This was opt-in as `MATCHPLATE_FEATURES_DEFAULT=1`; it passed its
  pre-registered evaluation (coverage of matchable functions +1.63 points mean over 4 samples,
  +0.22 to +3.63, none dropped; precision on the xh guard 99.80% in both arms) and is now the
  default. `MATCHPLATE_FEATURES_DEFAULT=0` turns it off. Such runs build into a new reference
  directory with a `-feat` suffix, so an existing `build/refs/` cache is rebuilt once for samples
  that carry one of these crates. Step 4 now also prints the crate count after that fallback
  rebuild; the count before it could overstate failures.

- `docker/compose.standalone.yml` now builds MCRIT server 1.16.0 and MCRITweb 1.6.0 by
  default (was 1.5.3 / 1.4.7). Servers from 1.7.0 on cap the MinHash candidate pairs per
  batch: on a large MSVC sample a 1.5.3 worker was OOM-killed in profile inference, where 1.16.0
  finishes. The quick starts pin the docker-mcrit clone to 30a2763 (MCRIT 1.16.0), because its
  `config/` is mounted over the server's. To update an existing setup:
  `git -C ../docker-mcrit fetch && git -C ../docker-mcrit checkout 30a2763`. The next start
  builds the new images. To stay on 1.5.3, set `MCRIT_TAG=1.5.3 MCRIT_BRANCH=v1.5.3
  MCRITWEB_TAG=1.4.7 MCRITWEB_BRANCH=v1.4.7` with docker-mcrit at 8824fb0.
- Old toolchains now use yanked era releases of a dependency when every era release in its
  compatibility class has been yanked upstream (e.g. futures-util 0.3.20–0.3.29 at rustc 1.70).
  This was opt-in as `MATCHPLATE_ALLOW_YANKED=1`; it passed its pre-registered evaluation (crates
  built 120 → 124 of 174, 0 regressions) and is now the default. `MATCHPLATE_ALLOW_YANKED=0`
  turns it off.
- Profile inference (run_sample.sh steps 3a and 3b) no longer sends MSVC EH cleanup funclets to
  MCRIT, from the donors or from the sample. They are near-identical across profile cells and
  made most of the MinHash candidate pairs: on one sample, 96.6% of 202M pairs, enough to OOM an
  MCRIT 1.5.3 worker. Pre-registered on the 22 ground-truth targets: right on 22 (21 keeping
  them), 0 regressions, median margin 12.3% → 24.0%, MCRIT matching time ×0.25, worker memory
  ×0.48. `MATCHPLATE_PROBE_FUNCLETS=keep` restores the old behaviour. Step 3a now prints how
  many funclets it removed.

### Added

- `TARGET_TRIPLE=<triple>`: the target triple, when rustfp recovers none from the sample
  (unknown architecture, or a format/environment pair it will not combine). Like
  `RUSTC_VERSION`, it is used only in that case, and the run says the value is assumed.
- CI: unit tests, shellcheck, compose validation, hadolint, YARA rule compilation, a weekly
  image build, and a changelog check on pull requests.
- `MATCHPLATE_TEST_REQUIRE_TOOLS=1`: the label-export and PDB backend tests fail instead of
  skipping when their tool is missing. CI sets it, and now installs mingw's gcc, which the
  export test needs to build its fixtures and which CI did not install before.

### Fixed

- msvc builds always link `bcrypt.lib`. Since schannel 0.1.31 (2026-12-08) nothing else put it
  on the link line, so crates using rustls with aws-lc (hyper-rustls, rustls, rustls-webpki) failed
  with `undefined symbol: BCryptGenRandom`. On xh this took rustls out of the references and
  coverage fell from 70.6% to 58.1%. The import lib changes no code: 17 binaries built with and
  without it had identical `.text` and imports. `MATCHPLATE_EXTRA_LINK_ARGS` still adds further
  libraries.
- The main match (step 6) reused the profile probes' copy of the sample, which since the
  funclet change above is ingested without its EH funclets. Runs that inferred their profile
  therefore matched about half of an MSVC sample's functions and lost funclet inheritance;
  runs with a pinned profile were not affected. Step 5a now drops that copy with the probe
  families, so step 6 ingests the whole sample. Unreleased; v0.1.0 is not affected.
- Profile inference step 3a (`profile/score_donors.py`) read every directory of the std donor
  dir as a profile cell, so `build_logs/` became a "probe.std.build_logs" donor and one of its
  `.log` files was disassembled. Nothing from it reached MCRIT, but it was counted as a donor.
  Within a cell the binary was picked in directory order, without excluding the
  `donor.exe.smda.gz` cache. It now reads only the twelve `opt*_lto*` cells and skips SMDA
  caches, PDBs and logs.

## [0.1.0] - 2026-12-10

First public release.

### Added

- `run_sample.sh`: the eight-step pipeline. It covers fingerprinting, toolchain install,
  profile inference (12 opt-level × LTO cells), reference builds, MCRIT ingest, matching at score
  ≥ 75, re-ranking of tied names, and an export of the labels as DWARF + symbols for Ghidra and
  IDA.
- `rustfp.py`: rustc version, target and crate fingerprinting from a binary.
- `rust_detect.yar`, and `rules/`: rustc version rules for windows-msvc and windows-gnu
  (x86 and x86-64).
- windows-msvc reference builds on Linux without Microsoft-licensed material.
- `qa/`: FOSS ground-truth targets and the precision checker.
- Docker image (`docker/build.sh`) with a standalone compose setup including its own MCRIT.
- Docs: approach, evaluation, Docker and native setup, limits.

[Unreleased]: https://github.com/familiary/matchplate/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/familiary/matchplate/releases/tag/v0.1.0

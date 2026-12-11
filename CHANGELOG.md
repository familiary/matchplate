# Changelog

All notable changes to matchplate are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- Old toolchains now use yanked era releases of a dependency when every era release in its
  compatibility class has been yanked upstream (e.g. futures-util 0.3.20–0.3.29 at rustc 1.70).
  This was opt-in as `MATCHPLATE_ALLOW_YANKED=1`; it passed its pre-registered evaluation (crates
  built 120 → 124 of 174, 0 regressions) and is now the default. `MATCHPLATE_ALLOW_YANKED=0`
  turns it off.

### Added

- CI: unit tests, shellcheck, compose validation, hadolint, YARA rule compilation, a weekly
  image build, and a changelog check on pull requests.
- `MATCHPLATE_TEST_REQUIRE_TOOLS=1`: the label-export and PDB backend tests fail instead of
  skipping when their tool is missing. CI sets it, and now installs mingw's gcc, which the
  export test needs to build its fixtures and which CI did not install before.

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

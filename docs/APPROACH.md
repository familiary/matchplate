# How matchplate works

A stripped Rust binary is mostly code its author didn't write: std, and the crates the program depends on. Rust links all of it statically, generic code is instantiated into the binary at the types the program uses, and none of it carries a name once the binary is stripped.

matchplate names that code by building it again. If the reference is built with the same compiler, target and optimisation settings as the sample, the library functions come out with the same instructions. Function-similarity matching then finds them, and the reference's symbols supply their names.

This document walks through the eight steps of `run_sample.sh` and why each is needed. The measurements behind the numbers quoted here are in [`EVALUATION.md`](EVALUATION.md).

## 1. Fingerprint (`rustfp.py`)

A Rust binary usually records how it was built:
- **Compiler:** the rustc commit hash, embedded in std's source paths. It maps to an exact release through `data/rustc_hashes.json`.
- **Target:** the target triple, e.g. `x86_64-pc-windows-msvc`. It is read from the binary format, the C runtime and toolchain strings.
- **Crates:** the crate list with exact versions, read from the registry paths in panic messages (`.../index.crates.io-<hash>/<crate>-<version>/src/...`).
- **Profile hints:** whether overflow checks and debug assertions are compiled in.

rustfp separates the crates the program depends on from the crates std itself vendors.

**When there is no commit hash,** the version can still come from std's own code. The rules in `rules/` match code sequences that are unique to one rustc minor version. Pass their verdict with `RUSTC_VERSION=<x.y.z>`; the run then marks the version as assumed.

Packed samples have nothing to read. Unpack them first.

## 2. Toolchain

rustup installs the exact rustc release and the target's std (`--profile minimal`). The version has to be exact: one minor version of distance between sample and references costs about 44% of the identified library functions, because std and the code generator change between releases.

## 3. Profile inference (`profile/`)

The same crate compiled at a different optimisation level or LTO setting is different code, so the references have to be built at the sample's profile. Cargo's default release profile is the wrong prior for malware: most samples measured were built for size (`opt-level = "z"`).

The profile is inferred by experiment, not by heuristics:

1. **Std donors.** A small std-only program is built in 12 cells: opt-level 2, 3, s, z × LTO off, thin, fat.
2. **Crate donor.** The same is done for one of the sample's own crates that links binaries.
3. **Scoring.** Each cell is ingested into a freshly reset MCRIT corpus and matched against the sample. The crate donor ranks the cells on exact matches over all their code; the std donor is the fallback when no crate donor builds.
4. **Confidence.** The winning cell decides the profile. A margin under 2% is reported as "weak"; a tie as "no information".

On 22 targets of known profile this picked the right cell every time. The grid has no opt-level 0 cell, so debug builds are out of reach; they show up as ties.

## 4. Building references (`builder/`)

For each crate in the fingerprint, matchplate fetches that exact version from crates.io. It builds the crate's tests, examples and benches at the inferred rustc × target × profile, and collects every linked binary with its debug info.

**Why tests and examples:** a library compiled on its own contains no instantiated generic code. Its tests and examples use the crate's API with concrete types, and that produces the functions a real program contains.

Things that make this work on old compilers and odd crates:
- **Old compilers, new dependencies.** A crate's test dependencies resolve to today's releases, which often need a newer rustc. The builder pins them to versions that fit the compiler: by their declared minimum Rust version and by release date. It repeats this to a fixed point, and retries a crate unpinned if pinning breaks it.
- **Yanked releases.** For some old compilers, every release in a compatible version range has been yanked. One example is futures-util 0.3.20–0.3.29 for rustc 1.70. The pinner uses them by default, since this passed its evaluation; `MATCHPLATE_ALLOW_YANKED=0` turns it off.
- **Feature-gated crates.** tokio, hyper and similar crates compile almost none of their own code at default features. A crate that fails without a feature is retried with one (`data/crate_features.tsv`). The known feature-gated crates (`data/crate_features_default.tsv`) are built with their features by default, since this passed its evaluation; a crate that fails with them is rebuilt at default features. `MATCHPLATE_FEATURES_DEFAULT=0` turns it off.
- **Crates carried twice** (e.g. hyper 0.14 and 1.x in one sample) are built in every version.
- **Partial builds** are kept: a crate whose tests fail to compile but whose examples link still contributes.

**windows-msvc without Microsoft software.** rustc can target `*-pc-windows-msvc` from Linux. matchplate links with `rust-lld`, mingw-w64's import libraries, and small assembly stand-ins for the C runtime symbols std needs (`builder/msvc/`). The resulting binaries are only for disassembly and do not run. Their Rust code comes from the same prebuilt std and the same compiler a Windows host would use.

## 5. Merge and ingest (`consumers/smda_mcrit/merge.py`)

The reference binaries are disassembled with SMDA, using their PDB or DWARF symbols for names. Each binary is then reduced to the functions that are new:
- **Deduplication:** identical (PicHash, name) pairs appear in dozens of test binaries and are kept once.
- **std split:** std functions go into one `lib.rust.std` family instead of every crate's.
- **Thin-reference check:** a crate whose binaries contain almost none of its own namespace is reported as **thin**. It built, but its own code didn't. Thin references attract wrong matches, so read that report.

## 6. Match (`consumers/smda_mcrit/match_sample.py`)

MCRIT matches every function of the sample against the references. A function counts as identified at MinHash score ≥ 75: below about 70, matches against unrelated binaries rise steeply, and above 80 recall drops while precision barely changes.

**msvc exception funclets:** on windows-msvc, exception-handling cleanup funclets are 57–62% of the matchable functions. They have no symbols of their own and are tiny, so they match poorly. Each funclet inherits the label of its parent function instead of being matched on its own.

## 7. Re-rank tied names (`consumers/smda_mcrit/rerank.py`)

Many functions match several reference functions at the same top score: identical bodies under different names, such as generic instances, trait methods and small helpers. For those ties, matchplate picks the candidate whose callers and callees agree best with the names already assigned around it.

This only chooses among candidates MCRIT already tied, so the set of labelled functions and the precision cannot change; only the names do. Short trait-method picks get a `low_confidence` flag.

## 8. Export (`consumers/smda_mcrit/export_labels.py`)

The labels are written into a copy of the sample, so any disassembler picks them up on a plain import:
- one DWARF subprogram per label;
- a symbol table (COFF on PE, `.symtab` on ELF);
- the original sections stay byte-identical.

A JSON file next to it carries what DWARF cannot: the score, whether the match was exact, the `low_confidence` flag and the tied alternatives.

Ghidra 12.1 and IDA 9.4 apply the names this way on windows-msvc and windows-gnu. IDA leaves a few exception funclets as chunks of another function, as it does on a plain load.

# Evaluation

What matchplate gets right and wrong, measured against ground truth. Each figure gives its method and test population. Where a change to a default was tested, the test was pre-registered with its pass criteria fixed beforehand. A failed criterion is reported as a failure, not re-scored.

Samples are named by Malpedia family and the first 8 hex digits of their SHA-256.

## Ground truth

Coverage on its own says how much got a label, not whether the labels are right. Two sources give real answers:

- **FOSS projects built here with their symbols held aside** (`qa/`). For example, ripgrep 14.1.1 for x86_64-pc-windows-msvc: the stripped binary goes through the pipeline, and the PDB is the truth.
  - Built from its own source tree, a project embeds its own crates as local paths and its dependencies as registry crates, exactly like malware.
  - So the project's own code is a large, exactly known **negative class**: about 600 own functions on ripgrep. A label on one of them is a false positive.
- **Malpedia samples that were never stripped:** elf.akira, elf.luna, win.cicada3301 and win.blackcat. Their own symbols judge every label.
  - They contain almost no own code (3–11 functions each), so they measure name and crate accuracy well, but not a false-positive *rate*.

`qa/verify_precision.py` does the scoring.

## Precision: is a label library code?

| target | own code labelled as library | precision |
|---|---|---|
| ripgrep 14.1.1, windows-msvc, opt3: current pipeline (steps 1–8), measured on two hosts, Oct–Dec 2026 | about 0.7% of labels | **99.3%** (three runs) |
| ripgrep 14.1.1, same build point: earlier pipeline (before re-ranking and the export), 2026-08-24, verified-empty corpus | | 99.54% |
| hyperfine, windows-msvc, earlier pipeline, same run | | **99.91%** |
| 4 symbol-carrying Malpedia samples | 0 of 6,489 judged labels | 100%, but over 3–11 own functions per sample |

**Unrelated binaries.** Malware from other families with no Rust in it was matched against a Rust reference corpus:

| score threshold | false hits, ELF (16,505 functions) | false hits, PE (11,839 functions) |
|---|---|---|
| ≥ 50 (MCRIT's default) | 5.22% | 2.43% |
| ≥ 70 | 0.067% | 0.16% |
| **≥ 75 (matchplate)** | **0.024%** | **0.11%** |
| 100 | 0.018% | 0.068% |

Three of the four ELF hits at 75 are the same glibc startup stub, so they're arguably correct. Above 75 the false-hit rate is nearly flat while recall keeps dropping: at 80, recall on akira falls from 66.5% to 64.2%.

**windows-msvc exception funclets.** Funclets are tiny and nameless, and when they were matched on their own, 68.4% of the target's own code was wrongly filtered as library. Letting them inherit their parent's label brought that to 1.0–1.2%.

## Build profile

| sample | cargo default profile | inferred profile |
|---|---|---|
| elf.krustyloader | 26.1% of matchable functions | **47.3%** (opt-level z, LTO fat) |
| win.geckostealer | 19.9% | **38.9%** (opt-level z, LTO off) |

The inference rule (step 3) picks the right (opt-level, LTO) cell on **22 of 22** targets of known profile: 21 clear, 1 tie between opt2 and opt3. The rule it replaced got 12 of 22.

Re-measured on MCRIT 1.16.0, the near-tie (tokei with fat LTO) tipped to opt2 by one function: 21 of 22. With EH cleanup funclets dropped from the probes (now the default, see below) it is 22 of 22 again, 21 clear and 1 weak (thanatos, linux-gnu, 0.9% margin in both arms). The median winning margin went from 12.3% to 24.0%, and the std donor on its own read all three fat-LTO targets right (19 → 22). MSVC funclets are near-identical across profile cells, so they add MinHash pairs but no signal: dropping them cut MCRIT's matching time to a quarter and the worker's peak memory to half (medians over the 22 targets; xh 11.6 → 2.1 GiB). End-to-end, the probe steps were 18% faster, part of which is run order rather than the change.

That rule was not the pre-registered primary. The primary (std-donor exact matches) got 5 of 7 held-out targets against a bar of 6, and failed. The secondary (crate-donor exact matches over all code) got 7 of 7: 6 clear and 1 exact tie (opt3/fat vs opt2/fat, where the true cell came first only by table order). It became the default, and margins under 2% are flagged as weak.

## Names

Re-ranking tied candidates by their call-graph neighbours (step 7), pre-registered, on akira, luna, cicada3301 and blackcat:

| | MCRIT's first named candidate | re-ranked |
|---|---|---|
| exactly the right function name | 82.8% | **89.0%** (+457) |
| right crate | 93.3% | **95.2%** (+146) |

**Names are lower on large FOSS targets.** On ripgrep (windows-msvc, current pipeline, 2026-12-03), 64.7% of labels carry exactly the right full name and 84.8% are right if generic parameters are ignored; 96.8% have the right crate. Malware samples are mostly glue over crates, so their labels concentrate in well-tested crate code. A large application has more generic instances with identical bodies, so it has more sibling-name picks.

The `low_confidence` flag marks short trait-method picks. In-sample, it concentrated own-code false positives well. Held out, it reached 2.80× concentration against a pre-registered bar of 3.0× and **failed**. It ships as a flag, not a filter.

## Coverage, and what limits it

- **Rust malware is 85.9–97.8% library code** by matchable function, measured on the symbol-carrying samples. Coverage of all functions understates how much library code is found.
- **Coverage follows build success.** On a fresh host, samples whose crates all built reached 63–69% of matchable functions; samples that lost crates to build failures reached 30–42%.
- **Missing code is the ceiling.** 43–63% of the library functions matchplate misses (48–72% by instruction count) are absent from the references altogether. They're mostly generic instances the crates' own tests and examples never create. Sub-function matching recovers +1.3 points of recall on ripgrep and +4.0 on hyperfine at 99% precision; it is not part of the pipeline.
- **The compiler version must be exact.** One minor rustc version of distance between sample and references costs 43.9% of the identified library functions.

## rustc version rules

YARA rules mined from std's own code date samples that carry no compiler commit hash (`rules/`):

| rules | false hits on non-Rust binaries | dating known-version samples |
|---|---|---|
| windows-msvc, x86 and x86-64 | 0 of 4,000 | 8 of 9 Malpedia samples right, 0 wrong; 18 of 19 QA targets |
| windows-gnu, x86 and x86-64 | 0 of 4,000 (each) | 4 of 5 right, 0 wrong; i686 ≥ 1.92 provisional |
| linux-gnu | — | 3 of 7: **failed**, not shipped |

## Label export

The step-8 export, opened with a plain import, scored against ripgrep's PDB (windows-msvc):

- **Ghidra 12.1.4:** applies all 7,422 labels, exception funclets included. 3,366 of 3,568 truth-known labels are right, ignoring generic parameters. That is exactly matchplate's own accuracy, so nothing is lost in the export.
- **IDA 9.4:** applies them too. It rewrites characters it doesn't allow in names and numbers duplicates.

## Reproducibility

The same samples were run on three hosts, from the setup documentation alone on the third:

| sample | host 1 | host 2 | host 3 |
|---|---|---|---|
| elf.krustyloader | 39.1% | 40.2% | 39.9% |
| elf.akira | – | 68.9% | 68.9% |
| win.embargo | – | 66.9% | 66.9% |
| ripgrep (ground truth) | precision 99.3%, recall 90.6% | – | precision 99.3%, recall 90.7%; again 99.3% / 90.3% on MCRIT server 1.16.0 (2026-12-03) |

Across three MCRIT server versions (1.5.3, 1.15.0, 1.16.0; client 1.8.1 throughout), the differences stay within 1.1 points.

The rebuilt references are **not** byte-identical across hosts: ripgrep's `.text` differed on all three builds, most likely through embedded build paths. On one host, two builds at the same path were identical.

## Pre-registered default changes

| change | result | status |
|---|---|---|
| allow yanked era releases on old toolchains (`MATCHPLATE_ALLOW_YANKED`) | crates built 120 → 124 of 174 across six samples (rustc 1.39–1.79), 0 regressions | passed; now the default (`=0` turns it off) |
| drop EH cleanup funclets from the profile probes (`MATCHPLATE_PROBE_FUNCLETS`) | right profile on 22 of 22 targets vs 21 keeping them, 0 regressions; MCRIT matching time ×0.25, worker memory ×0.48 | passed; now the default (`=keep` turns it off) |
| build feature-gated crates with their features (`MATCHPLATE_FEATURES_DEFAULT`) | coverage +1.63 points mean over 4 samples (+0.22 to +3.63, none dropped); xh precision guard 99.80% → 99.80% | passed; now the default (`=0` turns it off) |
| pin all dependencies to the sample's versions by default | recall 9,253 → 9,240 | failed; stays opt-in |

## Not measured

- **Byte-identity with real MSVC builds.** The msvc references are linked on Linux from the same prebuilt std and compiler a Windows host uses, but no MSVC-hosted reference has been compared function by function.
- **Comparison with RIFT and rustbinsign.** A head-to-head on a Windows host is planned; none is published here.

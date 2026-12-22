# Limits

What matchplate cannot do, or does poorly, and why. Figures are from [`EVALUATION.md`](EVALUATION.md).

## Samples it can't start on

- **Packed or encrypted samples.** Step 1 reads the build fingerprint from the binary, so a packed sample has nothing to read. Unpack it first.
- **No build metadata.** Without a crate list there is nothing to rebuild.
  - If only the compiler version is missing, the rules in `rules/` can date std's code. Pass the result as `RUSTC_VERSION`.
  - The rules cover windows-msvc and windows-gnu. linux-gnu rules failed their evaluation and aren't shipped.
- **Mach-O** isn't supported.

## Samples it handles poorly

- **Debug builds (opt-level 0).** The profile grid has no opt-level 0 cell, so a debug build gets the nearest wrong profile and a very low result. It shows up as tied cells and "NO INFORMATION" in step 3.
- **Thin crates.** Crates whose code sits behind cargo features (tokio, hyper, reqwest, …) compile almost none of their own code at default features. The reference then carries only test scaffolding, which attracts wrong matches.
  - Step 5 lists them.
  - The known ones (tokio, hyper, hyper-util, mio, reqwest, time, tower, tokio-util) are built with their features by default, which raised coverage by 0.2–3.6 points per sample. Crates not on that list still can be thin.
- **Crates that don't build at the sample's compiler.** Old toolchains meet dependency trees that moved on. The builder pins dependencies down, falling back to yanked era releases when upstream yanked all of them, but some crates still fail, and coverage drops with each one: clean runs reach 63–69% of matchable functions, runs that lose crates 30–42%.
- **Code the references never contain.** Generic instances created only by the malware's own types aren't in any crate's tests. They're 43–63% of the library functions matchplate misses. This is the main ceiling on coverage.
- **A statically linked msvc C runtime** (about 58% of msvc samples) stays unlabelled. Its code can't be rebuilt from licence-clean parts.
- **Fat LTO** inlines across crate boundaries, so fewer functions survive as recognisable library functions. The profile is still inferred correctly.

## What a label does and doesn't tell you

- **A label means library code**, with 99.3–99.9% precision on the FOSS ground truth. An unlabelled function is *not* necessarily the author's own code; it may be library code matchplate didn't rebuild.
- **Names can be wrong when bodies are identical.** A label may carry a sibling function's name: another generic instance, trait method or helper with the same code. That's about 11% of labels on the Malpedia samples and about 35% on ripgrep (15% ignoring generic parameters). The crate is right for 95–97%.
  - `low_confidence` marks some of these, but its held-out evaluation failed. Treat it as a hint.
- **Coverage is not recall.** Coverage counts labels over all matchable functions, including the author's own. On the symbol-carrying samples, 85.9–97.8% of matchable functions are library code.

## Operational

- **One sample costs** its own toolchain and donor builds: 17 minutes to about 1 h 20 min on 3 cores, and 1–2 GB of disk per reference set.
- **Step 3 resets the MCRIT corpus.** Use an MCRIT instance dedicated to matchplate.
- **Memory.** Large samples can exhaust the MCRIT worker's memory in step 3. The run stops with a message rather than hanging (`docs/SETUP.md`, Memory).
- **References are not byte-reproducible across hosts.** Embedded build paths differ; the measured results agree within about one point.

## Not verified

- **Byte-identity with real MSVC builds.** The msvc references are linked on Linux. Whether their code is identical to an MSVC-hosted build has not been measured.
- **Comparison with other tools** (RIFT, rustbinsign, FLIRT signatures). Not published.

# SMDA PE symbol-recovery fixtures

Test data for [smda#229](https://github.com/danielplohmann/smda/issues/229) (PE COFF symbol
table) and [smda#230](https://github.com/danielplohmann/smda/issues/230) (PDB).

| file | what it is |
|---|---|
| `rust_pe_symbols_gnu.exe` | `x86_64-pc-windows-gnu`, mingw-linked, **full COFF symtab** (4818 symbols, 2331 `COMPLEX_TYPE.FUNCTION`) — exercises #229 |
| `rust_pe_symbols_msvc.exe` | `x86_64-pc-windows-msvc`, `rust-lld`-linked, no COFF symtab — exercises #230 |
| `rust_pe_symbols_msvc.pdb` | companion PDB, 474-function scale, includes EH funclets |
| `main.rs` | the source, so the fixtures are regenerable |

**Provenance: these are our own builds, not malware and not third-party binaries.**
rustc 1.97.1 (`8bab26f4f`, 2026-07-14), release, `debuginfo=2`, `CARGO_INCREMENTAL=0`.
Built on Linux; the msvc target was linked with `rust-lld` plus mingw-w64 import libraries and
a small locally-written CRT shim, so no Microsoft-licensed material is involved.

**Build paths in the PDB were neutralised on 2026-12-03:** its 159 occurrences of the builder's home
directory (module paths of the import libraries, the CRT shim and the std rlibs) were rewritten
in place to `/build/ci`, at equal length. The `.exe` is unchanged. With SMDA 4.8.0, the PDB gives
identical labels before and after on both backends (purepdb and llvm-pdbutil): 472 functions,
437 named. A clean rebuild was not used, because it did not reproduce these bytes (513 functions);
the original's exact build config wasn't recorded.

**They are not runnable.** The msvc link uses stub CRT symbols (`mainCRTStartup`, `__chkstk`,
`floor`/`fmod`, …) sufficient to link but not to execute. That is deliberate — they exist to be
*disassembled*. The Rust function bodies come from the same prebuilt std rlibs a Windows-hosted
build would link, so the code under test is representative.

## Expected behaviour

With SMDA 4.4.4:

```
rust_pe_symbols_gnu.exe    2245 functions, 1 named   (only original_entry_point)
rust_pe_symbols_msvc.exe    474 functions, 1 named
```

With the fixes proposed in the two issues:

```
rust_pe_symbols_gnu.exe    2245 functions, 1926 named   (COFF symtab via Symbol.section_idx)
rust_pe_symbols_msvc.exe    474 functions,  439 named   (392 from PDB, 47 fragment-attributed)
```

`Symbol.section` is `None` for **all 4818** symbols of the gnu binary on both LIEF 0.17.6 and
1.0.0; `Symbol.section_idx` is correct on both.

## Regenerate

```bash
cargo build --release --target x86_64-pc-windows-gnu   # needs gcc-mingw-w64-x86-64
cargo build --release --target x86_64-pc-windows-msvc  # needs rust-lld + import libs + CRT shim
```
See `builder/bootstrap_msvc.sh` and `builder/msvc/` for the msvc-on-Linux chain.

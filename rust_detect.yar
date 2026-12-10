/*
   rust_detect.yar  --  Rust toolchain detection & build-metadata extraction
   Version 2

   Run on UNPACKED samples.  Packer detection does not belong in a language
   ruleset, so packed input is a separate, earlier stage.

     Rust_Compiled_Binary_HighConfidence    rustc/std artefacts
     Rust_Compiled_Binary_MediumConfidence  core/std panic vocabulary only,
                                            for builds with paths removed
     Rust_Build_Metadata_Present            toolchain/crate metadata still
                                            present (what rustfp.py reads)
     Rust_Target_Env_Hint                   msvc vs gnu target environment
     Rust_Suspect_Stripped_Or_NoStd         hunting only: std anchors absent,
                                            triage by hand

   PE, ELF and Mach-O (32/64, both byte orders, fat).  Go, .NET, Nim and
   Delphi binaries are excluded explicitly.

   Credits / prior art
   -------------------
     JPCERT/CC       https://github.com/JPCERTCC/rust-binary-analysis-research-en
     retdec (Avast)  support/yara_patterns/tools/pe/x86/compilers.yara
     Detect-It-Easy  db/{PE,ELF,MACH}/compiler_Rust.4.sg
     RIFT (MIT)      https://github.com/microsoft/RIFT
     rustbininfo     https://github.com/N0fix/rustbinsign

   Encoding policy
   ---------------
     Rust string literals live in .rodata/.rdata as UTF-8 and are NEVER UTF-16.
     Every panic/backtrace/path string is therefore `ascii` only; adding `wide`
     costs scan time and buys nothing.  The sole exceptions are OS-facing env
     var names (RUST_BACKTRACE, RUST_MIN_STACK), which can appear UTF-16LE when
     std goes through the Windows *W APIs.
*/

import "pe"
import "math"

private rule rust_is_exe
{
    condition:
        uint16(0) == 0x5A4D                                  // PE / MZ
        or uint32(0) == 0x464C457F                           // ELF
        or uint32(0) == 0xFEEDFACE or uint32(0) == 0xFEEDFACF // Mach-O
        or uint32(0) == 0xCEFAEDFE or uint32(0) == 0xCFFAEDFE // Mach-O swapped
        or uint32(0) == 0xBEBAFECA or uint32(0) == 0xCAFEBABE // Mach-O fat
}

// Shared cross-language exclusions.  Kept private so every rule can reuse them.
private rule not_another_runtime
{
    strings:
        $go1  = "go.buildid" ascii
        $go2  = "runtime.gopanic" ascii
        $go3  = "runtime.morestack" ascii
        $net1 = "mscoree.dll" ascii
        $net2 = "System.Private.CoreLib" ascii
        $net3 = "_CorExeMain" ascii
        $nim1 = "nimFrame" ascii
        $nim2 = "NimMainModule" ascii
        $dlp1 = "SOFTWARE\\Borland\\Delphi" ascii
    condition:
        not any of them
}

// ---------------------------------------------------------------------------
// RULE 1 - HIGH CONFIDENCE
// Anchors only rustc/std emit, spelled exactly as they appear in std.
// Verified to survive: symbol stripping (cargo strip=true AND
//   `strip --strip-all`), panic=abort, debug-assertions=off,
//   overflow-checks=off, lto=fat, opt-level=z, --remap-path-prefix,
//   and (by construction) cargo trim-paths=object.
// Defeated by: -Zbuild-std -Zbuild-std-features=panic_immediate_abort,
//   #![no_std], and runtime packers (UPX: 0/12 test substrings survived).
// ---------------------------------------------------------------------------
rule Rust_Compiled_Binary_HighConfidence
{
    meta:
        author      = "Daniel Plohmann"
        reference   = "https://github.com/familiary/matchplate"
        description = "Binary was compiled from Rust (rustc/std artifacts)"
        confidence  = "high"
        malpedia    = "52 families on the 2026-08 corpus"

    strings:
        // std::sys::backtrace frame-trimming sentinels.  These exist as *string
        // literals* in .rodata/.rdata (std string-compares frame names), not
        // only as symbols -> they survive stripping.  Best single anchor.
        $bt1 = "__rust_begin_short_backtrace" ascii
        $bt2 = "__rust_end_short_backtrace"   ascii

        // std::panicking hint text (long, version-stable, zero FPs in 2160 ELFs)
        $hint1 = "note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace" ascii
        $hint2 = "note: Some details are omitted, run with `RUST_BACKTRACE=full` for a verbose backtrace." ascii

        // sysroot path baked in by file!() - the 40-hex IS the rustc git commit
        $p_rustc = /\/rustc\/[0-9a-f]{40}\/library\/(core|std|alloc|panic_unwind|proc_macro)\// ascii

        // std's own vendored deps, remapped by the rust-lang build to /rust/deps/
        $p_deps  = /[\/\\]rust[\/\\]deps[\/\\](addr2line|gimli|miniz_oxide|object|hashbrown|rustc-demangle|std_detect|unwind)-[0-9]+\.[0-9]+\.[0-9]+[\/\\]/ ascii

        // cargo registry checkout paths
        $p_reg1  = /index\.crates\.io-[0-9a-f]{16}[\/\\]/ ascii
        $p_reg2  = "github.com-1ecc6299db9ec823" ascii   // pre-1.68 git index

        // classic panic payloads (exact std spellings)
        $pan1 = "called `Option::unwrap()` on a `None` value" ascii
        $pan2 = "called `Result::unwrap()` on an `Err` value" ascii
        $pan3 = "index out of bounds: the len is " ascii
        $pan4 = "misaligned pointer dereference: address must be a multiple of " ascii

        // panic runtime / unwind machinery
        $rt1 = "fatal runtime error: Rust panics must be rethrown" ascii
        $rt2 = "fatal runtime error: Rust cannot catch foreign exceptions" ascii
        $rt3 = "thread caused non-unwinding panic. aborting." ascii
        $rt4 = "Box<dyn Any>" ascii

        // ELF .comment (survives strip --strip-all) or .rustc/rmeta banner
        $ver = /rustc version 1\.[0-9]{1,3}\.[0-9]{1,3}(-(nightly|beta))?/ ascii

    condition:
        rust_is_exe and
        (
            // any single one of these is already near-unique
            any of ($bt*, $hint*, $p_rustc, $p_deps, $ver)
            // or a corroborated combination of individually-weaker markers
            or ( 2 of ($p_reg*, $pan*, $rt*) )
        )
}

// ---------------------------------------------------------------------------
// RULE 2 - MEDIUM CONFIDENCE
// For samples where paths / backtrace text were removed (min-size builds,
// -Zlocation-detail=none, -Zfmt-debug=none) and only generic core:: panic
// vocabulary is left.  Requires several hits plus a runtime exclusion.
// NOTE: "assertion failed" is deliberately absent - it fired on 17/2160
// non-Rust system binaries (cmake, dockerd, gdb, containerd, ...).
// ---------------------------------------------------------------------------
rule Rust_Compiled_Binary_MediumConfidence
{
    meta:
        author      = "Daniel Plohmann"
        reference   = "https://github.com/familiary/matchplate"
        description = "Probable Rust binary: core/std panic vocabulary"
        confidence  = "medium"
        triage      = "hits NOT covered by rule 1 need manual confirmation"

    strings:
        // core::panicking / slice+str indexing diagnostics
        $c01 = "index out of bounds: the len is " ascii
        $c02 = "slice index starts at " ascii
        $c03 = " but ends at " ascii
        $c04 = "byte index " ascii
        $c05 = " is out of bounds of `" ascii
        $c06 = "begin <= end (" ascii
        $c07 = "capacity overflow" ascii
        $c08 = "internal error: entered unreachable code" ascii
        $c09 = "attempt to add with overflow" ascii          // overflow-checks=on only
        $c10 = "attempt to subtract with overflow" ascii     //   "
        $c11 = "attempt to multiply with overflow" ascii     //   "
        $c12 = "attempt to divide by zero" ascii
        $c13 = "attempt to calculate the remainder with overflow" ascii
        $c14 = "unsafe precondition(s) violated:" ascii      // >=1.78, debug-assertions
        $c15 = "assertion `left == right` failed" ascii
        $c16 = "misaligned pointer dereference" ascii        // >=1.72, debug-assertions

        // std-only vocabulary
        $s01 = "already borrowed" ascii                       // RefCell BorrowMutError
        $s02 = "already mutably borrowed" ascii               // RefCell BorrowError
        $s03 = "BorrowMutError" ascii
        $s04 = "thread name may not contain interior null bytes" ascii
        $s05 = "<unnamed>" ascii                              // unnamed thread in panic msg
        $s06 = "RUST_MIN_STACK" ascii wide                    // env var -> may be UTF-16 on Win
        $s07 = "RUST_BACKTRACE" ascii wide                    // env var -> may be UTF-16 on Win
        $s08 = "stack backtrace:" ascii
        $s09 = "failed to write whole buffer" ascii
        $s10 = "failed to write the buffered data" ascii
        $s11 = "invalid utf-8 sequence of " ascii
        $s12 = "Utf8Error" ascii
        $s13 = "NulError" ascii
        $s14 = "there is no guard page" ascii
        $s15 = "no /proc/self/exe available. Is /proc mounted?" ascii   // ELF/Linux
        $s16 = "Local\\RustBacktraceMutex" ascii                        // PE only
        $s17 = "Mingw-w64 runtime failure:" ascii                       // *-pc-windows-gnu

    condition:
        rust_is_exe and not_another_runtime
        and (
              (4 of ($c*) and 2 of ($s*))
              or (6 of ($c*))
              or (5 of ($s*))
        )
}

// ---------------------------------------------------------------------------
// RULE 3 - METADATA-EXTRACTION ORIENTED
// Fires only when recoverable build metadata is still present, so the Python
// stage knows the full extractor is worth running.  Every string here is
// something you can parse a VALUE out of.  Verified silent on Debian's
// ripgrep (detectable as Rust, but fully path-sanitised) - which is exactly
// the intended behaviour, and matches the 4 Malpedia families where rule 1
// fires but this one does not (elf.hive, win.hive, win.jlorat, win.rustyrocket).
// ---------------------------------------------------------------------------
rule Rust_Build_Metadata_Present
{
    meta:
        author      = "Daniel Plohmann"
        reference   = "https://github.com/familiary/matchplate"
        description = "Rust binary that still carries toolchain/crate metadata"
        confidence  = "high"
        extract     = "rustc_commit_hash, rustc_version, crate_name_version, registry_id, target_env, mangling_era"
        malpedia    = "48 of 52 rule-1 families (92%)"

    strings:
        // -> rustc git commit hash (40 hex); map offline via rustc_hashes.json
        $m_commit   = /\/rustc\/[0-9a-f]{40}\// ascii
        // -> literal rustc version: ELF .comment, or .rustc/rmeta in Rust dylibs
        $m_verban   = /rustc version 1\.[0-9]{1,3}\.[0-9]{1,3}[0-9A-Za-z.\- ()]{0,40}/ ascii
        // rmeta magic: "rust" + BE metadata-encoding version (never 0).  The raw
        // magic alone FP'd on "trust\0\0\0\0" in gpg/p11-kit/libgnutls/libnss3,
        // so the version byte is constrained AND paired with the banner below.
        $m_rmeta    = { 72 75 73 74 00 00 00 ( 06 | 07 | 08 | 09 | 0A | 0B | 0C | 0D | 0E | 0F | 10 ) }
        $m_rmeta_b  = "#rustc 1." ascii
        // -> registry id: cargo-era discriminator
        //    1949cf8c6b5b557f = cargo >=1.85 (stable cross-platform hash, PR 14917)
        //    6f17d22bba15001f = cargo 1.68..1.84 on 64-bit unix
        $m_reg_spa  = /index\.crates\.io-[0-9a-f]{16}/ ascii
        $m_reg_git  = "github.com-1ecc6299db9ec823" ascii            // cargo <1.68
        // -> <crate>-<semver>/src/... (also the trim-paths=object dependency form)
        $m_crate    = /[^A-Za-z0-9_.\-\/\\][a-z0-9_]{2,40}(-[a-z0-9_]{1,20}){0,4}-[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(-[0-9A-Za-z.]{1,20})?[\/\\](src|lib|examples)[\/\\][^\x00]{1,80}\.rs/ ascii
        // -> std vendored deps => secondary rustc-version fingerprint
        $m_stddeps  = /[\/\\]rust[\/\\]deps[\/\\][a-z0-9_-]{2,30}-[0-9]+\.[0-9]+\.[0-9]+[\/\\]/ ascii
        // -> symbol-level metadata (unstripped only)
        $m_legacy   = /_ZN[0-9]{1,3}[A-Za-z_$.][A-Za-z0-9_$.]{0,150}17h[0-9a-f]{16}E/ ascii
        $m_v0       = /_RN[vtxYCIBSA][A-Za-z0-9_$.]{6,}/ ascii
        $m_intern   = "7___rustc" ascii                               // >=1.87 (PR 127173)
        $m_alloc1   = "__rust_no_alloc_shim_is_unstable_v2" ascii     // >=1.89 (PR 141061)
        $m_alloc2   = "__rust_no_alloc_shim_is_unstable" ascii        // ~1.71 .. 1.88
        $m_anon     = /anon\.[0-9a-f]{32}\.[0-9]{1,4}/ ascii          // LLVM anon globals (weak)

    condition:
        rust_is_exe and
        ( any of ($m_commit, $m_verban, $m_rmeta_b, $m_reg*, $m_crate, $m_stddeps)
          or ($m_rmeta and $m_rmeta_b)
          or 2 of ($m_legacy, $m_v0, $m_intern, $m_alloc*, $m_anon) )
}

// ---------------------------------------------------------------------------
// RULE 3b - TARGET-ENV DISCRIMINATOR
// Splits the Windows corpus into msvc vs gnu, which is the single most
// load-bearing unknown for the build matrix (nobody has published the
// distribution).  Read the matched string name back in the Python stage.
//   $e_msvc_*  -> *-pc-windows-msvc     $e_gnu_*  -> *-pc-windows-gnu
//   $e_musl_*  -> *-unknown-linux-musl  $e_glibc_* -> *-unknown-linux-gnu
// $e_msvc_1 alone would fire on any MSVC C++ binary, hence the rule-1 gate.
// IMPORTANT: interpretation is container-dependent.  Only read $e_msvc_*/
// $e_gnu_* on a PE; on an ELF, _Unwind_Resume is unremarkable and the
// musl/glibc pair is what matters.  The consumer MUST combine the matched
// string name with the file format before deriving a target triple.
// ---------------------------------------------------------------------------
rule Rust_Target_Env_Hint
{
    meta:
        author      = "Daniel Plohmann"
        reference   = "https://github.com/familiary/matchplate"
        description = "Rust binary with a readable target-env discriminator"
        extract     = "target_env"

    strings:
        $e_msvc_1 = "_CxxThrowException" ascii
        $e_msvc_2 = "__CxxFrameHandler3" ascii
        $e_msvc_3 = "VCRUNTIME140.dll" ascii nocase
        $e_msvc_4 = "api-ms-win-crt-runtime-l1-1-0.dll" ascii nocase
        $e_gnu_1  = "Mingw-w64 runtime failure:" ascii
        $e_gnu_2  = "__gxx_personality_seh0" ascii
        $e_gnu_3  = "libgcc_s_seh-1.dll" ascii nocase
        $e_gnu_4  = "libwinpthread-1.dll" ascii nocase
        $e_gnu_5  = "_Unwind_Resume" ascii
        $e_uefi_1 = "std/src/sys/alloc/uefi.rs" ascii
        // ELF only
        $e_musl_1  = "/lib/ld-musl-x86_64.so.1" ascii
        $e_musl_2  = "/lib/ld-musl-aarch64.so.1" ascii
        $e_glibc_1 = "/lib64/ld-linux-x86-64.so.2" ascii
        $e_glibc_2 = "GLIBC_2." ascii
        $e_glibc_3 = "__libc_start_main" ascii

    condition:
        (Rust_Compiled_Binary_HighConfidence or Rust_Build_Metadata_Present)
        and any of them
}

// ---------------------------------------------------------------------------
// RULE 4 - STRIPPED / no_std / min-size RUST SUSPECT  (hunting only)
// v1 of this rule was a generic packer detector and produced ~200 false
// families on Malpedia.  v2 has NO entropy and NO packer strings: run packer
// triage separately and scan the UNPACKED artifact with rules 1-3 instead.
// NOTE: "core::panicking" and "std::rt::lang_start" NEVER appear as literal
// strings - only mangled - hence the spellings used below.
// ---------------------------------------------------------------------------
rule Rust_Suspect_Stripped_Or_NoStd
{
    meta:
        author      = "Daniel Plohmann"
        reference   = "https://github.com/familiary/matchplate"
        description = "Possibly Rust, but the usual std anchors are absent - triage by hand"
        confidence  = "low"
        usage       = "hunting only; run on UNPACKED samples"

    strings:
        // Rust-specific leftovers.  $r1 alone FP'd on libLLVM, which ships the
        // literal "rust_eh_personality" in its personality-name table.
        $r1 = "rust_eh_personality" ascii
        $r2 = "rust_begin_unwind" ascii
        $r3 = "4core9panicking" ascii          // legacy-mangled core::panicking
        $r4 = "lang_start_internal" ascii      // std::rt::lang_start_internal
        $r5 = "___rustc" ascii                 // >=1.87 internals namespace
        $r6 = "__rust_alloc" ascii
        $r7 = "__rust_dealloc" ascii
        $r8 = "__rust_realloc" ascii
        $r9 = "rust_panic" ascii
        $r10 = "__rust_start_panic" ascii
        $r11 = "__rust_drop_panic" ascii
        $r12 = "__rust_foreign_exception" ascii

        // -Zlocation-detail=none tell.  Corroborator only, never sufficient:
        // "<redacted>" is specific, "<unknown>" (v1) was not and caused FPs.
        $w1 = "<redacted>" ascii

    condition:
        rust_is_exe
        and not_another_runtime
        and not Rust_Compiled_Binary_HighConfidence
        and not Rust_Compiled_Binary_MediumConfidence
        and ( 3 of ($r*) or (2 of ($r*) and $w1) )
}

// msvc_compat.s -- licence-clean stand-ins for the MSVC CRT/vcruntime symbols
// that Rust's prebuilt windows-msvc std references.
//
// PURPOSE: matchplate builds reference binaries to DISASSEMBLE and match, not
// to execute. Every symbol here is CRT/compiler glue; none of it is Rust code.
// The Rust function bodies come from the same prebuilt rlibs that a genuine
// MSVC-hosted build links, so substituting this glue leaves the .text we
// actually match on byte-for-byte unchanged.
//
// DO NOT ship a binary built with this as something that runs. It will not.
//
// Every stub is .weak: mingw-w64 >= 12 ships real __CxxFrameHandler3 and math
// definitions in msvcrt.lib, and old rustc (e.g. 1.63/1.64) pulls that member,
// which made a strong stub a duplicate symbol. A weak stub yields to it; with
// older mingw-w64 (e.g. 8.0) nothing else defines them and .text is
// byte-identical to the strong-stub build (checked 2026-10-13).
//
// Assembled with:  clang --target=x86_64-pc-windows-msvc -c msvc_compat.s

    .text

// CRT entry point. Real mainCRTStartup initialises the CRT then calls main.
    .globl  mainCRTStartup
    .weak   mainCRTStartup
mainCRTStartup:
    subq    $40, %rsp
    xorl    %ecx, %ecx
    xorl    %edx, %edx
    xorl    %r8d, %r8d
    callq   main
    addq    $40, %rsp
    retq

// MSVC C++ EH personality. Referenced by std's SEH unwind tables even under
// panic=abort, because the prebuilt std is always panic=unwind.
    .globl  __CxxFrameHandler3
    .weak   __CxxFrameHandler3
__CxxFrameHandler3:
    movl    $1, %eax        // ExceptionContinueSearch
    retq

// Stack probe. The real one touches each page of a large frame; nothing here
// executes, so a bare return is sufficient to satisfy the linker.
    .globl  __chkstk
    .weak   __chkstk
__chkstk:
    retq


// libm leaves referenced by libtest's timing statistics. MSVC's CRT supplies
// these; mingw keeps them in libmingwex.a as static code rather than as
// msvcrt.dll imports, so supply stubs instead of pulling mingw objects into an
// "msvc" binary. Leaf math functions -- filtered out of the corpus anyway.
    .text
.globl  pow
.weak   pow
pow:
    retq
    .globl  trunc
    .weak   trunc
trunc:
    retq
    .globl  ceil
    .weak   ceil
ceil:
    retq
    .globl  round
    .weak   round
round:
    retq
    .globl  sqrt
    .weak   sqrt
sqrt:
    retq
    .globl  log
    .weak   log
log:
    retq
    .globl  log2
    .weak   log2
log2:
    retq
    .globl  log10
    .weak   log10
log10:
    retq
    .globl  exp
    .weak   exp
exp:
    retq
    .globl  fmin
    .weak   fmin
fmin:
    retq
    .globl  fmax
    .weak   fmax
fmax:
    retq
    .globl  fabs
    .weak   fabs
fabs:
    retq
    .globl  floor
    .weak   floor
floor:
    retq
    .globl  fmod
    .weak   fmod
fmod:
    retq

    .data

// Float-used marker: MSVC emits this when a translation unit touches floats.

// Single-precision variants. Added 2026-08-13: `hyperfine` failed to link with
// `undefined symbol: truncf`, pulled in by rust_decimal/statistical/num. The
// double-precision leaves above were enough for every crate built until then,
// so the float set was simply never exercised -- the same shape of gap as the
// `crt-static`/libcmt limitation (docs/LIMITS.md).
// Same reasoning as above applies: never executed, and filtered out of the
// corpus, so a bare return is sufficient to satisfy the linker.
    .globl  powf
    .weak   powf
powf:
    retq
    .globl  truncf
    .weak   truncf
truncf:
    retq
    .globl  ceilf
    .weak   ceilf
ceilf:
    retq
    .globl  roundf
    .weak   roundf
roundf:
    retq
    .globl  sqrtf
    .weak   sqrtf
sqrtf:
    retq
    .globl  logf
    .weak   logf
logf:
    retq
    .globl  log2f
    .weak   log2f
log2f:
    retq
    .globl  log10f
    .weak   log10f
log10f:
    retq
    .globl  expf
    .weak   expf
expf:
    retq
    .globl  fminf
    .weak   fminf
fminf:
    retq
    .globl  fmaxf
    .weak   fmaxf
fmaxf:
    retq
    .globl  fabsf
    .weak   fabsf
fabsf:
    retq
    .globl  floorf
    .weak   floorf
floorf:
    retq
    .globl  fmodf
    .weak   fmodf
fmodf:
    retq
    .globl  exp2f
    .weak   exp2f
exp2f:
    retq
    .globl  expm1f
    .weak   expm1f
expm1f:
    retq
    .globl  log1pf
    .weak   log1pf
log1pf:
    retq
    .globl  cbrtf
    .weak   cbrtf
cbrtf:
    retq
    .globl  hypotf
    .weak   hypotf
hypotf:
    retq
    .globl  sinf
    .weak   sinf
sinf:
    retq
    .globl  cosf
    .weak   cosf
cosf:
    retq
    .globl  tanf
    .weak   tanf
tanf:
    retq
    .globl  asinf
    .weak   asinf
asinf:
    retq
    .globl  acosf
    .weak   acosf
acosf:
    retq
    .globl  atanf
    .weak   atanf
atanf:
    retq
    .globl  atan2f
    .weak   atan2f
atan2f:
    retq
    .globl  sinhf
    .weak   sinhf
sinhf:
    retq
    .globl  coshf
    .weak   coshf
coshf:
    retq
    .globl  tanhf
    .weak   tanhf
tanhf:
    retq
    .globl  ldexpf
    .weak   ldexpf
ldexpf:
    retq

    .globl  _fltused
    .weak   _fltused
_fltused:
    .long   0x9875

// TLS support. _tls_index holds the module's TLS slot; _tls_used is the
// IMAGE_TLS_DIRECTORY the loader reads.
    .globl  _tls_index
    .weak   _tls_index
_tls_index:
    .long   0

    .globl  _tls_used
    .weak   _tls_used
    .p2align 3
_tls_used:
    .quad   0    // StartAddressOfRawData
    .quad   0    // EndAddressOfRawData
    .quad   0    // AddressOfIndex
    .quad   0    // AddressOfCallBacks
    .long   0    // SizeOfZeroFill
    .long   0    // Characteristics

// MSVC RTTI: the type_info vtable, pulled in by the C++ EH machinery.
    .globl  "??_7type_info@@6B@"
    .weak   "??_7type_info@@6B@"
    .p2align 3
"??_7type_info@@6B@":
    .quad   0

// ---------------------------------------------------------------------------
// The last five math symbols mingw's msvcrt import library leaves unresolved.
//
// Found by aggregating every `rust-lld: error: undefined symbol` across every
// build log we have kept: 274 failures, 15 distinct symbols, all float maths
// (plus two i686 division helpers). Ten of the fifteen were already stubbed
// above by earlier work -- the logs span builds that predate those fixes -- and
// these five were still missing:
//
//     exp2   57 failures     sin   16     cos   14     fma   10     fmaf  10
//
// `exp2` is the one that matters: it is what stopped `regex-automata`'s lib test
// from linking, which made the crate look like it had no buildable targets at
// all. Note the pattern in what was missing -- `expf`,
// `exp2f`, `sinf` and `cosf` were all present while their double-precision
// counterparts were not, so f32 code linked and f64 code did not.
//
// msvcrt.lib has no `__imp_` descriptor for exp2, fma or fmaf at all (old
// msvcrt.dll never exported them; mingw implements them in libmingwex), and only
// an `__imp_` without a thunk for sin and cos. Linking mingwex would pull its
// static implementations into every reference binary; a stub does not.
//
// BLIND SPOT, stated deliberately: this satisfies the linker and leaves the Rust
// bodies we match on untouched, but each of these is one instruction and would
// be nonsense if executed. Same caveat as the whole file.
// ---------------------------------------------------------------------------

    .text

    .globl  exp2
    .weak   exp2
exp2:
    retq

    .globl  sin
    .weak   sin
sin:
    retq

    .globl  cos
    .weak   cos
cos:
    retq

    .globl  fma
    .weak   fma
fma:
    retq

    .globl  fmaf
    .weak   fmaf
fmaf:
    retq

// ---------------------------------------------------------------------------
// GNU runtime helpers, needed because C build-script code is compiled for
// x86_64-w64-mingw32 while Rust targets windows-msvc.
//
// Why the C is compiled as mingw at all: mingw's own headers do not survive
// being parsed in MSVC mode. clang targeting *-windows-msvc defines _MSC_VER,
// mingw's winnt.h then takes a path that drops the vector attribute from
// __v2si, and clang's mmintrin.h fails with "passing '__v2si' (aka 'int')".
// That happens identically on clang 14 and clang 15, so it was never a compiler
// version problem -- it is a header/mode mismatch. Compiled as mingw the same
// headers are fine, and on x86_64 Windows both ABIs use the Microsoft x64
// calling convention, so the objects link.
//
// What that leaves behind is the GNU side's runtime glue, which msvcrt does not
// provide. Same rule as everything else in this file: nothing here executes.
// ---------------------------------------------------------------------------

    .text

// mingw/libgcc stack probe. The real one touches each page of a large frame.
    .globl  ___chkstk_ms
    .weak   ___chkstk_ms
___chkstk_ms:
    retq

// ---------------------------------------------------------------------------
// Two more that mingw leaves to libmingwex (2026-09-25, QA target xh 0.25.3).
//
// `ldexp`: msvcrt.lib carries only `__imp_ldexp`, no thunk -- the sin/cos case
// above. Referenced from Rust (syntect's highlighter/scope code).
// `__ms_vsnprintf`: mingw's stdio.h defines snprintf/vsnprintf inline on top of
// it when __USE_MINGW_ANSI_STDIO=0, so any C build script that calls snprintf
// needs it -- here oniguruma via onig_sys (syntect's default regex engine).
// Same rule as the rest of the file: satisfies the linker, never executes.
// ---------------------------------------------------------------------------

    .text

    .globl  ldexp
    .weak   ldexp
ldexp:
    retq

    .globl  __ms_vsnprintf
    .weak   __ms_vsnprintf
__ms_vsnprintf:
    retq

// ---------------------------------------------------------------------------
// `atexit` (2026-10-12): std from rustc 1.98.0 references it, and the mingw msvcrt import lib carries no
// thunk for it, so every 1.98+ msvc link failed with "undefined symbol: atexit". Same rule as the rest of the
// file: satisfies the linker, never executes (donors and reference binaries are disassembled, not run).
// ---------------------------------------------------------------------------
    .globl  atexit
    .weak   atexit
atexit:
    xorl    %eax, %eax
    retq

// f64 libm set and the gamma/erf family (2026-10-15): the f32 forms were here, the
// double ones only partly -- i-slint-core (via kurbo/usvg) failed with `undefined
// symbol: atan2` on win.cloudhaze. Same nothing-runs argument; weak like the rest.
    .globl  acos
    .weak   acos
acos:
    retq

    .globl  asin
    .weak   asin
asin:
    retq

    .globl  atan
    .weak   atan
atan:
    retq

    .globl  atan2
    .weak   atan2
atan2:
    retq

    .globl  cbrt
    .weak   cbrt
cbrt:
    retq

    .globl  cosh
    .weak   cosh
cosh:
    retq

    .globl  expm1
    .weak   expm1
expm1:
    retq

    .globl  hypot
    .weak   hypot
hypot:
    retq

    .globl  log1p
    .weak   log1p
log1p:
    retq

    .globl  sinh
    .weak   sinh
sinh:
    retq

    .globl  tan
    .weak   tan
tan:
    retq

    .globl  tanh
    .weak   tanh
tanh:
    retq

    .globl  tgamma
    .weak   tgamma
tgamma:
    retq

    .globl  lgamma_r
    .weak   lgamma_r
lgamma_r:
    retq

    .globl  erf
    .weak   erf
erf:
    retq

    .globl  erfc
    .weak   erfc
erfc:
    retq

    .globl  tgammaf
    .weak   tgammaf
tgammaf:
    retq

    .globl  lgammaf_r
    .weak   lgammaf_r
lgammaf_r:
    retq

    .globl  erff
    .weak   erff
erff:
    retq

    .globl  erfcf
    .weak   erfcf
erfcf:
    retq


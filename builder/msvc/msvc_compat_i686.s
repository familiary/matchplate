// msvc_compat_i686.s -- 32-bit counterpart of msvc_compat.s.
// Same rationale and same caveat: these binaries are for DISASSEMBLY, not
// execution. See msvc_compat.s for the full argument.
//
// i686 differs from x86_64 in three ways:
//   * cdecl symbols carry a leading underscore (mainCRTStartup -> _mainCRTStartup)
//   * LLVM emits __aulldiv/__aullrem for 64-bit integer division on x86
//   * std references __tls_array, which x86_64 does not
//
// Every stub is .weak, for the mingw-w64 >= 12 duplicate-symbol reason given in
// msvc_compat.s.
//
// Assembled with:  clang --target=i686-pc-windows-msvc -c msvc_compat_i686.s

    .text

    .globl  _mainCRTStartup
    .weak   _mainCRTStartup
_mainCRTStartup:
    calll   _main
    retl

    .globl  ___CxxFrameHandler3
    .weak   ___CxxFrameHandler3
___CxxFrameHandler3:
    movl    $1, %eax        // ExceptionContinueSearch
    retl

    .globl  __chkstk
    .weak   __chkstk
__chkstk:
    retl

// Signed 64-bit helpers and the shift/multiply set. Added 2026-08-13: hyperfine
// failed to link for i686 with `undefined symbol: __alldiv`. Only the UNSIGNED
// pair was here, because until then no crate built for i686 had done signed i64
// division -- the same "only as complete as the crates that exercised it" gap
// as the missing single-precision math leaves on x86_64.
//
// All of these are stdcall-flavoured and pop their arguments, so the `retl $N`
// forms matter for the linker's view even though nothing here executes.
    .globl  __alldiv
    .weak   __alldiv
__alldiv:
    xorl    %eax, %eax
    xorl    %edx, %edx
    retl    $16

    .globl  __allrem
    .weak   __allrem
__allrem:
    xorl    %eax, %eax
    xorl    %edx, %edx
    retl    $16

    .globl  __allmul
    .weak   __allmul
__allmul:
    xorl    %eax, %eax
    xorl    %edx, %edx
    retl    $16

    .globl  __alldvrm
    .weak   __alldvrm
__alldvrm:
    xorl    %eax, %eax
    xorl    %edx, %edx
    retl    $16

    .globl  __aulldvrm
    .weak   __aulldvrm
__aulldvrm:
    xorl    %eax, %eax
    xorl    %edx, %edx
    retl    $16

// The shift helpers take their count in cl and do NOT pop arguments.
    .globl  __allshl
    .weak   __allshl
__allshl:
    retl

    .globl  __allshr
    .weak   __allshr
__allshr:
    retl

    .globl  __aullshr
    .weak   __aullshr
__aullshr:
    retl

// 64-bit unsigned divide / remainder helpers. LLVM emits calls to these on
// x86 for u64 arithmetic; MSVC supplies them from the CRT.
    .globl  __aulldiv
    .weak   __aulldiv
__aulldiv:
    xorl    %eax, %eax
    xorl    %edx, %edx
    retl    $16

    .globl  __aullrem
    .weak   __aullrem
__aullrem:
    xorl    %eax, %eax
    xorl    %edx, %edx
    retl    $16

// mingw-w64's 32-bit ws2_32 import library predates GetHostNameW, so supply
// the import descriptor directly rather than regenerating the whole lib.
    .globl  __imp__GetHostNameW@8
    .weak   __imp__GetHostNameW@8

// See the x86_64 file: libm leaves pulled in by libtest.
    .text
.globl  _pow
.weak   _pow
_pow:
    retl
    .globl  _trunc
    .weak   _trunc
_trunc:
    retl
    .globl  _ceil
    .weak   _ceil
_ceil:
    retl
    .globl  _round
    .weak   _round
_round:
    retl
    .globl  _sqrt
    .weak   _sqrt
_sqrt:
    retl
    .globl  _log
    .weak   _log
_log:
    retl
    .globl  _log2
    .weak   _log2
_log2:
    retl
    .globl  _log10
    .weak   _log10
_log10:
    retl
    .globl  _exp
    .weak   _exp
_exp:
    retl
    .globl  _fmin
    .weak   _fmin
_fmin:
    retl
    .globl  _fmax
    .weak   _fmax
_fmax:
    retl
    .globl  _fabs
    .weak   _fabs
_fabs:
    retl
    .globl  _floor
    .weak   _floor
_floor:
    retl
    .globl  _fmod
    .weak   _fmod
_fmod:
    retl

    .data
    .p2align 2
__imp__GetHostNameW@8:
    .long   0


// Single-precision variants. Added 2026-08-13: `hyperfine` failed to link with
// `undefined symbol: truncf`, pulled in by rust_decimal/statistical/num. The
// double-precision leaves above were enough for every crate built until then,
// so the float set was simply never exercised -- the same shape of gap as the
// `crt-static`/libcmt limitation (docs/LIMITS.md).
// Same reasoning as above applies: never executed, and filtered out of the
// corpus, so a bare return is sufficient to satisfy the linker.
    .globl  _powf
    .weak   _powf
_powf:
    ret
    .globl  _truncf
    .weak   _truncf
_truncf:
    ret
    .globl  _ceilf
    .weak   _ceilf
_ceilf:
    ret
    .globl  _roundf
    .weak   _roundf
_roundf:
    ret
    .globl  _sqrtf
    .weak   _sqrtf
_sqrtf:
    ret
    .globl  _logf
    .weak   _logf
_logf:
    ret
    .globl  _log2f
    .weak   _log2f
_log2f:
    ret
    .globl  _log10f
    .weak   _log10f
_log10f:
    ret
    .globl  _expf
    .weak   _expf
_expf:
    ret
    .globl  _fminf
    .weak   _fminf
_fminf:
    ret
    .globl  _fmaxf
    .weak   _fmaxf
_fmaxf:
    ret
    .globl  _fabsf
    .weak   _fabsf
_fabsf:
    ret
    .globl  _floorf
    .weak   _floorf
_floorf:
    ret
    .globl  _fmodf
    .weak   _fmodf
_fmodf:
    ret
    .globl  _exp2f
    .weak   _exp2f
_exp2f:
    ret
    .globl  _expm1f
    .weak   _expm1f
_expm1f:
    ret
    .globl  _log1pf
    .weak   _log1pf
_log1pf:
    ret
    .globl  _cbrtf
    .weak   _cbrtf
_cbrtf:
    ret
    .globl  _hypotf
    .weak   _hypotf
_hypotf:
    ret
    .globl  _sinf
    .weak   _sinf
_sinf:
    ret
    .globl  _cosf
    .weak   _cosf
_cosf:
    ret
    .globl  _tanf
    .weak   _tanf
_tanf:
    ret
    .globl  _asinf
    .weak   _asinf
_asinf:
    ret
    .globl  _acosf
    .weak   _acosf
_acosf:
    ret
    .globl  _atanf
    .weak   _atanf
_atanf:
    ret
    .globl  _atan2f
    .weak   _atan2f
_atan2f:
    ret
    .globl  _sinhf
    .weak   _sinhf
_sinhf:
    ret
    .globl  _coshf
    .weak   _coshf
_coshf:
    ret
    .globl  _tanhf
    .weak   _tanhf
_tanhf:
    ret
    .globl  _ldexpf
    .weak   _ldexpf
_ldexpf:
    ret

    .globl  __fltused
    .weak   __fltused
__fltused:
    .long   0x9875

    .globl  __tls_index
    .weak   __tls_index
__tls_index:
    .long   0

    .globl  __tls_array
    .weak   __tls_array
__tls_array:
    .long   0

    .globl  __tls_used
    .weak   __tls_used
    .p2align 2
__tls_used:
    .long   0    // StartAddressOfRawData
    .long   0    // EndAddressOfRawData
    .long   0    // AddressOfIndex
    .long   0    // AddressOfCallBacks
    .long   0    // SizeOfZeroFill
    .long   0    // Characteristics

    .globl  "??_7type_info@@6B@"
    .weak   "??_7type_info@@6B@"
    .p2align 2
"??_7type_info@@6B@":
    .long   0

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

    .globl  _exp2
    .weak   _exp2
_exp2:
    retl

    .globl  _sin
    .weak   _sin
_sin:
    retl

    .globl  _cos
    .weak   _cos
_cos:
    retl

    .globl  _fma
    .weak   _fma
_fma:
    retl

    .globl  _fmaf
    .weak   _fmaf
_fmaf:
    retl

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
    retl

// Its libgcc siblings (2026-10-14): gcc 10/13 for i686-w64-mingw32
// emits `call __alloca` for large frames in C build-script code -- bzip2's test
// binaries failed with `undefined symbol: __alloca`. Same nothing-runs argument.
    .globl  __alloca
    .weak   __alloca
__alloca:
    retl

    .globl  ___chkstk
    .weak   ___chkstk
___chkstk:
    retl

// `atexit` (2026-10-12): see msvc_compat.s.
    .globl  _atexit
    .weak   _atexit
_atexit:
    xorl    %eax, %eax
    ret

// f64 libm set and the gamma/erf family (2026-10-15): the f32 forms were here, the
// double ones only partly -- i-slint-core (via kurbo/usvg) failed with `undefined
// symbol: atan2` on win.cloudhaze. Same nothing-runs argument; weak like the rest.
    .globl  _acos
    .weak   _acos
_acos:
    retl

    .globl  _asin
    .weak   _asin
_asin:
    retl

    .globl  _atan
    .weak   _atan
_atan:
    retl

    .globl  _atan2
    .weak   _atan2
_atan2:
    retl

    .globl  _cbrt
    .weak   _cbrt
_cbrt:
    retl

    .globl  _cosh
    .weak   _cosh
_cosh:
    retl

    .globl  _expm1
    .weak   _expm1
_expm1:
    retl

    .globl  _hypot
    .weak   _hypot
_hypot:
    retl

    .globl  _log1p
    .weak   _log1p
_log1p:
    retl

    .globl  _sinh
    .weak   _sinh
_sinh:
    retl

    .globl  _tan
    .weak   _tan
_tan:
    retl

    .globl  _tanh
    .weak   _tanh
_tanh:
    retl

    .globl  _tgamma
    .weak   _tgamma
_tgamma:
    retl

    .globl  _lgamma_r
    .weak   _lgamma_r
_lgamma_r:
    retl

    .globl  _erf
    .weak   _erf
_erf:
    retl

    .globl  _erfc
    .weak   _erfc
_erfc:
    retl

    .globl  _tgammaf
    .weak   _tgammaf
_tgammaf:
    retl

    .globl  _lgammaf_r
    .weak   _lgammaf_r
_lgammaf_r:
    retl

    .globl  _erff
    .weak   _erff
_erff:
    retl

    .globl  _erfcf
    .weak   _erfcf
_erfcf:
    retl


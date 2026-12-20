//! The hooks of a constant-time check under Valgrind's Memcheck, the method of ctgrind and
//! TIMECOP.
//!
//! [`secret`] marks memory as undefined to Memcheck, so that in a run under Valgrind it reports
//! every branch and every memory address that depends on it. [`public`] and [`declassify`] mark
//! memory as defined again, where the code decides on purpose on a function of secrets that it
//! reveals anyway: the result of a check, a value that it is about to publish, a Fiat-Shamir
//! challenge.
//!
//! With the feature `ctgrind`, on x86-64, AArch64, x86, RISC-V 64, s390x, PowerPC 64 and 32-bit
//! Arm Linux, the hooks are Valgrind's client requests, a few instructions that do nothing outside
//! Valgrind. With `--cfg side_channel_toolkit_msan` in `RUSTFLAGS`, on a nightly compiler with
//! MemorySanitizer, they poison and unpoison memory for it instead
//! ([MemorySanitizer](#memorysanitizer)). In every other build they compile to nothing, so code can
//! call them unconditionally. [`ENABLED`] tells which build this is.
//!
//! # Running a check
//!
//! A check is a program, a test or an example, that marks its secrets and runs the code under
//! test. Build it in release mode, since the optimized code is the one whose branches matter,
//! with the feature, and run it under Valgrind:
//!
//! ```text
//! cargo build --release --example my_check --features side-channel-toolkit/ctgrind
//! valgrind --error-exitcode=1 --track-origins=yes target/release/examples/my_check
//! ```
//!
//! The check should assert [`running_on_valgrind`], so that a build without the client
//! requests fails instead of passing without checking anything.
//!
//! # What it finds
//!
//! Memcheck reports a branch ("Conditional jump or move depends on uninitialised value(s)"), an
//! address ("Use of uninitialised value of size 8") or an argument of a system call that depends
//! on marked bytes, in the code that the run executes. It does not report instructions whose
//! time depends on their operands, such as division on most processors, code that the run does
//! not reach, or effects of the microarchitecture such as prefetchers. A run without reports is
//! evidence about the build and the inputs that it ran, not a proof.
//!
//! # MemorySanitizer
//!
//! MemorySanitizer reports a branch, a memory address or a divisor that depends on poisoned
//! memory, the same kinds of use that Memcheck reports, at the instruction, in a build that it
//! instruments. It runs where Valgrind does not, such as on code built with sanitizers already,
//! and finds the use in the source line that makes it. It needs a nightly compiler, the standard
//! library rebuilt with it, and these flags:
//!
//! ```text
//! RUSTFLAGS="-Zsanitizer=memory -Zsanitizer-recover=memory \
//!     -Cllvm-args=-msan-eager-checks=0 -Cllvm-args=-msan-check-access-address=1 \
//!     --cfg side_channel_toolkit_msan" \
//! cargo +nightly run -Zbuild-std --target x86_64-unknown-linux-gnu --release --example my_check
//! ```
//!
//! Without `-msan-eager-checks=0`, MemorySanitizer reports every secret passed to a function or
//! returned from one, and without `-msan-check-access-address=1` it does not report memory
//! addresses. It reports a secret that enters inline assembly at the assembly, whatever happens to
//! the result, so in this build `ct` uses its portable back end, whose barriers are
//! `core::hint::black_box`. The assembly back ends are checked by Memcheck and by `asmcheck`
//! instead. `scripts/msan-selftest.sh` runs the self-test this way, and CI runs it on x86-64 and
//! AArch64 Linux. On AArch64 Linux a program crashes before `main` unless libgcc is linked in whole
//! (`-Clink-arg=-Wl,--whole-archive -Clink-arg=$(cc -print-libgcc-file-name)
//! -Clink-arg=-Wl,--no-whole-archive`), for a reason in the toolchain that `docs/testing.md` gives.
//!
//! # Marking the right bytes
//!
//! The hooks take a mutable reference. Through a shared one the compiler may assume that the
//! value does not change, and keep using a copy that it made before the hook, in a register:
//! after [`secret`] that copy would escape the check, and after [`public`] the code would still
//! decide on the copy that Memcheck counts as secret. A mutable reference makes the compiler
//! read the value again after the hook.
//!
//! The hooks mark the bytes of a value of a [`Plain`] type: integers, `bool`, `char`, floats,
//! and arrays and slices of them. A vector, a box or a reference holds a pointer, and marking
//! its bytes would mark the pointer instead of the data, so these do not compile:
//!
//! ```compile_fail,E0277
//! let mut key = vec![7u8; 32];
//! side_channel_toolkit::ctgrind::secret(&mut key);
//! ```
//!
//! ```compile_fail,E0277
//! let ok = true;
//! let ok = side_channel_toolkit::ctgrind::declassify(&ok);
//! ```
//!
//! Mark the data itself instead:
//!
//! ```
//! use side_channel_toolkit::ctgrind;
//!
//! let mut key = vec![7u8; 32];
//! ctgrind::secret(&mut key[..]);
//! let check = key.iter().fold(0u8, |acc, &b| acc | (b ^ 7));
//! if ctgrind::declassify(check == 0) {
//!     // The result of the check is public.
//! }
//! ```

/// Types whose bytes are all values, without references, pointers or owned memory: the types
/// whose bytes [`secret`], [`public`] and [`declassify`] mark.
///
/// Implement it for a type of your own only when this holds for each of its fields.
#[diagnostic::on_unimplemented(
    message = "`{Self}` may hold a pointer, and marking its bytes would mark the pointer, not the data",
    label = "not a plain value",
    note = "mark the data itself, for example the elements of a vector as a slice: `&mut v[..]`"
)]
pub trait Plain {}

macro_rules! plain {
    ($($t:ty),* $(,)?) => {
        $(impl Plain for $t {})*
    };
}

plain!(
    u8, u16, u32, u64, u128, usize, i8, i16, i32, i64, i128, isize, bool, char, f32, f64
);

impl<T: Plain, const N: usize> Plain for [T; N] {}
impl<T: Plain> Plain for [T] {}
impl Plain for str {}
impl<T: Plain> Plain for core::num::Wrapping<T> {}

/// Whether the hooks do anything in this build: Valgrind's client requests with the feature
/// `ctgrind` on x86-64, AArch64, x86, RISC-V 64, s390x, PowerPC 64 or 32-bit Arm Linux, or
/// MemorySanitizer's
/// poisoning with `--cfg side_channel_toolkit_msan`.
pub const ENABLED: bool = cfg!(any(
    side_channel_toolkit_msan,
    all(
        feature = "ctgrind",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "s390x",
            target_arch = "powerpc64",
            all(target_arch = "arm", target_os = "linux"),
        )
    )
));

/// Whether this build marks secrets for MemorySanitizer (`--cfg side_channel_toolkit_msan`)
/// rather than for Valgrind.
pub const MSAN: bool = cfg!(side_channel_toolkit_msan);

/// Marks the bytes of `x` as secret: undefined to Memcheck.
#[inline]
pub fn secret<T: Plain + ?Sized>(x: &mut T) {
    imp::mark(
        imp::MAKE_MEM_UNDEFINED,
        (x as *mut T).cast::<u8>() as usize,
        core::mem::size_of_val(x),
    );
    #[cfg(side_channel_toolkit_asmcheck)]
    asmcheck_mark((x as *mut T).cast::<u8>(), core::mem::size_of_val(x), false);
}

/// Marks the bytes of `x` as public: defined to Memcheck.
#[inline]
pub fn public<T: Plain + ?Sized>(x: &mut T) {
    imp::mark(
        imp::MAKE_MEM_DEFINED,
        (x as *mut T).cast::<u8>() as usize,
        core::mem::size_of_val(x),
    );
    #[cfg(side_channel_toolkit_asmcheck)]
    asmcheck_mark((x as *mut T).cast::<u8>(), core::mem::size_of_val(x), true);
}

/// What [`secret`], [`public`] and [`declassify`] do as well in a build with `--cfg
/// side_channel_toolkit_asmcheck`: a call of this function, which does nothing, but which the
/// assembly checker (`asmcheck`) reads by its name as marking the `len` bytes at `address` public,
/// or secret. The hooks take a mutable reference, so that the compiler keeps the value in memory
/// across the call and loads it again after it. Not to be called directly.
///
/// On Windows and Apple's systems its symbol is exported, as `side_channel_toolkit_asmcheck_mark_`
/// and the major and minor version, so that a file that names only its exports, a library of MSVC
/// or one stripped of its local symbols, names it too: up to 0.2.6 the checker saw no mark there,
/// and a declassified value stayed secret (0.2.7). Both call an exported function of the same
/// library directly. An ELF library calls an exported function through the global offset table,
/// since another library could take its place, and with two marks LLVM loaded its address into a
/// register once and called it through that, which the checker does not follow, so there the
/// symbol stays the crate's own, which a strip removes. It keeps the ABI of Rust: as `extern "C"`
/// the same happened in an ELF library even unexported. The version in the name keeps two versions
/// of the crate that cargo does not unify apart in one build.
#[cfg(side_channel_toolkit_asmcheck)]
#[doc(hidden)]
#[inline(never)]
#[cfg_attr(
    any(windows, target_vendor = "apple"),
    unsafe(export_name = concat!(
        "side_channel_toolkit_asmcheck_mark_",
        env!("CARGO_PKG_VERSION_MAJOR"),
        "_",
        env!("CARGO_PKG_VERSION_MINOR")
    ))
)]
pub fn asmcheck_mark(address: *mut u8, len: usize, public: bool) {
    core::hint::black_box((address, len, public));
}

/// `x`, marked as public, for a decision on purpose on a function of secrets.
#[inline]
pub fn declassify<T: Plain>(mut x: T) -> T {
    public(&mut x);
    x
}

/// Whether the program runs under Valgrind, which only a build with Valgrind's client requests
/// can tell. Always `false` in a MemorySanitizer build ([`MSAN`]).
#[inline]
pub fn running_on_valgrind() -> bool {
    imp::running_on_valgrind()
}

/// The number of errors that Valgrind's tool has recorded in this run so far
/// (`VALGRIND_COUNT_ERRORS`), 0 outside Valgrind and in a build where [`ENABLED`] does not hold.
///
/// A check can read it before and after the code under test, to tie each report to the code
/// that caused it without reading Valgrind's log. Ask only whether the count grew across code that
/// runs for the first time: whether a repeat of an error recorded before counts again is up to
/// Valgrind.
#[inline]
pub fn error_count() -> usize {
    imp::error_count()
}

#[cfg(all(
    not(side_channel_toolkit_msan),
    feature = "ctgrind",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "x86",
        target_arch = "riscv64",
        target_arch = "s390x",
        target_arch = "powerpc64",
        all(target_arch = "arm", target_os = "linux"),
    )
))]
mod imp {
    use core::sync::atomic::{Ordering, compiler_fence};

    /// `VG_USERREQ__RUNNING_ON_VALGRIND` (`valgrind.h`).
    const RUNNING_ON_VALGRIND: usize = 0x1001;
    /// `VG_USERREQ__COUNT_ERRORS` (`valgrind.h`).
    const COUNT_ERRORS: usize = 0x1201;
    /// `VG_USERREQ__MAKE_MEM_UNDEFINED`, `VG_USERREQ_TOOL_BASE('M', 'C') + 1` (`memcheck.h`).
    pub(super) const MAKE_MEM_UNDEFINED: usize = 0x4d43_0001;
    /// `VG_USERREQ__MAKE_MEM_DEFINED`, `VG_USERREQ_TOOL_BASE('M', 'C') + 2`.
    pub(super) const MAKE_MEM_DEFINED: usize = 0x4d43_0002;

    /// Makes the request about the `len` bytes at `address`, which the caller derived from a
    /// mutable reference, so that the compiler reads them again afterwards.
    #[inline(always)]
    pub(super) fn mark(request: usize, address: usize, len: usize) {
        // The fences keep the compiler from moving accesses to the marked bytes across the
        // request.
        compiler_fence(Ordering::SeqCst);
        client_request(0, request, address, len);
        compiler_fence(Ordering::SeqCst);
    }

    #[inline]
    pub(super) fn running_on_valgrind() -> bool {
        client_request(0, RUNNING_ON_VALGRIND, 0, 0) != 0
    }

    #[inline]
    pub(super) fn error_count() -> usize {
        // `VALGRIND_COUNT_ERRORS` casts the result to `unsigned`.
        client_request(0, COUNT_ERRORS, 0, 0) as u32 as usize
    }

    /// `VALGRIND_DO_CLIENT_REQUEST_EXPR` of `valgrind.h` on amd64: `default` outside Valgrind,
    /// the result of the request under it.
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    fn client_request(default: usize, request: usize, arg1: usize, arg2: usize) -> usize {
        let args: [usize; 6] = [request, arg1, arg2, 0, 0, 0];
        let mut result = default;
        // SAFETY: outside Valgrind the sequence changes no register but `rdi`, which it
        // declares, and the flags: its four rotations of `rdi` add up to 128 bits, and
        // `xchg rbx, rbx` swaps a register with itself. Under Valgrind it makes the request,
        // which reads `args` and changes only Valgrind's state and `rdx`, the result. The
        // requests of this module only mark memory or ask whether Valgrind runs.
        unsafe {
            core::arch::asm!(
                "rol rdi, 3",
                "rol rdi, 13",
                "rol rdi, 61",
                "rol rdi, 51",
                "xchg rbx, rbx",
                inout("rdx") result,
                in("rax") args.as_ptr(),
                inout("rdi") 0usize => _,
                options(nostack),
            );
        }
        result
    }

    /// `VALGRIND_DO_CLIENT_REQUEST_EXPR` of `valgrind.h` on arm64-linux: `default` outside
    /// Valgrind, the result of the request under it.
    #[cfg(target_arch = "aarch64")]
    #[inline(always)]
    fn client_request(default: usize, request: usize, arg1: usize, arg2: usize) -> usize {
        let args: [usize; 6] = [request, arg1, arg2, 0, 0, 0];
        let result: usize;
        // SAFETY: outside Valgrind the sequence changes no register: its four rotations of
        // `x12` add up to 128 bits, and `orr x10, x10, x10` writes `x10` with itself. Under
        // Valgrind it makes the request, which reads `args` and changes only Valgrind's state
        // and `x3`, the result. The requests of this module only mark memory or ask whether
        // Valgrind runs.
        unsafe {
            core::arch::asm!(
                "ror x12, x12, #3",
                "ror x12, x12, #13",
                "ror x12, x12, #51",
                "ror x12, x12, #61",
                "orr x10, x10, x10",
                inout("x3") default => result,
                in("x4") args.as_ptr(),
                options(nostack),
            );
        }
        result
    }

    /// `VALGRIND_DO_CLIENT_REQUEST_EXPR` of `valgrind.h` on x86-linux: `default` outside
    /// Valgrind, the result of the request under it.
    #[cfg(target_arch = "x86")]
    #[inline(always)]
    fn client_request(default: usize, request: usize, arg1: usize, arg2: usize) -> usize {
        let args: [usize; 6] = [request, arg1, arg2, 0, 0, 0];
        let mut result = default;
        // SAFETY: outside Valgrind the sequence changes no register but `edi`, which it
        // declares, and the flags: its four rotations of `edi` add up to 64 bits, and
        // `xchg ebx, ebx` swaps a register with itself. Under Valgrind it makes the request,
        // which reads `args` and changes only Valgrind's state and `edx`, the result. The
        // requests of this module only mark memory or ask whether Valgrind runs.
        unsafe {
            core::arch::asm!(
                "rol edi, 3",
                "rol edi, 13",
                "rol edi, 29",
                "rol edi, 19",
                "xchg ebx, ebx",
                inout("edx") result,
                in("eax") args.as_ptr(),
                inout("edi") 0usize => _,
                options(nostack),
            );
        }
        result
    }

    /// `VALGRIND_DO_CLIENT_REQUEST_EXPR` of `valgrind.h` on riscv64-linux: `default` outside
    /// Valgrind, the result of the request under it.
    #[cfg(target_arch = "riscv64")]
    #[inline(always)]
    fn client_request(default: usize, request: usize, arg1: usize, arg2: usize) -> usize {
        let args: [usize; 6] = [request, arg1, arg2, 0, 0, 0];
        let result: usize;
        // SAFETY: outside Valgrind the sequence changes no register: its shifts write `zero`,
        // which stays 0, and `or a0, a0, a0` writes `a0` with itself. The instructions are not
        // compressed, so that Valgrind recognizes them. Under Valgrind it makes the request,
        // which reads `args` and changes only Valgrind's state and `a3`, the result. The
        // requests of this module only mark memory or ask whether Valgrind runs.
        unsafe {
            core::arch::asm!(
                ".option push",
                ".option norvc",
                "srli zero, zero, 3",
                "srli zero, zero, 13",
                "srli zero, zero, 51",
                "srli zero, zero, 61",
                "or a0, a0, a0",
                ".option pop",
                inout("a3") default => result,
                in("a4") args.as_ptr(),
                options(nostack),
            );
        }
        result
    }

    /// `VALGRIND_DO_CLIENT_REQUEST_EXPR` of `valgrind.h` on s390x-linux: `default` outside
    /// Valgrind, the result of the request under it.
    #[cfg(target_arch = "s390x")]
    #[inline(always)]
    fn client_request(default: usize, request: usize, arg1: usize, arg2: usize) -> usize {
        let args: [usize; 6] = [request, arg1, arg2, 0, 0, 0];
        let result: usize;
        // SAFETY: outside Valgrind the sequence changes no register: each `lr` loads a register
        // with itself. Under Valgrind it makes the request, which reads `args` through `r2` and
        // changes only Valgrind's state and `r3`, the result. The requests of this module only
        // mark memory or ask whether Valgrind runs.
        unsafe {
            core::arch::asm!(
                "lr %r15, %r15",
                "lr %r1, %r1",
                "lr %r2, %r2",
                "lr %r3, %r3",
                "lr %r2, %r2",
                inout("r3") default => result,
                in("r2") args.as_ptr(),
                options(nostack),
            );
        }
        result
    }

    /// `VALGRIND_DO_CLIENT_REQUEST_EXPR` of `valgrind.h` on arm-linux, in A32 or Thumb-2, which
    /// every Arm Linux target uses: `default` outside Valgrind, the result of the request under
    /// it.
    #[cfg(target_arch = "arm")]
    #[inline(always)]
    fn client_request(default: usize, request: usize, arg1: usize, arg2: usize) -> usize {
        let args: [usize; 6] = [request, arg1, arg2, 0, 0, 0];
        let result: usize;
        // SAFETY: outside Valgrind the sequence changes no register: its four rotations of `r12`
        // add up to 64 bits, and `orr r10, r10, r10` writes `r10` with itself. Under Valgrind it
        // makes the request, which reads `args` through `r4` and changes only Valgrind's state and
        // `r3`, the result. The requests of this module only mark memory or ask whether Valgrind
        // runs.
        unsafe {
            core::arch::asm!(
                "mov r12, r12, ror #3",
                "mov r12, r12, ror #13",
                "mov r12, r12, ror #29",
                "mov r12, r12, ror #19",
                "orr r10, r10, r10",
                inout("r3") default => result,
                in("r4") args.as_ptr(),
                options(nostack),
            );
        }
        result
    }

    /// `VALGRIND_DO_CLIENT_REQUEST_EXPR` of `valgrind.h` on ppc64le-linux and ppc64be-linux:
    /// `default` outside Valgrind, the result of the request under it.
    #[cfg(target_arch = "powerpc64")]
    #[inline(always)]
    fn client_request(default: usize, request: usize, arg1: usize, arg2: usize) -> usize {
        let args: [usize; 6] = [request, arg1, arg2, 0, 0, 0];
        let result: usize;
        // SAFETY: outside Valgrind the sequence changes no register: its four rotations of `r0`
        // add up to 128 bits, and `or 1, 1, 1` writes `r1` with itself. Under Valgrind it makes
        // the request, which reads `args` through `r4` and changes only Valgrind's state and
        // `r3`, the result. The requests of this module only mark memory or ask whether Valgrind
        // runs.
        unsafe {
            core::arch::asm!(
                "rotldi 0, 0, 3",
                "rotldi 0, 0, 13",
                "rotldi 0, 0, 61",
                "rotldi 0, 0, 51",
                "or 1, 1, 1",
                inout("r3") default => result,
                in("r4") args.as_ptr(),
                options(nostack),
            );
        }
        result
    }
}

#[cfg(side_channel_toolkit_msan)]
mod imp {
    use core::{
        ffi::c_void,
        sync::atomic::{Ordering, compiler_fence},
    };

    pub(super) const MAKE_MEM_UNDEFINED: usize = 1;
    pub(super) const MAKE_MEM_DEFINED: usize = 2;

    // The interface of MemorySanitizer's runtime (`sanitizer/msan_interface.h`), linked in by
    // `-Zsanitizer=memory`.
    unsafe extern "C" {
        fn __msan_poison(address: *const c_void, size: usize);
        fn __msan_unpoison(address: *const c_void, size: usize);
    }

    /// Poisons or unpoisons the `len` bytes at `address`, which the caller derived from a
    /// mutable reference, so that the compiler reads them again afterwards.
    #[inline(always)]
    pub(super) fn mark(request: usize, address: usize, len: usize) {
        let address = address as *const c_void;
        compiler_fence(Ordering::SeqCst);
        // SAFETY: the bytes belong to a value that the caller holds a mutable reference to, and
        // the runtime only changes its shadow of them.
        unsafe {
            if request == MAKE_MEM_UNDEFINED {
                __msan_poison(address, len);
            } else {
                __msan_unpoison(address, len);
            }
        }
        compiler_fence(Ordering::SeqCst);
    }

    #[inline(always)]
    pub(super) fn running_on_valgrind() -> bool {
        false
    }

    #[inline(always)]
    pub(super) fn error_count() -> usize {
        0
    }
}

#[cfg(not(any(
    side_channel_toolkit_msan,
    all(
        feature = "ctgrind",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "s390x",
            target_arch = "powerpc64",
            all(target_arch = "arm", target_os = "linux"),
        )
    )
)))]
mod imp {
    pub(super) const MAKE_MEM_UNDEFINED: usize = 0;
    pub(super) const MAKE_MEM_DEFINED: usize = 0;

    #[inline(always)]
    pub(super) fn mark(_request: usize, _address: usize, _len: usize) {}

    #[inline(always)]
    pub(super) fn running_on_valgrind() -> bool {
        false
    }

    #[inline(always)]
    pub(super) fn error_count() -> usize {
        0
    }
}

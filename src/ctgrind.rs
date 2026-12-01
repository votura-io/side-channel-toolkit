//! The hooks of a constant-time check under Valgrind's Memcheck, the method of ctgrind and
//! TIMECOP.
//!
//! [`secret`] marks memory as undefined to Memcheck, so that in a run under Valgrind it reports
//! every branch and every memory address that depends on it. [`public`] and [`declassify`] mark
//! memory as defined again, where the code decides on purpose on a function of secrets that it
//! reveals anyway: the result of a check, a value that it is about to publish, a Fiat-Shamir
//! challenge.
//!
//! With the feature `ctgrind`, on x86-64 and AArch64, the hooks are Valgrind's client requests,
//! a few instructions that do nothing outside Valgrind. In every other build they compile to
//! nothing, so code can call them unconditionally. [`ENABLED`] tells which build this is.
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

/// Whether the hooks are Valgrind's client requests in this build: the feature `ctgrind` on
/// x86-64 or AArch64.
pub const ENABLED: bool = cfg!(all(
    feature = "ctgrind",
    any(target_arch = "x86_64", target_arch = "aarch64")
));

/// Marks the bytes of `x` as secret: undefined to Memcheck.
#[inline]
pub fn secret<T: Plain + ?Sized>(x: &mut T) {
    imp::mark(
        imp::MAKE_MEM_UNDEFINED,
        (x as *mut T).cast::<u8>() as usize,
        core::mem::size_of_val(x),
    );
}

/// Marks the bytes of `x` as public: defined to Memcheck.
#[inline]
pub fn public<T: Plain + ?Sized>(x: &mut T) {
    imp::mark(
        imp::MAKE_MEM_DEFINED,
        (x as *mut T).cast::<u8>() as usize,
        core::mem::size_of_val(x),
    );
}

/// `x`, marked as public, for a decision on purpose on a function of secrets.
#[inline]
pub fn declassify<T: Plain>(mut x: T) -> T {
    public(&mut x);
    x
}

/// Whether the program runs under Valgrind, which only a build where [`ENABLED`] holds can tell.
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
    feature = "ctgrind",
    any(target_arch = "x86_64", target_arch = "aarch64")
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
}

#[cfg(not(all(
    feature = "ctgrind",
    any(target_arch = "x86_64", target_arch = "aarch64")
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

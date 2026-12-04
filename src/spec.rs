//! Speculation barriers: places that the processor does not run past on a guess.
//!
//! A processor runs ahead of a branch whose outcome it does not know yet, on a guess, and undoes
//! the results of a wrong guess but not the traces that it left in caches and other shared state
//! (Spectre). [`barrier`] keeps the instructions after it from running, even speculatively,
//! before those in front of it are done. [`index`] clamps an index into bounds without a branch
//! that the processor could guess wrong, so that an access after a bounds check does not run with
//! an index out of bounds on a guess (Spectre variant 1, the method of Linux's
//! `array_index_nospec`).
//!
//! ```
//! use side_channel_toolkit::spec;
//!
//! fn entry(table: &[u64], i: usize) -> Option<u64> {
//!     if i < table.len() {
//!         // In bounds even on a guess that the check passed when it did not.
//!         Some(table[spec::index(i, table.len())])
//!     } else {
//!         None
//!     }
//! }
//! assert_eq!(entry(&[1, 2, 3], 2), Some(3));
//! assert_eq!(entry(&[1, 2, 3], 7), None);
//! ```
//!
//! # The barrier on each architecture
//!
//! - **x86 and x86-64**: `lfence`, which Intel defines as not letting later instructions start
//!   before it completes, and which AMD makes dispatch serializing where the operating system sets
//!   the bit for it (MSR C001_1029, bit 1), as Linux does on AMD processors. On 32-bit x86 without
//!   SSE2 (the i586 targets) there is no `lfence`, and [`barrier`] is a compiler fence only.
//! - **AArch64**: `sb` where the processor has FEAT_SB, otherwise `dsb nsh` and `isb`, the pair
//!   that Linux uses in its place. With the feature `std` the choice is made at run time.
//! - **Elsewhere** the architecture defines no such barrier that this crate knows of, and
//!   [`barrier`] is a compiler fence only, which [`HAS_BARRIER`] tells. RISC-V has none.
//!
//! # What this does not do
//!
//! A barrier stops speculation at one place. It does not remove what speculation before it left
//! behind, and it costs time: dozens of cycles on current processors. [`index`] protects the
//! access that uses its result, not other accesses with the same index. Neither helps against
//! speculation that the processor does across a return or an indirect branch (Spectre variant 2),
//! which compilers and operating systems mitigate.

use core::sync::atomic::{Ordering, compiler_fence};

/// Whether [`barrier`] is an instruction on this target, rather than a compiler fence only.
pub const HAS_BARRIER: bool = cfg!(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    all(target_arch = "x86", target_feature = "sse2"),
));

/// A speculation barrier: no instruction after it runs, even speculatively, before every
/// instruction in front of it is done. See [the module](self) for the instruction on each
/// architecture.
#[inline]
pub fn barrier() {
    compiler_fence(Ordering::SeqCst);
    arch::barrier();
    compiler_fence(Ordering::SeqCst);
}

/// `index` if it is below `len`, otherwise 0, without a branch: a processor that guesses that a
/// bounds check passed still gets an index in bounds, or 0 when `len` is 0. Use it on an index
/// that a bounds check has accepted, right before the access.
#[inline]
pub fn index(index: usize, len: usize) -> usize {
    arch::index(index, len)
}

#[cfg(target_arch = "aarch64")]
mod arch {
    use core::arch::asm;

    /// FEAT_SB, at compile time where the target guarantees it, otherwise at run time with the
    /// feature `std`.
    #[inline]
    fn has_sb() -> bool {
        #[cfg(feature = "std")]
        {
            cfg!(target_feature = "sb") || std::arch::is_aarch64_feature_detected!("sb")
        }
        #[cfg(not(feature = "std"))]
        {
            cfg!(target_feature = "sb")
        }
    }

    #[inline]
    pub(super) fn barrier() {
        if has_sb() {
            // SAFETY: FEAT_SB was checked first.
            unsafe { sb() }
        } else {
            // SAFETY: DSB and ISB exist on every AArch64 processor. They touch no register or
            // memory, and are not `nomem`, so that memory accesses stay on their side.
            unsafe { asm!("dsb nsh", "isb sy", options(nostack, preserves_flags)) };
        }
    }

    #[target_feature(enable = "sb")]
    unsafe fn sb() {
        // SAFETY: the caller checked FEAT_SB. The barrier touches no register or memory, and is
        // not `nomem`, so that memory accesses stay on their side.
        unsafe { asm!("sb", options(nostack, preserves_flags)) };
    }

    /// Linux's `array_index_mask_nospec` on arm64: a mask from the comparison without a branch,
    /// and `csdb`, after which no instruction uses a value that a guess of the condition flags
    /// gave to the mask. In a MemorySanitizer build, which reports an index that enters inline
    /// assembly, the mask arithmetic of `ct` instead.
    #[cfg(not(side_channel_toolkit_msan))]
    #[inline]
    pub(super) fn index(index: usize, len: usize) -> usize {
        let clamped: usize;
        // SAFETY: the block uses only its registers and the flags. `csdb` is a hint, a no-op on
        // a processor that does not implement it.
        unsafe {
            asm!(
                "cmp {index}, {len}",
                "csetm {mask}, lo",
                "and {out}, {index}, {mask}",
                "csdb",
                index = in(reg) index,
                len = in(reg) len,
                mask = out(reg) _,
                out = lateout(reg) clamped,
                options(pure, nomem, nostack),
            );
        }
        clamped
    }

    #[cfg(side_channel_toolkit_msan)]
    #[inline]
    pub(super) fn index(index: usize, len: usize) -> usize {
        crate::ct::Mask::lt(index, len).select(index, 0)
    }
}

#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "x86", target_feature = "sse2")
))]
mod arch {
    #[inline]
    pub(super) fn barrier() {
        // SAFETY: every x86-64 processor has LFENCE, and the target has SSE2 on x86. It touches
        // no register or memory, and is not `nomem`, so that memory accesses stay on their side.
        unsafe { core::arch::asm!("lfence", options(nostack, preserves_flags)) };
    }

    /// Linux's `array_index_mask_nospec` on x86: the mask of `cmp` and `sbb`, which `ct` makes,
    /// on x86-64 in inline assembly, and no `lfence`.
    #[inline]
    pub(super) fn index(index: usize, len: usize) -> usize {
        crate::ct::Mask::lt(index, len).select(index, 0)
    }
}

#[cfg(not(any(
    target_arch = "aarch64",
    target_arch = "x86_64",
    all(target_arch = "x86", target_feature = "sse2"),
)))]
mod arch {
    #[inline(always)]
    pub(super) fn barrier() {}

    /// The mask arithmetic of `ct`, without a branch.
    #[inline]
    pub(super) fn index(index: usize, len: usize) -> usize {
        crate::ct::Mask::lt(index, len).select(index, 0)
    }
}

//! The portable back end: mask arithmetic whose intermediate values pass through an optimization
//! barrier, which hides them from the optimizer on a best-effort basis.
//!
//! The barriers sit where an optimizer would otherwise recognize the arithmetic: the top bit that
//! a comparison leaves, which it could rewrite as a comparison and materialize with a branch on
//! some targets, and the mask itself, which it could turn into a branch or a load from a selected
//! address once it knows that the mask is 0 or all ones.
//!
//! Where stable Rust has inline assembly for the target, a barrier is an empty assembly block that
//! takes the value in a register and gives it back there, so that the value never goes to memory.
//! Elsewhere, under Miri and in a MemorySanitizer build, it is `core::hint::black_box`, which
//! stores the value and reads it back, and through which both see. With `black_box`, `Mask::eq`
//! took longer on the Apple M4 for a fixed secret than for random ones, even with DIT set
//! (`timing`), so the values stay in registers where they can.

#[cfg_attr(test, allow(dead_code))]
pub(super) const NAME: &str = "portable";

#[cfg(all(
    not(any(miri, side_channel_toolkit_msan)),
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "riscv32",
        target_arch = "riscv64",
        target_arch = "loongarch64",
        target_arch = "s390x",
    )
))]
mod hide {
    /// Hides a word from the optimizer without moving it out of its register.
    #[inline(always)]
    pub(super) fn usize(mut x: usize) -> usize {
        // SAFETY: the block holds no instruction, only a comment that names the register, and
        // leaves the register, memory, the stack and the flags as they were.
        unsafe {
            core::arch::asm!(
                "/* {0} */",
                inout(reg) x,
                options(pure, nomem, nostack, preserves_flags),
            );
        }
        x
    }

    /// A 32-bit word, in a register as wide as `usize`.
    #[inline(always)]
    pub(super) fn u32(x: u32) -> u32 {
        usize(x as usize) as u32
    }

    #[cfg(target_pointer_width = "64")]
    #[inline(always)]
    pub(super) fn u64(x: u64) -> u64 {
        usize(x as usize) as u64
    }

    /// A 64-bit word on a target with 32-bit registers: each half in a register of its own.
    #[cfg(not(target_pointer_width = "64"))]
    #[inline(always)]
    pub(super) fn u64(x: u64) -> u64 {
        (u64::from(u32((x >> 32) as u32)) << 32) | u64::from(u32(x as u32))
    }
}

#[cfg(not(all(
    not(any(miri, side_channel_toolkit_msan)),
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "riscv32",
        target_arch = "riscv64",
        target_arch = "loongarch64",
        target_arch = "s390x",
    )
)))]
mod hide {
    use core::hint::black_box;

    #[inline(always)]
    pub(super) fn u32(x: u32) -> u32 {
        black_box(x)
    }

    #[inline(always)]
    pub(super) fn u64(x: u64) -> u64 {
        black_box(x)
    }

    #[inline(always)]
    pub(super) fn usize(x: usize) -> usize {
        black_box(x)
    }
}

/// The mask of a bit that is 0 or 1, hidden from the optimizer.
#[inline(always)]
fn mask(bit: usize) -> usize {
    hide::usize(bit.wrapping_neg())
}

macro_rules! portable {
    ($($t:ty, $signed:ty, $hide:ident, $nonzero:ident, $lt:ident, $select:ident;)*) => {$(
        /// All ones if `x` is not zero, else zero: the top bit of `x | -x` is set exactly when `x`
        /// is not zero.
        #[inline(always)]
        pub(super) fn $nonzero(x: $t) -> usize {
            let top = hide::$hide(x | x.wrapping_neg());
            mask((top >> (<$t>::BITS - 1)) as usize)
        }

        /// All ones if `a < b`, else zero: the top bit of `(!a & b) | ((!a | b) & (a - b))` is the
        /// borrow of `a - b` (Hacker's Delight, section 2-12).
        #[inline(always)]
        pub(super) fn $lt(a: $t, b: $t) -> usize {
            let top = hide::$hide((!a & b) | ((!a | b) & a.wrapping_sub(b)));
            mask((top >> (<$t>::BITS - 1)) as usize)
        }

        /// `a` where `m` is all ones, `b` where it is zero. Sign extension spreads a mask of all
        /// ones over any width.
        #[inline(always)]
        pub(super) fn $select(m: usize, a: $t, b: $t) -> $t {
            let m = hide::usize(m) as isize as $signed as $t;
            b ^ (m & (a ^ b))
        }
    )*};
}

portable! {
    u32, i32, u32, nonzero_u32, lt_u32, select_u32;
    u64, i64, u64, nonzero_u64, lt_u64, select_u64;
}

// The 128-bit primitives work on 64-bit halves. On targets with 32-bit registers, LLVM carries the
// borrow of a 128-bit subtraction through its middle words with a select, `a1 == b1 ? borrow :
// a1 < b1`, which rustc 1.100 compiled to a branch on riscv32imc, a target without a conditional
// move. A 64-bit subtraction there has one borrow, from the low word, and no select.

/// All ones if `x` is not zero, else zero: the halves ORed, then [`nonzero_u64`].
#[inline(always)]
pub(super) fn nonzero_u128(x: u128) -> usize {
    nonzero_u64(x as u64 | (x >> 64) as u64)
}

/// All ones if `a < b`, else zero: the high halves decide, and the low halves where the high ones
/// are equal.
#[inline(always)]
pub(super) fn lt_u128(a: u128, b: u128) -> usize {
    let (a_hi, b_hi) = ((a >> 64) as u64, (b >> 64) as u64);
    let high_equal = !nonzero_u64(a_hi ^ b_hi);
    lt_u64(a_hi, b_hi) | (high_equal & lt_u64(a as u64, b as u64))
}

/// `a` where `m` is all ones, `b` where it is zero.
#[inline(always)]
pub(super) fn select_u128(m: usize, a: u128, b: u128) -> u128 {
    let m = hide::usize(m) as isize as i128 as u128;
    b ^ (m & (a ^ b))
}

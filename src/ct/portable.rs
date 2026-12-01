//! The portable back end: mask arithmetic whose intermediate values pass through
//! `core::hint::black_box`, which hides them from the optimizer on a best-effort basis.
//!
//! The barriers sit where an optimizer would otherwise recognize the arithmetic: the top bit that
//! a comparison leaves, which it could rewrite as a comparison and materialize with a branch on
//! some targets, and the mask itself, which it could turn into a branch or a load from a selected
//! address once it knows that the mask is 0 or all ones.

use core::hint::black_box;

#[cfg_attr(test, allow(dead_code))]
pub(super) const NAME: &str = "portable";

/// The mask of a bit that is 0 or 1, hidden from the optimizer.
#[inline(always)]
fn mask(bit: usize) -> usize {
    black_box(bit.wrapping_neg())
}

macro_rules! portable {
    ($($t:ty, $signed:ty, $nonzero:ident, $lt:ident, $select:ident;)*) => {$(
        /// All ones if `x` is not zero, else zero: the top bit of `x | -x` is set exactly when `x`
        /// is not zero.
        #[inline(always)]
        pub(super) fn $nonzero(x: $t) -> usize {
            let top = black_box(x | x.wrapping_neg());
            mask((top >> (<$t>::BITS - 1)) as usize)
        }

        /// All ones if `a < b`, else zero: the top bit of `(!a & b) | ((!a | b) & (a - b))` is the
        /// borrow of `a - b` (Hacker's Delight, section 2-12).
        #[inline(always)]
        pub(super) fn $lt(a: $t, b: $t) -> usize {
            let top = black_box((!a & b) | ((!a | b) & a.wrapping_sub(b)));
            mask((top >> (<$t>::BITS - 1)) as usize)
        }

        /// `a` where `m` is all ones, `b` where it is zero. Sign extension spreads a mask of all
        /// ones over any width.
        #[inline(always)]
        pub(super) fn $select(m: usize, a: $t, b: $t) -> $t {
            let m = black_box(m) as isize as $signed as $t;
            b ^ (m & (a ^ b))
        }
    )*};
}

portable! {
    u32, i32, nonzero_u32, lt_u32, select_u32;
    u64, i64, nonzero_u64, lt_u64, select_u64;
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
    let m = black_box(m) as isize as i128 as u128;
    b ^ (m & (a ^ b))
}

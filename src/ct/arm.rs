//! The back end for 32-bit Arm: Thumb-1 (Armv6-M, the Cortex-M0 and M0+), Thumb-2 (Armv7-M and
//! Armv8-M, the Cortex-M3, M4, M7 and M33) and A32. Inline assembly with its operands in
//! registers, in instructions that Thumb-1 has too.
//!
//! A mask comes from the carry of a subtraction, the method of x86's `sbb`: `negs` or `cmp` sets
//! the carry when no borrow occurs, and `sbcs` of a register with itself gives minus the inverted
//! carry, all ones or zero. A selection is `eors`, `ands` and `eors`. Every block reads and writes
//! only the registers of its operands and the flags, which the compiler counts as changed by any
//! block without `preserves_flags`, and touches no memory. Thumb-1 has only two-operand forms of
//! these instructions, so each writes the register that it reads first. Values of 64 bits work on
//! their two words, with the borrow chained through `sbcs`, and 128-bit values compose 64-bit ones.
//! An output written before the last instruction is `out`, never `lateout`, so that it cannot share
//! a register with an input that a later instruction still reads.

use core::arch::asm;

pub(super) const NAME: &str = "arm";

/// All ones if `x` is not zero, else zero: `negs` leaves the carry set exactly when `x` is zero.
#[inline(always)]
pub(super) fn nonzero_u32(x: u32) -> usize {
    let m: u32;
    // SAFETY: the block uses only the registers of its operands and the flags (module docs).
    // `sbcs` reads `m` before writing it, and `m - m` is 0 whatever it held.
    unsafe {
        asm!(
            "negs {t}, {x}",
            "sbcs {m}, {m}, {m}",
            x = in(reg) x,
            t = out(reg) _,
            m = out(reg) m,
            options(pure, nomem, nostack),
        );
    }
    m as usize
}

#[inline(always)]
pub(super) fn nonzero_u64(x: u64) -> usize {
    nonzero_u32(x as u32 | (x >> 32) as u32)
}

#[inline(always)]
pub(super) fn nonzero_u128(x: u128) -> usize {
    nonzero_u64(x as u64 | (x >> 64) as u64)
}

/// All ones if `a < b`, else zero: `cmp` leaves the carry set exactly when `a >= b`, unsigned.
#[inline(always)]
pub(super) fn lt_u32(a: u32, b: u32) -> usize {
    let m: u32;
    // SAFETY: the block uses only the registers of its operands and the flags (module docs).
    unsafe {
        asm!(
            "cmp {a}, {b}",
            "sbcs {m}, {m}, {m}",
            a = in(reg) a,
            b = in(reg) b,
            m = out(reg) m,
            options(pure, nomem, nostack),
        );
    }
    m as usize
}

/// All ones if `a < b`, else zero: the borrow of the low words, chained into the high words.
#[inline(always)]
pub(super) fn lt_u64(a: u64, b: u64) -> usize {
    let m: u32;
    // SAFETY: the block uses only the registers of its operands and the flags (module docs).
    // `hi` is a copy of the high word of `a`, which the block may change.
    unsafe {
        asm!(
            "cmp {a_lo}, {b_lo}",
            "sbcs {hi}, {hi}, {b_hi}",
            "sbcs {m}, {m}, {m}",
            a_lo = in(reg) a as u32,
            b_lo = in(reg) b as u32,
            hi = inout(reg) (a >> 32) as u32 => _,
            b_hi = in(reg) (b >> 32) as u32,
            m = out(reg) m,
            options(pure, nomem, nostack),
        );
    }
    m as usize
}

/// All ones if `a < b`, else zero: the high halves decide, and the low halves where the high ones
/// are equal.
#[inline(always)]
pub(super) fn lt_u128(a: u128, b: u128) -> usize {
    let (a_hi, b_hi) = ((a >> 64) as u64, (b >> 64) as u64);
    let high_equal = !nonzero_u64(a_hi ^ b_hi);
    lt_u64(a_hi, b_hi) | (high_equal & lt_u64(a as u64, b as u64))
}

/// `a` where `m` is all ones, `b` where it is zero: `b ^ (m & (a ^ b))`.
#[inline(always)]
pub(super) fn select_u32(m: usize, a: u32, b: u32) -> u32 {
    let mut out = a;
    // SAFETY: the block uses only the registers of its operands and the flags (module docs).
    unsafe {
        asm!(
            "eors {out}, {out}, {b}",
            "ands {out}, {out}, {m}",
            "eors {out}, {out}, {b}",
            out = inout(reg) out,
            b = in(reg) b,
            m = in(reg) m as u32,
            options(pure, nomem, nostack),
        );
    }
    out
}

#[inline(always)]
pub(super) fn select_u64(m: usize, a: u64, b: u64) -> u64 {
    let lo = select_u32(m, a as u32, b as u32);
    let hi = select_u32(m, (a >> 32) as u32, (b >> 32) as u32);
    (u64::from(hi) << 32) | u64::from(lo)
}

#[inline(always)]
pub(super) fn select_u128(m: usize, a: u128, b: u128) -> u128 {
    let lo = select_u64(m, a as u64, b as u64);
    let hi = select_u64(m, (a >> 64) as u64, (b >> 64) as u64);
    (u128::from(hi) << 64) | u128::from(lo)
}

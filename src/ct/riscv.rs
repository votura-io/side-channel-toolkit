//! The back end for RISC-V, RV32 and RV64: inline assembly with its operands in registers, in
//! instructions on the list of Zkt (`sltu`, `snez`, `seqz`, `neg`, `xor`, `and`, `or`), whose
//! latency a processor with Zkt promises not to depend on their data.
//!
//! The base instruction set has no flags and no conditional move. A mask is the negation of the
//! 0 or 1 of a comparison (`snez`, `sltu`), and a selection is `xor`, `and` and `xor`. Every block
//! reads and writes only the registers of its operands and touches no memory. Values twice the
//! width of a register (64 bits on RV32, 128 bits on RV64) work on their two words, and 128-bit
//! values on RV32 compose 64-bit ones. An output written before the last instruction is `out`,
//! never `lateout`, so that it cannot share a register with an input that a later instruction
//! still reads.

use core::arch::asm;

pub(super) const NAME: &str = "riscv";

/// A register's worth of bits.
type Word = usize;

/// All ones if `x` is not zero, else zero: `snez`, then `neg`.
#[inline(always)]
fn nonzero_word(x: Word) -> usize {
    let mut m = x;
    // SAFETY: the block uses only the register of `m` (module docs).
    unsafe {
        asm!(
            "snez {m}, {m}",
            "neg {m}, {m}",
            m = inout(reg) m,
            options(pure, nomem, nostack, preserves_flags),
        );
    }
    m
}

/// All ones if `a < b`, else zero: `sltu`, then `neg`.
#[inline(always)]
fn lt_word(a: Word, b: Word) -> usize {
    let m: Word;
    // SAFETY: the block uses only the registers of its operands (module docs).
    unsafe {
        asm!(
            "sltu {m}, {a}, {b}",
            "neg {m}, {m}",
            a = in(reg) a,
            b = in(reg) b,
            m = out(reg) m,
            options(pure, nomem, nostack, preserves_flags),
        );
    }
    m
}

/// All ones if `(a_hi, a_lo) < (b_hi, b_lo)`, else zero: the high words decide, and the low words
/// where the high ones are equal.
#[inline(always)]
fn lt_double(a_hi: Word, a_lo: Word, b_hi: Word, b_lo: Word) -> usize {
    let m: Word;
    // SAFETY: the block uses only the registers of its operands (module docs).
    unsafe {
        asm!(
            "sltu {m}, {a_hi}, {b_hi}",
            "xor {eq}, {a_hi}, {b_hi}",
            "seqz {eq}, {eq}",
            "sltu {lo}, {a_lo}, {b_lo}",
            "and {eq}, {eq}, {lo}",
            "or {m}, {m}, {eq}",
            "neg {m}, {m}",
            a_hi = in(reg) a_hi,
            a_lo = in(reg) a_lo,
            b_hi = in(reg) b_hi,
            b_lo = in(reg) b_lo,
            eq = out(reg) _,
            lo = out(reg) _,
            m = out(reg) m,
            options(pure, nomem, nostack, preserves_flags),
        );
    }
    m
}

/// `a` where `m` is all ones, `b` where it is zero: `b ^ (m & (a ^ b))`.
#[inline(always)]
fn select_word(m: usize, a: Word, b: Word) -> Word {
    let out: Word;
    // SAFETY: the block uses only the registers of its operands (module docs).
    unsafe {
        asm!(
            "xor {out}, {a}, {b}",
            "and {out}, {out}, {m}",
            "xor {out}, {out}, {b}",
            a = in(reg) a,
            b = in(reg) b,
            m = in(reg) m,
            out = out(reg) out,
            options(pure, nomem, nostack, preserves_flags),
        );
    }
    out
}

#[inline(always)]
pub(super) fn nonzero_u32(x: u32) -> usize {
    nonzero_word(x as Word)
}

#[inline(always)]
pub(super) fn lt_u32(a: u32, b: u32) -> usize {
    lt_word(a as Word, b as Word)
}

#[inline(always)]
pub(super) fn select_u32(m: usize, a: u32, b: u32) -> u32 {
    select_word(m, a as Word, b as Word) as u32
}

#[cfg(target_arch = "riscv64")]
mod wide {
    use super::*;

    #[inline(always)]
    pub(in super::super) fn nonzero_u64(x: u64) -> usize {
        nonzero_word(x as Word)
    }

    #[inline(always)]
    pub(in super::super) fn lt_u64(a: u64, b: u64) -> usize {
        lt_word(a as Word, b as Word)
    }

    #[inline(always)]
    pub(in super::super) fn select_u64(m: usize, a: u64, b: u64) -> u64 {
        select_word(m, a as Word, b as Word) as u64
    }

    #[inline(always)]
    pub(in super::super) fn nonzero_u128(x: u128) -> usize {
        nonzero_word((x as u64 | (x >> 64) as u64) as Word)
    }

    #[inline(always)]
    pub(in super::super) fn lt_u128(a: u128, b: u128) -> usize {
        let word = |x: u128, shift: u32| (x >> shift) as u64 as Word;
        lt_double(word(a, 64), word(a, 0), word(b, 64), word(b, 0))
    }

    #[inline(always)]
    pub(in super::super) fn select_u128(m: usize, a: u128, b: u128) -> u128 {
        let lo = select_u64(m, a as u64, b as u64);
        let hi = select_u64(m, (a >> 64) as u64, (b >> 64) as u64);
        (u128::from(hi) << 64) | u128::from(lo)
    }
}

#[cfg(target_arch = "riscv32")]
mod wide {
    use super::*;

    #[inline(always)]
    pub(in super::super) fn nonzero_u64(x: u64) -> usize {
        nonzero_word((x as u32 | (x >> 32) as u32) as Word)
    }

    #[inline(always)]
    pub(in super::super) fn lt_u64(a: u64, b: u64) -> usize {
        let word = |x: u64, shift: u32| (x >> shift) as u32 as Word;
        lt_double(word(a, 32), word(a, 0), word(b, 32), word(b, 0))
    }

    #[inline(always)]
    pub(in super::super) fn select_u64(m: usize, a: u64, b: u64) -> u64 {
        let lo = select_u32(m, a as u32, b as u32);
        let hi = select_u32(m, (a >> 32) as u32, (b >> 32) as u32);
        (u64::from(hi) << 32) | u64::from(lo)
    }

    #[inline(always)]
    pub(in super::super) fn nonzero_u128(x: u128) -> usize {
        nonzero_u64(x as u64 | (x >> 64) as u64)
    }

    /// The high halves decide, and the low halves where the high ones are equal.
    #[inline(always)]
    pub(in super::super) fn lt_u128(a: u128, b: u128) -> usize {
        let (a_hi, b_hi) = ((a >> 64) as u64, (b >> 64) as u64);
        let high_equal = !nonzero_u64(a_hi ^ b_hi);
        lt_u64(a_hi, b_hi) | (high_equal & lt_u64(a as u64, b as u64))
    }

    #[inline(always)]
    pub(in super::super) fn select_u128(m: usize, a: u128, b: u128) -> u128 {
        let lo = select_u64(m, a as u64, b as u64);
        let hi = select_u64(m, (a >> 64) as u64, (b >> 64) as u64);
        (u128::from(hi) << 64) | u128::from(lo)
    }
}

pub(super) use wide::{lt_u64, lt_u128, nonzero_u64, nonzero_u128, select_u64, select_u128};

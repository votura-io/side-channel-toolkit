//! The back end for x86-64: inline assembly with its operands in registers.
//!
//! Every block reads and writes only the registers of its operands and the flags, which the
//! compiler counts as changed by any block without `preserves_flags`, and touches no memory.
//! Values narrower than 64 bits arrive zero-extended, so the 64-bit instructions serve them too.

use core::arch::asm;

pub(super) const NAME: &str = "x86_64";

/// All ones if `x` is not zero, else zero: `neg` sets the carry exactly when `x` is not zero, and
/// `sbb` of a register from itself spreads the carry over it.
#[inline(always)]
pub(super) fn nonzero_u64(x: u64) -> usize {
    let mut m = x;
    // SAFETY: the block uses only the register of `m` and the flags (module docs).
    unsafe {
        asm!(
            "neg {m}",
            "sbb {m}, {m}",
            m = inout(reg) m,
            options(pure, nomem, nostack),
        );
    }
    m as usize
}

#[inline(always)]
pub(super) fn nonzero_u32(x: u32) -> usize {
    nonzero_u64(u64::from(x))
}

#[inline(always)]
pub(super) fn nonzero_u128(x: u128) -> usize {
    nonzero_u64(x as u64 | (x >> 64) as u64)
}

/// All ones if `a < b`, else zero: `cmp` sets the carry to the borrow of `a - b`, which `sbb`
/// spreads.
#[inline(always)]
pub(super) fn lt_u64(a: u64, b: u64) -> usize {
    let mut m = a;
    // SAFETY: the block uses only the registers of `m` and `b` and the flags (module docs).
    unsafe {
        asm!(
            "cmp {m}, {b}",
            "sbb {m}, {m}",
            m = inout(reg) m,
            b = in(reg) b,
            options(pure, nomem, nostack),
        );
    }
    m as usize
}

#[inline(always)]
pub(super) fn lt_u32(a: u32, b: u32) -> usize {
    lt_u64(u64::from(a), u64::from(b))
}

/// All ones if `a < b`, else zero: the borrow of `a - b` over both halves, `cmp` on the low ones
/// and `sbb` on the high ones, spread by a second `sbb`.
#[inline(always)]
pub(super) fn lt_u128(a: u128, b: u128) -> usize {
    let mut hi = (a >> 64) as u64;
    // SAFETY: the block uses only the registers of its operands and the flags (module docs).
    unsafe {
        asm!(
            "cmp {a_lo}, {b_lo}",
            "sbb {hi}, {b_hi}",
            "sbb {hi}, {hi}",
            hi = inout(reg) hi,
            a_lo = in(reg) a as u64,
            b_lo = in(reg) b as u64,
            b_hi = in(reg) (b >> 64) as u64,
            options(pure, nomem, nostack),
        );
    }
    hi as usize
}

/// `a` where `m` is not zero, `b` where it is: `test` and `cmovnz`.
#[inline(always)]
pub(super) fn select_u64(m: usize, a: u64, b: u64) -> u64 {
    let mut out = b;
    // SAFETY: the block uses only the registers of its operands and the flags (module docs).
    unsafe {
        asm!(
            "test {m}, {m}",
            "cmovnz {out}, {a}",
            out = inout(reg) out,
            m = in(reg) m,
            a = in(reg) a,
            options(pure, nomem, nostack),
        );
    }
    out
}

#[inline(always)]
pub(super) fn select_u32(m: usize, a: u32, b: u32) -> u32 {
    select_u64(m, u64::from(a), u64::from(b)) as u32
}

/// `a` where `m` is not zero, `b` where it is, one `test` for both halves.
#[inline(always)]
pub(super) fn select_u128(m: usize, a: u128, b: u128) -> u128 {
    let (mut lo, mut hi) = (b as u64, (b >> 64) as u64);
    // SAFETY: the block uses only the registers of its operands and the flags (module docs).
    unsafe {
        asm!(
            "test {m}, {m}",
            "cmovnz {lo}, {a_lo}",
            "cmovnz {hi}, {a_hi}",
            lo = inout(reg) lo,
            hi = inout(reg) hi,
            m = in(reg) m,
            a_lo = in(reg) a as u64,
            a_hi = in(reg) (a >> 64) as u64,
            options(pure, nomem, nostack),
        );
    }
    u128::from(lo) | (u128::from(hi) << 64)
}

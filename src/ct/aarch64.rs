//! The back end for AArch64: inline assembly with its operands in registers.
//!
//! Every block reads and writes only the registers of its operands and the flags, which the
//! compiler counts as changed by any block without `preserves_flags`, and touches no memory.
//! Values narrower than 64 bits arrive zero-extended, so the 64-bit instructions serve them too.
//! An output written before the last instruction is `out`, never `lateout`, so that it cannot share
//! a register with an input that a later instruction still reads.

use core::arch::asm;

pub(super) const NAME: &str = "aarch64";

/// All ones if `x` is not zero, else zero: `cmp` with zero, then `csetm` on `ne`.
#[inline(always)]
pub(super) fn nonzero_u64(x: u64) -> usize {
    let mut m = x;
    // SAFETY: the block uses only the register of `m` and the flags (module docs).
    unsafe {
        asm!(
            "cmp {m}, #0",
            "csetm {m}, ne",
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

/// All ones if `a < b`, else zero: `cmp`, then `csetm` on `lo`, unsigned lower.
#[inline(always)]
pub(super) fn lt_u64(a: u64, b: u64) -> usize {
    let mut m = a;
    // SAFETY: the block uses only the registers of `m` and `b` and the flags (module docs).
    unsafe {
        asm!(
            "cmp {m}, {b}",
            "csetm {m}, lo",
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
/// and `sbcs` on the high ones, then `csetm` on `lo`.
#[inline(always)]
pub(super) fn lt_u128(a: u128, b: u128) -> usize {
    let m: u64;
    // SAFETY: the block uses only the registers of its operands and the flags (module docs). `m`
    // is written by the last instruction, after every input is read, so it may share a register
    // with one.
    unsafe {
        asm!(
            "cmp {a_lo}, {b_lo}",
            "sbcs xzr, {a_hi}, {b_hi}",
            "csetm {m}, lo",
            m = lateout(reg) m,
            a_lo = in(reg) a as u64,
            a_hi = in(reg) (a >> 64) as u64,
            b_lo = in(reg) b as u64,
            b_hi = in(reg) (b >> 64) as u64,
            options(pure, nomem, nostack),
        );
    }
    m as usize
}

/// `a` where `m` is not zero, `b` where it is: `tst` and `csel`.
#[inline(always)]
pub(super) fn select_u64(m: usize, a: u64, b: u64) -> u64 {
    let out: u64;
    // SAFETY: the block uses only the registers of its operands and the flags (module docs).
    // `out` is written by the last instruction, after every input is read.
    unsafe {
        asm!(
            "tst {m}, {m}",
            "csel {out}, {a}, {b}, ne",
            out = lateout(reg) out,
            m = in(reg) m,
            a = in(reg) a,
            b = in(reg) b,
            options(pure, nomem, nostack),
        );
    }
    out
}

#[inline(always)]
pub(super) fn select_u32(m: usize, a: u32, b: u32) -> u32 {
    select_u64(m, u64::from(a), u64::from(b)) as u32
}

/// `a` where `m` is not zero, `b` where it is, one `tst` for both halves.
#[inline(always)]
pub(super) fn select_u128(m: usize, a: u128, b: u128) -> u128 {
    let (lo, hi): (u64, u64);
    // SAFETY: the block uses only the registers of its operands and the flags (module docs).
    // `lo` is written before the last instruction reads the high halves, so it is `out`.
    unsafe {
        asm!(
            "tst {m}, {m}",
            "csel {lo}, {a_lo}, {b_lo}, ne",
            "csel {hi}, {a_hi}, {b_hi}, ne",
            lo = out(reg) lo,
            hi = lateout(reg) hi,
            m = in(reg) m,
            a_lo = in(reg) a as u64,
            a_hi = in(reg) (a >> 64) as u64,
            b_lo = in(reg) b as u64,
            b_hi = in(reg) (b >> 64) as u64,
            options(pure, nomem, nostack),
        );
    }
    u128::from(lo) | (u128::from(hi) << 64)
}

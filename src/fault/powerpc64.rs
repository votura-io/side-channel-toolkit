//! [`eq_slices`](super::eq_slices), [`Verdict::and`](super::Verdict::and) and
//! [`release`](super::release) in assembly for PowerPC 64, after the other architectures: the
//! compiled combination passed under single faults of the native campaign of
//! `tests/fault_native.rs`, which runs on PowerPC 64 in a virtual machine.
//!
//! The comparison is that of RV32 (`fault/riscv.rs`), with the copies of the second check in a
//! frame of its own. The combination
//! copies the second code first, then the first twice, into r10, r8 and r9, whose numbers differ
//! from those of r3 and r4 in two bits or more: with the first copied before the second, a flipped
//! bit of the destination of a copy of the first, such as `mr 5, 3` made `mr 4, 3`, would give both
//! comparisons of the second code the first. It then leaves a failure in r3 and builds the code up
//! there from its first part. The release makes four masks, each from the code with constants of
//! its own, before the first byte, which is in r8 only: its neighbours by one bit, r9, r10, r12 and
//! r0, hold the masks, and r24, the fifth, is a clobber, so that the caller gets back its own r24.
//! The pointers move by an `add` of r7, which holds 1: `addi 4, 4, 1` is one bit from
//! `lmw 4, 1(4)`, which loads words of the secret into r4 to r31, the pointers among them. A code
//! arrives as a 32-bit value whose upper half the blocks may not rely on, so each difference
//! with the pass code is shifted left by 32 before its test for zero. The constants are immediates,
//! 16 bits at a time.

use super::{FAILED, PASSED, Verdict};

/// The upper and lower 16 bits of `x`, for `lis` and `ori`, `xoris` and `xori`.
const fn hi(x: u32) -> u32 {
    x >> 16
}

const fn lo(x: u32) -> u32 {
    x & 0xffff
}

/// The code of the comparison of `a` and `b` (module docs).
#[inline(always)]
pub(super) fn eq_slices(a: &[u8], b: &[u8]) -> u32 {
    let code: u64;
    // SAFETY: the loads read `a` and `b` below their lengths, which are equal when the loops run,
    // and the block's own frame of 80 bytes, which it frees again. The registers that it writes are
    // outputs or clobbers.
    unsafe {
        core::arch::asm!(
            // A frame of 80 bytes, then the copies of the second check, stored first: a, the length
            // of a, b, the length of b. Before them, the odd numbers 1 to 15 in the words from 32 to
            // 60: each `std` of a copy is one bit from `lmw`, which loads its register and every one
            // after it from memory, and the stores after it then copied what it loaded into the
            // other places, so that both checks compared what the stack held there, which passed
            // when it made two equal lengths (one fault in every case on PowerPC 64 in CI). From
            // these words an `lmw` loads lengths that differ and pointers that fault. `stw` is two
            // bits from `lmw`, and `li` one bit from an `lmw` from page 0, which faults.
            "stdu 1, -80(1)",
            "li 7, 1",
            "stw 7, 32(1)",
            "li 7, 3",
            "stw 7, 36(1)",
            "li 7, 5",
            "stw 7, 40(1)",
            "li 7, 7",
            "stw 7, 44(1)",
            "li 7, 9",
            "stw 7, 48(1)",
            "li 7, 11",
            "stw 7, 52(1)",
            "li 7, 13",
            "stw 7, 56(1)",
            "li 7, 15",
            "stw 7, 60(1)",
            "std 3, 32(1)",
            "std 4, 40(1)",
            "std 5, 48(1)",
            "std 6, 56(1)",
            // Unequal lengths fail at once.
            "cmpld 4, 6",
            "bne 8f",
            // The first check: a and b in r3 and r5, the length of a in r4, the OR of the
            // differences in r7, the index and count in r8, all ones in r9, which each register
            // that a byte is loaded into holds just before.
            "li 7, 0",
            "li 8, 0",
            "li 9, -1",
            "b 2f",
            "1:",
            "mr 10, 9",
            "lbzx 10, 3, 8",
            "mr 11, 9",
            "lbzx 11, 5, 8",
            "xor 10, 10, 11",
            "or 7, 7, 10",
            "addi 8, 8, 1",
            "2:",
            "cmpld 8, 4",
            "blt 1b",
            // Part 0: the pass part, changed if a byte differed.
            "neg 10, 7",
            "or 10, 10, 7",
            "sradi 10, 10, 63",
            "lis 11, {failed0_hi}",
            "ori 11, 11, {failed0_lo}",
            "and 10, 10, 11",
            "xoris 10, 10, {passed0_hi}",
            "xori 10, 10, {passed0_lo}",
            // Part 2: the pass part, changed if the count is not the length of b.
            "xor 11, 8, 6",
            "neg 12, 11",
            "or 12, 12, 11",
            "sradi 12, 12, 63",
            "lis 11, {failed2_hi}",
            "ori 11, 11, {failed2_lo}",
            "and 12, 12, 11",
            "xoris 12, 12, {passed2_hi}",
            "xori 12, 12, {passed2_lo}",
            // Both wait in memory while the second check runs.
            "stw 10, 64(1)",
            "stw 12, 68(1)",
            // The second check, from the copies: over the length of b, b loaded first, the count
            // against the length of a.
            "ld 5, 48(1)",
            "ld 3, 32(1)",
            "ld 4, 56(1)",
            "li 7, 0",
            "li 8, 0",
            "b 4f",
            "3:",
            "mr 10, 9",
            "lbzx 10, 5, 8",
            "mr 11, 9",
            "lbzx 11, 3, 8",
            "xor 10, 10, 11",
            "or 7, 7, 10",
            "addi 8, 8, 1",
            "4:",
            "cmpld 8, 4",
            "blt 3b",
            // Part 1 from the differences, part 3 from the count.
            "neg 10, 7",
            "or 10, 10, 7",
            "sradi 10, 10, 63",
            "lis 11, {failed1_hi}",
            "ori 11, 11, {failed1_lo}",
            "and 10, 10, 11",
            "xoris 10, 10, {passed1_hi}",
            "xori 10, 10, {passed1_lo}",
            "ld 11, 40(1)",
            "xor 11, 11, 8",
            "neg 12, 11",
            "or 12, 12, 11",
            "sradi 12, 12, 63",
            "lis 11, {failed3_hi}",
            "ori 11, 11, {failed3_lo}",
            "and 12, 12, 11",
            "xoris 12, 12, {passed3_hi}",
            "xori 12, 12, {passed3_lo}",
            // The code: the four parts, into r3.
            "lwz 3, 64(1)",
            "lwz 11, 68(1)",
            "xor 3, 3, 11",
            "xor 3, 3, 10",
            "xor 3, 3, 12",
            "b 9f",
            "8:",
            "lis 3, {failure_hi}",
            "ori 3, 3, {failure_lo}",
            "9:",
            "addi 1, 1, 80",
            failure_hi = const hi(!Verdict::PASS),
            failure_lo = const lo(!Verdict::PASS),
            failed0_hi = const hi(FAILED[0]),
            failed0_lo = const lo(FAILED[0]),
            passed0_hi = const hi(PASSED[0]),
            passed0_lo = const lo(PASSED[0]),
            failed1_hi = const hi(FAILED[1]),
            failed1_lo = const lo(FAILED[1]),
            passed1_hi = const hi(PASSED[1]),
            passed1_lo = const lo(PASSED[1]),
            failed2_hi = const hi(FAILED[2]),
            failed2_lo = const lo(FAILED[2]),
            passed2_hi = const hi(PASSED[2]),
            passed2_lo = const lo(PASSED[2]),
            failed3_hi = const hi(FAILED[3]),
            failed3_lo = const lo(FAILED[3]),
            passed3_hi = const hi(PASSED[3]),
            passed3_lo = const lo(PASSED[3]),
            inout("r3") a.as_ptr() => code,
            inout("r4") a.len() => _,
            inout("r5") b.as_ptr() => _,
            inout("r6") b.len() => _,
            out("r7") _,
            out("r8") _,
            out("r9") _,
            out("r10") _,
            out("r11") _,
            out("r12") _,
            out("cr0") _,
            options(readonly),
        );
    }
    code as u32
}

/// The salts of the comparisons of [`and`], each with the code of each verdict once.
const SALTS: [u32; 2] = [0x5f37_59df, 0x6b2c_e14d];

/// The code of [`Verdict::and`](super::Verdict::and) of the codes `a` and `b`, which arrive in r3
/// and r4 (module docs).
#[inline(always)]
pub(super) fn and(a: u32, b: u32) -> u32 {
    let code: u32;
    // SAFETY: the block reads and writes registers only, outputs or clobbers.
    unsafe {
        core::arch::asm!(
            // b in r10, then a in r8 and r9, each register zero first, then a failure in r3: both
            // comparisons of a read copies, and with a skip of both moves they read what the
            // caller left there, which passed with the pass code of another verdict.
            "li 10, 0",
            "li 8, 0",
            "li 9, 0",
            "mr 10, 4",
            "mr 8, 3",
            "mr 9, 3",
            "li 3, 0",
            // Part 0: a, from r8, with the first salt, into r3.
            "xori 11, 8, {salt0_lo}",
            "xoris 11, 11, {salt0_hi}",
            "xori 11, 11, {salted0_lo}",
            "xoris 11, 11, {salted0_hi}",
            "sldi 11, 11, 32",
            "neg 12, 11",
            "or 12, 12, 11",
            "sradi 12, 12, 63",
            "lis 11, {failed0_hi}",
            "ori 11, 11, {failed0_lo}",
            "and 12, 12, 11",
            "xoris 12, 12, {passed0_hi}",
            "xori 3, 12, {passed0_lo}",
            // Part 2: b, from r4, with the second salt.
            "xori 11, 4, {salt1_lo}",
            "xoris 11, 11, {salt1_hi}",
            "xori 11, 11, {salted1_lo}",
            "xoris 11, 11, {salted1_hi}",
            "sldi 11, 11, 32",
            "neg 12, 11",
            "or 12, 12, 11",
            "sradi 12, 12, 63",
            "lis 11, {failed2_hi}",
            "ori 11, 11, {failed2_lo}",
            "and 12, 12, 11",
            "xoris 12, 12, {passed2_hi}",
            "xori 12, 12, {passed2_lo}",
            "xor 3, 3, 12",
            // Part 1: a, from r9, with the second salt.
            "xori 11, 9, {salt1_lo}",
            "xoris 11, 11, {salt1_hi}",
            "xori 11, 11, {salted1_lo}",
            "xoris 11, 11, {salted1_hi}",
            "sldi 11, 11, 32",
            "neg 12, 11",
            "or 12, 12, 11",
            "sradi 12, 12, 63",
            "lis 11, {failed1_hi}",
            "ori 11, 11, {failed1_lo}",
            "and 12, 12, 11",
            "xoris 12, 12, {passed1_hi}",
            "xori 12, 12, {passed1_lo}",
            "xor 3, 3, 12",
            // Part 3: b, from r10, with the first salt.
            "xori 11, 10, {salt0_lo}",
            "xoris 11, 11, {salt0_hi}",
            "xori 11, 11, {salted0_lo}",
            "xoris 11, 11, {salted0_hi}",
            "sldi 11, 11, 32",
            "neg 12, 11",
            "or 12, 12, 11",
            "sradi 12, 12, 63",
            "lis 11, {failed3_hi}",
            "ori 11, 11, {failed3_lo}",
            "and 12, 12, 11",
            "xoris 12, 12, {passed3_hi}",
            "xori 12, 12, {passed3_lo}",
            "xor 3, 3, 12",
            // Neither code nor a copy left in a register.
            "li 4, 0",
            "li 8, 0",
            "li 9, 0",
            "li 10, 0",
            "li 11, 0",
            "li 12, 0",
            salt0_hi = const hi(SALTS[0]),
            salt0_lo = const lo(SALTS[0]),
            salted0_hi = const hi(Verdict::PASS ^ SALTS[0]),
            salted0_lo = const lo(Verdict::PASS ^ SALTS[0]),
            salt1_hi = const hi(SALTS[1]),
            salt1_lo = const lo(SALTS[1]),
            salted1_hi = const hi(Verdict::PASS ^ SALTS[1]),
            salted1_lo = const lo(Verdict::PASS ^ SALTS[1]),
            failed0_hi = const hi(FAILED[0]),
            failed0_lo = const lo(FAILED[0]),
            passed0_hi = const hi(PASSED[0]),
            passed0_lo = const lo(PASSED[0]),
            failed1_hi = const hi(FAILED[1]),
            failed1_lo = const lo(FAILED[1]),
            passed1_hi = const hi(PASSED[1]),
            passed1_lo = const lo(PASSED[1]),
            failed2_hi = const hi(FAILED[2]),
            failed2_lo = const lo(FAILED[2]),
            passed2_hi = const hi(PASSED[2]),
            passed2_lo = const lo(PASSED[2]),
            failed3_hi = const hi(FAILED[3]),
            failed3_lo = const lo(FAILED[3]),
            passed3_hi = const hi(PASSED[3]),
            passed3_lo = const lo(PASSED[3]),
            inout("r3") a => code,
            inout("r4") b => _,
            out("r8") _,
            out("r9") _,
            out("r10") _,
            out("r11") _,
            out("r12") _,
            options(pure, nomem, nostack),
        );
    }
    code
}

/// The salts of the masks of [`release`], as on the other architectures.
const RELEASE_SALTS: [u32; 4] = [0x3c96_5a0f, 0xa50f_c369, 0x0ff0_96c3, 0x6c3a_e55a];

/// What [`release`] loads into f8, a floating-point zero.
static ZERO: f64 = 0.0;

/// [`release`](super::release): the bytes of `secret` to `out` if `code` is the pass code, zeros if
/// it is not (module docs). The lengths are equal.
#[inline(always)]
pub(super) fn release(code: u32, secret: &[u8], out: &mut [u8]) {
    // SAFETY: the loads read `secret` below its length, and the stores write `out` below its
    // length, which is the same (the caller checks it). The block uses no stack. The registers that
    // it writes are outputs or clobbers.
    unsafe {
        core::arch::asm!(
            // The end of the secret in r5.
            "add 5, 4, 5",
            // The masks in r9, r10, r12 and r0, each from the code with its two constants: the
            // difference, its lower half, its sign spread, inverted, with r11 as scratch.
            "xori 9, 3, {salt0_lo}",
            "xoris 9, 9, {salt0_hi}",
            "xori 9, 9, {salted0_lo}",
            "xoris 9, 9, {salted0_hi}",
            "sldi 9, 9, 32",
            "neg 11, 9",
            "or 9, 9, 11",
            "sradi 9, 9, 63",
            "not 9, 9",
            "xori 10, 3, {salt1_lo}",
            "xoris 10, 10, {salt1_hi}",
            "xori 10, 10, {salted1_lo}",
            "xoris 10, 10, {salted1_hi}",
            "sldi 10, 10, 32",
            "neg 11, 10",
            "or 10, 10, 11",
            "sradi 10, 10, 63",
            "not 10, 10",
            "xori 12, 3, {salt2_lo}",
            "xoris 12, 12, {salt2_hi}",
            "xori 12, 12, {salted2_lo}",
            "xoris 12, 12, {salted2_hi}",
            "sldi 12, 12, 32",
            "neg 11, 12",
            "or 12, 12, 11",
            "sradi 12, 12, 63",
            "not 12, 12",
            "xori 0, 3, {salt3_lo}",
            "xoris 0, 0, {salt3_hi}",
            "xori 0, 0, {salted3_lo}",
            "xoris 0, 0, {salted3_hi}",
            "sldi 0, 0, 32",
            "neg 11, 0",
            "or 0, 0, 11",
            "sradi 0, 0, 63",
            "not 0, 0",
            "li 3, 0",
            "li 7, 1",
            // Zero in f8: every store of a byte is one bit from a store of a floating-point
            // register, `stb 8` from `stfd 8`, which would write what the caller left in f8, such
            // as bytes of the secret that a copy with vector instructions put there.
            "lfd 8, 0({zero})",
            "b 2f",
            "1:",
            // The byte, in r8 only.
            "lbz 8, 0(4)",
            "and 8, 8, 9",
            "and 8, 8, 10",
            "and 8, 8, 12",
            "and 8, 8, 0",
            "stb 8, 0(6)",
            "add 4, 4, 7",
            "add 6, 6, 7",
            "2:",
            "cmpld 4, 5",
            "blt 1b",
            // r3 to r6 left with 0, 1, 2 and 3: no pointer to the secret or the output, two
            // lengths that differ and a code that is no pass.
            "li 4, 1",
            "li 5, 2",
            "li 6, 3",
            "li 7, 0",
            "li 0, 0",
            "li 9, 0",
            "li 10, 0",
            "li 12, 0",
            salt0_hi = const hi(RELEASE_SALTS[0]),
            salt0_lo = const lo(RELEASE_SALTS[0]),
            salted0_hi = const hi(Verdict::PASS ^ RELEASE_SALTS[0]),
            salted0_lo = const lo(Verdict::PASS ^ RELEASE_SALTS[0]),
            salt1_hi = const hi(RELEASE_SALTS[1]),
            salt1_lo = const lo(RELEASE_SALTS[1]),
            salted1_hi = const hi(Verdict::PASS ^ RELEASE_SALTS[1]),
            salted1_lo = const lo(Verdict::PASS ^ RELEASE_SALTS[1]),
            salt2_hi = const hi(RELEASE_SALTS[2]),
            salt2_lo = const lo(RELEASE_SALTS[2]),
            salted2_hi = const hi(Verdict::PASS ^ RELEASE_SALTS[2]),
            salted2_lo = const lo(Verdict::PASS ^ RELEASE_SALTS[2]),
            salt3_hi = const hi(RELEASE_SALTS[3]),
            salt3_lo = const lo(RELEASE_SALTS[3]),
            salted3_hi = const hi(Verdict::PASS ^ RELEASE_SALTS[3]),
            salted3_lo = const lo(Verdict::PASS ^ RELEASE_SALTS[3]),
            inout("r3") code => _,
            inout("r4") secret.as_ptr() => _,
            inout("r5") secret.len() => _,
            inout("r6") out.as_mut_ptr() => _,
            out("r0") _,
            out("r7") _,
            out("r8") _,
            out("r9") _,
            out("r10") _,
            out("r11") _,
            out("r12") _,
            out("r24") _,
            out("cr0") _,
            out("f8") _,
            zero = in(reg_nonzero) &ZERO,
            options(nostack),
        );
    }
}

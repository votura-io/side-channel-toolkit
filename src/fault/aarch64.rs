//! [`Verdict::and`](super::Verdict::and) and [`release`](super::release) in assembly for AArch64,
//! as on x86-64 (`fault/x86_64.rs`), whose module docs give the reasons: the compiled code of both
//! lost to single faults there, in the native campaigns of `tests/fault_native.rs`, which run on
//! AArch64 Linux as well.
//!
//! The combination copies both codes first and compares each twice with the pass code, once from
//! its register and once from its copy, each time salted, each comparison giving a part of the
//! code, which builds up in w0, the register of the result, from its first part on. The release
//! makes four masks, each in a register of its own from a copy of its own with constants of its
//! own, before the first byte is loaded. Both clear what they leave in registers. The blocks use
//! no stack and only registers that a call may clobber, and none is x18, which Apple's platforms
//! reserve.

/// The constants of [`and`]: two salts with the pass code salted by each, then the parts of the
/// code, with what a failure changes in them, as on x86-64. The table holds no pass code itself.
static AND_CONSTANTS: [u32; 12] = [
    SALTS[0],
    super::Verdict::PASS ^ SALTS[0],
    SALTS[1],
    super::Verdict::PASS ^ SALTS[1],
    super::FAILED[0],
    super::PASSED[0],
    super::PASSED[2],
    super::FAILED[2],
    super::PASSED[1],
    super::FAILED[1],
    super::FAILED[3],
    super::PASSED[3],
];

/// The salts of the comparisons of [`and`], each with the code of each verdict once.
const SALTS: [u32; 2] = [0x5f37_59df, 0x6b2c_e14d];

/// The code of [`Verdict::and`](super::Verdict::and) of the codes `a` and `b` (module docs).
#[inline(always)]
pub(super) fn and(a: u32, b: u32) -> u32 {
    let code: u32;
    // SAFETY: the block loads only the constants and touches no stack. The registers that it
    // writes are outputs or clobbers.
    unsafe {
        core::arch::asm!(
            // The copies: w9 a and w10 b.
            "mov w9, w0",
            "mov w10, w1",
            // Part 0: a, from its register, with the first salt, into w0.
            "ldr w11, [x2]",
            "eor w11, w11, w0",
            "ldr w12, [x2, #4]",
            "eor w11, w11, w12",
            "cmp w11, #0",
            "csetm w11, ne",
            "ldr w12, [x2, #16]",
            "and w11, w11, w12",
            "ldr w12, [x2, #20]",
            "eor w0, w11, w12",
            // Part 2: b, from its register, with the second salt.
            "ldr w11, [x2, #8]",
            "eor w11, w11, w1",
            "ldr w12, [x2, #12]",
            "eor w11, w11, w12",
            "cmp w11, #0",
            "csetm w11, ne",
            "ldr w12, [x2, #28]",
            "and w11, w11, w12",
            "ldr w12, [x2, #24]",
            "eor w11, w11, w12",
            "eor w0, w0, w11",
            // Part 1: a, from its copy, with the second salt.
            "ldr w11, [x2, #8]",
            "eor w11, w11, w9",
            "ldr w12, [x2, #12]",
            "eor w11, w11, w12",
            "cmp w11, #0",
            "csetm w11, ne",
            "ldr w12, [x2, #36]",
            "and w11, w11, w12",
            "ldr w12, [x2, #32]",
            "eor w11, w11, w12",
            "eor w0, w0, w11",
            // Part 3: b, from its copy, with the first salt.
            "ldr w11, [x2]",
            "eor w11, w11, w10",
            "ldr w12, [x2, #4]",
            "eor w11, w11, w12",
            "cmp w11, #0",
            "csetm w11, ne",
            "ldr w12, [x2, #40]",
            "and w11, w11, w12",
            "ldr w12, [x2, #44]",
            "eor w11, w11, w12",
            "eor w0, w0, w11",
            // The second code and the copies cleared, as on x86-64.
            "mov w1, #0",
            "mov w9, #0",
            "mov w10, #0",
            inout("x0") a => code,
            inout("x1") b => _,
            in("x2") AND_CONSTANTS.as_ptr(),
            out("x9") _,
            out("x10") _,
            out("x11") _,
            out("x12") _,
            options(readonly, nostack),
        );
    }
    code
}

/// The constants of [`release`]: for each of the four masks the pass code salted with a salt of its
/// own, then the salt. The table holds no pass code itself.
static RELEASE_CONSTANTS: [u32; 8] = [
    super::Verdict::PASS ^ RELEASE_SALTS[0],
    RELEASE_SALTS[0],
    super::Verdict::PASS ^ RELEASE_SALTS[1],
    RELEASE_SALTS[1],
    super::Verdict::PASS ^ RELEASE_SALTS[2],
    RELEASE_SALTS[2],
    super::Verdict::PASS ^ RELEASE_SALTS[3],
    RELEASE_SALTS[3],
];

/// The salts of the masks of [`release`].
const RELEASE_SALTS: [u32; 4] = [0x3c96_5a0f, 0xa50f_c369, 0x0ff0_96c3, 0x6c3a_e55a];

/// [`release`](super::release) of `secret` to `out` for the code `code` (module docs).
#[inline(always)]
pub(super) fn release(code: u32, secret: &[u8], out: &mut [u8]) {
    // SAFETY: the loads read `secret` below its length and the constants, and the stores write
    // `out` below its length, which is the same (the caller checks it). The block touches no
    // stack, and the registers that it writes are outputs or clobbers.
    unsafe {
        core::arch::asm!(
            // Copies of the code in w9, w10 and w11, each register cleared before any copy, as on
            // x86-64.
            "mov w9, #0",
            "mov w10, #0",
            "mov w11, #0",
            "mov w9, w0",
            "mov w10, w0",
            "mov w11, w0",
            // The masks, each in the register of its copy: the difference with the pass code,
            // salted, then all ones if it is zero and zero otherwise.
            "ldr w12, [x4]",
            "eor w0, w0, w12",
            "ldr w12, [x4, #4]",
            "eor w0, w0, w12",
            "cmp w0, #0",
            "csetm w0, eq",
            "ldr w12, [x4, #8]",
            "eor w9, w9, w12",
            "ldr w12, [x4, #12]",
            "eor w9, w9, w12",
            "cmp w9, #0",
            "csetm w9, eq",
            "ldr w12, [x4, #16]",
            "eor w10, w10, w12",
            "ldr w12, [x4, #20]",
            "eor w10, w10, w12",
            "cmp w10, #0",
            "csetm w10, eq",
            "ldr w12, [x4, #24]",
            "eor w11, w11, w12",
            "ldr w12, [x4, #28]",
            "eor w11, w11, w12",
            "cmp w11, #0",
            "csetm w11, eq",
            // The bytes, each in w13 only, through the four masks.
            "mov x12, #0",
            "b 2f",
            "1:",
            "ldrb w13, [x1, x12]",
            "and w13, w13, w0",
            "and w13, w13, w9",
            "and w13, w13, w10",
            "and w13, w13, w11",
            "strb w13, [x3, x12]",
            "add x12, x12, #1",
            "2:",
            "cmp x12, x2",
            "b.lo 1b",
            // No pointer, no mask and no code left: the argument registers hold 0 to 4, as on
            // x86-64.
            "mov x0, #0",
            "mov x1, #1",
            "mov x2, #2",
            "mov x3, #3",
            "mov x4, #4",
            "mov w9, #0",
            "mov w10, #0",
            "mov w11, #0",
            "mov w13, #0",
            inout("x0") code => _,
            inout("x1") secret.as_ptr() => _,
            inout("x2") secret.len() => _,
            inout("x3") out.as_mut_ptr() => _,
            inout("x4") RELEASE_CONSTANTS.as_ptr() => _,
            out("x9") _,
            out("x10") _,
            out("x11") _,
            out("x12") _,
            out("x13") _,
            options(nostack),
        );
    }
}

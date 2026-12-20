//! [`eq_slices`](super::eq_slices), [`Verdict::and`](super::Verdict::and) and
//! [`release`](super::release) in assembly for AArch64, as on x86-64 (`fault/x86_64.rs`), whose
//! module docs give the reasons: the compiled code of the combination and the release lost to
//! single faults there, in the native campaigns of `tests/fault_native.rs`, which run on AArch64
//! Linux as well. The compiled comparison withstood them, but only as rustc 1.100 compiled it, so
//! since 0.2.6 it is assembly too, the comparison of RISC-V 64 (`fault/riscv64.rs`) in AArch64
//! instructions.
//!
//! The comparison makes the copies of the second check and those of the third in x12 to x15, each
//! set by moves of its own, and stores them, and the first check takes the pointers and lengths
//! from the registers they arrive in, x0 to x3: a store that a fault turns into a load writes the
//! copies alone, and the numbers of x12 to x15 differ from those of x0 to x3 in two bits or more,
//! so that no flipped bit of the destination of a move writes an argument. The second and third
//! checks load their copies into x14 to x16 since 0.2.6, so that x0 to x3 keep the arguments to the
//! end, as on RV32 (`fault/riscv.rs`), whose docs give the reason. The parts of each check wait in
//! memory while the next runs from its copies alone. Each byte is loaded into a register that holds
//! all ones just before, so that a skipped load leaves a difference. Each failure, a byte that
//! differs or a count that is not the length, changes three parts, one of each check, so that a
//! fault that fixes one part leaves the other two, and two faults that fix two the third. The parts
//! and the code of a failure are immediates: in a table, a flipped bit 28 of `ldr w12, [x4, #20]`,
//! the load of what a failure changes in part 1, made it `ldp x12, x5, [x4]`, which loaded that of
//! part 0 from the start of the table, and the two changes cancelled out (the native campaign,
//! 0.2.6, before release).
//!
//! The combination copies both codes first, into w10 and w14 and into w11 and w15, whose numbers
//! differ from those of w0 and w1 in two bits or more, so that no flipped bit of the destination of
//! a copy writes the first code over the second before its copies, as one would of `mov w9, w0`. It
//! compares each code three times with the pass code, once from its register and once from each
//! copy, each time salted, each comparison giving a part of the code, which builds up in w0, the
//! register of the result, from its first part on. Each register of a code is cleared once its
//! comparison is made, as on RV32, since 0.2.6. The release makes four masks, each in a register of
//! its own from a copy of its own with constants of its own, before the first byte is loaded. Each
//! byte is in w0 only: a flipped bit of the destination of its load writes x1, x2, x4, x8 or x16
//! instead, the pointer of the secret, whose next load then faults whatever the byte, or registers
//! that the loop no longer reads. Of the registers that a call may clobber, only x0 to x2 and x15
//! have no neighbour by one bit among those that it preserves, x19 to x30. The pointers move and
//! the loop ends at the end of the secret, in x14, so that no index or count is in reach. All three
//! clear what they leave in registers. The blocks use only registers that a call may clobber, and
//! none is x18, which Apple's platforms reserve, and only the comparison uses the stack, 80 bytes
//! of its own.
//!
//! Since 0.2.7 the combination XORs each copy of a code, and then the register that the code came
//! in, with a constant, ENTRY, so that no register holds a code as it came and no comparison takes
//! a pass code that a caller left for a pass, and makes each difference by subtraction, and both
//! functions XOR their code with another constant, EXIT, last, by `eor w0, w0, #imm`, which reads
//! w0 alone, with both constants logical immediates of `eor`: a pass code that two faults put into
//! the code by an XOR, after making it zero or all ones, comes out XORed with EXIT. Part 0 holds
//! EXIT, so that the code of a failure stays the pass code XORed with what its failures change.
//! These follow the pairs of faults that the simulation found on 32-bit Arm and RISC-V
//! (`fault/arm.rs`), which it does not run here, so that pairs of faults are not measured on this
//! architecture: the native campaign of `tests/fault_native.rs` injects single faults alone.

/// The code of [`eq_slices`](super::eq_slices) of `a` and `b` (module docs).
#[inline(always)]
pub(super) fn eq_slices(a: &[u8], b: &[u8]) -> u32 {
    let code: u64;
    // SAFETY: the loads read `a` and `b` below their lengths, which are equal when the loops run,
    // and the block's own 80 bytes of stack, which it frees again. The registers that it writes are
    // outputs or clobbers.
    unsafe {
        core::arch::asm!(
            // The copies of the second check, in x12 to x15, then stored: a at 0, the length of a
            // at 8, b at 16, the length of b at 24. Those of the third, made again by moves of
            // their own, at 32 to 56. The parts of the first two checks wait at 64 to 76.
            "mov x12, x0",
            "mov x13, x1",
            "mov x14, x2",
            "mov x15, x3",
            "sub sp, sp, #80",
            "stp x12, x13, [sp]",
            "stp x14, x15, [sp, #16]",
            "mov x12, x0",
            "mov x13, x1",
            "mov x14, x2",
            "mov x15, x3",
            "stp x12, x13, [sp, #32]",
            "stp x14, x15, [sp, #48]",
            // The words of the parts zero, so that a load that a flipped bit makes from one before
            // it is written finds no code that an earlier call left there.
            "stp xzr, xzr, [sp, #64]",
            // Unequal lengths fail at once.
            "cmp x1, x3",
            "b.ne 8f",
            // The first check, from the registers: a and b in x0 and x2, the length of a in x1 and
            // that of b in x3, the OR of the differences in x9, the index and count in x10. Each
            // byte goes into a register that holds all ones just before.
            "mov x9, #0",
            "mov x10, #0",
            "b 2f",
            "1:",
            "mov w12, #-1",
            "ldrb w12, [x0, x10]",
            "mov w13, #-1",
            "ldrb w13, [x2, x10]",
            "eor w12, w12, w13",
            "orr x9, x9, x12",
            "add x10, x10, #1",
            "2:",
            "cmp x10, x1",
            "b.lo 1b",
            // Part 0: the pass part, changed if a byte differed.
            "cmp x9, #0",
            "csetm w11, ne",
            "movz w12, #{f0l}",
            "movk w12, #{f0h}, lsl #16",
            "and w11, w11, w12",
            "movz w12, #{p0l}",
            "movk w12, #{p0h}, lsl #16",
            "eor w11, w11, w12",
            "str w11, [sp, #64]",
            // Part 2: the pass part, changed if the count is not the length of b.
            "cmp x10, x3",
            "csetm w11, ne",
            "movz w12, #{f2l}",
            "movk w12, #{f2h}, lsl #16",
            "and w11, w11, w12",
            "movz w12, #{p2l}",
            "movk w12, #{p2h}, lsl #16",
            "eor w11, w11, w12",
            "str w11, [sp, #68]",
            // The second check, from its copies, in x14 to x16, so that the registers of the
            // arguments keep them to the end (module docs): over the length of b, b loaded first,
            // the count against the length of a.
            "ldr x15, [sp, #16]",
            "ldr x14, [sp]",
            "ldr x16, [sp, #24]",
            "mov x9, #0",
            "mov x10, #0",
            "b 4f",
            "3:",
            "mov w12, #-1",
            "ldrb w12, [x15, x10]",
            "mov w13, #-1",
            "ldrb w13, [x14, x10]",
            "eor w12, w12, w13",
            "orr x9, x9, x12",
            "add x10, x10, #1",
            "4:",
            "cmp x10, x16",
            "b.lo 3b",
            // Part 1 from the differences, part 3 from the count, both waiting in memory too.
            "cmp x9, #0",
            "csetm w11, ne",
            "movz w12, #{f1l}",
            "movk w12, #{f1h}, lsl #16",
            "and w11, w11, w12",
            "movz w12, #{p1l}",
            "movk w12, #{p1h}, lsl #16",
            "eor w11, w11, w12",
            "str w11, [sp, #72]",
            "ldr x13, [sp, #8]",
            "cmp x10, x13",
            "csetm w13, ne",
            "movz w12, #{f3l}",
            "movk w12, #{f3h}, lsl #16",
            "and w13, w13, w12",
            "movz w12, #{p3l}",
            "movk w12, #{p3h}, lsl #16",
            "eor w13, w13, w12",
            "str w13, [sp, #76]",
            // The third check, from its copies, in x14 to x16 too: over the length of a, a loaded
            // first, the count against the length of b.
            "ldr x14, [sp, #32]",
            "ldr x15, [sp, #48]",
            "ldr x16, [sp, #40]",
            "mov x9, #0",
            "mov x10, #0",
            "b 6f",
            "5:",
            "mov w12, #-1",
            "ldrb w12, [x14, x10]",
            "mov w13, #-1",
            "ldrb w13, [x15, x10]",
            "eor w12, w12, w13",
            "orr x9, x9, x12",
            "add x10, x10, #1",
            "6:",
            "cmp x10, x16",
            "b.lo 5b",
            // Part 4 from the differences, part 5 from the count.
            "cmp x9, #0",
            "csetm w11, ne",
            "movz w12, #{f4l}",
            "movk w12, #{f4h}, lsl #16",
            "and w11, w11, w12",
            "movz w12, #{p4l}",
            "movk w12, #{p4h}, lsl #16",
            "eor w11, w11, w12",
            "ldr x13, [sp, #56]",
            "cmp x10, x13",
            "csetm w13, ne",
            "movz w12, #{f5l}",
            "movk w12, #{f5h}, lsl #16",
            "and w13, w13, w12",
            "movz w12, #{p5l}",
            "movk w12, #{p5h}, lsl #16",
            "eor w13, w13, w12",
            // The code: the six parts, into w0, then XORed with EXIT, which part 0 holds, by an
            // instruction that reads w0 alone, so that a pass code that two faults put into the
            // code by an XOR, after making it zero or all ones, comes out XORed with EXIT (0.2.7,
            // as on RISC-V and x86-64).
            "ldr w0, [sp, #64]",
            "eor w0, w0, w11",
            "ldr w12, [sp, #68]",
            "eor w0, w0, w12",
            "eor w0, w0, w13",
            "ldr w12, [sp, #72]",
            "eor w0, w0, w12",
            "ldr w12, [sp, #76]",
            "eor w0, w0, w12",
            "eor w0, w0, #{exit}",
            "b 9f",
            "8:",
            "movz w0, #{xl}",
            "movk w0, #{xh}, lsl #16",
            "9:",
            // No pointer and no part left, and two lengths that differ in the registers of the
            // lengths, as on x86-64.
            "mov x1, #1",
            "mov x2, #2",
            "mov x3, #3",
            "mov x9, #0",
            "mov x10, #0",
            "mov x11, #0",
            "mov x12, #0",
            "mov x13, #0",
            "mov x14, #0",
            "mov x15, #0",
            "mov x16, #0",
            "add sp, sp, #80",
            f0l = const super::FAILED[0] & 0xffff,
            f0h = const super::FAILED[0] >> 16,
            p0l = const (super::PASSED[0] ^ EXIT) & 0xffff,
            p0h = const (super::PASSED[0] ^ EXIT) >> 16,
            f1l = const super::FAILED[1] & 0xffff,
            f1h = const super::FAILED[1] >> 16,
            p1l = const super::PASSED[1] & 0xffff,
            p1h = const super::PASSED[1] >> 16,
            f2l = const super::FAILED[2] & 0xffff,
            f2h = const super::FAILED[2] >> 16,
            p2l = const super::PASSED[2] & 0xffff,
            p2h = const super::PASSED[2] >> 16,
            f3l = const super::FAILED[3] & 0xffff,
            f3h = const super::FAILED[3] >> 16,
            p3l = const super::PASSED[3] & 0xffff,
            p3h = const super::PASSED[3] >> 16,
            f4l = const super::FAILED[4] & 0xffff,
            f4h = const super::FAILED[4] >> 16,
            p4l = const super::PASSED[4] & 0xffff,
            p4h = const super::PASSED[4] >> 16,
            f5l = const super::FAILED[5] & 0xffff,
            f5h = const super::FAILED[5] >> 16,
            p5l = const super::PASSED[5] & 0xffff,
            p5h = const super::PASSED[5] >> 16,
            xl = const !super::Verdict::PASS & 0xffff,
            xh = const !super::Verdict::PASS >> 16,
            exit = const EXIT,
            inout("x0") a.as_ptr() => code,
            inout("x1") a.len() => _,
            inout("x2") b.as_ptr() => _,
            inout("x3") b.len() => _,
            out("x9") _,
            out("x10") _,
            out("x11") _,
            out("x12") _,
            out("x13") _,
            out("x14") _,
            out("x15") _,
            out("x16") _,
            options(readonly),
        );
    }
    code as u32
}

/// The constants of [`and`]: three salts with the pass code salted by each and XORed with
/// [`ENTRY`], then the parts of the code, part 0 XORed with [`EXIT`], with what a failure changes
/// in them, at the places of the table of the x86-64 version (`fault/x86_64.rs`). The table holds
/// no pass code itself.
static AND_CONSTANTS: [u32; 18] = [
    SALTS[0],
    super::Verdict::PASS ^ ENTRY ^ SALTS[0],
    SALTS[1],
    super::Verdict::PASS ^ ENTRY ^ SALTS[1],
    SALTS[2],
    super::Verdict::PASS ^ ENTRY ^ SALTS[2],
    super::FAILED[0],
    super::PASSED[0] ^ EXIT,
    super::PASSED[2],
    super::FAILED[2],
    super::FAILED[1],
    super::PASSED[1],
    super::FAILED[3],
    super::PASSED[3],
    super::PASSED[4],
    super::FAILED[4],
    super::PASSED[5],
    super::FAILED[5],
];

/// The salts of the comparisons of [`and`], each with the code of each verdict once.
const SALTS: [u32; 3] = [0x5f37_59df, 0x6b2c_e14d, 0x2d93_b6e5];

/// What [`and`] XORs both codes with first, so that no register holds a code as it came (0.2.7):
/// a logical immediate of `eor`, which encodes repeated patterns alone, chosen as 32-bit Arm's and
/// RISC-V's were, so that no comparison passes a code of a failure or what a fault makes of one.
const ENTRY: u32 = 0x5555_5555;

/// What [`eq_slices`] and [`and`] XOR their code with last, by `eor w0, w0, #imm`, which reads w0
/// alone. Part 0 holds it, so that their passing parts XOR to the pass code XORed with it, and the
/// code of a failure stays the pass code XORed with what its failures change (0.2.7).
const EXIT: u32 = 0x0f0f_0f0f;

/// The code of [`Verdict::and`](super::Verdict::and) of the codes `a` and `b` (module docs).
#[inline(always)]
pub(super) fn and(a: u32, b: u32) -> u32 {
    let code: u32;
    // SAFETY: the block loads only the constants and touches no stack. The registers that it
    // writes are outputs or clobbers.
    unsafe {
        core::arch::asm!(
            // The copies: w10 and w14 a, w11 and w15 b, registers whose numbers differ from those
            // of w0 and w1 in two bits or more, so that no flipped bit of the destination of a
            // copy writes the first code over the second before its copies (`mov w9, w0` is one
            // bit from `mov w1, w0`). Since 0.2.7 each copy is the code XORed with ENTRY, by an
            // instruction of its own from the register that the code came in, and those registers
            // are XORed with it last, so that no register holds a code as it came and no
            // comparison takes a pass code that the caller left for a pass, and a fault on one
            // reaches one comparison (as on 32-bit Arm and RISC-V, whose docs give the pairs of
            // faults behind it).
            "eor w10, w0, #{entry}",
            "eor w11, w1, #{entry}",
            "eor w14, w0, #{entry}",
            "eor w15, w1, #{entry}",
            "eor w0, w0, #{entry}",
            "eor w1, w1, #{entry}",
            // Part 0: a, from its register, with the first salt, into w0. The difference is a
            // subtraction of the pass code, salted and XORed with ENTRY, so that the difference of
            // a failed code is not the XOR of what its failures change in the parts (0.2.7).
            "ldr w12, [x2]",
            "eor w12, w12, w0",
            "ldr w13, [x2, #4]",
            "sub w12, w12, w13",
            "cmp w12, #0",
            "csetm w12, ne",
            "ldr w13, [x2, #24]",
            "and w12, w12, w13",
            "ldr w13, [x2, #28]",
            "eor w0, w12, w13",
            // Part 2: b, from its register, with the second salt, then cleared, as each register
            // of a code is once its comparison is made: no instruction that a fault turns into one
            // that reads it then adds that code to a code that another fault zeroed (0.2.6).
            "ldr w12, [x2, #8]",
            "eor w12, w12, w1",
            "ldr w13, [x2, #12]",
            "sub w12, w12, w13",
            "cmp w12, #0",
            "csetm w12, ne",
            "ldr w13, [x2, #36]",
            "and w12, w12, w13",
            "ldr w13, [x2, #32]",
            "eor w12, w12, w13",
            "eor w0, w0, w12",
            "mov w1, #0",
            // Part 1: a, from its first copy, with the second salt.
            "ldr w12, [x2, #8]",
            "eor w12, w12, w10",
            "ldr w13, [x2, #12]",
            "sub w12, w12, w13",
            "cmp w12, #0",
            "csetm w12, ne",
            "ldr w13, [x2, #40]",
            "and w12, w12, w13",
            "ldr w13, [x2, #44]",
            "eor w12, w12, w13",
            "eor w0, w0, w12",
            "mov w10, #0",
            // Part 3: b, from its first copy, with the first salt.
            "ldr w12, [x2]",
            "eor w12, w12, w11",
            "ldr w13, [x2, #4]",
            "sub w12, w12, w13",
            "cmp w12, #0",
            "csetm w12, ne",
            "ldr w13, [x2, #48]",
            "and w12, w12, w13",
            "ldr w13, [x2, #52]",
            "eor w12, w12, w13",
            "eor w0, w0, w12",
            "mov w11, #0",
            // Part 4: a, from its second copy, with the third salt.
            "ldr w12, [x2, #16]",
            "eor w12, w12, w14",
            "ldr w13, [x2, #20]",
            "sub w12, w12, w13",
            "cmp w12, #0",
            "csetm w12, ne",
            "ldr w13, [x2, #60]",
            "and w12, w12, w13",
            "ldr w13, [x2, #56]",
            "eor w12, w12, w13",
            "eor w0, w0, w12",
            "mov w14, #0",
            // Part 5: b, from its second copy, with the third salt.
            "ldr w12, [x2, #16]",
            "eor w12, w12, w15",
            "ldr w13, [x2, #20]",
            "sub w12, w12, w13",
            "cmp w12, #0",
            "csetm w12, ne",
            "ldr w13, [x2, #68]",
            "and w12, w12, w13",
            "ldr w13, [x2, #64]",
            "eor w12, w12, w13",
            "eor w0, w0, w12",
            // The code XORed with EXIT last, as in the comparison.
            "eor w0, w0, #{exit}",
            // The second code and the copies cleared, as on x86-64.
            "mov w1, #0",
            "mov w10, #0",
            "mov w11, #0",
            "mov w14, #0",
            "mov w15, #0",
            entry = const ENTRY,
            exit = const EXIT,
            inout("x0") a => code,
            inout("x1") b => _,
            in("x2") AND_CONSTANTS.as_ptr(),
            out("x10") _,
            out("x11") _,
            out("x12") _,
            out("x13") _,
            out("x14") _,
            out("x15") _,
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
            // Four copies of the code in w9 to w12, each register cleared before any copy, as on
            // x86-64, so that w0 is free for the bytes.
            "mov w9, #0",
            "mov w10, #0",
            "mov w11, #0",
            "mov w12, #0",
            "mov w9, w0",
            "mov w10, w0",
            "mov w11, w0",
            "mov w12, w0",
            // The masks, each in the register of its copy: the difference with the pass code,
            // salted, then all ones if it is zero and zero otherwise.
            "ldr w13, [x4]",
            "eor w9, w9, w13",
            "ldr w13, [x4, #4]",
            "eor w9, w9, w13",
            "cmp w9, #0",
            "csetm w9, eq",
            "ldr w13, [x4, #8]",
            "eor w10, w10, w13",
            "ldr w13, [x4, #12]",
            "eor w10, w10, w13",
            "cmp w10, #0",
            "csetm w10, eq",
            "ldr w13, [x4, #16]",
            "eor w11, w11, w13",
            "ldr w13, [x4, #20]",
            "eor w11, w11, w13",
            "cmp w11, #0",
            "csetm w11, eq",
            "ldr w13, [x4, #24]",
            "eor w12, w12, w13",
            "ldr w13, [x4, #28]",
            "eor w12, w12, w13",
            "cmp w12, #0",
            "csetm w12, eq",
            // The bytes, each in w0 only, through the four masks. A flipped bit of the destination
            // of the load writes x1, x2, x4, x8 or x16 instead: the pointer of the secret, whose
            // next load then faults whatever the byte, or registers that the loop no longer reads
            // (module docs). The pointers move, and the loop ends at the end of the secret, in
            // x14. And v0 is zero: bit 26 of `strb w0` selects a vector register, and the flipped
            // bit made it `str b0`, which stored what the caller had left in v0, such as bytes of
            // the secret that a copy with vector instructions put there (0.2.5).
            "movi v0.2d, #0",
            "add x14, x1, x2",
            "b 3f",
            "2:",
            "ldrb w0, [x1], #1",
            "and w0, w0, w9",
            "and w0, w0, w10",
            "and w0, w0, w11",
            "and w0, w0, w12",
            "strb w0, [x3], #1",
            "3:",
            "cmp x1, x14",
            "b.lo 2b",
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
            "mov w12, #0",
            "mov x14, #0",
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
            out("x14") _,
            out("v0") _,
            options(nostack),
        );
    }
}

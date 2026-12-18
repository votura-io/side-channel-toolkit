//! [`eq_slices`](super::eq_slices) in assembly for 32-bit Arm, the Cortex-M above all, so that no
//! single flipped bit of an instruction makes it pass, which the compiled code could not rule out.
//!
//! Two kinds of flip passed the compiled code on Thumb-2 (docs/testing.md). The first turned its
//! first instruction, a 32-bit `eor.w` of the two lengths, into two 16-bit instructions that
//! zeroed both lengths before any copy of them existed, so that both checks compared nothing. Here
//! the first instruction of the comparison, `push {r0, r1, r2, r3}`, makes the copies of both
//! pointers and both lengths for the second check in memory at once, and the first check takes its
//! own from the registers. Every instruction is a 16-bit Thumb-1 one, which every Cortex-M runs.
//!
//! The second turned a load of a byte of one string into a store of the byte that its register
//! held before, over the byte where the strings differed, so that both checks read equal strings.
//! Here each register that a byte is loaded into holds all ones just before, and the checks compare
//! whole registers: a load turned into a store leaves all ones in its register, which no byte
//! equals, so the check that made it fails, whatever the store wrote for the other one.
//!
//! The rest follows the compiled version: two loops with loads of their own, each counting the
//! bytes it compared against the length of the other string, the parts of the code of the first
//! check in memory while the second runs, and the code made of the four parts. The simulation of
//! `leakage` checks every single fault of its models in it on the Cortex-M0, M3, M4 and M33
//! (`tests/leakage.rs`).

/// The parts of the code and the code of a failure, at places chosen so that a flipped bit of the
/// offset of a load cannot take what a failure changes in the part of one check from the place of
/// that of the other check: what one check changes would then cancel out what the other changes
/// (the code is their XOR). The words of those changes lie at 0, 3, 5 and 6, which differ from
/// each other in two bits, and the passed parts and the failure at 1, 2, 4, 7 and 8.
static CONSTANTS: [u32; 9] = [
    super::FAILED[0],
    super::PASSED[0],
    super::PASSED[2],
    super::FAILED[2],
    super::PASSED[1],
    super::FAILED[1],
    super::FAILED[3],
    super::PASSED[3],
    !super::Verdict::PASS,
];

/// The code of the comparison of `a` and `b` (module docs).
#[inline(always)]
pub(super) fn eq_slices(a: &[u8], b: &[u8]) -> u32 {
    let code: u32;
    // SAFETY: the loads read `a` and `b` below their lengths, which are equal when the loops run,
    // and the constants. The block pushes 36 bytes of its own, which it pops again, and restores
    // r6 and r7, which the compiler reserves. The registers that it writes are outputs or
    // clobbers, all of them low registers but r12, so that the compiler restores no high register
    // through low ones after it.
    unsafe {
        core::arch::asm!(
            // The copies of the second check, made by the first instruction: a, the length of a,
            // b and the length of b.
            "push {{r0, r1, r2, r3}}",
            // A copy of the length of b for the first check, and r6 and r7.
            "push {{r3, r6, r7}}",
            "mov r12, r4",
            // Unequal lengths fail at once.
            "cmp r1, r3",
            "beq 2f",
            "mov r0, r12",
            "ldr r0, [r0, #32]",
            "b 9f",
            "2:",
            // The first check: a and b in r0 and r2, the length of a in r6, the OR of the
            // differences in r4, the index and count in r5, all ones in r7, which each register
            // that a byte is loaded into holds just before.
            "movs r6, r1",
            "movs r4, #0",
            "mvns r7, r4",
            "movs r5, #0",
            "b 4f",
            "3:",
            "mov r1, r7",
            "ldrb r1, [r0, r5]",
            "mov r3, r7",
            "ldrb r3, [r2, r5]",
            "eors r1, r3",
            "orrs r4, r1",
            "adds r5, #1",
            "4:",
            "cmp r5, r6",
            "blo 3b",
            // Part 0: the pass part, changed if a byte differed.
            "negs r1, r4",
            "orrs r1, r4",
            "asrs r1, r1, #31",
            "mov r3, r12",
            "ldr r2, [r3, #0]",
            "ands r2, r1",
            "ldr r1, [r3, #4]",
            "eors r2, r1",
            // Part 2: the pass part, changed if the count is not the length of b.
            "ldr r1, [sp, #0]",
            "eors r1, r5",
            "negs r4, r1",
            "orrs r4, r1",
            "asrs r4, r4, #31",
            "ldr r1, [r3, #12]",
            "ands r1, r4",
            "ldr r4, [r3, #8]",
            "eors r1, r4",
            // Both wait in memory while the second check runs.
            "sub sp, #8",
            "str r2, [sp, #0]",
            "str r1, [sp, #4]",
            // The second check, from the copies at [sp, #20] on: over the length of b, b loaded
            // first, the count against the length of a.
            "ldr r2, [sp, #28]",
            "ldr r0, [sp, #20]",
            "ldr r6, [sp, #32]",
            "movs r4, #0",
            "movs r5, #0",
            "b 6f",
            "5:",
            "mov r3, r7",
            "ldrb r3, [r2, r5]",
            "mov r1, r7",
            "ldrb r1, [r0, r5]",
            "eors r3, r1",
            "orrs r4, r3",
            "adds r5, #1",
            "6:",
            "cmp r5, r6",
            "blo 5b",
            // Part 1 from the differences, part 3 from the count.
            "negs r1, r4",
            "orrs r1, r4",
            "asrs r1, r1, #31",
            "mov r3, r12",
            "ldr r2, [r3, #20]",
            "ands r2, r1",
            "ldr r1, [r3, #16]",
            "eors r2, r1",
            "ldr r1, [sp, #24]",
            "eors r1, r5",
            "negs r4, r1",
            "orrs r4, r1",
            "asrs r4, r4, #31",
            "ldr r1, [r3, #24]",
            "ands r1, r4",
            "ldr r4, [r3, #28]",
            "eors r1, r4",
            // The code: the four parts.
            "ldr r0, [sp, #0]",
            "eors r0, r2",
            "ldr r2, [sp, #4]",
            "eors r0, r2",
            "eors r0, r1",
            "add sp, #8",
            "9:",
            // r6 and r7 back, and a length in r3 that is not zero.
            "pop {{r3, r6, r7}}",
            "add sp, #16",
            inout("r0") a.as_ptr() => code,
            inout("r1") a.len() => _,
            inout("r2") b.as_ptr() => _,
            inout("r3") b.len() => _,
            inout("r4") CONSTANTS.as_ptr() => _,
            out("r5") _,
            out("r12") _,
            options(readonly),
        );
    }
    code
}

/// The constants of [`and`]: two salts with the pass code salted by each, then the parts of the
/// code, with what a failure changes in them at 4, 7, 9 and 10, places that differ from each other
/// in two bits or more, so that a flipped bit of the offset of a load cannot make what the failure
/// of one comparison changes cancel out that of another. The table holds no pass code itself.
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

/// The code of [`Verdict::and`](super::Verdict::and) of the codes `a` and `b`.
///
/// Its first instruction copies both codes to memory. Each code is compared with the pass code
/// twice, once from its register and once from its copy, each time salted, and each comparison
/// gives a part of the code, so that a fault that makes one comparison of a failed verdict say
/// equal leaves the part of the other. The code builds up in r0 from the first part on, so that
/// the register of `a` holds no verdict once its comparison is made: a skipped write at the end
/// would otherwise return `a` as it came, a pass if `a` passed.
#[inline(always)]
pub(super) fn and(a: u32, b: u32) -> u32 {
    let code: u32;
    // SAFETY: the block loads only the constants and its own copies on the stack, and pushes 8
    // bytes of its own, which it drops again. The registers that it writes are outputs or
    // clobbers.
    unsafe {
        core::arch::asm!(
            // The copies: [sp] a and [sp, #4] b.
            "push {{r0, r1}}",
            // Part 0: a, from its register, with the first salt.
            "ldr r3, [r2, #0]",
            "eors r3, r0",
            "ldr r4, [r2, #4]",
            "eors r3, r4",
            "negs r4, r3",
            "orrs r4, r3",
            "asrs r4, r4, #31",
            "ldr r3, [r2, #16]",
            "ands r3, r4",
            "ldr r4, [r2, #20]",
            "eors r3, r4",
            "mov r0, r3",
            // Part 2: b, from its register, with the second salt.
            "ldr r3, [r2, #8]",
            "eors r3, r1",
            "ldr r4, [r2, #12]",
            "eors r3, r4",
            "negs r4, r3",
            "orrs r4, r3",
            "asrs r4, r4, #31",
            "ldr r3, [r2, #28]",
            "ands r3, r4",
            "ldr r4, [r2, #24]",
            "eors r3, r4",
            "eors r0, r3",
            // Part 1: a, from its copy, with the second salt.
            "ldr r5, [sp, #0]",
            "ldr r3, [r2, #8]",
            "eors r3, r5",
            "ldr r4, [r2, #12]",
            "eors r3, r4",
            "negs r4, r3",
            "orrs r4, r3",
            "asrs r4, r4, #31",
            "ldr r3, [r2, #36]",
            "ands r3, r4",
            "ldr r4, [r2, #32]",
            "eors r3, r4",
            "eors r0, r3",
            // Part 3: b, from its copy, with the first salt.
            "ldr r5, [sp, #4]",
            "ldr r3, [r2, #0]",
            "eors r3, r5",
            "ldr r4, [r2, #4]",
            "eors r3, r4",
            "negs r4, r3",
            "orrs r4, r3",
            "asrs r4, r4, #31",
            "ldr r3, [r2, #40]",
            "ands r3, r4",
            "ldr r4, [r2, #44]",
            "eors r3, r4",
            "eors r0, r3",
            "add sp, #8",
            inout("r0") a => code,
            inout("r1") b => _,
            inout("r2") AND_CONSTANTS.as_ptr() => _,
            out("r3") _,
            out("r4") _,
            out("r5") _,
            options(readonly),
        );
    }
    code
}

/// The pass code salted and the salt, from which [`release`] makes the pass code in a register, so
/// that no table holds it, where a flipped bit of the offset of a load of another table could
/// reach it.
static RELEASE_CONSTANTS: [u32; 2] = [super::Verdict::PASS ^ RELEASE_SALT, RELEASE_SALT];

/// The salt of [`RELEASE_CONSTANTS`].
const RELEASE_SALT: u32 = 0x3c96_5a0f;

/// [`release`](super::release): the bytes of `secret` to `out` if `code` is the pass code, zeros if
/// it is not. The lengths are equal.
///
/// The compiled version kept each byte of the secret in a register while it made the masks of the
/// byte, and the Cortex-M0 faults on a load or a store of a word or a halfword at an address that
/// is not a multiple of its size: an instruction that a flipped bit turned into a load or a store
/// through that register made whether the run crashed depend on the byte, 55 flips in the
/// simulation of 0.2.3. Here the four masks of a byte are made before the byte is loaded, into r3,
/// and r3 then appears in no instruction but as the register written or stored: `ands r3, rN` four
/// times and the `strb`. A flipped bit that turns one of those into a load or a store makes r3 the
/// register that it loads or stores, never its address. And no register next to r3 in the
/// numbering holds an index or a count: the pointers move and the loop ends at the end of the
/// secret, in r8, so that a flipped bit of the destination of the load writes r2, which the loop no
/// longer reads, r1, whose store then faults on flash, or r7, a mask. The compiled version on the
/// M3, M4 and M33 wrote past the output at places that depend on the secret under 31 flipped bits,
/// and a version of this one with an index in r2 under 16, which a guard after the output in the
/// simulation shows. The masks come, as in the compiled version, from four copies of the code in
/// memory, each place holding the code of a failure before the code, and are made again for every
/// byte.
///
/// A function of its own in assembly since 0.2.5, which takes its arguments where the calling
/// convention puts them, the code in r0, and makes the four copies of the code from r0 itself
/// before anything else. Before, the block of a compiled function took the code in r3, and the
/// compiler moved it there with `mov r3, r0`: a flipped bit made that `mov r3, r8`, and with the
/// pass code of another verdict left in r8 by the caller all four copies, and all four masks, were
/// the pass, on each of the four Arm builds (`tests/leakage.rs`, with the registers that hold no
/// argument set to the pass code).
///
/// # Safety
///
/// `secret` and `out` are valid for reads and writes of `len` bytes.
#[unsafe(naked)]
pub(super) unsafe extern "C" fn release(code: u32, secret: *const u8, out: *mut u8, len: usize) {
    core::arch::naked_asm!(
        // r4 to r7, and r8 and r10 through r5 and r6.
        "push {{r4, r5, r6, r7}}",
        "mov r5, r8",
        "mov r6, r10",
        "push {{r5, r6}}",
        // The pass code in r10, made from its two constants, which are found by their place
        // relative to this code: no address that the loader of a position-independent program
        // would have to write into it.
        "adr r5, 3f",
        "ldr r4, 3f",
        "adds r4, r4, r5",
        "ldr r5, [r4, #0]",
        "ldr r6, [r4, #4]",
        "eors r5, r6",
        "mov r10, r5",
        // Four copies of the code at [sp] to [sp, #12], each from r0 and each place holding the
        // code of a failure first.
        "sub sp, #16",
        "mvns r5, r5",
        "str r5, [sp, #0]",
        "str r0, [sp, #0]",
        "str r5, [sp, #4]",
        "str r0, [sp, #4]",
        "str r5, [sp, #8]",
        "str r0, [sp, #8]",
        "str r5, [sp, #12]",
        "str r0, [sp, #12]",
        // The end of the secret in r8, then the secret in r0 and the output in r1.
        "adds r3, r1, r3",
        "mov r8, r3",
        "mov r0, r1",
        "mov r1, r2",
        "b 2f",
        "1:",
        // The masks in r4 to r7, all ones for the pass code and zero otherwise, from the
        // copies, with r3 as scratch: the difference with the pass code, its sign spread.
        "ldr r4, [sp, #0]",
        "mov r3, r10",
        "eors r4, r3",
        "rsbs r3, r4, #0",
        "orrs r4, r3",
        "asrs r4, r4, #31",
        "mvns r4, r4",
        "ldr r5, [sp, #4]",
        "mov r3, r10",
        "eors r5, r3",
        "rsbs r3, r5, #0",
        "orrs r5, r3",
        "asrs r5, r5, #31",
        "mvns r5, r5",
        "ldr r6, [sp, #8]",
        "mov r3, r10",
        "eors r6, r3",
        "rsbs r3, r6, #0",
        "orrs r6, r3",
        "asrs r6, r6, #31",
        "mvns r6, r6",
        "ldr r7, [sp, #12]",
        "mov r3, r10",
        "eors r7, r3",
        "rsbs r3, r7, #0",
        "orrs r7, r3",
        "asrs r7, r7, #31",
        "mvns r7, r7",
        // The byte, in r3 only as the register written or stored. The pointers move and the
        // loop ends at the end of the secret, in r8, so that no register next to r3 in the
        // numbering holds an index or a count: a flipped bit of the destination of the load
        // writes r2, which the loop no longer reads, r1, whose store then faults on flash, or
        // r7, a mask. With an index in r2, one flipped bit loaded the byte into it, and the
        // next store wrote past the output at a place that depends on the byte (16 faults in
        // the simulation on each of the four Arm builds).
        "ldrb r3, [r0, #0]",
        "ands r3, r4",
        "ands r3, r5",
        "ands r3, r6",
        "ands r3, r7",
        "strb r3, [r1, #0]",
        "adds r0, #1",
        "adds r1, #1",
        "2:",
        "cmp r0, r8",
        "blo 1b",
        // r0 to r3 left with 0, 1, 2 and 3: no pointer to the secret or the output, two
        // lengths that differ and a code that is no pass. A flipped bit of the return address,
        // as it is pushed or popped, sends the return into other code, such as the caller
        // before its call of `eq_slices`: with the pointers it would read the secret and write
        // the output, and with equal lengths it would compare nothing and pass.
        "movs r0, #0",
        "movs r1, #1",
        "movs r2, #2",
        "movs r3, #3",
        // The frame dropped, r8 and r10 back, then r4 to r7.
        "add sp, #16",
        "pop {{r5, r6}}",
        "mov r8, r5",
        "mov r10, r6",
        "pop {{r4, r5, r6, r7}}",
        "bx lr",
        ".p2align 2",
        "3:",
        ".word {constants} - 3b",
        constants = sym RELEASE_CONSTANTS,
    )
}

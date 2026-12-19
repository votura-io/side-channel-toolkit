//! [`eq_slices`](super::eq_slices), [`Verdict::and`](super::Verdict::and) and
//! [`release`](super::release) in assembly for 32-bit Arm, the Cortex-M above all, so that no
//! single flipped bit of an instruction makes the first two pass or lets the secret out of the
//! third, which the compiled code could not rule out. All three are functions of their own, the
//! first two since 0.2.6, with traps after their returns, and the comparison with traps before its
//! code too.
//!
//! Two kinds of flip passed the compiled code on Thumb-2 (docs/testing.md). The first turned its
//! first instruction, a 32-bit `eor.w` of the two lengths, into two 16-bit instructions that
//! zeroed both lengths before any copy of them existed, so that both checks compared nothing. Here
//! the first check takes the pointers and lengths from the registers they arrive in, r0 to r3,
//! which no instruction writes before it, and the second and third checks take copies of them from
//! memory, each set made in r4 to r7 by register moves of its own and then stored. Every
//! instruction is a 16-bit Thumb-1 one, which every Cortex-M runs.
//!
//! Up to 0.2.5 the copies were made by `push {r0, r1, r2, r3}`, a store of the arguments
//! themselves. In A32, the instruction set of 32-bit Arm Linux, that is `stmdb sp!`, and a flipped
//! bit 20 makes it `ldmdb sp!`, which loads all four arguments from below the stack pointer and
//! leaves the memory as it was: both checks then compared what lay there, two empty strings in the
//! native campaign of `tests/fault_native.rs` (0.2.6), or what an earlier call left, such as the
//! pointers of another comparison. In Thumb the same bit made it `pop`, which loads the caller's
//! words. Now a store that a fault turns into a load writes the registers of the copies alone.
//!
//! The second turned a load of a byte of one string into a store of the byte that its register
//! held before, over the byte where the strings differed, so that both checks read equal strings.
//! Here each register that a byte is loaded into holds the complement of the OR of the differences
//! just before, all ones while the strings agree, and the checks compare whole registers: a load
//! turned into a store leaves all ones in its register, which no byte equals, so the check that
//! made it fails, whatever the store wrote for the other one.
//!
//! The rest follows the compiled version: three loops with loads of their own, each counting the
//! bytes it compared against the length of the other string, the parts of the code of each check in
//! memory while the next runs, and the code made of the six parts. Up to 0.2.5 there were two
//! loops, and two faults, one in each, made unequal strings pass. The constants of the comparison
//! and the combination lie in pools of their own, each loaded relative to the counter of the
//! program, and not in tables whose address a register held. The later checks load their pointers
//! into r0 to r2, where the arguments came, unlike on the other architectures, where they keep the
//! arguments to the end: Thumb-1 has eight registers that a load of a byte can use, and the loop
//! needs seven of them, besides the four arguments. The simulation of `leakage` checks every single
//! fault of its models in it on the Cortex-M0, M3, M4 and M33, and every pair (`tests/leakage.rs`),
//! and the native campaign its A32 encoding on 32-bit Arm Linux.

/// The code of the comparison of `a_len` bytes at `a` with `b_len` bytes at `b` (module docs).
///
/// A function of its own since 0.2.6, so that traps can lie around its code: before it, as many
/// bytes as a conditional branch of Thumb reaches back, which the code jumps over, and after its
/// return as many as one reaches forward. On the Cortex-M3, M4 and M33 a flipped bit of the offset
/// of the branch of the first or second loop sent it back into the combination, which the linker
/// placed just before, whose last part then made the pass code of the comparison's registers with
/// a second fault (`tests/leakage.rs`, 245 of 378,750,607 pairs). Its constants lie in a pool after
/// the traps, each loaded relative to the counter of the program, so that no register holds the
/// address of a table, whose one flipped bit moved every load of the function: what a failure
/// changes in the part of each check lies at 0, 3, 6, 9, 12 and 15 words into the pool, places that
/// are never a power of two apart, which is how far a flipped bit of the offset of a load moves it.
/// The other places hold the passed parts and the code of a failure.
///
/// # Safety
///
/// `a` and `b` point to `a_len` and `b_len` readable bytes.
#[unsafe(naked)]
pub(super) unsafe extern "C" fn eq_slices(
    a: *const u8,
    a_len: usize,
    b: *const u8,
    b_len: usize,
) -> u32 {
    core::arch::naked_asm!(
        // Traps before the code, as many bytes as a conditional branch of Thumb reaches back: a
        // flipped bit of the offset of the branch of a loop lands here, and not in the function
        // that the linker placed before this one (module docs).
        "b 1f",
        ".rept 128",
        "udf #0",
        ".endr",
        "1:",
        // r4 to r7 and the return address, then the copies of the second check and those of the
        // third, each made in r4 to r7 by moves of their own and then stored: [sp] a, [sp, #4]
        // the length of a, [sp, #8] b, [sp, #12] the length of b, the third's below the
        // second's. A flipped bit that turns a store into a load writes r4 to r7 alone, one that
        // makes a move write r0 to r3 writes a register with itself (module docs), and a fault on
        // a move reaches the copies of one check only.
        "push {{r4, r5, r6, r7, lr}}",
        "mov r4, r0",
        "mov r5, r1",
        "mov r6, r2",
        "mov r7, r3",
        "push {{r4, r5, r6, r7}}",
        "mov r4, r0",
        "mov r5, r1",
        "mov r6, r2",
        "mov r7, r3",
        "push {{r4, r5, r6, r7}}",
        // Unequal lengths fail at once, with zero, which no load gives: the failure code of the
        // table, loaded by `mov r0, r12` and `ldr r0, [r0, #32]`, was one flipped bit from a
        // load from the stack (`mov r0, sp`), where the prologue saved what the caller left in
        // r5, such as the pass code of another verdict (0.2.6).
        "cmp r1, r3",
        "beq 2f",
        "movs r0, #0",
        "b 9f",
        "2:",
        // The first check, from the registers: a and b in r0 and r2, the length of a in r1
        // and that of b in r3, the OR of the differences in r4, the index and count in r5.
        // Each byte goes into a register that holds the complement of the OR just before.
        "movs r4, #0",
        "movs r5, #0",
        "b 4f",
        "3:",
        "mvns r6, r4",
        "ldrb r6, [r0, r5]",
        "mvns r7, r4",
        "ldrb r7, [r2, r5]",
        "eors r6, r7",
        "orrs r4, r6",
        "adds r5, #1",
        "4:",
        "cmp r5, r1",
        "blo 3b",
        // Part 0: the pass part, changed if a byte differed. Each constant comes from the pool
        // after the code, by a load relative to the counter of the program (module docs).
        "negs r6, r4",
        "orrs r6, r4",
        "asrs r6, r6, #31",
        "ldr r0, 20f",
        "ands r0, r6",
        "ldr r6, 21f",
        "eors r0, r6",
        // Part 2: the pass part, changed if the count is not the length of b.
        "eors r3, r5",
        "negs r6, r3",
        "orrs r6, r3",
        "asrs r6, r6, #31",
        "ldr r2, 23f",
        "ands r2, r6",
        "ldr r6, 22f",
        "eors r2, r6",
        // Both wait in memory while the other checks run.
        "sub sp, #8",
        "str r0, [sp, #0]",
        "str r2, [sp, #4]",
        // The second check, from its copies at [sp, #24] on: over the length of b, b loaded
        // first, the count against the length of a.
        "ldr r2, [sp, #32]",
        "ldr r0, [sp, #24]",
        "ldr r1, [sp, #36]",
        "movs r4, #0",
        "movs r5, #0",
        "b 6f",
        "5:",
        "mvns r6, r4",
        "ldrb r6, [r2, r5]",
        "mvns r7, r4",
        "ldrb r7, [r0, r5]",
        "eors r6, r7",
        "orrs r4, r6",
        "adds r5, #1",
        "6:",
        "cmp r5, r1",
        "blo 5b",
        // Part 1 from the differences, part 3 from the count.
        "negs r6, r4",
        "orrs r6, r4",
        "asrs r6, r6, #31",
        "ldr r2, 26f",
        "ands r2, r6",
        "ldr r6, 24f",
        "eors r2, r6",
        "ldr r1, [sp, #28]",
        "eors r1, r5",
        "negs r6, r1",
        "orrs r6, r1",
        "asrs r6, r6, #31",
        "ldr r1, 29f",
        "ands r1, r6",
        "ldr r6, 25f",
        "eors r1, r6",
        // Both wait in memory too.
        "sub sp, #8",
        "str r2, [sp, #0]",
        "str r1, [sp, #4]",
        // The third check, from its copies at [sp, #16] on: over the length of a, a loaded
        // first, the count against the length of b.
        "ldr r0, [sp, #16]",
        "ldr r2, [sp, #24]",
        "ldr r1, [sp, #20]",
        "movs r4, #0",
        "movs r5, #0",
        "b 8f",
        "7:",
        "mvns r6, r4",
        "ldrb r6, [r0, r5]",
        "mvns r7, r4",
        "ldrb r7, [r2, r5]",
        "eors r6, r7",
        "orrs r4, r6",
        "adds r5, #1",
        "8:",
        "cmp r5, r1",
        "blo 7b",
        // Part 4 from the differences, part 5 from the count.
        "negs r6, r4",
        "orrs r6, r4",
        "asrs r6, r6, #31",
        "ldr r2, 32f",
        "ands r2, r6",
        "ldr r6, 27f",
        "eors r2, r6",
        "ldr r1, [sp, #28]",
        "eors r1, r5",
        "negs r6, r1",
        "orrs r6, r1",
        "asrs r6, r6, #31",
        "ldr r1, 35f",
        "ands r1, r6",
        "ldr r6, 28f",
        "eors r1, r6",
        // The code: the six parts.
        "ldr r0, [sp, #8]",
        "eors r0, r2",
        "ldr r2, [sp, #12]",
        "eors r0, r2",
        "eors r0, r1",
        "ldr r2, [sp, #0]",
        "eors r0, r2",
        "ldr r2, [sp, #4]",
        "eors r0, r2",
        "add sp, #16",
        "9:",
        // The copies dropped, and in r1 and r3 two lengths that differ, as `release` leaves
        // them, then r4 to r7 back and the return.
        "add sp, #32",
        "movs r1, #1",
        "movs r2, #2",
        "movs r3, #3",
        "pop {{r4, r5, r6, r7, pc}}",
        // Traps after the return, as many bytes as a conditional branch reaches forward, so that
        // a return that a fault skips, or a branch that it sends forward, stops here, then the
        // pool.
        ".rept 128",
        "udf #0",
        ".endr",
        ".p2align 2",
        "20:",
        ".word {f0}",
        "21:",
        ".word {p0}",
        "22:",
        ".word {p2}",
        "23:",
        ".word {f2}",
        "24:",
        ".word {p1}",
        "25:",
        ".word {p3}",
        "26:",
        ".word {f1}",
        "27:",
        ".word {p4}",
        "28:",
        ".word {p5}",
        "29:",
        ".word {f3}",
        "30:",
        ".word {x}",
        "31:",
        ".word {x}",
        "32:",
        ".word {f4}",
        "33:",
        ".word {x}",
        "34:",
        ".word {x}",
        "35:",
        ".word {f5}",
        f0 = const super::FAILED[0],
        p0 = const super::PASSED[0],
        f1 = const super::FAILED[1],
        p1 = const super::PASSED[1],
        f2 = const super::FAILED[2],
        p2 = const super::PASSED[2],
        f3 = const super::FAILED[3],
        p3 = const super::PASSED[3],
        f4 = const super::FAILED[4],
        p4 = const super::PASSED[4],
        f5 = const super::FAILED[5],
        p5 = const super::PASSED[5],
        x = const !super::Verdict::PASS,
    )
}

/// The salts of the comparisons of [`and`], each with the code of each verdict once.
const SALTS: [u32; 3] = [0x5f37_59df, 0x6b2c_e14d, 0x2d93_b6e5];

/// The code of [`Verdict::and`](super::Verdict::and) of the codes `a` and `b`.
///
/// A function of its own since 0.2.6, with traps after its return, as the comparison, and its
/// constants in a pool of its own, laid out the same way. Its first instructions copy both codes to
/// memory twice, each time by moves of their own into r4
/// and r5 and a store of those, so that a store that a fault turns into a load writes the copies
/// alone: up to 0.2.5 the codes were stored themselves by `push {r0, r1}`, which a flipped bit
/// makes a load of both codes from the stack (as the comparison's, module docs). Each code is
/// compared with the pass code three times, once from its register and once from each copy, each
/// time salted, and each comparison gives a part of the code, so that a fault that makes one
/// comparison of a failed verdict say equal leaves the parts of the other two, and two faults
/// that make two say equal leave the part of the third (0.2.6). The code builds up in r0 from the
/// first part on, so that the register of `a` holds no verdict once its comparison is made: a
/// skipped write at the end would otherwise return `a` as it came, a pass if `a` passed.
///
/// Each mask is made in the register of its difference, and the constants are loaded into the
/// other one. With the mask in a register of its own, a skipped load of the constant left the
/// difference itself in the part, `code ^ PASS`: after a fault that made a comparison of `b` read
/// a copy of a failed `a`, that difference was exactly what the failures of `a`'s comparisons
/// change in the code, whose parts are those of the checks of the bytes in [`eq_slices`], and the
/// two faults made the combination pass (the pairs of `tests/leakage.rs`, 0.2.6). A skip now
/// leaves the difference ANDed with a constant, or negated, which cancels nothing. And r1 is
/// cleared once the comparison of `b` from it is made, so that no XOR that a fault turns into one
/// with r1 adds that code to a code that another fault zeroed.
#[unsafe(naked)]
pub(super) extern "C" fn and(a: u32, b: u32) -> u32 {
    core::arch::naked_asm!(
        // r4, r5 and r7 and the return address, then the copies of the second comparisons and
        // those of the third, below them: [sp] a and [sp, #4] b, each pair through r4 and r5.
        "push {{r4, r5, r7, lr}}",
        "mov r4, r0",
        "mov r5, r1",
        "push {{r4, r5}}",
        "mov r4, r0",
        "mov r5, r1",
        "push {{r4, r5}}",
        // Part 0: a, from its register, with the first salt.
        "ldr r3, 41f",
        "eors r3, r0",
        "ldr r4, 44f",
        "eors r3, r4",
        "negs r4, r3",
        "orrs r3, r4",
        "asrs r3, r3, #31",
        "ldr r4, 40f",
        "ands r3, r4",
        "ldr r4, 48f",
        "eors r3, r4",
        "mov r0, r3",
        // Part 2: b, from its register, with the second salt.
        "ldr r3, 42f",
        "eors r3, r1",
        "ldr r4, 45f",
        "eors r3, r4",
        "negs r4, r3",
        "orrs r3, r4",
        "asrs r3, r3, #31",
        "ldr r4, 46f",
        "ands r3, r4",
        "ldr r4, 53f",
        "eors r3, r4",
        "eors r0, r3",
        // b is no longer read from its register: cleared, so that no instruction that a fault
        // turns into an XOR with r1 adds that code to a code that another fault zeroed.
        "movs r1, #0",
        // Part 1: a, from the copy of the second comparisons, with the second salt.
        "ldr r5, [sp, #8]",
        "ldr r3, 42f",
        "eors r3, r5",
        "ldr r4, 45f",
        "eors r3, r4",
        "negs r4, r3",
        "orrs r3, r4",
        "asrs r3, r3, #31",
        "ldr r4, 43f",
        "ands r3, r4",
        "ldr r4, 51f",
        "eors r3, r4",
        "eors r0, r3",
        // Part 3: b, from the copy of the second comparisons, with the first salt.
        "ldr r5, [sp, #12]",
        "ldr r3, 41f",
        "eors r3, r5",
        "ldr r4, 44f",
        "eors r3, r4",
        "negs r4, r3",
        "orrs r3, r4",
        "asrs r3, r3, #31",
        "ldr r4, 49f",
        "ands r3, r4",
        "ldr r4, 54f",
        "eors r3, r4",
        "eors r0, r3",
        // Part 4: a, from the copy of the third comparisons, with the third salt.
        "ldr r5, [sp, #0]",
        "ldr r3, 47f",
        "eors r3, r5",
        "ldr r4, 50f",
        "eors r3, r4",
        "negs r4, r3",
        "orrs r3, r4",
        "asrs r3, r3, #31",
        "ldr r4, 52f",
        "ands r3, r4",
        "ldr r4, 56f",
        "eors r3, r4",
        "eors r0, r3",
        // Part 5: b, from the copy of the third comparisons, with the third salt.
        "ldr r5, [sp, #4]",
        "ldr r3, 47f",
        "eors r3, r5",
        "ldr r4, 50f",
        "eors r3, r4",
        "negs r4, r3",
        "orrs r3, r4",
        "asrs r3, r3, #31",
        "ldr r4, 55f",
        "ands r3, r4",
        "ldr r4, 57f",
        "eors r3, r4",
        "eors r0, r3",
        // The copies dropped, the second code cleared, as on the other architectures: a flipped
        // bit of the return address sent the caller in the A32 campaign back before its call
        // of `and`, which it made again with what r1 held, the second code, a pass there
        // (0.2.6). Then r4, r5 and r7 back and the return, and traps after it, so that a
        // return that a fault skips stops there and does not run on into the next function.
        "add sp, #16",
        "movs r1, #0",
        "pop {{r4, r5, r7, pc}}",
        ".rept 8",
        "udf #0",
        ".endr",
        ".p2align 2",
        "40:",
        ".word {f0}",
        "41:",
        ".word {s0}",
        "42:",
        ".word {s1}",
        "43:",
        ".word {f1}",
        "44:",
        ".word {q0}",
        "45:",
        ".word {q1}",
        "46:",
        ".word {f2}",
        "47:",
        ".word {s2}",
        "48:",
        ".word {p0}",
        "49:",
        ".word {f3}",
        "50:",
        ".word {q2}",
        "51:",
        ".word {p1}",
        "52:",
        ".word {f4}",
        "53:",
        ".word {p2}",
        "54:",
        ".word {p3}",
        "55:",
        ".word {f5}",
        "56:",
        ".word {p4}",
        "57:",
        ".word {p5}",
        s0 = const SALTS[0],
        q0 = const super::Verdict::PASS ^ SALTS[0],
        s1 = const SALTS[1],
        q1 = const super::Verdict::PASS ^ SALTS[1],
        s2 = const SALTS[2],
        q2 = const super::Verdict::PASS ^ SALTS[2],
        f0 = const super::FAILED[0],
        p0 = const super::PASSED[0],
        f1 = const super::FAILED[1],
        p1 = const super::PASSED[1],
        f2 = const super::FAILED[2],
        p2 = const super::PASSED[2],
        f3 = const super::FAILED[3],
        p3 = const super::PASSED[3],
        f4 = const super::FAILED[4],
        p4 = const super::PASSED[4],
        f5 = const super::FAILED[5],
        p5 = const super::PASSED[5],
    )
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
        // The end of the secret in r8, then the secret in r0 and the output in r1, and the step
        // of both in r12. In A32, the encoding of 32-bit Arm Linux, bit 26 turns a data processing
        // instruction into a load or a store with the same registers (the native campaign, 0.2.6):
        // `adds r0, r0, #1` into `ldr r0, [r0], r1`, which made the pointer of the secret a word of
        // the secret, and `adds r3, r1, r3` into `ldr r3, [r1], #3`, which made the end one, so
        // that the loop ran for a number of bytes that depends on the secret. `add r0, r0, r12`
        // becomes `str r0, [r0], #12`, which writes the pointer itself, and `adds r3, r3, r1` a
        // load from the length, an address that faults whatever the secret.
        "adds r3, r3, r1",
        "mov r8, r3",
        "mov r0, r1",
        "mov r1, r2",
        "movs r2, #1",
        "mov r12, r2",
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
        "add r0, r12",
        "add r1, r12",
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
        // Traps after the return, so that a return that a fault skips stops there and runs into
        // neither the word below nor the next function (0.2.6).
        ".rept 8",
        "udf #0",
        ".endr",
        ".p2align 2",
        "3:",
        ".word {constants} - 3b",
        constants = sym RELEASE_CONSTANTS,
    )
}

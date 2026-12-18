//! [`eq_slices`](super::eq_slices), [`Verdict::and`](super::Verdict::and) and
//! [`release`](super::release) in assembly for RV32, so that no single flipped bit of an instruction
//! makes the first two pass or lets the secret out of the third, which compiled code cannot rule
//! out. The combination and the release are described at their functions below.
//!
//! In the compiled code, which kept the copies of both checks in registers, a flipped bit of the
//! register of an OR into the differences of the first check wrote the difference into a pointer of
//! the second, which then compared other bytes, equal ones (the simulation found it on the Hazard3
//! build, on random strings). Here the copies of the second check wait in memory, stored before
//! anything else, while the first runs on the registers that the arguments came in, and the second
//! loads its own from memory. Each register that a byte is loaded into holds all ones just before,
//! and the checks compare whole registers, so that a load that a flipped bit turns into another
//! instruction leaves a value that no byte equals, and `lbu` is one bit from no store. The parts
//! of the code are those of [`arm`](super::arm), at the same places in a table of their own.

/// The parts of the code and the code of a failure, at the places of the table of the Arm version:
/// what a failure changes in the part of each check at 0, 3, 5 and 6, which differ from each other
/// in two bits, so that a flipped bit of the offset of a load cannot make the change of one check
/// cancel out that of the other.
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
    // the constants, and the block's own 32 bytes of stack, which it frees again. The registers
    // that it writes are outputs or clobbers.
    unsafe {
        core::arch::asm!(
            // The copies of the second check, stored first: a, the length of a, b, the length
            // of b.
            "addi sp, sp, -32",
            "sw a0, 0(sp)",
            "sw a1, 4(sp)",
            "sw a2, 8(sp)",
            "sw a3, 12(sp)",
            // Unequal lengths fail at once.
            "bne a1, a3, 8f",
            // The first check: a and b in a0 and a2, the length of a in a1, the OR of the
            // differences in t0, the index and count in t1, all ones in t2, which each register
            // that a byte is loaded into holds just before.
            "li t0, 0",
            "li t1, 0",
            "li t2, -1",
            "j 2f",
            "1:",
            "add t5, a0, t1",
            "mv t3, t2",
            "lbu t3, 0(t5)",
            "add t6, a2, t1",
            "mv t4, t2",
            "lbu t4, 0(t6)",
            "xor t3, t3, t4",
            "or t0, t0, t3",
            "addi t1, t1, 1",
            "2:",
            "bltu t1, a1, 1b",
            // Part 0: the pass part, changed if a byte differed.
            "neg t3, t0",
            "or t3, t3, t0",
            "srai t3, t3, 31",
            "lw t4, 0(a4)",
            "and t4, t4, t3",
            "lw t5, 4(a4)",
            "xor t4, t4, t5",
            // Part 2: the pass part, changed if the count is not the length of b.
            "xor t3, t1, a3",
            "neg t5, t3",
            "or t5, t5, t3",
            "srai t5, t5, 31",
            "lw t3, 12(a4)",
            "and t3, t3, t5",
            "lw t5, 8(a4)",
            "xor t3, t3, t5",
            // Both wait in memory while the second check runs.
            "sw t4, 16(sp)",
            "sw t3, 20(sp)",
            // The second check, from the copies: over the length of b, b loaded first, the count
            // against the length of a.
            "lw a2, 8(sp)",
            "lw a0, 0(sp)",
            "lw a1, 12(sp)",
            "li t0, 0",
            "li t1, 0",
            "j 4f",
            "3:",
            "add t5, a2, t1",
            "mv t3, t2",
            "lbu t3, 0(t5)",
            "add t6, a0, t1",
            "mv t4, t2",
            "lbu t4, 0(t6)",
            "xor t3, t3, t4",
            "or t0, t0, t3",
            "addi t1, t1, 1",
            "4:",
            "bltu t1, a1, 3b",
            // Part 1 from the differences, part 3 from the count.
            "neg t3, t0",
            "or t3, t3, t0",
            "srai t3, t3, 31",
            "lw t4, 20(a4)",
            "and t4, t4, t3",
            "lw t5, 16(a4)",
            "xor t4, t4, t5",
            "lw t3, 4(sp)",
            "xor t3, t3, t1",
            "neg t5, t3",
            "or t5, t5, t3",
            "srai t5, t5, 31",
            "lw t3, 24(a4)",
            "and t3, t3, t5",
            "lw t5, 28(a4)",
            "xor t3, t3, t5",
            // The code: the four parts, into a0.
            "lw a0, 16(sp)",
            "xor a0, a0, t4",
            "lw t4, 20(sp)",
            "xor a0, a0, t4",
            "xor a0, a0, t3",
            "j 9f",
            "8:",
            "lw a0, 32(a4)",
            "9:",
            "addi sp, sp, 32",
            inout("a0") a.as_ptr() => code,
            inout("a1") a.len() => _,
            inout("a2") b.as_ptr() => _,
            inout("a3") b.len() => _,
            in("a4") CONSTANTS.as_ptr(),
            out("t0") _,
            out("t1") _,
            out("t2") _,
            out("t3") _,
            out("t4") _,
            out("t5") _,
            out("t6") _,
            options(readonly),
        );
    }
    code
}

/// The constants of [`and`]: two salts with the pass code salted by each, then the parts of the
/// code, with what a failure changes in them, at the places of the table of the Arm version. The
/// table holds no pass code itself.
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

/// The code of [`Verdict::and`](super::Verdict::and) of the codes `a` and `b`, which arrive in a0
/// and a1, as the Arm version makes it: each code compared with the pass code twice, once from a
/// register and once from a copy in memory, each time salted, each comparison giving a part of the
/// code, which builds up in a0.
///
/// The first two instructions copy `a` twice, into t2 for its comparison from a register and into
/// t3 for its copy in memory, so that no single flipped bit gives both comparisons of `a` another
/// value: with one move, `mv t2, a0` flipped into `mv t2, a1` gave both the code of `b`. The third
/// leaves a failure in a0, so that an instruction that a flipped bit turns into a jump past the
/// parts returns that failure and not `a`, which may have passed, and no flipped bit of the two
/// moves before it makes a jump of them. Nothing in the block writes t2, t3 or a1 again before its
/// end: a flipped bit that turned an instruction of the last part into a branch back to the start
/// ran it again with the code of `b` in t2, where the first version loaded the copies, and all
/// four comparisons saw `b`. Each place of a copy holds a failure before the copy.
#[inline(always)]
pub(super) fn and(a: u32, b: u32) -> u32 {
    let code: u32;
    // SAFETY: the block loads only the constants and its own copies on the stack, and takes 16
    // bytes of stack of its own, which it frees again. The registers that it writes are outputs or
    // clobbers.
    unsafe {
        core::arch::asm!(
            // The copies of a, each register zero first: both comparisons of a read copies, and
            // with a skip of both moves they read what the caller left there, which passed with
            // the pass code of another verdict.
            "li t2, 0",
            "li t3, 0",
            "mv t2, a0",
            "mv t3, a0",
            "li a0, 0",
            // The copies: 0(sp) a and 4(sp) b, each place holding zero first.
            "addi sp, sp, -16",
            "sw zero, 0(sp)",
            "sw t3, 0(sp)",
            "sw zero, 4(sp)",
            "sw a1, 4(sp)",
            // Part 0: a, from t2, with the first salt, into a0.
            "lw t0, 0(a2)",
            "xor t0, t0, t2",
            "lw t1, 4(a2)",
            "xor t0, t0, t1",
            "neg t1, t0",
            "or t1, t1, t0",
            "srai t1, t1, 31",
            "lw t0, 16(a2)",
            "and t0, t0, t1",
            "lw t1, 20(a2)",
            "xor a0, t0, t1",
            // Part 2: b, from its register, with the second salt.
            "lw t0, 8(a2)",
            "xor t0, t0, a1",
            "lw t1, 12(a2)",
            "xor t0, t0, t1",
            "neg t1, t0",
            "or t1, t1, t0",
            "srai t1, t1, 31",
            "lw t0, 28(a2)",
            "and t0, t0, t1",
            "lw t1, 24(a2)",
            "xor t0, t0, t1",
            "xor a0, a0, t0",
            // Part 1: a, from its copy, with the second salt.
            "lw t4, 0(sp)",
            "lw t0, 8(a2)",
            "xor t0, t0, t4",
            "lw t1, 12(a2)",
            "xor t0, t0, t1",
            "neg t1, t0",
            "or t1, t1, t0",
            "srai t1, t1, 31",
            "lw t0, 36(a2)",
            "and t0, t0, t1",
            "lw t1, 32(a2)",
            "xor t0, t0, t1",
            "xor a0, a0, t0",
            // Part 3: b, from its copy, with the first salt.
            "lw t4, 4(sp)",
            "lw t0, 0(a2)",
            "xor t0, t0, t4",
            "lw t1, 4(a2)",
            "xor t0, t0, t1",
            "neg t1, t0",
            "or t1, t1, t0",
            "srai t1, t1, 31",
            "lw t0, 40(a2)",
            "and t0, t0, t1",
            "lw t1, 44(a2)",
            "xor t0, t0, t1",
            "xor a0, a0, t0",
            // Neither code nor a copy left in a register.
            "li a1, 0",
            "li t2, 0",
            "li t3, 0",
            "li t4, 0",
            "addi sp, sp, 16",
            inout("a0") a => code,
            inout("a1") b => _,
            in("a2") AND_CONSTANTS.as_ptr(),
            out("t0") _,
            out("t1") _,
            out("t2") _,
            out("t3") _,
            out("t4") _,
            options(readonly),
        );
    }
    code
}

/// The constants of [`release`], as on x86-64: for each of the four masks the pass code salted and
/// the salt, so that no table holds the pass code and no two masks share a constant.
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

/// [`release`](super::release): the bytes of `secret` to `out` if `code` is the pass code, zeros if
/// it is not. The lengths are equal.
///
/// As on x86-64: four copies of the code in registers, each cleared first, then four masks, each
/// made in place from its copy with constants of its own, all before the first byte is loaded, the
/// pointers moving to the end of the secret. No register holds the pass code: in a first version,
/// which compared four copies on the stack with the pass code in t6, a flipped bit of the
/// destination of the load of a copy into a5 loaded it into t6, and all four masks opened (15
/// faults in the simulation). Each byte is in a4 only, whose numbers by one bit, a5, a2, a0, t1 and
/// t5, hold the masks and a scratch value that the loop does not read, none of them an address, an
/// index or a count, and none a register that a call preserves: a flipped bit of the destination
/// of the load writes the byte where nothing reads it as an address and the caller finds nothing
/// of it. Of the registers that a call may clobber, only a4 and a5 have no neighbour by one bit
/// among those that it preserves, the stack pointer, the global and thread pointers and s0 to s11.
#[inline(always)]
pub(super) fn release(code: u32, secret: &[u8], out: &mut [u8]) {
    // SAFETY: the loads read `secret` below its length and the constants, and the stores write
    // `out` below its length, which is the same (the caller checks it). The block uses no stack.
    // The registers that it writes are outputs or clobbers.
    unsafe {
        core::arch::asm!(
            // No compressed instructions: `c.and a4, a0` is one bit from `c.beqz a4`, a branch on
            // whether the byte of the secret is zero. And no `addi` on the pointers, which is one
            // bit from `lb`: `addi a1, a1, 1` would load a byte of the secret into the pointer.
            // They move by `add` from t2, which holds 1 and is not one bit from a4.
            ".option push",
            ".option norvc",
            // The end of the secret in t3.
            "add t3, a1, a2",
            // The copies of the code: a0 itself, a5, a2 and t1, each cleared first.
            "li a5, 0",
            "li a2, 0",
            "li t1, 0",
            "mv a5, a0",
            "mv a2, a0",
            "mv t1, a0",
            // The masks, in place: all ones for the pass code and zero otherwise, each from the
            // difference with its two constants, its sign spread, with t5 as scratch.
            "lw t5, 0(t4)",
            "xor a0, a0, t5",
            "lw t5, 4(t4)",
            "xor a0, a0, t5",
            "neg t5, a0",
            "or a0, a0, t5",
            "srai a0, a0, 31",
            "not a0, a0",
            "lw t5, 8(t4)",
            "xor a5, a5, t5",
            "lw t5, 12(t4)",
            "xor a5, a5, t5",
            "neg t5, a5",
            "or a5, a5, t5",
            "srai a5, a5, 31",
            "not a5, a5",
            "lw t5, 16(t4)",
            "xor a2, a2, t5",
            "lw t5, 20(t4)",
            "xor a2, a2, t5",
            "neg t5, a2",
            "or a2, a2, t5",
            "srai a2, a2, 31",
            "not a2, a2",
            "lw t5, 24(t4)",
            "xor t1, t1, t5",
            "lw t5, 28(t4)",
            "xor t1, t1, t5",
            "neg t5, t1",
            "or t1, t1, t5",
            "srai t1, t1, 31",
            "not t1, t1",
            "li t2, 1",
            "j 2f",
            "1:",
            // The byte, in a4 only.
            "lbu a4, 0(a1)",
            "and a4, a4, a0",
            "and a4, a4, a5",
            "and a4, a4, a2",
            "and a4, a4, t1",
            "sb a4, 0(a3)",
            "add a1, a1, t2",
            "add a3, a3, t2",
            "2:",
            "bltu a1, t3, 1b",
            // a0 to a3 left with 0, 1, 2 and 3: no pointer to the secret or the output, two
            // lengths that differ and a code that is no pass, as in the Arm version.
            "li a0, 0",
            "li a1, 1",
            "li a2, 2",
            "li a3, 3",
            "li a5, 0",
            "li t1, 0",
            ".option pop",
            inout("a0") code => _,
            inout("a1") secret.as_ptr() => _,
            inout("a2") secret.len() => _,
            inout("a3") out.as_mut_ptr() => _,
            in("t4") RELEASE_CONSTANTS.as_ptr(),
            out("a4") _,
            out("a5") _,
            out("t1") _,
            out("t2") _,
            out("t3") _,
            out("t5") _,
            options(nostack),
        );
    }
}

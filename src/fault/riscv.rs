//! [`eq_slices`](super::eq_slices) in assembly for RV32, so that no single flipped bit of an
//! instruction makes it pass, which the compiled code could not rule out.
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

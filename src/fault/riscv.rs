//! [`eq_slices`](super::eq_slices), [`Verdict::and`](super::Verdict::and) and
//! [`release`](super::release) in assembly for RV32, so that no single flipped bit of an instruction
//! makes the first two pass or lets the secret out of the third, which compiled code cannot rule
//! out. The combination and the release are described at their functions below.
//!
//! In the compiled code, which kept the copies of both checks in registers, a flipped bit of the
//! register of an OR into the differences of the first check wrote the difference into a pointer of
//! the second, which then compared other bytes, equal ones (the simulation found it on the Hazard3
//! build, on random strings). Here the copies of the second check and those of the third wait in
//! memory, stored before anything else, while the first runs on the registers that the arguments
//! came in, and the other two load their own from memory. Each register that a byte is loaded into
//! holds all ones just before, and the checks compare whole registers, so that a load that a
//! flipped bit turns into another instruction leaves a value that no byte equals, and `lbu` is one
//! bit from no store.
//!
//! Since 0.2.6 the second and third checks load their pointers and lengths into a5 to a7, so that
//! a0 to a3 keep the arguments to the end: on RV32 the pairs of faults that made the comparison
//! pass flipped a bit of a pointer as a later check stored or loaded it, and a bit of the offset of
//! the branch of a loop, which jumped back among the stores of the copies, which then ran again
//! from the registers into which that check had loaded the faulted pointer, and all three checks
//! compared it (144 of 680,764,189 pairs). The constants are immediates, made by `lui` and `addi`
//! where they are used, and not words of a table whose address a register held: a flipped bit of
//! that address made every part of other words. And the six places of the parts hold what their
//! checks give when they fail before the lengths are tested, so that unequal lengths go straight to
//! the making of the code, from those six words alone: a flipped bit of the offset of the branch of
//! that failure landed in the making of the code, and with a second fault the registers of the last
//! parts, which held what the caller left, made the pass code (26 of 947,587 pairs).

/// The code of the comparison of `a` and `b` (module docs).
#[inline(always)]
pub(super) fn eq_slices(a: &[u8], b: &[u8]) -> u32 {
    let code: u32;
    // SAFETY: the loads read `a` and `b` below their lengths, which are equal when the loops run,
    // and the block's own 64 bytes of stack, which it frees again. The registers that it writes
    // are outputs or clobbers.
    unsafe {
        core::arch::asm!(
            "addi sp, sp, -64",
            // Every word of the frame zero first, from the lowest up, and the words at 0 and 32 a
            // second time, three stores later: a flipped bit 15 makes the compressed store of zero
            // at 12 a load of the word at 0 into a2, the pointer of b, and the one at 44 a load of
            // the word at 32, and one skipped store must not leave what lay there before (0.2.7: a
            // skip of the store at 32 and the load at 44 made all three checks compare a with
            // itself, a pointer to it lying below the stack pointer).
            "sw zero, 0(sp)",
            "sw zero, 4(sp)",
            "sw zero, 8(sp)",
            "sw zero, 0(sp)",
            "sw zero, 12(sp)",
            "sw zero, 16(sp)",
            "sw zero, 20(sp)",
            "sw zero, 24(sp)",
            "sw zero, 28(sp)",
            "sw zero, 32(sp)",
            "sw zero, 36(sp)",
            "sw zero, 40(sp)",
            "sw zero, 32(sp)",
            "sw zero, 44(sp)",
            "sw zero, 48(sp)",
            "sw zero, 52(sp)",
            "sw zero, 56(sp)",
            "sw zero, 60(sp)",
            "sw a0, 0(sp)",
            "sw a1, 4(sp)",
            "sw a2, 8(sp)",
            "sw a3, 12(sp)",
            "sw a0, 16(sp)",
            "sw a1, 20(sp)",
            "sw a2, 24(sp)",
            "sw a3, 28(sp)",
            // The parts as their checks fail them, before the test of the lengths (module docs).
            "li t0, {x0}",
            "sw t0, 32(sp)",
            "li t0, {x2}",
            "sw t0, 36(sp)",
            "li t0, {x1}",
            "sw t0, 40(sp)",
            "li t0, {x3}",
            "sw t0, 44(sp)",
            "li t0, {x4}",
            "sw t0, 48(sp)",
            "li t0, {x5}",
            "sw t0, 52(sp)",
            // Unequal lengths: straight to the making of the code, from the failed parts.
            "bne a1, a3, 7f",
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
            "li t4, {f0}",
            "and t4, t4, t3",
            "li t5, {p0}",
            "xor t4, t4, t5",
            // Part 2: the pass part, changed if the count is not the length of b.
            "xor t3, t1, a3",
            "neg t5, t3",
            "or t5, t5, t3",
            "srai t5, t5, 31",
            "li t3, {f2}",
            "and t3, t3, t5",
            "li t5, {p2}",
            "xor t3, t3, t5",
            // Both wait in memory while the other checks run.
            "sw t4, 32(sp)",
            "sw t3, 36(sp)",
            // The second check, from its copies, in a5 to a7, so that the registers of the
            // arguments keep them to the end (module docs): over the length of b, b loaded first,
            // the count against the length of a.
            "lw a7, 8(sp)",
            "lw a5, 0(sp)",
            "lw a6, 12(sp)",
            "li t0, 0",
            "li t1, 0",
            "j 4f",
            "3:",
            "add t5, a7, t1",
            "mv t3, t2",
            "lbu t3, 0(t5)",
            "add t6, a5, t1",
            "mv t4, t2",
            "lbu t4, 0(t6)",
            "xor t3, t3, t4",
            "or t0, t0, t3",
            "addi t1, t1, 1",
            "4:",
            "bltu t1, a6, 3b",
            // Part 1 from the differences, part 3 from the count.
            "neg t3, t0",
            "or t3, t3, t0",
            "srai t3, t3, 31",
            "li t4, {f1}",
            "and t4, t4, t3",
            "li t5, {p1}",
            "xor t4, t4, t5",
            "lw t3, 4(sp)",
            "xor t3, t3, t1",
            "neg t5, t3",
            "or t5, t5, t3",
            "srai t5, t5, 31",
            "li t3, {f3}",
            "and t3, t3, t5",
            "li t5, {p3}",
            "xor t3, t3, t5",
            // Both wait in memory too.
            "sw t4, 40(sp)",
            "sw t3, 44(sp)",
            // The third check, from its copies, in a5 to a7 too: over the length of a, a loaded
            // first, the count against the length of b.
            "lw a5, 16(sp)",
            "lw a7, 24(sp)",
            "lw a6, 20(sp)",
            "li t0, 0",
            "li t1, 0",
            "j 6f",
            "5:",
            "add t5, a5, t1",
            "mv t3, t2",
            "lbu t3, 0(t5)",
            "add t6, a7, t1",
            "mv t4, t2",
            "lbu t4, 0(t6)",
            "xor t3, t3, t4",
            "or t0, t0, t3",
            "addi t1, t1, 1",
            "6:",
            "bltu t1, a6, 5b",
            // Part 4 from the differences, part 5 from the count.
            "neg t3, t0",
            "or t3, t3, t0",
            "srai t3, t3, 31",
            "li t4, {f4}",
            "and t4, t4, t3",
            "li t5, {p4}",
            "xor t4, t4, t5",
            "lw t3, 28(sp)",
            "xor t3, t3, t1",
            "neg t5, t3",
            "or t5, t5, t3",
            "srai t5, t5, 31",
            "li t3, {f5}",
            "and t3, t3, t5",
            "li t5, {p5}",
            "xor t3, t3, t5",
            "sw t4, 48(sp)",
            "sw t3, 52(sp)",
            // The code: the six parts, from the frame alone, into a0, then XORed with EXIT: the
            // passing parts XOR to the pass code XORed with EXIT, which part 0 holds, so that a
            // pass code that two faults put into the code by an XOR, after zeroing what was built,
            // comes out XORed with EXIT, and the instruction reads no other register (0.2.7).
            "7:",
            "lw a0, 32(sp)",
            "lw t4, 36(sp)",
            "xor a0, a0, t4",
            "lw t4, 40(sp)",
            "xor a0, a0, t4",
            "lw t4, 44(sp)",
            "xor a0, a0, t4",
            "lw t4, 48(sp)",
            "xor a0, a0, t4",
            "lw t4, 52(sp)",
            "xor a0, a0, t4",
            "xori a0, a0, {exit}",
            "addi sp, sp, 64",
            f0 = const super::FAILED[0] as i32,
            p0 = const (super::PASSED[0] ^ EXIT as u32) as i32,
            x0 = const (super::PASSED[0] ^ EXIT as u32 ^ super::FAILED[0]) as i32,
            f1 = const super::FAILED[1] as i32,
            p1 = const super::PASSED[1] as i32,
            x1 = const (super::PASSED[1] ^ super::FAILED[1]) as i32,
            f2 = const super::FAILED[2] as i32,
            p2 = const super::PASSED[2] as i32,
            x2 = const (super::PASSED[2] ^ super::FAILED[2]) as i32,
            f3 = const super::FAILED[3] as i32,
            p3 = const super::PASSED[3] as i32,
            x3 = const (super::PASSED[3] ^ super::FAILED[3]) as i32,
            f4 = const super::FAILED[4] as i32,
            p4 = const super::PASSED[4] as i32,
            x4 = const (super::PASSED[4] ^ super::FAILED[4]) as i32,
            f5 = const super::FAILED[5] as i32,
            p5 = const super::PASSED[5] as i32,
            x5 = const (super::PASSED[5] ^ super::FAILED[5]) as i32,
            exit = const EXIT,
            inout("a0") a.as_ptr() => code,
            inout("a1") a.len() => _,
            inout("a2") b.as_ptr() => _,
            inout("a3") b.len() => _,
            out("a5") _,
            out("a6") _,
            out("a7") _,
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

/// The salts of the comparisons of [`and`], each with the code of each verdict once.
const SALTS: [u32; 3] = [0x5f37_59df, 0x6b2c_e14d, 0x2d93_b6e5];

/// What [`and`] XORs both codes with first, the immediate of `xori`, so that no register or word of
/// the frame holds a code as it came (0.2.7, [`and`]).
const ENTRY: i32 = -2048;

/// What [`eq_slices`] and [`and`] XOR their code with last, the immediate of `xori`. Part 0 holds
/// it, so that their passing parts XOR to the pass code XORed with it (0.2.7, [`and`]).
const EXIT: i32 = 817;

/// The code of [`Verdict::and`](super::Verdict::and) of the codes `a` and `b`, which arrive in a0
/// and a1, as the Arm version makes it: each code compared with the pass code three times, once
/// from a register and once from each of two copies in memory, each time salted, each comparison
/// giving a part of the code, which builds up in a0.
///
/// The first instructions copy `a` three times, into t2 for its comparison from a register and into
/// t3 and t4 for its copies in memory, and `b` three times, into t5 and t6 for its copies and into
/// a1 itself last, each by an XOR of its own with [`ENTRY`] (since 0.2.7), so that no single
/// flipped bit gives two comparisons of a code another value: with one move, `mv t2, a0` flipped
/// into `mv t2, a1` gave both the code of `b`. The next leaves a failure in a0, so that an
/// instruction that a flipped bit turns into a jump past the parts returns that failure and not
/// `a`, which may have passed, and no flipped bit of the moves before it makes a jump of them.
/// Nothing in the block writes t2, t3 or a1 again before its end but with zero: a flipped bit that
/// turned an instruction of the last part into a branch back to the start ran it again with the
/// code of `b` in t2, where the first version loaded the copies, and all four comparisons saw `b`,
/// and zero fails every comparison of such a run. Each of them is zero once its comparison is made,
/// or once it is stored, so that no instruction that a fault turns into one that reads it adds that
/// code to a code that another fault zeroed: with a1 left to the end, a flipped bit made the last
/// XOR one with a1, the second code, a pass, in place of the code built so far (0.2.6, the pairs of
/// `tests/leakage.rs`). Each place of a copy holds a failure before the copy. Each mask is made in
/// the register of its difference, t0, as on 32-bit Arm, whose docs give the reason, and the
/// constants are immediates, as in the comparison.
///
/// Since 0.2.7, as on 32-bit Arm, whose docs give the pairs of faults behind it: no register and
/// no word of the frame holds a code as it came, each comparison subtracts the salted pass code,
/// XORed with `ENTRY`, from the salted copy, so that the difference of a failed code is no XOR of
/// what failures change in the parts, and the code is XORed with [`EXIT`] last, by `xori`, which
/// reads no other register, whose immediate part 0 holds. A pair of skips that left the caller's
/// pass code in t2 to t4, the zeroing and then the moves, passed all three comparisons of `a`.
#[inline(always)]
pub(super) fn and(a: u32, b: u32) -> u32 {
    let code: u32;
    // SAFETY: the block takes 144 bytes of stack of its own, which it frees again. The registers
    // that it writes are outputs or clobbers.
    unsafe {
        core::arch::asm!(
            // The copies of a, in t2 to t4, and those of b, in t5, t6 and its own register last,
            // each register zero first and each copy made by an XOR of its own with ENTRY: no
            // register and no word of the frame holds a code as it came from then on, nor does a
            // comparison take one for a pass, so that what a caller left, such as the pass code of
            // another verdict, passes none, after a skip of the zeroing and one of the XORs as well
            // (0.2.7: all three comparisons of a passed with the caller's pass code after two skips
            // of moves). A flipped bit of the register that an XOR reads reaches one copy: b's
            // copies made after the XOR of a1 itself were a1 read once, which a flip that made it
            // read a0 made a's for all three (0.2.7, before release).
            "li t2, 0",
            "li t3, 0",
            "li t4, 0",
            "li t5, 0",
            "li t6, 0",
            "xori t2, a0, {entry}",
            "xori t3, a0, {entry}",
            "xori t4, a0, {entry}",
            "xori t5, a1, {entry}",
            "xori t6, a1, {entry}",
            "xori a1, a1, {entry}",
            "li a0, 0",
            // A frame of 144 bytes: the copies of the second comparisons, 0(sp) a and 4(sp) b, and
            // of the third, 8(sp) a and 16(sp) b, each place holding zero first, and 12(sp) zero,
            // which a flipped bit 0 of an `xor` whose first source is an even register loads as
            // `c.lwsp`. Where it is an odd one, as in each `xor` below, the bit makes `c.swsp a2`,
            // a store into the frame, at 136(sp) for the code in a0 and 68(sp) for t0, words that
            // nothing reads: with the code as the first source, it loaded 12(sp) into a0, which
            // with a skip of the store that zeroes 12(sp), a second fault, was what lay there
            // before, a pass with the pass code left below the stack pointer (0.2.6, the pairs of
            // `tests/leakage.rs`).
            "addi sp, sp, -144",
            "sw zero, 0(sp)",
            "sw t3, 0(sp)",
            "sw zero, 4(sp)",
            "sw t5, 4(sp)",
            "sw zero, 8(sp)",
            "sw t4, 8(sp)",
            "sw zero, 12(sp)",
            "sw zero, 16(sp)",
            "sw t6, 16(sp)",
            "sw zero, 20(sp)",
            "sw zero, 24(sp)",
            "sw zero, 28(sp)",
            // Each register of a code zero once its comparison is made, or once it is stored, so
            // that no instruction that a fault turns into one that reads it adds that code to a
            // code that another fault zeroed (0.2.6).
            "li t3, 0",
            "li t4, 0",
            "li t5, 0",
            "li t6, 0",
            // Part 0: a, from t2, with the first salt, into a0. Each difference is a
            // subtraction: as an XOR it was the difference of the codes themselves, which a
            // fault that moved it into another part made cancel the failures of a verdict, whose
            // changes those of a failed code are (0.2.7).
            "li t0, {s0}",
            "xor t0, t0, t2",
            "li t1, {q0}",
            "sub t0, t0, t1",
            "neg t1, t0",
            "or t0, t0, t1",
            "srai t0, t0, 31",
            "li t1, {f0}",
            "and t0, t0, t1",
            "li t1, {p0}",
            "xor a0, t0, t1",
            "li t2, 0",
            // Part 2: b, from its register, with the second salt.
            "li t0, {s1}",
            "xor t0, t0, a1",
            "li t1, {q1}",
            "sub t0, t0, t1",
            "neg t1, t0",
            "or t0, t0, t1",
            "srai t0, t0, 31",
            "li t1, {f2}",
            "and t0, t0, t1",
            "li t1, {p2}",
            "xor t0, t0, t1",
            "xor a0, t0, a0",
            "li a1, 0",
            // Part 1: a, from the copy of the second comparisons, with the second salt.
            "lw t4, 0(sp)",
            "li t0, {s1}",
            "xor t0, t0, t4",
            "li t1, {q1}",
            "sub t0, t0, t1",
            "neg t1, t0",
            "or t0, t0, t1",
            "srai t0, t0, 31",
            "li t1, {f1}",
            "and t0, t0, t1",
            "li t1, {p1}",
            "xor t0, t0, t1",
            "xor a0, t0, a0",
            // Part 3: b, from the copy of the second comparisons, with the first salt.
            "lw t4, 4(sp)",
            "li t0, {s0}",
            "xor t0, t0, t4",
            "li t1, {q0}",
            "sub t0, t0, t1",
            "neg t1, t0",
            "or t0, t0, t1",
            "srai t0, t0, 31",
            "li t1, {f3}",
            "and t0, t0, t1",
            "li t1, {p3}",
            "xor t0, t0, t1",
            "xor a0, t0, a0",
            // Part 4: a, from the copy of the third comparisons, with the third salt.
            "lw t4, 8(sp)",
            "li t0, {s2}",
            "xor t0, t0, t4",
            "li t1, {q2}",
            "sub t0, t0, t1",
            "neg t1, t0",
            "or t0, t0, t1",
            "srai t0, t0, 31",
            "li t1, {f4}",
            "and t0, t0, t1",
            "li t1, {p4}",
            "xor t0, t0, t1",
            "xor a0, t0, a0",
            // Part 5: b, from the copy of the third comparisons, with the third salt.
            "lw t4, 16(sp)",
            "li t0, {s2}",
            "xor t0, t0, t4",
            "li t1, {q2}",
            "sub t0, t0, t1",
            "neg t1, t0",
            "or t0, t0, t1",
            "srai t0, t0, 31",
            "li t1, {f5}",
            "and t0, t0, t1",
            "li t1, {p5}",
            "xor t0, t0, t1",
            "xor a0, t0, a0",
            // XORed with EXIT last, as in the comparison, then neither code nor a copy left in a
            // register.
            "xori a0, a0, {exit}",
            "li a1, 0",
            "li t2, 0",
            "li t3, 0",
            "li t4, 0",
            "addi sp, sp, 144",
            s0 = const SALTS[0] as i32,
            q0 = const (super::Verdict::PASS ^ ENTRY as u32 ^ SALTS[0]) as i32,
            s1 = const SALTS[1] as i32,
            q1 = const (super::Verdict::PASS ^ ENTRY as u32 ^ SALTS[1]) as i32,
            s2 = const SALTS[2] as i32,
            q2 = const (super::Verdict::PASS ^ ENTRY as u32 ^ SALTS[2]) as i32,
            f0 = const super::FAILED[0] as i32,
            p0 = const (super::PASSED[0] ^ EXIT as u32) as i32,
            f1 = const super::FAILED[1] as i32,
            p1 = const super::PASSED[1] as i32,
            f2 = const super::FAILED[2] as i32,
            p2 = const super::PASSED[2] as i32,
            f3 = const super::FAILED[3] as i32,
            p3 = const super::PASSED[3] as i32,
            f4 = const super::FAILED[4] as i32,
            p4 = const super::PASSED[4] as i32,
            f5 = const super::FAILED[5] as i32,
            p5 = const super::PASSED[5] as i32,
            entry = const ENTRY,
            exit = const EXIT,
            inout("a0") a => code,
            inout("a1") b => _,
            out("t0") _,
            out("t1") _,
            out("t2") _,
            out("t3") _,
            out("t4") _,
            out("t5") _,
            out("t6") _,
            options(nomem),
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

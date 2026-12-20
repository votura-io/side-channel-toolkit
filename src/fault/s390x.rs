//! [`eq_slices`](super::eq_slices), [`Verdict::and`](super::Verdict::and) and
//! [`release`](super::release) in assembly for s390x, after the other architectures: the compiled
//! combination passed under single faults of the native campaign of `tests/fault_native.rs`, which
//! runs on s390x in a virtual machine.
//!
//! The comparison is that of RV32 (`fault/riscv.rs`): three checks, the copies of the second and
//! the third stored first, each register that a byte is loaded into holding all ones just before,
//! the parts of each check in memory while the next runs, the later checks from r6, r7 and r13, so
//! that r2 to r5 keep the arguments to the end (0.2.6). The combination copies the first code three
//! times and the second twice, into registers whose numbers differ from those of r2 and r3 in two
//! bits or more, leaves a failure in r2 and builds the code up there from its first part, each part
//! from a copy of its own, and clears each register of a code once its comparison is made (0.2.6).
//! The release makes four masks, each from a copy of its own with constants of its own, before the
//! first byte. A code arrives as a 32-bit value, and the blocks read only the lower halves of its
//! copies (`xilf`, `lcr`, `or`, `sra`). The constants are immediates.
//!
//! The registers whose numbers differ from r0 in one bit, r1, r2, r4 and r8, hold the four masks of
//! the release, and each byte is in r0 only: a flipped bit of the destination of its load writes a
//! mask, which then holds the byte while the other three stay zero. Every register of s390x has a
//! neighbour by one bit among r6 to r13, which a call preserves, and r8 is the one of r0: the block
//! takes it as a clobber, so that the caller gets back its own r8 whatever the block wrote there.
//! The pointers move with `agr` of a register that holds 1: `la %r3, 1(%r3)` is one bit from
//! `ic %r3, 1(%r3)`, which put the next byte of the secret into the pointer, so that the loop ran
//! on for a number of bytes that depends on it and wrote zeros past the output (15 faults of the
//! campaign), and `aghi` is one bit from the vector instructions ([`release`]).
//!
//! Since 0.2.7 the combination XORs each copy of a code, and then the register that the code came
//! in, with a constant, ENTRY, so that no register holds a code as it came and no comparison takes
//! a pass code that a caller left for a pass, and makes each difference by subtraction, and both
//! functions XOR their code with another constant, EXIT, last, by `xilf`, which reads r2 alone: a
//! pass code that two faults put into the code by an XOR, after making it zero or all ones, comes
//! out XORed with EXIT. Part 0 holds EXIT, so that the code of a failure stays the pass code XORed
//! with what its failures change. These follow the pairs of faults that the simulation found on
//! 32-bit Arm and RISC-V (`fault/arm.rs`), which it does not run here, so that pairs of faults are
//! not measured on this architecture: the native campaign of `tests/fault_native.rs` injects single
//! faults alone.

use super::{FAILED, PASSED, Verdict};

/// The code of the comparison of `a` and `b` (module docs).
#[inline(always)]
pub(super) fn eq_slices(a: &[u8], b: &[u8]) -> u32 {
    let code: u64;
    // SAFETY: the loads read `a` and `b` below their lengths, which are equal when the loops run,
    // and the block's own 80 bytes of stack, which it frees again. The registers that it writes
    // are outputs or clobbers.
    unsafe {
        core::arch::asm!(
            // The copies of the second check and those of the third, stored first: a, the length
            // of a, b, the length of b, at 0 and at 32.
            "aghi %r15, -80",
            // The frame zero first, by an XOR of its 80 bytes with themselves, so that a store of a
            // copy that a flipped bit turns into a load gives its register zero, and a load that a
            // flipped bit makes from a word not yet written finds no code that an earlier call left
            // there (0.2.6).
            "xc 0(80,%r15), 0(%r15)",
            "stg %r2, 0(%r15)",
            "stg %r3, 8(%r15)",
            "stg %r4, 16(%r15)",
            "stg %r5, 24(%r15)",
            "stg %r2, 32(%r15)",
            "stg %r3, 40(%r15)",
            "stg %r4, 48(%r15)",
            "stg %r5, 56(%r15)",
            // Unequal lengths fail at once.
            "clgrjne %r3, %r5, 8f",
            // The first check: a and b in r2 and r4, the length of a in r3, the OR of the
            // differences in r0, the index and count in r1, all ones in r12, which each register
            // that a byte is loaded into holds just before.
            "lghi %r0, 0",
            "lghi %r1, 0",
            "lghi %r12, -1",
            "j 2f",
            "1:",
            "lgr %r8, %r12",
            "llgc %r8, 0(%r1,%r2)",
            "lgr %r9, %r12",
            "llgc %r9, 0(%r1,%r4)",
            "xgr %r8, %r9",
            "ogr %r0, %r8",
            "aghi %r1, 1",
            "2:",
            "clgrjl %r1, %r3, 1b",
            // Part 0: the pass part, changed if a byte differed.
            "lcgr %r8, %r0",
            "ogr %r8, %r0",
            "srag %r8, %r8, 63",
            "nilf %r8, {failed0}",
            "xilf %r8, {passed0}",
            // Part 2: the pass part, changed if the count is not the length of b.
            "lgr %r9, %r1",
            "xgr %r9, %r5",
            "lcgr %r10, %r9",
            "ogr %r10, %r9",
            "srag %r10, %r10, 63",
            "nilf %r10, {failed2}",
            "xilf %r10, {passed2}",
            // Both wait in memory while the other checks run.
            "st %r8, 64(%r15)",
            "st %r10, 68(%r15)",
            // The second check, from its copies, b in r7, a in r6 and the length of b in r13, so
            // that the registers of the arguments keep them to the end (module docs): over the
            // length of b, b loaded first, the count against the length of a.
            "lg %r7, 16(%r15)",
            "lg %r6, 0(%r15)",
            "lg %r13, 24(%r15)",
            "lghi %r0, 0",
            "lghi %r1, 0",
            "j 4f",
            "3:",
            "lgr %r8, %r12",
            "llgc %r8, 0(%r1,%r7)",
            "lgr %r9, %r12",
            "llgc %r9, 0(%r1,%r6)",
            "xgr %r8, %r9",
            "ogr %r0, %r8",
            "aghi %r1, 1",
            "4:",
            "clgrjl %r1, %r13, 3b",
            // Part 1 from the differences, part 3 from the count.
            "lcgr %r8, %r0",
            "ogr %r8, %r0",
            "srag %r8, %r8, 63",
            "nilf %r8, {failed1}",
            "xilf %r8, {passed1}",
            "lg %r9, 8(%r15)",
            "xgr %r9, %r1",
            "lcgr %r10, %r9",
            "ogr %r10, %r9",
            "srag %r10, %r10, 63",
            "nilf %r10, {failed3}",
            "xilf %r10, {passed3}",
            // Both wait in memory too.
            "st %r8, 72(%r15)",
            "st %r10, 76(%r15)",
            // The third check, from its copies, a in r6, b in r7 and the length of a in r13 too:
            // over the length of a, a loaded first, the count against the length of b.
            "lg %r6, 32(%r15)",
            "lg %r7, 48(%r15)",
            "lg %r13, 40(%r15)",
            "lghi %r0, 0",
            "lghi %r1, 0",
            "j 6f",
            "5:",
            "lgr %r8, %r12",
            "llgc %r8, 0(%r1,%r6)",
            "lgr %r9, %r12",
            "llgc %r9, 0(%r1,%r7)",
            "xgr %r8, %r9",
            "ogr %r0, %r8",
            "aghi %r1, 1",
            "6:",
            "clgrjl %r1, %r13, 5b",
            // Part 4 from the differences, part 5 from the count.
            "lcgr %r8, %r0",
            "ogr %r8, %r0",
            "srag %r8, %r8, 63",
            "nilf %r8, {failed4}",
            "xilf %r8, {passed4}",
            "lg %r9, 56(%r15)",
            "xgr %r9, %r1",
            "lcgr %r10, %r9",
            "ogr %r10, %r9",
            "srag %r10, %r10, 63",
            "nilf %r10, {failed5}",
            "xilf %r10, {passed5}",
            // The code: the six parts, into r2, then XORed with EXIT, which part 0 holds, by
            // `xilf`, which reads r2 alone, as on the other architectures (0.2.7).
            "l %r2, 64(%r15)",
            "x %r2, 68(%r15)",
            "xr %r2, %r8",
            "xr %r2, %r10",
            "x %r2, 72(%r15)",
            "x %r2, 76(%r15)",
            "xilf %r2, {exit}",
            "j 9f",
            "8:",
            "iilf %r2, {failure}",
            "9:",
            "aghi %r15, 80",
            failure = const !Verdict::PASS,
            exit = const EXIT,
            failed0 = const FAILED[0],
            passed0 = const PASSED[0] ^ EXIT,
            failed1 = const FAILED[1],
            passed1 = const PASSED[1],
            failed2 = const FAILED[2],
            passed2 = const PASSED[2],
            failed3 = const FAILED[3],
            passed3 = const PASSED[3],
            failed4 = const FAILED[4],
            passed4 = const PASSED[4],
            failed5 = const FAILED[5],
            passed5 = const PASSED[5],
            inout("r2") a.as_ptr() => code,
            inout("r3") a.len() => _,
            inout("r4") b.as_ptr() => _,
            inout("r5") b.len() => _,
            out("r0") _,
            out("r1") _,
            out("r8") _,
            out("r9") _,
            out("r10") _,
            out("r12") _,
            out("r6") _,
            out("r7") _,
            out("r13") _,
            options(readonly),
        );
    }
    code as u32
}

/// The salts of the comparisons of [`and`], each with the code of each verdict once.
const SALTS: [u32; 3] = [0x5f37_59df, 0x6b2c_e14d, 0x2d93_b6e5];

/// What [`and`] XORs both codes with first, so that no register holds a code as it came (0.2.7, as
/// on 32-bit Arm, whose constant it is, checked also against a flipped bit of the opcode, which
/// makes `xilf` an OR or an AND).
const ENTRY: u32 = 0x3d59_a24d;

/// What [`eq_slices`] and [`and`] XOR their code with last, by `xilf`, which reads r2 alone. Part
/// 0 holds it, so that their passing parts XOR to the pass code XORed with it, and the code of a
/// failure stays the pass code XORed with what its failures change (0.2.7).
const EXIT: u32 = 0xac27_35c6;

/// The code of [`Verdict::and`](super::Verdict::and) of the codes `a` and `b`, which arrive in r2
/// and r3 (module docs).
#[inline(always)]
pub(super) fn and(a: u32, b: u32) -> u32 {
    let code: u32;
    // SAFETY: the block reads and writes registers only, outputs or clobbers.
    unsafe {
        core::arch::asm!(
            // a in r4, r5 and r8, b in r12 and r9, each register zero first, then a failure in
            // r2: the comparisons of a read copies, and with a skip of the moves they read what
            // the caller left there, which passed with the pass code of another verdict.
            "lghi %r4, 0",
            "lghi %r5, 0",
            "lghi %r8, 0",
            "lghi %r12, 0",
            "lghi %r9, 0",
            // Since 0.2.7 each copy is XORed with ENTRY by an `xilf` of its own after its move,
            // and r3, the second code, last, so that no register holds a code as it came and no
            // comparison takes a pass code that the caller left for a pass, and a fault on one
            // reaches one comparison (as on 32-bit Arm and RISC-V, whose docs give the pairs of
            // faults behind it).
            "lr %r4, %r2",
            "xilf %r4, {entry}",
            "lr %r5, %r2",
            "xilf %r5, {entry}",
            "lr %r12, %r3",
            "xilf %r12, {entry}",
            "lr %r9, %r3",
            "xilf %r9, {entry}",
            "lr %r8, %r2",
            "xilf %r8, {entry}",
            "xilf %r3, {entry}",
            "lhi %r2, 0",
            // Part 0: a, from r4, with the first salt, into r2. The difference is a subtraction of
            // the pass code, salted and XORed with ENTRY, so that the difference of a failed code
            // is not the XOR of what its failures change in the parts (0.2.7).
            "lr %r0, %r4",
            "xilf %r0, {salt0}",
            "slfi %r0, {salted0}",
            "lcr %r1, %r0",
            "or %r1, %r0",
            "sra %r1, 31",
            "nilf %r1, {failed0}",
            "xilf %r1, {passed0}",
            "lr %r2, %r1",
            // Each register of a code is cleared once its comparison is made: no instruction that
            // a fault turns into one that reads it then adds that code to a code that another fault
            // zeroed (0.2.6).
            "lhi %r4, 0",
            // Part 2: b, from r3, with the second salt.
            "lr %r0, %r3",
            "xilf %r0, {salt1}",
            "slfi %r0, {salted1}",
            "lcr %r1, %r0",
            "or %r1, %r0",
            "sra %r1, 31",
            "nilf %r1, {failed2}",
            "xilf %r1, {passed2}",
            "xr %r2, %r1",
            "lhi %r3, 0",
            // Part 1: a, from r5, with the second salt.
            "lr %r0, %r5",
            "xilf %r0, {salt1}",
            "slfi %r0, {salted1}",
            "lcr %r1, %r0",
            "or %r1, %r0",
            "sra %r1, 31",
            "nilf %r1, {failed1}",
            "xilf %r1, {passed1}",
            "xr %r2, %r1",
            "lhi %r5, 0",
            // Part 3: b, from r12, with the first salt.
            "lr %r0, %r12",
            "xilf %r0, {salt0}",
            "slfi %r0, {salted0}",
            "lcr %r1, %r0",
            "or %r1, %r0",
            "sra %r1, 31",
            "nilf %r1, {failed3}",
            "xilf %r1, {passed3}",
            "xr %r2, %r1",
            "lhi %r12, 0",
            // Part 4: a, from r8, with the third salt.
            "lr %r0, %r8",
            "xilf %r0, {salt2}",
            "slfi %r0, {salted2}",
            "lcr %r1, %r0",
            "or %r1, %r0",
            "sra %r1, 31",
            "nilf %r1, {failed4}",
            "xilf %r1, {passed4}",
            "xr %r2, %r1",
            "lhi %r8, 0",
            // Part 5: b, from r9, with the third salt.
            "lr %r0, %r9",
            "xilf %r0, {salt2}",
            "slfi %r0, {salted2}",
            "lcr %r1, %r0",
            "or %r1, %r0",
            "sra %r1, 31",
            "nilf %r1, {failed5}",
            "xilf %r1, {passed5}",
            "xr %r2, %r1",
            // The code XORed with EXIT last, as in the comparison.
            "xilf %r2, {exit}",
            // Neither code nor a copy left in a register.
            "lhi %r0, 0",
            "lhi %r1, 0",
            "lhi %r3, 0",
            "lhi %r4, 0",
            "lhi %r5, 0",
            "lhi %r8, 0",
            "lhi %r9, 0",
            "lhi %r12, 0",
            entry = const ENTRY,
            exit = const EXIT,
            salt0 = const SALTS[0],
            salted0 = const Verdict::PASS ^ ENTRY ^ SALTS[0],
            salt1 = const SALTS[1],
            salted1 = const Verdict::PASS ^ ENTRY ^ SALTS[1],
            salt2 = const SALTS[2],
            salted2 = const Verdict::PASS ^ ENTRY ^ SALTS[2],
            failed0 = const FAILED[0],
            passed0 = const PASSED[0] ^ EXIT,
            failed1 = const FAILED[1],
            passed1 = const PASSED[1],
            failed2 = const FAILED[2],
            passed2 = const PASSED[2],
            failed3 = const FAILED[3],
            passed3 = const PASSED[3],
            failed4 = const FAILED[4],
            passed4 = const PASSED[4],
            failed5 = const FAILED[5],
            passed5 = const PASSED[5],
            inout("r2") a => code,
            inout("r3") b => _,
            out("r0") _,
            out("r1") _,
            out("r4") _,
            out("r5") _,
            out("r8") _,
            out("r9") _,
            out("r12") _,
            options(pure, nomem, nostack),
        );
    }
    code
}

/// The salts of the masks of [`release`], as on the other architectures.
const RELEASE_SALTS: [u32; 4] = [0x3c96_5a0f, 0xa50f_c369, 0x0ff0_96c3, 0x6c3a_e55a];

/// [`release`](super::release) of `len` bytes of `secret` to `out` for the code `code` (module
/// docs): a function of its own since 0.2.6, whose every instruction, the compiler's prologue
/// included, has a first byte two bits or more from 0xe7 and 0xe6, the first bytes of the vector
/// instructions.
///
/// A flipped bit of such a first byte makes a vector instruction of 6 bytes out of the instruction
/// and the bytes after it. In 0.2.5 one flipped bit 6 of `lhi %r8, 0` (0xa7) made it, with the
/// `lr` after it, `vgeg`, a load from an address that an element of a vector register gives: with
/// the secret in the vector registers, as a caller that copied it with vector instructions leaves
/// it, whether the run crashed depended on the secret (the native campaign, once it set all 32
/// vector registers, 0.2.6). So the clears are `xr` and `xgr` rather than `lhi` and `lghi`, the
/// pointers move by `agr` of r12, which holds 1, rather than by `aghi`, the jump into the loop is
/// `brcl` rather than `j`, and each byte is cleared by `xr` and loaded by `ic` rather than by
/// `llc` (0xe3).
///
/// # Safety
///
/// `secret` and `out` are valid for reads and writes of `len` bytes.
#[unsafe(naked)]
pub(super) unsafe extern "C" fn release(code: u32, secret: *const u8, out: *mut u8, len: usize) {
    core::arch::naked_asm!(
        // r8 to r13, which a call preserves, in their places of the save area of the caller.
        "stmg %r8, %r13, 64(%r15)",
        // The end of the secret in r9, and the output in r5.
        "lgr %r9, %r3",
        "agr %r9, %r5",
        "lgr %r5, %r4",
        // The copies of the code: r2 itself, r1, r4 and r8, each cleared first.
        "xr %r1, %r1",
        "xr %r4, %r4",
        "xr %r8, %r8",
        "lr %r1, %r2",
        "lr %r4, %r2",
        "lr %r8, %r2",
        // The masks, in place: all ones for the pass code and zero otherwise, each from the
        // difference with its two constants, its sign spread, then inverted, with r13 as scratch.
        "xilf %r2, {salt0}",
        "xilf %r2, {salted0}",
        "lcr %r13, %r2",
        "or %r2, %r13",
        "sra %r2, 31",
        "xilf %r2, 0xffffffff",
        "xilf %r1, {salt1}",
        "xilf %r1, {salted1}",
        "lcr %r13, %r1",
        "or %r1, %r13",
        "sra %r1, 31",
        "xilf %r1, 0xffffffff",
        "xilf %r4, {salt2}",
        "xilf %r4, {salted2}",
        "lcr %r13, %r4",
        "or %r4, %r13",
        "sra %r4, 31",
        "xilf %r4, 0xffffffff",
        "xilf %r8, {salt3}",
        "xilf %r8, {salted3}",
        "lcr %r13, %r8",
        "or %r8, %r13",
        "sra %r8, 31",
        "xilf %r8, 0xffffffff",
        // The step of both pointers in r12.
        "la %r12, 1",
        "brcl 15, 2f",
        "1:",
        // The byte, in r0 only.
        "xr %r0, %r0",
        "ic %r0, 0(%r3)",
        "nr %r0, %r2",
        "nr %r0, %r1",
        "nr %r0, %r4",
        "nr %r0, %r8",
        "stc %r0, 0(%r5)",
        "agr %r3, %r12",
        "agr %r5, %r12",
        "2:",
        "clgrjl %r3, %r9, 1b",
        // r2 to r5 left with 0, 1, 2 and 3: no pointer to the secret or the output, two lengths
        // that differ and a code that is no pass. Then r8 to r13 back.
        "xgr %r2, %r2",
        "la %r3, 1",
        "la %r4, 2",
        "la %r5, 3",
        "xgr %r1, %r1",
        "xgr %r0, %r0",
        "lmg %r8, %r13, 64(%r15)",
        "br %r14",
        salt0 = const RELEASE_SALTS[0],
        salted0 = const Verdict::PASS ^ RELEASE_SALTS[0],
        salt1 = const RELEASE_SALTS[1],
        salted1 = const Verdict::PASS ^ RELEASE_SALTS[1],
        salt2 = const RELEASE_SALTS[2],
        salted2 = const Verdict::PASS ^ RELEASE_SALTS[2],
        salt3 = const RELEASE_SALTS[3],
        salted3 = const Verdict::PASS ^ RELEASE_SALTS[3],
    )
}

//! [`eq_slices`](super::eq_slices), [`Verdict::and`](super::Verdict::and) and
//! [`release`](super::release) in assembly for s390x, after the other architectures: the compiled
//! combination passed under single faults of the native campaign of `tests/fault_native.rs`, which
//! runs on s390x in a virtual machine.
//!
//! The comparison is that of RV32 (`fault/riscv.rs`): two checks, the copies of the second stored
//! first, each register that a byte is loaded into holding all ones just before, the parts of the
//! first check in memory while the second runs. The combination copies the first code twice and
//! the second once, into registers whose numbers differ from those of r2 and r3 in two bits or
//! more, leaves a failure in r2 and builds the code up there from its first part, each part from a
//! copy of its own. The release makes four masks, each from a copy of its own with constants of its
//! own, before the first byte. A code arrives as a 32-bit value, and the blocks read only the lower
//! halves of its copies (`xilf`, `lcr`, `or`, `sra`). The constants are immediates.
//!
//! The registers whose numbers differ from r0 in one bit, r1, r2, r4 and r8, hold the four masks of
//! the release, and each byte is in r0 only: a flipped bit of the destination of its load writes a
//! mask, which then holds the byte while the other three stay zero. Every register of s390x has a
//! neighbour by one bit among r6 to r13, which a call preserves, and r8 is the one of r0: the block
//! takes it as a clobber, so that the caller gets back its own r8 whatever the block wrote there.
//! The pointers move with `aghi`: `la %r3, 1(%r3)` is one bit from `ic %r3, 1(%r3)`, which put the
//! next byte of the secret into the pointer, so that the loop ran on for a number of bytes that
//! depends on it and wrote zeros past the output (15 faults of the campaign).

use super::{FAILED, PASSED, Verdict};

/// The code of the comparison of `a` and `b` (module docs).
#[inline(always)]
pub(super) fn eq_slices(a: &[u8], b: &[u8]) -> u32 {
    let code: u64;
    // SAFETY: the loads read `a` and `b` below their lengths, which are equal when the loops run,
    // and the block's own 48 bytes of stack, which it frees again. The registers that it writes
    // are outputs or clobbers.
    unsafe {
        core::arch::asm!(
            // The copies of the second check, stored first: a, the length of a, b, the length
            // of b.
            "aghi %r15, -48",
            "stg %r2, 0(%r15)",
            "stg %r3, 8(%r15)",
            "stg %r4, 16(%r15)",
            "stg %r5, 24(%r15)",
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
            // Both wait in memory while the second check runs.
            "st %r8, 32(%r15)",
            "st %r10, 36(%r15)",
            // The second check, from the copies: over the length of b, b loaded first, the count
            // against the length of a.
            "lg %r4, 16(%r15)",
            "lg %r2, 0(%r15)",
            "lg %r3, 24(%r15)",
            "lghi %r0, 0",
            "lghi %r1, 0",
            "j 4f",
            "3:",
            "lgr %r8, %r12",
            "llgc %r8, 0(%r1,%r4)",
            "lgr %r9, %r12",
            "llgc %r9, 0(%r1,%r2)",
            "xgr %r8, %r9",
            "ogr %r0, %r8",
            "aghi %r1, 1",
            "4:",
            "clgrjl %r1, %r3, 3b",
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
            // The code: the four parts, into r2.
            "l %r2, 32(%r15)",
            "x %r2, 36(%r15)",
            "xr %r2, %r8",
            "xr %r2, %r10",
            "j 9f",
            "8:",
            "iilf %r2, {failure}",
            "9:",
            "aghi %r15, 48",
            failure = const !Verdict::PASS,
            failed0 = const FAILED[0],
            passed0 = const PASSED[0],
            failed1 = const FAILED[1],
            passed1 = const PASSED[1],
            failed2 = const FAILED[2],
            passed2 = const PASSED[2],
            failed3 = const FAILED[3],
            passed3 = const PASSED[3],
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
            options(readonly),
        );
    }
    code as u32
}

/// The salts of the comparisons of [`and`], each with the code of each verdict once.
const SALTS: [u32; 2] = [0x5f37_59df, 0x6b2c_e14d];

/// The code of [`Verdict::and`](super::Verdict::and) of the codes `a` and `b`, which arrive in r2
/// and r3 (module docs).
#[inline(always)]
pub(super) fn and(a: u32, b: u32) -> u32 {
    let code: u32;
    // SAFETY: the block reads and writes registers only, outputs or clobbers.
    unsafe {
        core::arch::asm!(
            // a in r4 and r5, b in r12, each register zero first, then a failure in r2: both
            // comparisons of a read copies, and with a skip of both moves they read what the
            // caller left there, which passed with the pass code of another verdict.
            "lghi %r4, 0",
            "lghi %r5, 0",
            "lghi %r12, 0",
            "lr %r4, %r2",
            "lr %r5, %r2",
            "lr %r12, %r3",
            "lhi %r2, 0",
            // Part 0: a, from r4, with the first salt, into r2.
            "lr %r0, %r4",
            "xilf %r0, {salt0}",
            "xilf %r0, {salted0}",
            "lcr %r1, %r0",
            "or %r1, %r0",
            "sra %r1, 31",
            "nilf %r1, {failed0}",
            "xilf %r1, {passed0}",
            "lr %r2, %r1",
            // Part 2: b, from r3, with the second salt.
            "lr %r0, %r3",
            "xilf %r0, {salt1}",
            "xilf %r0, {salted1}",
            "lcr %r1, %r0",
            "or %r1, %r0",
            "sra %r1, 31",
            "nilf %r1, {failed2}",
            "xilf %r1, {passed2}",
            "xr %r2, %r1",
            // Part 1: a, from r5, with the second salt.
            "lr %r0, %r5",
            "xilf %r0, {salt1}",
            "xilf %r0, {salted1}",
            "lcr %r1, %r0",
            "or %r1, %r0",
            "sra %r1, 31",
            "nilf %r1, {failed1}",
            "xilf %r1, {passed1}",
            "xr %r2, %r1",
            // Part 3: b, from r12, with the first salt.
            "lr %r0, %r12",
            "xilf %r0, {salt0}",
            "xilf %r0, {salted0}",
            "lcr %r1, %r0",
            "or %r1, %r0",
            "sra %r1, 31",
            "nilf %r1, {failed3}",
            "xilf %r1, {passed3}",
            "xr %r2, %r1",
            // Neither code nor a copy left in a register.
            "lhi %r0, 0",
            "lhi %r1, 0",
            "lhi %r3, 0",
            "lhi %r4, 0",
            "lhi %r5, 0",
            "lhi %r12, 0",
            salt0 = const SALTS[0],
            salted0 = const Verdict::PASS ^ SALTS[0],
            salt1 = const SALTS[1],
            salted1 = const Verdict::PASS ^ SALTS[1],
            failed0 = const FAILED[0],
            passed0 = const PASSED[0],
            failed1 = const FAILED[1],
            passed1 = const PASSED[1],
            failed2 = const FAILED[2],
            passed2 = const PASSED[2],
            failed3 = const FAILED[3],
            passed3 = const PASSED[3],
            inout("r2") a => code,
            inout("r3") b => _,
            out("r0") _,
            out("r1") _,
            out("r4") _,
            out("r5") _,
            out("r12") _,
            options(pure, nomem, nostack),
        );
    }
    code
}

/// The salts of the masks of [`release`], as on the other architectures.
const RELEASE_SALTS: [u32; 4] = [0x3c96_5a0f, 0xa50f_c369, 0x0ff0_96c3, 0x6c3a_e55a];

/// [`release`](super::release): the bytes of `secret` to `out` if `code` is the pass code, zeros if
/// it is not (module docs). The lengths are equal.
#[inline(always)]
pub(super) fn release(code: u32, secret: &[u8], out: &mut [u8]) {
    // SAFETY: the loads read `secret` below its length, and the stores write `out` below its
    // length, which is the same (the caller checks it). The block uses no stack. The registers that
    // it writes are outputs or clobbers.
    unsafe {
        core::arch::asm!(
            // The end of the secret in r9.
            "lgr %r9, %r3",
            "agr %r9, %r4",
            // The copies of the code: r2 itself, r1, r4 and r8, each cleared first.
            "lhi %r1, 0",
            "lhi %r4, 0",
            "lhi %r8, 0",
            "lr %r1, %r2",
            "lr %r4, %r2",
            "lr %r8, %r2",
            // The masks, in place: all ones for the pass code and zero otherwise, each from the
            // difference with its two constants, its sign spread, then inverted, with r13 as
            // scratch.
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
            "j 2f",
            "1:",
            // The byte, in r0 only.
            "llc %r0, 0(%r3)",
            "nr %r0, %r2",
            "nr %r0, %r1",
            "nr %r0, %r4",
            "nr %r0, %r8",
            "stc %r0, 0(%r5)",
            "aghi %r3, 1",
            "aghi %r5, 1",
            "2:",
            "clgrjl %r3, %r9, 1b",
            // r2 to r5 left with 0, 1, 2 and 3: no pointer to the secret or the output, two
            // lengths that differ and a code that is no pass.
            "lghi %r2, 0",
            "lghi %r3, 1",
            "lghi %r4, 2",
            "lghi %r5, 3",
            "lghi %r1, 0",
            "lghi %r8, 0",
            "lghi %r13, 0",
            salt0 = const RELEASE_SALTS[0],
            salted0 = const Verdict::PASS ^ RELEASE_SALTS[0],
            salt1 = const RELEASE_SALTS[1],
            salted1 = const Verdict::PASS ^ RELEASE_SALTS[1],
            salt2 = const RELEASE_SALTS[2],
            salted2 = const Verdict::PASS ^ RELEASE_SALTS[2],
            salt3 = const RELEASE_SALTS[3],
            salted3 = const Verdict::PASS ^ RELEASE_SALTS[3],
            inout("r2") code => _,
            inout("r3") secret.as_ptr() => _,
            inout("r4") secret.len() => _,
            inout("r5") out.as_mut_ptr() => _,
            out("r0") _,
            out("r1") _,
            out("r8") _,
            out("r9") _,
            out("r13") _,
            options(nostack),
        );
    }
}

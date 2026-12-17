//! [`Verdict::and`](super::Verdict::and) and [`release`](super::release) in assembly for x86-64,
//! so that no single fault of the models of `tests/fault_native.rs` makes the combination pass or
//! lets the secret out, which the compiled code did not rule out.
//!
//! In the compiled code of rustc 1.100 the copy of the second code was made only after the first
//! comparisons of the first code, and a flipped bit of the register field of a load of the copy of
//! the first code made it load that copy into the register of the second: when the first verdict
//! passed, both comparisons of a failed second one then saw the pass code (`tests/fault_native.rs`
//! found 7 such flips). Here the first two instructions copy both codes, into r8 and r9, and the code
//! builds up as on 32-bit Arm (`fault/arm.rs`): each code is compared with the pass code twice, once
//! from its register and once from its copy, each time salted, and each comparison gives a part of
//! the code. The copies are in registers, not on the stack as on 32-bit Arm: a block that pushes
//! makes the compiler align the stack with a push of rax, which can hold the code of the verdict
//! that the caller made last, and a flipped bit turned the pop of the epilogue into `pop rax`.
//! The codes stay in rdi and rsi, where the calling convention puts them, as 32-bit values that the
//! block reads only in their low halves, since a move that the compiler makes before the block is
//! itself a target: a skipped `mov edi, esi`, into other registers, left the first code in the
//! register of the second, and a flipped bit made `mov esi, edi` of the zero extension
//! `mov esi, esi`. At its end the block clears both codes and their copies, so that a caller that
//! passes the code on, as in `release(a.and(b), ..)`, and whose move of it into rdi a fault skips,
//! finds no pass code of the first verdict left there.
//!
//! The compiled release made its four masks as four comparisons, but inverted all four with one
//! constant in one register, and a flipped bit of it, or the register reset to zero, opened all
//! four at once (286 of 58,523 faults let the secret out or made a crash depend on it). Here each
//! mask is made in a register of its own from a copy of its own, with constants of its own, the
//! copies before anything else, and the masks before the first byte is loaded.

/// The constants of [`and`], as on 32-bit Arm: two salts with the pass code salted by each, then
/// the parts of the code, with what a failure changes in them at 4, 7, 9 and 10. The table holds no
/// pass code itself.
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
    let code: u64;
    // SAFETY: the block loads only the constants and touches no stack. The registers that it
    // writes are outputs or clobbers.
    unsafe {
        core::arch::asm!(
            // A failure in eax before anything else, and the table loaded here and not by the
            // compiler before the block: an instruction that a flipped bit turns into a jump past
            // the parts, such as `xor edx, [rcx + 4]` into `jae`, then returns that failure, and
            // not what the caller left in eax, such as the pass code of the verdict that it made
            // last. No flipped bit of `mov eax, imm32` makes a jump of it.
            "mov eax, {failure}",
            "lea rcx, [rip + {constants}]",
            // The copies: r8 a and r9 b.
            "mov r8d, edi",
            "mov r9d, esi",
            // Part 0: a, from its register, with the first salt.
            "mov edx, dword ptr [rcx]",
            "xor edx, edi",
            "xor edx, dword ptr [rcx + 4]",
            "neg edx",
            "sbb edx, edx",
            "and edx, dword ptr [rcx + 16]",
            "xor edx, dword ptr [rcx + 20]",
            "mov eax, edx",
            // Part 2: b, from its register, with the second salt.
            "mov edx, dword ptr [rcx + 8]",
            "xor edx, esi",
            "xor edx, dword ptr [rcx + 12]",
            "neg edx",
            "sbb edx, edx",
            "and edx, dword ptr [rcx + 28]",
            "xor edx, dword ptr [rcx + 24]",
            "xor eax, edx",
            // Part 1: a, from its copy, with the second salt.
            "mov edx, dword ptr [rcx + 8]",
            "xor edx, r8d",
            "xor edx, dword ptr [rcx + 12]",
            "neg edx",
            "sbb edx, edx",
            "and edx, dword ptr [rcx + 36]",
            "xor edx, dword ptr [rcx + 32]",
            "xor eax, edx",
            // Part 3: b, from its copy, with the first salt.
            "mov edx, dword ptr [rcx]",
            "xor edx, r9d",
            "xor edx, dword ptr [rcx + 4]",
            "neg edx",
            "sbb edx, edx",
            "and edx, dword ptr [rcx + 40]",
            "xor edx, dword ptr [rcx + 44]",
            "xor eax, edx",
            // The codes and their copies cleared (module docs).
            "xor edi, edi",
            "xor esi, esi",
            "xor r8d, r8d",
            "xor r9d, r9d",
            failure = const !super::Verdict::PASS,
            constants = sym AND_CONSTANTS,
            inout("rdi") a => _,
            inout("rsi") b => _,
            out("rcx") _,
            out("rax") code,
            out("rdx") _,
            out("r8") _,
            out("r9") _,
            options(readonly, nostack),
        );
    }
    code as u32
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
            // Copies of the code in r9, r10 and r11, each register cleared before any copy, so
            // that a skip of up to three instructions leaves zero, and no code of an earlier
            // verdict, in a register whose copy it skips.
            "xor r9d, r9d",
            "xor r10d, r10d",
            "xor r11d, r11d",
            "mov r9d, edi",
            "mov r10d, edi",
            "mov r11d, edi",
            // The masks, each in the register of its copy: the difference with the pass code,
            // salted, then all ones if it is zero and zero otherwise.
            "xor edi, dword ptr [r8]",
            "xor edi, dword ptr [r8 + 4]",
            "neg edi",
            "sbb edi, edi",
            "not edi",
            "xor r9d, dword ptr [r8 + 8]",
            "xor r9d, dword ptr [r8 + 12]",
            "neg r9d",
            "sbb r9d, r9d",
            "not r9d",
            "xor r10d, dword ptr [r8 + 16]",
            "xor r10d, dword ptr [r8 + 20]",
            "neg r10d",
            "sbb r10d, r10d",
            "not r10d",
            "xor r11d, dword ptr [r8 + 24]",
            "xor r11d, dword ptr [r8 + 28]",
            "neg r11d",
            "sbb r11d, r11d",
            "not r11d",
            // The bytes, each in eax only, through the four masks.
            // (Labels 2 and 3: under Intel syntax `1b` reads as a binary number.)
            "xor r8d, r8d",
            "jmp 3f",
            "2:",
            "movzx eax, byte ptr [rsi + r8]",
            "and eax, edi",
            "and eax, r9d",
            "and eax, r10d",
            "and eax, r11d",
            "mov byte ptr [rcx + r8], al",
            "inc r8",
            "3:",
            "cmp r8, rdx",
            "jb 2b",
            // No pointer, no mask and no code left: the argument registers hold 0 to 5, so that
            // code that a fault sends control into, such as the caller before a call of
            // `eq_slices`, finds no pointer to the secret or the output, and two slices of
            // lengths that differ.
            "xor eax, eax",
            "xor edi, edi",
            "mov esi, 1",
            "mov edx, 2",
            "mov ecx, 3",
            "mov r8d, 4",
            "mov r9d, 5",
            "xor r10d, r10d",
            "xor r11d, r11d",
            inout("rdi") code => _,
            inout("rsi") secret.as_ptr() => _,
            inout("rdx") secret.len() => _,
            inout("rcx") out.as_mut_ptr() => _,
            inout("r8") RELEASE_CONSTANTS.as_ptr() => _,
            out("rax") _,
            out("r9") _,
            out("r10") _,
            out("r11") _,
            options(nostack),
        );
    }
}

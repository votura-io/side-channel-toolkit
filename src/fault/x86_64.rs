//! [`eq_slices`](super::eq_slices), [`Verdict::and`](super::Verdict::and) and
//! [`release`](super::release) in assembly for x86-64, so that no single fault of the models of
//! `tests/fault_native.rs` makes the comparison or the combination pass or lets the secret out,
//! which the compiled code did not rule out.
//!
//! The comparison is assembly since 0.2.5, as on 32-bit x86 (`fault/x86.rs`), in a function of its
//! own, which no move of the compiler precedes. Its first instructions push the four arguments, the
//! copies of the second check, which reads nothing else, while the first reads the registers. The
//! compiled comparison copied the arguments into registers that held what the caller left there,
//! and a flipped bit of the opcode turned a copy around, such as `mov r11, rdi` into `mov rdi,
//! r11`: with the pointer of the second string left in r11, both checks compared it with itself (3
//! faults, with the registers that hold no argument set to the pointers and lengths of the strings,
//! which `tests/fault_native.rs` does since 0.2.5).
//!
//! In the compiled code of rustc 1.100 the copy of the second code was made only after the first
//! comparisons of the first code, and a flipped bit of the register field of a load of the copy of
//! the first code made it load that copy into the register of the second: when the first verdict
//! passed, both comparisons of a failed second one then saw the pass code (`tests/fault_native.rs`
//! found 7 such flips). Here the first two instructions copy both codes, into r8 and r9, and the
//! code builds up as on 32-bit Arm (`fault/arm.rs`): each code is compared with the pass code
//! twice, once from its register and once from its copy, each time salted, and each comparison
//! gives a part of the code. The copies are in registers, not on the stack as on 32-bit Arm: a
//! block that pushes makes the compiler align the stack with a push of rax, which can hold the code
//! of the verdict that the caller made last, and a flipped bit turned the pop of the epilogue into
//! `pop rax`. The codes stay in rdi and rsi, where the calling convention puts them, as 32-bit
//! values that the block reads only in their low halves, since a move that the compiler makes
//! before the block is itself a target: a skipped `mov edi, esi`, into other registers, left the
//! first code in the register of the second, and a flipped bit made `mov esi, edi` of the zero
//! extension `mov esi, esi`. The block puts a failure in eax before anything else, and loads the
//! address of its table itself: an instruction that a flipped bit turned into a jump past the
//! parts, such as `xor edx, [rcx + 4]` into `jae`, returned what the caller had left in eax, the
//! pass code of the verdict that it made last. At its end the block clears both codes and their
//! copies, so that a caller that passes the code on, as in `release(a.and(b), ..)`, and whose move
//! of it into rdi a fault skips, finds no pass code of the first verdict left there.
//!
//! The compiled release made its four masks as four comparisons, but inverted all four with one
//! constant in one register, and a flipped bit of it, or the register reset to zero, opened all
//! four at once (286 of 58,259 faults let the secret out, 1 made a crash depend on it and 16 a
//! write past the output). Here each mask is made in a register of its own from a copy of its own,
//! with constants of its own, the copies before anything else, and the masks before the first byte
//! is loaded. Each byte is in al only, loaded by `lodsb`, which names no register that a flipped
//! bit could change. The pointers move and the loop ends at the end of the secret, in r8. With an
//! index in r8 and the length in rdx, 32 faults loaded a byte into one or the other, and the stores
//! wrote past the output at places that depend on the byte. The load of 0.2.4, `movzx eax, byte ptr
//! [rsi]`, is one bit from `lfs` and `lss`, which load a segment register from the secret, so that
//! whether the run faulted depended on its bytes, which a secret whose bytes are an address showed
//! (0.2.5).

/// The code of [`eq_slices`](super::eq_slices) of `a` and `b`, of `a_len` and `b_len` bytes, in
/// the registers where the slices arrive on Linux and macOS, so that no move precedes it there:
/// the System V convention on every system, which on Windows makes the caller move them and keep
/// rsi and rdi.
///
/// # Safety
///
/// `a` and `b` are valid for reads of `a_len` and `b_len` bytes.
#[unsafe(naked)]
pub(super) unsafe extern "sysv64" fn eq_slices(
    a: *const u8,
    a_len: usize,
    b: *const u8,
    b_len: usize,
) -> u32 {
    core::arch::naked_asm!(
        // A failure in eax first.
        "mov eax, {failure}",
        // The copies of the second check, on the stack before anything else can change an
        // argument: a at 8, b at 16, the length of a at 24 and that of b at 32, offsets that differ
        // in two bits for the two pointers and for the two lengths. The parts of the first check
        // wait at 0 and 4.
        "push rcx",
        "push rsi",
        "push rdx",
        "push rdi",
        "sub rsp, 8",
        // Unequal lengths fail at once.
        "cmp rsi, rcx",
        "jne 8f",
        // The first check, from the registers: a in rdi, b in rdx, the length of a in rsi, the OR
        // of the differences in r8d, the index and count in r9. Each byte goes into a register
        // that holds all ones before.
        "xor r8d, r8d",
        "xor r9d, r9d",
        "jmp 3f",
        "2:",
        "mov r10d, -1",
        "movzx r10d, byte ptr [rdi + r9]",
        "mov r11d, -1",
        "movzx r11d, byte ptr [rdx + r9]",
        "xor r10d, r11d",
        "or r8d, r10d",
        "inc r9",
        "3:",
        "cmp r9, rsi",
        "jb 2b",
        // Part 0: the pass part, changed if a byte differed.
        "mov eax, r8d",
        "neg eax",
        "or eax, r8d",
        "sar eax, 31",
        "and eax, {failed0}",
        "xor eax, {passed0}",
        "mov dword ptr [rsp], eax",
        // Part 2: the pass part, changed if the count is not the length of b.
        "mov r10, r9",
        "xor r10, rcx",
        "mov rax, r10",
        "neg rax",
        "or rax, r10",
        "sar rax, 63",
        "and eax, {failed2}",
        "xor eax, {passed2}",
        "mov dword ptr [rsp + 4], eax",
        // The second check, from the copies alone, each loaded into a register that is zero
        // first, as on 32-bit x86: b in rdx, a in rdi, the length of b in rsi, the count against
        // the length of a.
        "xor edx, edx",
        "xor edi, edi",
        "xor esi, esi",
        "mov rdx, qword ptr [rsp + 16]",
        "mov rdi, qword ptr [rsp + 8]",
        "mov rsi, qword ptr [rsp + 32]",
        "xor r8d, r8d",
        "xor r9d, r9d",
        "jmp 5f",
        "4:",
        "mov r11d, -1",
        "movzx r11d, byte ptr [rdx + r9]",
        "mov r10d, -1",
        "movzx r10d, byte ptr [rdi + r9]",
        "xor r11d, r10d",
        "or r8d, r11d",
        "inc r9",
        "5:",
        "cmp r9, rsi",
        "jb 4b",
        // Part 1 from the differences, part 3 from the count.
        "mov eax, r8d",
        "neg eax",
        "or eax, r8d",
        "sar eax, 31",
        "and eax, {failed1}",
        "xor eax, {passed1}",
        "mov r10, r9",
        "xor r10, qword ptr [rsp + 24]",
        "mov rdx, r10",
        "neg rdx",
        "or rdx, r10",
        "sar rdx, 63",
        "and edx, {failed3}",
        "xor edx, {passed3}",
        // The code: the four parts, into eax.
        "xor eax, dword ptr [rsp]",
        "xor eax, dword ptr [rsp + 4]",
        "xor eax, edx",
        "jmp 9f",
        "8:",
        "mov eax, {failure}",
        "9:",
        // No pointer or part left, and in the registers of the arguments 0 to 3, two lengths that
        // differ: a flipped bit of the return address, as `ret` loads it, sent control back into
        // the caller before its call, which compared again with what was left there, two empty
        // strings when this cleared them all, and passed.
        "xor edi, edi",
        "mov esi, 1",
        "mov edx, 2",
        "mov ecx, 3",
        "xor r8d, r8d",
        "xor r9d, r9d",
        "xor r10d, r10d",
        "xor r11d, r11d",
        "add rsp, 40",
        "ret",
        failure = const !super::Verdict::PASS,
        failed0 = const super::FAILED[0],
        passed0 = const super::PASSED[0],
        failed1 = const super::FAILED[1],
        passed1 = const super::PASSED[1],
        failed2 = const super::FAILED[2],
        passed2 = const super::PASSED[2],
        failed3 = const super::FAILED[3],
        passed3 = const super::PASSED[3],
    )
}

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
            // The copies: r8 a and r9 b, each zero first. A flipped bit of the opcode turns
            // `mov r8d, edi` around, into `mov edi, r8d`, which wrote what the caller left in r8
            // over a and made no copy: with the pass code there, a failed a passed both of its
            // parts (one fault each for a and for b, in 0.2.4).
            "xor r8d, r8d",
            "xor r9d, r9d",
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
            // The bytes, each in al only, through the four masks, loaded by `lodsb`, which names no
            // register that a flipped bit could change and moves the pointer itself. The pointers
            // move and the loop ends at the end of the secret, in r8, while the length in rdx is
            // no longer read: with an index in r8 and the length in rdx, one flipped bit loaded a
            // byte of the secret into either, and the next store, or the stores of a loop that ran
            // to the byte, wrote past the output at a place that depends on it (32 faults of
            // `tests/fault_native.rs`). And `movzx eax, byte ptr [rsi]`, which loaded the bytes
            // up to 0.2.4, is one bit from `lfs` and `lss`, which load a segment register from the
            // secret: whether the run faulted then depended on its bytes (4 faults with a secret
            // whose bytes are an address). No neighbour of `lodsb` by one bit loads a segment
            // register. (Labels 2 and 3: under Intel syntax `1b` reads as a binary number.)
            "lea r8, [rsi + rdx]",
            "jmp 3f",
            "2:",
            "lodsb",
            "and eax, edi",
            "and eax, r9d",
            "and eax, r10d",
            "and eax, r11d",
            "mov byte ptr [rcx], al",
            "inc rcx",
            "3:",
            "cmp rsi, r8",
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

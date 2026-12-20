//! [`eq_slices`](super::eq_slices), [`Verdict::and`](super::Verdict::and) and
//! [`release`](super::release) in assembly for x86-64, so that no single fault of the models of
//! `tests/fault_native.rs` makes the comparison or the combination pass or lets the secret out,
//! which the compiled code did not rule out.
//!
//! The comparison is assembly since 0.2.5, as on 32-bit x86 (`fault/x86.rs`), in a function of its
//! own, which no move of the compiler precedes. Its first instructions push the four arguments
//! twice, the copies of the second check and those of the third, which read nothing else, while the
//! first reads the registers. Since 0.2.6 they save rbx and rbp first, which hold the pointers of
//! the second and third checks, so that the registers of the arguments keep them to the end, as on
//! RV32 (`fault/riscv.rs`), whose docs give the reason. The compiled comparison copied the
//! arguments into registers that held what the caller left there, and a flipped bit of the opcode
//! turned a copy around, such as `mov r11, rdi` into `mov rdi, r11`: with the pointer of the second
//! string left in r11, both checks compared it with itself (3 faults, with the registers that hold
//! no argument set to the pointers and lengths of the strings, which `tests/fault_native.rs` does
//! since 0.2.5).
//!
//! In the compiled code of rustc 1.100 the copy of the second code was made only after the first
//! comparisons of the first code, and a flipped bit of the register field of a load of the copy of
//! the first code made it load that copy into the register of the second: when the first verdict
//! passed, both comparisons of a failed second one then saw the pass code (`tests/fault_native.rs`
//! found 7 such flips). Here the first instructions copy both codes, into r8 and r10 and into r9
//! and r11, and the code builds up as on 32-bit Arm (`fault/arm.rs`): each code is compared with
//! the pass code three times, once from its register and once from each of its two copies, each
//! time salted, and each comparison gives a part of the code. The copies are in registers, not on
//! the stack as on 32-bit Arm: a block that pushes makes the compiler align the stack with a push
//! of rax, which can hold the code of the verdict that the caller made last, and a flipped bit
//! turned the pop of the epilogue into `pop rax`. The codes stay in rdi and rsi, where the calling
//! convention puts them, as 32-bit values that the block reads only in their low halves, since a
//! move that the compiler makes before the block is itself a target: a skipped `mov edi, esi`, into
//! other registers, left the first code in the register of the second, and a flipped bit made
//! `mov esi, edi` of the zero extension `mov esi, esi`. The block puts a failure in eax before
//! anything else, and loads the address of its table itself: an instruction that a flipped bit
//! turned into a jump past the parts, such as `xor edx, [rcx + 4]` into `jae`, returned what the
//! caller had left in eax, the pass code of the verdict that it made last. Each register of a code
//! is cleared once its comparison is made, since 0.2.6, and the last at the end, so that a caller
//! that passes the code on, as in `release(a.and(b), ..)`, and whose move of it into rdi a fault
//! skips, finds no pass code of the first verdict left there.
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
//!
//! Since 0.2.7 the combination XORs each copy of a code, and then the register that the code came
//! in, with a constant, ENTRY, so that no register holds a code as it came and no comparison takes
//! a pass code that a caller left for a pass, and makes each difference by subtraction, and both
//! functions XOR their code with another constant, EXIT, last, by `xor eax, imm32`, which reads eax
//! alone: a pass code that two faults put into the code by an XOR, after making it zero or all
//! ones, comes out XORed with EXIT. Part 0 holds EXIT, so that the code of a failure stays the pass
//! code XORed with what its failures change. These follow the pairs of faults that the simulation
//! found on 32-bit Arm and RISC-V (`fault/arm.rs`), which it does not run here, so that pairs of
//! faults are not measured on this architecture: the native campaign of `tests/fault_native.rs`
//! injects single faults alone.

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
        // argument, then those of the third, pushed again: the third's a at 24, b at 32, the
        // length of a at 40 and that of b at 48, the second's at 56, 64, 72 and 80, offsets such
        // that any two places of pointers, and any two of lengths, differ in two bits or more.
        // The parts of the first two checks wait at 0 to 12, zero first. rbx and rbp, which the
        // function preserves, are saved first: the second and third checks hold their pointers
        // there, so that the registers of the arguments keep the arguments to the end, and a
        // branch that a fault sends back to the pushes stores them again as they came.
        "push rbx",
        "push rbp",
        "push rcx",
        "push rsi",
        "push rdx",
        "push rdi",
        "push rcx",
        "push rsi",
        "push rdx",
        "push rdi",
        "sub rsp, 24",
        "mov qword ptr [rsp], 0",
        "mov qword ptr [rsp + 8], 0",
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
        // The second check, from its copies alone, each pointer loaded into a register that is
        // zero first, as on 32-bit x86: b in rbx, a in rbp, the count against the length of b in
        // its copy, and then against the length of a.
        "xor ebx, ebx",
        "xor ebp, ebp",
        "mov rbx, qword ptr [rsp + 64]",
        "mov rbp, qword ptr [rsp + 56]",
        "xor r8d, r8d",
        "xor r9d, r9d",
        "jmp 5f",
        "4:",
        "mov r11d, -1",
        "movzx r11d, byte ptr [rbx + r9]",
        "mov r10d, -1",
        "movzx r10d, byte ptr [rbp + r9]",
        "xor r11d, r10d",
        "or r8d, r11d",
        "inc r9",
        "5:",
        "cmp r9, qword ptr [rsp + 80]",
        "jb 4b",
        // Part 1 from the differences, part 3 from the count, both waiting in memory too.
        "mov eax, r8d",
        "neg eax",
        "or eax, r8d",
        "sar eax, 31",
        "and eax, {failed1}",
        "xor eax, {passed1}",
        "mov dword ptr [rsp + 8], eax",
        "mov r10, r9",
        "xor r10, qword ptr [rsp + 72]",
        "mov rax, r10",
        "neg rax",
        "or rax, r10",
        "sar rax, 63",
        "and eax, {failed3}",
        "xor eax, {passed3}",
        "mov dword ptr [rsp + 12], eax",
        // The third check, from its copies alone, in rbp and rbx too: a in rbp, b in rbx, the
        // count against the length of a in its copy, and then against the length of b.
        "xor ebx, ebx",
        "xor ebp, ebp",
        "mov rbp, qword ptr [rsp + 24]",
        "mov rbx, qword ptr [rsp + 32]",
        "xor r8d, r8d",
        "xor r9d, r9d",
        "jmp 7f",
        "6:",
        "mov r10d, -1",
        "movzx r10d, byte ptr [rbp + r9]",
        "mov r11d, -1",
        "movzx r11d, byte ptr [rbx + r9]",
        "xor r10d, r11d",
        "or r8d, r10d",
        "inc r9",
        "7:",
        "cmp r9, qword ptr [rsp + 40]",
        "jb 6b",
        // Part 4 from the differences, part 5 from the count.
        "mov eax, r8d",
        "neg eax",
        "or eax, r8d",
        "sar eax, 31",
        "and eax, {failed4}",
        "xor eax, {passed4}",
        "mov r10, r9",
        "xor r10, qword ptr [rsp + 48]",
        "mov rdx, r10",
        "neg rdx",
        "or rdx, r10",
        "sar rdx, 63",
        "and edx, {failed5}",
        "xor edx, {passed5}",
        // The code: the six parts, into eax, then XORed with EXIT: the passing parts XOR to the
        // pass code XORed with EXIT, which part 0 holds, so that a pass code that two faults put
        // into the code by an XOR, after making it zero or all ones, comes out XORed with EXIT,
        // and the instruction reads eax alone (0.2.7, as on RISC-V).
        "xor eax, dword ptr [rsp]",
        "xor eax, dword ptr [rsp + 4]",
        "xor eax, dword ptr [rsp + 8]",
        "xor eax, dword ptr [rsp + 12]",
        "xor eax, edx",
        "xor eax, {exit}",
        "jmp 9f",
        // Unequal lengths: zero, a failure, by an instruction that no flipped bit makes read a
        // register that the caller left. `mov eax, {failure}` was one bit from `cmp byte ptr
        // [edx - 0x54], bl`, after which a byte of the failure code made `xchg eax, ebx`, the
        // pass code of another verdict where the caller left it in ebx (0.2.6).
        // And r8 to r11, which hold what the caller left, are zero first: `xor r8d, r8d` after
        // the code is one bit from `xor eax, r8d`.
        "8:",
        "xor r8d, r8d",
        "xor r9d, r9d",
        "xor r10d, r10d",
        "xor r11d, r11d",
        "xor eax, eax",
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
        "add rsp, 88",
        "pop rbp",
        "pop rbx",
        "ret",
        failure = const !super::Verdict::PASS,
        exit = const EXIT,
        failed0 = const super::FAILED[0],
        passed0 = const super::PASSED[0] ^ EXIT,
        failed1 = const super::FAILED[1],
        passed1 = const super::PASSED[1],
        failed2 = const super::FAILED[2],
        passed2 = const super::PASSED[2],
        failed3 = const super::FAILED[3],
        passed3 = const super::PASSED[3],
        failed4 = const super::FAILED[4],
        passed4 = const super::PASSED[4],
        failed5 = const super::FAILED[5],
        passed5 = const super::PASSED[5],
    )
}

/// The constants of [`and`], as on 32-bit Arm: three salts with the pass code salted by each and
/// XORed with [`ENTRY`], then the parts of the code, part 0 XORed with [`EXIT`], with what a
/// failure changes in them at 6, 9, 10, 12, 15 and 17. The table holds no pass code itself.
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

/// What [`and`] XORs both codes with first, so that no register holds a code as it came (0.2.7, as
/// on 32-bit Arm, whose constant it is).
const ENTRY: u32 = 0x3d59_a24d;

/// What [`eq_slices`] and [`and`] XOR their code with last, by `xor eax, imm32`, which reads eax
/// alone. Part 0 holds it, so that their passing parts XOR to the pass code XORed with it, and the
/// code of a failure stays the pass code XORed with what its failures change (0.2.7).
const EXIT: u32 = 0xac27_35c6;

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
            // The copies: r8 and r10 a, r9 and r11 b, each zero first. A flipped bit of the opcode
            // turns `mov r8d, edi` around, into `mov edi, r8d`, which wrote what the caller left
            // in r8 over a and made no copy: with the pass code there, a failed a passed both of
            // its parts (one fault each for a and for b, in 0.2.4).
            // Since 0.2.7 each copy is XORed with ENTRY by an instruction of its own after its
            // move, and the registers of the codes last, so that no register holds a code as it
            // came and no comparison takes a pass code that the caller left for a pass, and a fault
            // on one move or XOR reaches one comparison (as on 32-bit Arm and RISC-V, whose docs
            // give the pairs of faults behind it).
            "xor r8d, r8d",
            "xor r9d, r9d",
            "xor r10d, r10d",
            "xor r11d, r11d",
            "mov r8d, edi",
            "xor r8d, {entry}",
            "mov r9d, esi",
            "xor r9d, {entry}",
            "mov r10d, edi",
            "xor r10d, {entry}",
            "mov r11d, esi",
            "xor r11d, {entry}",
            "xor edi, {entry}",
            "xor esi, {entry}",
            // Part 0: a, from its register, with the first salt. The difference is a subtraction
            // of the pass code, salted and XORed with ENTRY, so that the difference of a failed
            // code is not the XOR of what its failures change in the parts (0.2.7).
            "mov edx, dword ptr [rcx]",
            "xor edx, edi",
            "sub edx, dword ptr [rcx + 4]",
            "neg edx",
            "sbb edx, edx",
            "and edx, dword ptr [rcx + 24]",
            "xor edx, dword ptr [rcx + 28]",
            "mov eax, edx",
            // Each register of a code is cleared once its comparison is made: no instruction that
            // a fault turns into one that reads it then adds that code to a code that another fault
            // zeroed (0.2.6).
            "xor edi, edi",
            // Part 2: b, from its register, with the second salt.
            "mov edx, dword ptr [rcx + 8]",
            "xor edx, esi",
            "sub edx, dword ptr [rcx + 12]",
            "neg edx",
            "sbb edx, edx",
            "and edx, dword ptr [rcx + 36]",
            "xor edx, dword ptr [rcx + 32]",
            "xor eax, edx",
            "xor esi, esi",
            // Part 1: a, from its first copy, with the second salt.
            "mov edx, dword ptr [rcx + 8]",
            "xor edx, r8d",
            "sub edx, dword ptr [rcx + 12]",
            "neg edx",
            "sbb edx, edx",
            "and edx, dword ptr [rcx + 40]",
            "xor edx, dword ptr [rcx + 44]",
            "xor eax, edx",
            "xor r8d, r8d",
            // Part 3: b, from its first copy, with the first salt.
            "mov edx, dword ptr [rcx]",
            "xor edx, r9d",
            "sub edx, dword ptr [rcx + 4]",
            "neg edx",
            "sbb edx, edx",
            "and edx, dword ptr [rcx + 48]",
            "xor edx, dword ptr [rcx + 52]",
            "xor eax, edx",
            "xor r9d, r9d",
            // Part 4: a, from its second copy, with the third salt.
            "mov edx, dword ptr [rcx + 16]",
            "xor edx, r10d",
            "sub edx, dword ptr [rcx + 20]",
            "neg edx",
            "sbb edx, edx",
            "and edx, dword ptr [rcx + 60]",
            "xor edx, dword ptr [rcx + 56]",
            "xor eax, edx",
            "xor r10d, r10d",
            // Part 5: b, from its second copy, with the third salt.
            "mov edx, dword ptr [rcx + 16]",
            "xor edx, r11d",
            "sub edx, dword ptr [rcx + 20]",
            "neg edx",
            "sbb edx, edx",
            "and edx, dword ptr [rcx + 68]",
            "xor edx, dword ptr [rcx + 64]",
            "xor eax, edx",
            // The code XORed with EXIT last, as in the comparison.
            "xor eax, {exit}",
            // The codes and their copies cleared (module docs).
            "xor edi, edi",
            "xor esi, esi",
            "xor r8d, r8d",
            "xor r9d, r9d",
            "xor r10d, r10d",
            "xor r11d, r11d",
            failure = const !super::Verdict::PASS,
            entry = const ENTRY,
            exit = const EXIT,
            constants = sym AND_CONSTANTS,
            inout("rdi") a => _,
            inout("rsi") b => _,
            out("rcx") _,
            out("rax") code,
            out("rdx") _,
            out("r8") _,
            out("r9") _,
            out("r10") _,
            out("r11") _,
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

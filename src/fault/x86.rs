//! [`eq_slices`](super::eq_slices), [`Verdict::and`](super::Verdict::and) and
//! [`release`](super::release) in assembly for 32-bit x86, as functions of their own that take their
//! arguments on the stack, so that no single fault of the models of `tests/fault_native.rs` makes
//! the first two pass or lets the secret out of the third, which the compiled code did not rule
//! out.
//!
//! The calling convention passes the arguments in memory, and the compiled code loaded each of them
//! once into a register that both checks then read: a flipped bit of the offset of the load of the
//! first code of the combination, `[esp + 0x18]`, made it `[esp + 0x1c]`, the second code, so that
//! both comparisons of a failed first verdict saw a second one that passed (3 faults), and in the
//! comparison a flipped bit of a length that both checks shared made it zero (4 faults in each case
//! of 16 bytes). Here each check loads each argument itself from its place on the stack, so that a
//! fault on one load reaches one check, and the places of the arguments that a check could confuse,
//! the two pointers, the two lengths and the two codes, differ in two bits or more of their offsets
//! from the stack pointer: the functions push a fixed number of registers, so those offsets are
//! known. The constants are immediates, so that no table is loaded and no address of one is
//! computed. Each function puts a failure in eax, the register of the result, before anything
//! else, and clears what it leaves in the registers that it does not restore.
//!
//! Functions whose code is all assembly, with no instruction of the compiler around it, need Rust
//! 1.88 (naked functions). The callers' moves of the arguments onto the stack are outside, as the
//! moves of the arguments into registers are on the other architectures.
//!
//! Since 0.2.7 the combination XORs both codes with a constant, ENTRY, where they lie on the stack,
//! in the caller's argument slots, which the function owns, so that no word holds a code as it came
//! and a load that a fault sends to a word where the caller left a pass code makes no comparison
//! pass, and makes each difference by subtraction, and both functions XOR their code with another
//! constant, EXIT, last, by `xor eax, imm32`, which reads eax alone: a pass code that two faults
//! put into the code by an XOR, after making it zero or all ones, comes out XORed with EXIT. Part 0
//! holds EXIT, so that the code of a failure stays the pass code XORed with what its failures
//! change. These follow the pairs of faults that the simulation found on 32-bit Arm and RISC-V
//! (`fault/arm.rs`), which it does not run here, so that pairs of faults are not measured on this
//! architecture: the native campaign of `tests/fault_native.rs` injects single faults alone.

/// The code of the comparison of `a_len` bytes at `a` with `b_len` bytes at `b`, as the Arm
/// version computes it (`fault/arm.rs`): three checks, each with loads of its own of both pointers
/// and both lengths from their places on the stack, each register that a byte is loaded into
/// holding all ones just before, the parts of the first two checks in memory while the next runs.
/// After its four pushes and its 16 bytes of stack the pointers are at 36 and 40 and the lengths
/// at 44 and 48, which differ in two and three bits.
///
/// # Safety
///
/// `a` and `b` point to `a_len` and `b_len` readable bytes.
#[unsafe(naked)]
pub(super) unsafe extern "C" fn eq_slices(
    a: *const u8,
    b: *const u8,
    a_len: usize,
    b_len: usize,
) -> u32 {
    core::arch::naked_asm!(
        "mov eax, {failure}",
        "push ebp",
        "push ebx",
        "push esi",
        "push edi",
        "sub esp, 16",
        // Each register that an argument is loaded into is zero first: a flipped bit turns a load
        // from the stack into a store to it, of the register, which the checks after it would then
        // read as the argument. With what the caller left in edi, the pointer of the first string,
        // stored over the pointer of the second, both checks compared the first with itself.
        "xor ecx, ecx",
        "xor esi, esi",
        "xor edi, edi",
        "xor ebp, ebp",
        // Unequal lengths fail at once.
        "mov ecx, dword ptr [esp + 44]",
        "cmp ecx, dword ptr [esp + 48]",
        "jne 8f",
        // The first check: a in esi, b in edi, the length of a in ebp, the OR of the
        // differences in edx, the index and count in ecx.
        "mov esi, dword ptr [esp + 36]",
        "mov edi, dword ptr [esp + 40]",
        "mov ebp, dword ptr [esp + 44]",
        "xor edx, edx",
        "xor ecx, ecx",
        "jmp 3f",
        "2:",
        "mov eax, -1",
        "movzx eax, byte ptr [esi + ecx]",
        "mov ebx, -1",
        "movzx ebx, byte ptr [edi + ecx]",
        "xor eax, ebx",
        "or edx, eax",
        "inc ecx",
        "3:",
        "cmp ecx, ebp",
        "jb 2b",
        // Part 0: the pass part, changed if a byte differed.
        "mov eax, edx",
        "neg eax",
        "or eax, edx",
        "sar eax, 31",
        "and eax, {failed0}",
        "xor eax, {passed0}",
        "mov dword ptr [esp], eax",
        // Part 2: the pass part, changed if the count is not the length of b.
        "mov ebx, ecx",
        "xor ebx, dword ptr [esp + 48]",
        "mov eax, ebx",
        "neg eax",
        "or eax, ebx",
        "sar eax, 31",
        "and eax, {failed2}",
        "xor eax, {passed2}",
        "mov dword ptr [esp + 4], eax",
        // The second check, from loads of its own: b first, over the length of b, the count
        // against the length of a.
        "mov edi, dword ptr [esp + 40]",
        "mov esi, dword ptr [esp + 36]",
        "mov ebp, dword ptr [esp + 48]",
        "xor edx, edx",
        "xor ecx, ecx",
        "jmp 5f",
        "4:",
        "mov ebx, -1",
        "movzx ebx, byte ptr [edi + ecx]",
        "mov eax, -1",
        "movzx eax, byte ptr [esi + ecx]",
        "xor ebx, eax",
        "or edx, ebx",
        "inc ecx",
        "5:",
        "cmp ecx, ebp",
        "jb 4b",
        // Part 1 from the differences, part 3 from the count, both waiting in memory too.
        "mov eax, edx",
        "neg eax",
        "or eax, edx",
        "sar eax, 31",
        "and eax, {failed1}",
        "xor eax, {passed1}",
        "mov dword ptr [esp + 8], eax",
        "mov ebx, ecx",
        "xor ebx, dword ptr [esp + 44]",
        "mov eax, ebx",
        "neg eax",
        "or eax, ebx",
        "sar eax, 31",
        "and eax, {failed3}",
        "xor eax, {passed3}",
        "mov dword ptr [esp + 12], eax",
        // The third check, from loads of its own: a first, over the length of a, the count
        // against the length of b.
        "mov esi, dword ptr [esp + 36]",
        "mov edi, dword ptr [esp + 40]",
        "mov ebp, dword ptr [esp + 44]",
        "xor edx, edx",
        "xor ecx, ecx",
        "jmp 7f",
        "6:",
        "mov eax, -1",
        "movzx eax, byte ptr [esi + ecx]",
        "mov ebx, -1",
        "movzx ebx, byte ptr [edi + ecx]",
        "xor eax, ebx",
        "or edx, eax",
        "inc ecx",
        "7:",
        "cmp ecx, ebp",
        "jb 6b",
        // Part 4 from the differences, part 5 from the count.
        "mov eax, edx",
        "neg eax",
        "or eax, edx",
        "sar eax, 31",
        "and eax, {failed4}",
        "xor eax, {passed4}",
        "mov ebx, ecx",
        "xor ebx, dword ptr [esp + 48]",
        "mov edx, ebx",
        "neg edx",
        "or edx, ebx",
        "sar edx, 31",
        "and edx, {failed5}",
        "xor edx, {passed5}",
        // The code: the six parts, into eax, then XORed with EXIT, which part 0 holds, by an
        // instruction that reads eax alone, as on x86-64 (0.2.7).
        "xor eax, dword ptr [esp]",
        "xor eax, dword ptr [esp + 4]",
        "xor eax, dword ptr [esp + 8]",
        "xor eax, dword ptr [esp + 12]",
        "xor eax, edx",
        "xor eax, {exit}",
        "jmp 9f",
        // Unequal lengths: zero, a failure, by an instruction that no flipped bit makes read a
        // register that the caller left. `mov eax, {failure}` was one bit from `cmp byte ptr
        // [edx - 0x54], bl`, after which a byte of the failure code made `xchg eax, ebx`, the
        // pass code of another verdict where the caller left it in ebx (0.2.6).
        // And ecx and edx, which hold what the caller left, are zero first: `xor ecx, ecx` and
        // `xor edx, edx` after the code are one bit from `xor eax, ecx` and `xor eax, edx`.
        "8:",
        "xor ecx, ecx",
        "xor edx, edx",
        "xor eax, eax",
        "9:",
        "xor ecx, ecx",
        "xor edx, edx",
        "add esp, 16",
        "pop edi",
        "pop esi",
        "pop ebx",
        "pop ebp",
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

/// The salts of the comparisons of [`and`], each with the code of each verdict once.
const SALTS: [u32; 3] = [0x5f37_59df, 0x6b2c_e14d, 0x2d93_b6e5];

/// What [`and`] XORs both codes with first, where they lie on the stack, as on x86-64 (0.2.7).
const ENTRY: u32 = 0x3d59_a24d;

/// What [`eq_slices`] and [`and`] XOR their code with last, by `xor eax, imm32`, as on x86-64.
const EXIT: u32 = 0xac27_35c6;

/// The code of [`Verdict::and`](super::Verdict::and) of the codes `a` and `b`, at 4 and 8 on the
/// stack, which differ in two bits: each code compared with the pass code three times, each time
/// from a load of its own and salted, each comparison giving a part of the code, which builds up
/// in eax.
#[unsafe(naked)]
pub(super) extern "C" fn and(a: u32, b: u32) -> u32 {
    core::arch::naked_asm!(
        "mov eax, {failure}",
        // Zero in the registers that the codes are loaded into, as in `eq_slices`: a load turned
        // into a store of what the caller left, such as the pass code of another verdict, over a
        // code, would make the parts after it read that.
        "xor ecx, ecx",
        "xor edx, edx",
        // Since 0.2.7 both codes are XORed with ENTRY where they lie, the caller's argument
        // slots, which the function owns, so that no word holds a code as it came: a load that
        // a fault sends to another word, where the caller left a pass code, makes no comparison
        // pass, as it would if the code were XORed with ENTRY after each load. A skipped XOR
        // fails every comparison of that code. The differences are subtractions of the pass code,
        // salted and XORed with ENTRY, as on 32-bit Arm, whose docs give the pairs of faults
        // behind both.
        "xor dword ptr [esp + 4], {entry}",
        "xor dword ptr [esp + 8], {entry}",
        // Part 0: a, with the first salt, into eax.
        "mov edx, dword ptr [esp + 4]",
        "xor edx, {salt0}",
        "sub edx, {salted0}",
        "neg edx",
        "sbb edx, edx",
        "and edx, {failed0}",
        "xor edx, {passed0}",
        "mov eax, edx",
        // Part 2: b, with the second salt.
        "mov edx, dword ptr [esp + 8]",
        "xor edx, {salt1}",
        "sub edx, {salted1}",
        "neg edx",
        "sbb edx, edx",
        "and edx, {failed2}",
        "xor edx, {passed2}",
        "xor eax, edx",
        // Part 1: a, loaded again, with the second salt.
        "mov ecx, dword ptr [esp + 4]",
        "xor ecx, {salt1}",
        "sub ecx, {salted1}",
        "neg ecx",
        "sbb ecx, ecx",
        "and ecx, {failed1}",
        "xor ecx, {passed1}",
        "xor eax, ecx",
        // Part 3: b, loaded again, with the first salt.
        "mov ecx, dword ptr [esp + 8]",
        "xor ecx, {salt0}",
        "sub ecx, {salted0}",
        "neg ecx",
        "sbb ecx, ecx",
        "and ecx, {failed3}",
        "xor ecx, {passed3}",
        "xor eax, ecx",
        // Part 4: a, loaded a third time, with the third salt.
        "mov edx, dword ptr [esp + 4]",
        "xor edx, {salt2}",
        "sub edx, {salted2}",
        "neg edx",
        "sbb edx, edx",
        "and edx, {failed4}",
        "xor edx, {passed4}",
        "xor eax, edx",
        // Part 5: b, loaded a third time, with the third salt.
        "mov ecx, dword ptr [esp + 8]",
        "xor ecx, {salt2}",
        "sub ecx, {salted2}",
        "neg ecx",
        "sbb ecx, ecx",
        "and ecx, {failed5}",
        "xor ecx, {passed5}",
        "xor eax, ecx",
        // The code XORed with EXIT last, as in the comparison.
        "xor eax, {exit}",
        "xor ecx, ecx",
        "xor edx, edx",
        "ret",
        failure = const !super::Verdict::PASS,
        entry = const ENTRY,
        exit = const EXIT,
        salt0 = const SALTS[0],
        salted0 = const super::Verdict::PASS ^ ENTRY ^ SALTS[0],
        salt1 = const SALTS[1],
        salted1 = const super::Verdict::PASS ^ ENTRY ^ SALTS[1],
        salt2 = const SALTS[2],
        salted2 = const super::Verdict::PASS ^ ENTRY ^ SALTS[2],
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

/// The salts of the masks of [`release`], as on x86-64.
const RELEASE_SALTS: [u32; 4] = [0x3c96_5a0f, 0xa50f_c369, 0x0ff0_96c3, 0x6c3a_e55a];

/// [`release`](super::release): the `len` bytes at `secret` to `out` if `code` is the pass code,
/// zeros if it is not.
///
/// As on x86-64 (`fault/x86_64.rs`): four masks, each in a register of its own from a load of its
/// own of the code and with constants of its own, all before the first byte is loaded, the pointers
/// moving and the loop ending at the end of the secret, which waits on the stack. Each byte is in
/// al only, loaded by `lodsb`, which names no register and moves the pointer itself: `movzx eax,
/// byte ptr [esi]` is one bit from `lfs` and `lss`, which load a segment register from the secret,
/// so that whether the run faults would depend on its bytes. After the four pushes and the 4 bytes
/// of the end, the code is at 24, the pointers at 28 and 32 and the length at 36.
///
/// # Safety
///
/// `secret` points to `len` readable bytes and `out` to `len` writable ones.
#[unsafe(naked)]
pub(super) unsafe extern "C" fn release(code: u32, secret: *const u8, out: *mut u8, len: usize) {
    core::arch::naked_asm!(
        "push ebp",
        "push ebx",
        "push esi",
        "push edi",
        // The place of the end of the secret, zero before anything can read it: a flipped bit
        // that turned its store into `or dword ptr [esp], eax` made the end what the stack held
        // there before OR the end, so that how far the loop wrote zeros past the output depended
        // on that, which can be the caller's data on the secret.
        "sub esp, 4",
        "mov dword ptr [esp], 0",
        // Zero in every register that an argument is loaded into, as in `eq_slices`: the first load
        // of the code turned into a store of what the caller left in ebx, such as the pass code of
        // another verdict, would make the three other masks from it.
        "xor eax, eax",
        "xor ebx, ebx",
        "xor ecx, ecx",
        "xor edx, edx",
        "xor esi, esi",
        "xor edi, edi",
        "xor ebp, ebp",
        // The masks in ebx, edi, ebp and edx, each from a load of its own of the code: the
        // difference with the pass code, salted, then all ones if it is zero and zero otherwise.
        "mov ebx, dword ptr [esp + 24]",
        "xor ebx, {salt0}",
        "xor ebx, {salted0}",
        "neg ebx",
        "sbb ebx, ebx",
        "not ebx",
        "mov edi, dword ptr [esp + 24]",
        "xor edi, {salt1}",
        "xor edi, {salted1}",
        "neg edi",
        "sbb edi, edi",
        "not edi",
        "mov ebp, dword ptr [esp + 24]",
        "xor ebp, {salt2}",
        "xor ebp, {salted2}",
        "neg ebp",
        "sbb ebp, ebp",
        "not ebp",
        "mov edx, dword ptr [esp + 24]",
        "xor edx, {salt3}",
        "xor edx, {salted3}",
        "neg edx",
        "sbb edx, edx",
        "not edx",
        // The secret in esi, the output in ecx, the end of the secret at [esp].
        "mov esi, dword ptr [esp + 28]",
        "mov ecx, dword ptr [esp + 32]",
        "mov eax, dword ptr [esp + 36]",
        "add eax, esi",
        "mov dword ptr [esp], eax",
        "xor eax, eax",
        "jmp 3f",
        "2:",
        "lodsb",
        "and eax, ebx",
        "and eax, edi",
        "and eax, ebp",
        "and eax, edx",
        "mov byte ptr [ecx], al",
        "inc ecx",
        "3:",
        "cmp esi, dword ptr [esp]",
        "jb 2b",
        // No pointer and no mask left.
        "xor eax, eax",
        "xor ecx, ecx",
        "xor edx, edx",
        "add esp, 4",
        "pop edi",
        "pop esi",
        "pop ebx",
        "pop ebp",
        "ret",
        salt0 = const RELEASE_SALTS[0],
        salted0 = const super::Verdict::PASS ^ RELEASE_SALTS[0],
        salt1 = const RELEASE_SALTS[1],
        salted1 = const super::Verdict::PASS ^ RELEASE_SALTS[1],
        salt2 = const RELEASE_SALTS[2],
        salted2 = const super::Verdict::PASS ^ RELEASE_SALTS[2],
        salt3 = const RELEASE_SALTS[3],
        salted3 = const super::Verdict::PASS ^ RELEASE_SALTS[3],
    )
}

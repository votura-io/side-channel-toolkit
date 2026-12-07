//! The analysis of `asmcheck` on machine code assembled once (by LLVM's assembler, from the
//! listings in the comments), so that the tests do not depend on what a compiler emits. Each
//! function reads its secrets through its arguments, as the checker assumes.

#![cfg(feature = "asmcheck")]

use side_channel_toolkit::asmcheck::{Arch, Kind, check_code, check_object};

const BASE: u64 = 0x1000;

/// The findings of `code` at [`BASE`], as offsets and kinds.
fn findings(arch: Arch, code: &[u8]) -> Vec<(u64, Kind)> {
    check_code(arch, code, BASE)
        .iter()
        .map(|f| (f.address - BASE, f.kind))
        .collect()
}

fn x86(code: &[u8]) -> Vec<(u64, Kind)> {
    findings(Arch::X86_64, code)
}

fn a64(words: &[u32]) -> Vec<(u64, Kind)> {
    let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    findings(Arch::Aarch64, &code)
}

/// The sequence that rustc 1.100 made of `b ^ (mask & (a ^ b))` on x86-64: a conditional move of
/// an address chosen by a secret, and a load from it.
#[test]
fn x86_conditional_move_of_an_address() {
    let code = [
        0x8a, 0x17, // mov dl, byte ptr [rdi]
        0x48, 0x89, 0xf0, // mov rax, rsi
        0x48, 0x8d, 0x4e, 0x08, // lea rcx, [rsi + 8]
        0x84, 0xd2, // test dl, dl
        0x48, 0x0f, 0x48, 0xc8, // cmovs rcx, rax
        0x48, 0x8b, 0x01, // mov rax, qword ptr [rcx]
        0xc3, // ret
    ];
    assert_eq!(x86(&code), [(0x0f, Kind::Address)]);
}

/// A public value in the low byte of a register that holds a secret above it, as rustc leaves a
/// loop flag in `cl`: a test of that byte alone is public, and of the byte before the write is not.
#[test]
fn x86_public_low_byte_of_a_secret_register() {
    // mov rcx, [rdi]; mov cl, 1; test cl, 1; jne +0; ret
    let clean = [
        0x48, 0x8b, 0x0f, 0xb1, 0x01, 0xf6, 0xc1, 0x01, 0x75, 0x00, 0xc3,
    ];
    assert_eq!(x86(&clean), vec![]);
    // mov rcx, [rdi]; test cl, 1; jne +0; ret
    let leaky = [0x48, 0x8b, 0x0f, 0xf6, 0xc1, 0x01, 0x75, 0x00, 0xc3];
    assert_eq!(
        x86(&leaky).iter().map(|f| f.1).collect::<Vec<_>>(),
        vec![Kind::Branch]
    );
    // mov rcx, [rdi]; mov ch, 1; test ch, 1; jne +0; ret: the second byte stays secret, as the
    // checker does not track it.
    let second = [
        0x48, 0x8b, 0x0f, 0xb5, 0x01, 0xf6, 0xc5, 0x01, 0x75, 0x00, 0xc3,
    ];
    assert_eq!(
        x86(&second).iter().map(|f| f.1).collect::<Vec<_>>(),
        vec![Kind::Branch]
    );
}

#[test]
fn x86_branch_on_a_secret() {
    let code = [
        0x8a, 0x07, // mov al, byte ptr [rdi]
        0xa8, 0x01, // test al, 1
        0x75, 0x01, // jne +1
        0x90, // nop
        0xc3, // ret
    ];
    assert_eq!(x86(&code), [(0x04, Kind::Branch)]);
}

#[test]
fn x86_division_of_secrets() {
    let code = [
        0x48, 0x8b, 0x07, // mov rax, qword ptr [rdi]
        0x31, 0xd2, // xor edx, edx
        0x48, 0x8b, 0x4f, 0x08, // mov rcx, qword ptr [rdi + 8]
        0x48, 0xf7, 0xf1, // div rcx
        0xc3, // ret
    ];
    assert_eq!(x86(&code), [(0x09, Kind::Division)]);
}

/// LLVM's fast path for a 64-bit division whose operands fit in 32 bits: a branch on them, and a
/// division either way.
#[test]
fn x86_division_with_a_fast_path() {
    let code = [
        0x48, 0x8b, 0x07, // mov rax, qword ptr [rdi]
        0x48, 0x8b, 0x4f, 0x08, // mov rcx, qword ptr [rdi + 8]
        0x48, 0x89, 0xc2, // mov rdx, rax
        0x48, 0x09, 0xca, // or rdx, rcx
        0x48, 0xc1, 0xea, 0x20, // shr rdx, 32
        0x74, 0x06, // je +6
        0x31, 0xd2, // xor edx, edx
        0x48, 0xf7, 0xf1, // div rcx
        0xc3, // ret
        0x31, 0xd2, // xor edx, edx
        0xf7, 0xf1, // div ecx
        0xc3, // ret
    ];
    assert_eq!(
        x86(&code),
        [
            (0x11, Kind::Branch),
            (0x15, Kind::Division),
            (0x1b, Kind::Division)
        ]
    );
}

#[test]
fn x86_selection_of_values() {
    let code = [
        0x48, 0x8b, 0x07, // mov rax, qword ptr [rdi]
        0x48, 0x8b, 0x4f, 0x08, // mov rcx, qword ptr [rdi + 8]
        0x48, 0x8b, 0x57, 0x10, // mov rdx, qword ptr [rdi + 16]
        0x48, 0x85, 0xc0, // test rax, rax
        0x48, 0x0f, 0x45, 0xca, // cmovne rcx, rdx
        0x48, 0x89, 0x0e, // mov qword ptr [rsi], rcx
        0xc3, // ret
    ];
    assert_eq!(x86(&code), []);
}

/// A loop over secrets whose counter is public: its branch is no finding.
#[test]
fn x86_loop_with_a_public_counter() {
    let code = [
        0x31, 0xc0, // xor eax, eax
        0x31, 0xc9, // xor ecx, ecx
        0x48, 0x0b, 0x04, 0xcf, // or rax, qword ptr [rdi + 8*rcx]
        0x48, 0xff, 0xc1, // inc rcx
        0x48, 0x83, 0xf9, 0x10, // cmp rcx, 16
        0x75, 0xf3, // jne -13
        0x48, 0x89, 0x06, // mov qword ptr [rsi], rax
        0xc3, // ret
    ];
    assert_eq!(x86(&code), []);
}

/// A secret stored on the stack and loaded back is still secret, and a public value is still
/// public, in the red zone and through `push` and `pop` alike.
#[test]
fn x86_the_stack_keeps_what_it_holds() {
    let secret = [
        0x48, 0x8b, 0x07, // mov rax, qword ptr [rdi]
        0x48, 0x89, 0x44, 0x24, 0xf8, // mov qword ptr [rsp - 8], rax
        0x48, 0x8b, 0x4c, 0x24, 0xf8, // mov rcx, qword ptr [rsp - 8]
        0x48, 0x8b, 0x14, 0x0e, // mov rdx, qword ptr [rsi + rcx]
        0xc3, // ret
    ];
    assert_eq!(x86(&secret), [(0x0d, Kind::Address)]);
    let public = [
        0x48, 0x89, 0x74, 0x24, 0xf8, // mov qword ptr [rsp - 8], rsi
        0x48, 0x8b, 0x4c, 0x24, 0xf8, // mov rcx, qword ptr [rsp - 8]
        0x48, 0x8b, 0x14, 0x0f, // mov rdx, qword ptr [rdi + rcx]
        0xc3, // ret
    ];
    assert_eq!(x86(&public), []);
    let pushed = [
        0x48, 0x8b, 0x07, // mov rax, qword ptr [rdi]
        0x50, // push rax
        0x59, // pop rcx
        0x48, 0x8b, 0x14, 0x0e, // mov rdx, qword ptr [rsi + rcx]
        0xc3, // ret
    ];
    assert_eq!(x86(&pushed), [(0x05, Kind::Address)]);
}

/// Zeroing idioms make a public value of a secret register: `xor` of a register with itself, and
/// `sbb` of a register from itself after a comparison of public values.
#[test]
fn x86_zeroing_idioms() {
    let code = [
        0x48, 0x8b, 0x07, // mov rax, qword ptr [rdi]
        0x31, 0xc0, // xor eax, eax
        0x48, 0x8b, 0x0c, 0x06, // mov rcx, qword ptr [rsi + rax]
        0x48, 0x39, 0xd6, // cmp rsi, rdx
        0x48, 0x8b, 0x07, // mov rax, qword ptr [rdi]
        0x48, 0x19, 0xc0, // sbb rax, rax
        0x48, 0x8b, 0x0c, 0x06, // mov rcx, qword ptr [rsi + rax]
        0xc3, // ret
    ];
    assert_eq!(x86(&code), []);
}

/// Constant data addressed relative to `rip` is public, directly or through a register.
#[test]
fn x86_constant_data_is_public() {
    let code = [
        0x48, 0x8d, 0x05, 0x12, 0x00, 0x00, 0x00, // lea rax, [rip + 0x12]
        0x8b, 0x0c, 0xb0, // mov ecx, dword ptr [rax + 4*rsi]
        0x8b, 0x15, 0x09, 0x00, 0x00, 0x00, // mov edx, dword ptr [rip + 9]
        0x4c, 0x8b, 0x04, 0x17, // mov r8, qword ptr [rdi + rdx]
        0x4c, 0x8b, 0x0c, 0x0f, // mov r9, qword ptr [rdi + rcx]
        0xc3, // ret
        0, 0, 0, 0, 0, 0, 0, 0, // the constants
    ];
    assert_eq!(x86(&code), []);
}

#[test]
fn x86_calls_jumps_and_undecodable_bytes() {
    // call +0, then ret: `check_code` follows no call.
    assert_eq!(x86(&[0xe8, 0, 0, 0, 0, 0xc3]), [(0x00, Kind::Call)]);
    // jmp rsi
    assert_eq!(x86(&[0xff, 0xe6]), [(0x00, Kind::IndirectJump)]);
    // 0x06 (push es) does not exist in 64-bit mode.
    assert_eq!(x86(&[0x06]), [(0x00, Kind::Undecodable)]);
}

/// The AArch64 form of the conditional move of an address.
#[test]
fn a64_conditional_select_of_an_address() {
    let code = [
        0x39400008, // ldrb w8, [x0]
        0x7219011f, // tst w8, #0x80
        0x9a821029, // csel x9, x1, x2, ne
        0xf940012a, // ldr x10, [x9]
        0xf900006a, // str x10, [x3]
        0xd65f03c0, // ret
    ];
    assert_eq!(a64(&code), [(0x0c, Kind::Address)]);
}

#[test]
fn a64_branches_on_a_secret() {
    let tbnz = [
        0x39400008, // ldrb w8, [x0]
        0x37000048, // tbnz w8, #0, +8
        0xd503201f, // nop
        0xd65f03c0, // ret
    ];
    assert_eq!(a64(&tbnz), [(0x04, Kind::Branch)]);
    let flags = [
        0xf9400008, // ldr x8, [x0]
        0xf1001d1f, // cmp x8, #7
        0x54000040, // b.eq +8
        0xd503201f, // nop
        0xd65f03c0, // ret
    ];
    assert_eq!(a64(&flags), [(0x08, Kind::Branch)]);
    let cbz = [
        0xf9400008, // ldr x8, [x0]
        0xb4000048, // cbz x8, +8
        0xd503201f, // nop
        0xd65f03c0, // ret
    ];
    assert_eq!(a64(&cbz), [(0x04, Kind::Branch)]);
}

#[test]
fn a64_division_of_secrets() {
    let code = [
        0xa9402408, // ldp x8, x9, [x0]
        0x9ac9090a, // udiv x10, x8, x9
        0xf900002a, // str x10, [x1]
        0xd65f03c0, // ret
    ];
    assert_eq!(a64(&code), [(0x04, Kind::Division)]);
}

#[test]
fn a64_selection_of_values() {
    let code = [
        0xa9402408, // ldp x8, x9, [x0]
        0xf940080a, // ldr x10, [x0, #16]
        0xea08011f, // tst x8, x8
        0x9a8a112b, // csel x11, x9, x10, ne
        0xf900002b, // str x11, [x1]
        0xd65f03c0, // ret
    ];
    assert_eq!(a64(&code), []);
}

#[test]
fn a64_loop_with_a_public_counter() {
    let code = [
        0xaa1f03e8, // mov x8, xzr
        0xaa1f03e9, // mov x9, xzr
        0xf868780a, // ldr x10, [x0, x8, lsl #3]
        0xaa0a0129, // orr x9, x9, x10
        0x91000508, // add x8, x8, #1
        0xf100411f, // cmp x8, #16
        0x54ffff81, // b.ne -16
        0xf9000029, // str x9, [x1]
        0xd65f03c0, // ret
    ];
    assert_eq!(a64(&code), []);
}

/// The stack keeps what it holds, through the stack pointer, the frame pointer and writeback.
#[test]
fn a64_the_stack_keeps_what_it_holds() {
    let secret = [
        0xd10043ff, // sub sp, sp, #16
        0xf9400008, // ldr x8, [x0]
        0xf90007e8, // str x8, [sp, #8]
        0xf94007e9, // ldr x9, [sp, #8]
        0xf869682a, // ldr x10, [x1, x9]
        0x910043ff, // add sp, sp, #16
        0xd65f03c0, // ret
    ];
    assert_eq!(a64(&secret), [(0x10, Kind::Address)]);
    let public = [
        0xd10043ff, // sub sp, sp, #16
        0xf90007e1, // str x1, [sp, #8]
        0xf94007e9, // ldr x9, [sp, #8]
        0xf869680a, // ldr x10, [x0, x9]
        0x910043ff, // add sp, sp, #16
        0xd65f03c0, // ret
    ];
    assert_eq!(a64(&public), []);
    let frame = [
        0xa9be7bfd, // stp x29, x30, [sp, #-32]!
        0x910003fd, // mov x29, sp
        0xf9400008, // ldr x8, [x0]
        0xf9000ba8, // str x8, [x29, #16]
        0xf9400be9, // ldr x9, [sp, #16]
        0xf869682a, // ldr x10, [x1, x9]
        0xa8c27bfd, // ldp x29, x30, [sp], #32
        0xd65f03c0, // ret
    ];
    assert_eq!(a64(&frame), [(0x14, Kind::Address)]);
}

/// The two registers of a pair keep their own secrets on the stack: a public pointer stored next
/// to a secret and loaded back is still public, as the masked drawing of `shuffle` keeps the end
/// of a loop next to a share.
#[test]
fn a64_a_pair_keeps_each_register_apart() {
    let code = [
        0xd10043ff, // sub sp, sp, #16
        0xf9400008, // ldr x8, [x0]
        0xa90023e1, // stp x1, x8, [sp]
        0xa9402be9, // ldp x9, x10, [sp]
        0xf869680b, // ldr x11, [x0, x9]
        0xf86a680c, // ldr x12, [x0, x10]
        0xa90007e8, // stp x8, x1, [sp]
        0xf94007ed, // ldr x13, [sp, #8]
        0xf86d680e, // ldr x14, [x0, x13]
        0x910043ff, // add sp, sp, #16
        0xd65f03c0, // ret
    ];
    assert_eq!(a64(&code), [(0x14, Kind::Address)]);
}

/// Constant data addressed through `adrp` is public.
#[test]
fn a64_constant_data_is_public() {
    let code = [
        0x90000008, // adrp x8, constants
        0x91000108, // add x8, x8, :lo12:constants
        0xb8617909, // ldr w9, [x8, x1, lsl #2]
        0xb940010a, // ldr w10, [x8]
        0xf86a680b, // ldr x11, [x0, x10]
        0xd65f03c0, // ret
    ];
    assert_eq!(a64(&code), []);
}

#[test]
fn a64_calls_and_jumps() {
    // bl +4, then ret: `check_code` follows no call.
    assert_eq!(a64(&[0x94000001, 0xd65f03c0]), [(0x00, Kind::Call)]);
    // br x1
    assert_eq!(a64(&[0xd61f0020]), [(0x00, Kind::IndirectJump)]);
}

#[test]
fn a_file_that_is_not_an_object_is_refused() {
    assert!(check_object(b"not an object file", |_| true).is_err());
}

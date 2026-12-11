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

fn thumb(code: &[u8]) -> Vec<(u64, Kind)> {
    findings(Arch::Thumb, code)
}

fn a32(code: &[u8]) -> Vec<(u64, Kind)> {
    findings(Arch::Arm, code)
}

fn rv64(code: &[u8]) -> Vec<(u64, Kind)> {
    findings(Arch::Riscv64, code)
}

fn rv32(code: &[u8]) -> Vec<(u64, Kind)> {
    findings(Arch::Riscv32, code)
}

/// Thumb: a branch, an address and a divisor that depend on a secret.
#[test]
fn thumb_branch_address_and_division() {
    let branch = [
        0x01, 0x68, // 0: ldr r1, [r0]
        0x00, 0x29, // 2: cmp r1, #0x0
        0x00, 0xd0, // 4: beq 0x8 @ imm = #0x0
        0x01, 0x20, // 6: movs r0, #0x1
        0x70, 0x47, // 8: bx lr
    ];
    assert_eq!(thumb(&branch), [(0x4, Kind::Branch)]);
    let address = [
        0x01, 0x68, // 0: ldr r1, [r0]
        0x50, 0x58, // 2: ldr r0, [r2, r1]
        0x70, 0x47, // 4: bx lr
    ];
    assert_eq!(thumb(&address), [(0x2, Kind::Address)]);
    let division = [
        0x01, 0x68, // 0: ldr r1, [r0]
        0xb2, 0xfb, 0xf1, 0xf0, // 2: udiv r0, r2, r1
        0x70, 0x47, // 6: bx lr
    ];
    assert_eq!(thumb(&division), [(0x2, Kind::Division)]);
}

/// Thumb's `IT`: a load that runs or not on secret flags is a finding, a move is a selection,
/// whose result is secret, so that a load from it is one too.
#[test]
fn thumb_conditional_execution() {
    let load = [
        0x01, 0x68, // 0: ldr r1, [r0]
        0x00, 0x29, // 2: cmp r1, #0x0
        0x08, 0xbf, // 4: it eq
        0x1a, 0x68, // 6: ldreq r2, [r3]
        0x70, 0x47, // 8: bx lr
    ];
    assert_eq!(thumb(&load), [(0x6, Kind::Branch)]);
    let select = [
        0x01, 0x68, // 0: ldr r1, [r0]
        0x00, 0x29, // 2: cmp r1, #0x0
        0x08, 0xbf, // 4: it eq
        0x1a, 0x46, // 6: moveq r2, r3
        0x22, 0x60, // 8: str r2, [r4]
        0x10, 0x68, // a: ldr r0, [r2]
        0x70, 0x47, // c: bx lr
    ];
    assert_eq!(thumb(&select), [(0xa, Kind::Address)]);
}

/// The stack keeps what it holds, public or secret, and a loop with a public counter branches on
/// nothing secret.
#[test]
fn thumb_stack_and_loop() {
    let stack = [
        0x10, 0xb5, // 0: push {r4, lr}
        0x82, 0xb0, // 2: sub sp, #0x8
        0x01, 0x91, // 4: str r1, [sp, #0x4]
        0x02, 0x68, // 6: ldr r2, [r0]
        0x00, 0x92, // 8: str r2, [sp]
        0x01, 0x9b, // a: ldr r3, [sp, #0x4]
        0x18, 0x68, // c: ldr r0, [r3]
        0x00, 0x9b, // e: ldr r3, [sp]
        0x18, 0x68, // 10: ldr r0, [r3]
        0x02, 0xb0, // 12: add sp, #0x8
        0x10, 0xbd, // 14: pop {r4, pc}
    ];
    assert_eq!(thumb(&stack), [(0x10, Kind::Address)]);
    let counted = [
        0x00, 0x22, // 0: movs r2, #0x0
        0x83, 0x5c, // 2: ldrb r3, [r0, r2]
        0x01, 0x32, // 4: adds r2, #0x1
        0x10, 0x2a, // 6: cmp r2, #0x10
        0xfb, 0xd1, // 8: bne 0x48 @ imm = #-0xa
        0x70, 0x47, // a: bx lr
    ];
    assert_eq!(thumb(&counted), vec![]);
}

/// A table branch on a secret index: an address, a branch, and an indirect jump.
#[test]
fn thumb_table_branch() {
    let table = [
        0x01, 0x68, // 0: ldr r1, [r0]
        0xdf, 0xe8, 0x01, 0xf0, // 2: tbb [pc, r1]
        0x02, 0x02, // 6: .short 0x0202
        0x70, 0x47, // 8: bx lr
    ];
    assert_eq!(
        thumb(&table),
        [
            (0x2, Kind::Branch),
            (0x2, Kind::Address),
            (0x2, Kind::IndirectJump)
        ]
    );
}

/// The vector unit: a secret loaded into it and moved to a core register is a secret there, a
/// vector store is no finding, and `vpush` moves the stack pointer by what it stores.
#[test]
fn thumb_vector_unit() {
    let moved = [
        0x60, 0xf9, 0x0f, 0x07, // 0: vld1.8 {d16}, [r0]
        0xd0, 0xee, 0x90, 0x1b, // 4: vmov.u8 r1, d16[0]
        0x50, 0x58, // 8: ldr r0, [r2, r1]
        0x70, 0x47, // a: bx lr
    ];
    assert_eq!(thumb(&moved), [(0x8, Kind::Address)]);
    let stored = [
        0x60, 0xf9, 0x0f, 0x07, // 0: vld1.8 {d16}, [r0]
        0x40, 0xff, 0xb1, 0x01, // 4: veor d16, d16, d17
        0x41, 0xf9, 0x0f, 0x07, // 8: vst1.8 {d16}, [r1]
        0x70, 0x47, // c: bx lr
    ];
    assert_eq!(thumb(&stored), vec![]);
    let pushed = [
        0x2d, 0xed, 0x02, 0x8b, // 0: vpush {d8}
        0x82, 0xb0, // 4: sub sp, #0x8
        0x00, 0x91, // 6: str r1, [sp]
        0x00, 0x9a, // 8: ldr r2, [sp]
        0x10, 0x68, // a: ldr r0, [r2]
        0x02, 0xb0, // c: add sp, #0x8
        0xbd, 0xec, 0x02, 0x8b, // e: vpop {d8}
        0x70, 0x47, // 12: bx lr
    ];
    assert_eq!(thumb(&pushed), vec![]);
}

/// A32: conditional execution on secret flags, a selection, and the media instructions that
/// yaxpeax-arm does not decode (`uxtb`, `rev`), which carry the secret.
#[test]
fn a32_conditional_execution_and_media() {
    let load = [
        0x00, 0x10, 0x90, 0xe5, // 0: ldr r1, [r0]
        0x00, 0x00, 0x51, 0xe3, // 4: cmp r1, #0
        0x00, 0x20, 0x93, 0x15, // 8: ldrne r2, [r3]
        0x1e, 0xff, 0x2f, 0xe1, // c: bx lr
    ];
    assert_eq!(a32(&load), [(0x8, Kind::Branch)]);
    let select = [
        0x00, 0x10, 0x90, 0xe5, // 0: ldr r1, [r0]
        0x00, 0x00, 0x51, 0xe3, // 4: cmp r1, #0
        0x03, 0x20, 0xa0, 0x11, // 8: movne r2, r3
        0x00, 0x20, 0x84, 0xe5, // c: str r2, [r4]
        0x1e, 0xff, 0x2f, 0xe1, // 10: bx lr
    ];
    assert_eq!(a32(&select), vec![]);
    let media = [
        0x00, 0x10, 0x90, 0xe5, // 0: ldr r1, [r0]
        0x71, 0x10, 0xef, 0xe6, // 4: uxtb r1, r1
        0x31, 0x1f, 0xbf, 0xe6, // 8: rev r1, r1
        0x01, 0x00, 0x92, 0xe7, // c: ldr r0, [r2, r1]
        0x1e, 0xff, 0x2f, 0xe1, // 10: bx lr
    ];
    assert_eq!(a32(&media), [(0xc, Kind::Address)]);
    let ret = [
        0x00, 0x10, 0x90, 0xe5, // 0: ldr r1, [r0]
        0x00, 0x00, 0x51, 0xe3, // 4: cmp r1, #0
        0x1e, 0xff, 0x2f, 0x11, // 8: bxne lr
        0x1e, 0xff, 0x2f, 0xe1, // c: bx lr
    ];
    assert_eq!(a32(&ret), [(0x8, Kind::Branch)]);
}

/// A32 `mvn` with an immediate, which yaxpeax-arm gives the register of its unused field Rn: a loop
/// counter made with it stays public while that register holds a secret.
#[test]
fn a32_mvn_ignores_its_unused_register() {
    let counted = [
        0x00, 0x00, 0x91, 0xe5, // 0: ldr r0, [r1]
        0x3f, 0x10, 0xe0, 0xe3, // 4: mvn r1, #63
        0x04, 0x10, 0x91, 0xe2, // 8: adds r1, r1, #4
        0xfd, 0xff, 0xff, 0x1a, // c: bne 0x8
        0x1e, 0xff, 0x2f, 0xe1, // 10: bx lr
    ];
    assert_eq!(a32(&counted), vec![]);
}

/// RISC-V: a branch, an address and a divisor that depend on a secret, compressed or not.
#[test]
fn riscv_branch_address_and_division() {
    let branch = [
        0x0c, 0x61, // 0: ld a1, 0x0(a0)
        0x91, 0xc1, // 2: beqz a1, 0x6
        0x05, 0x45, // 4: li a0, 0x1
        0x82, 0x80, // 6: ret
    ];
    assert_eq!(rv64(&branch), [(0x2, Kind::Branch)]);
    let address = [
        0x0c, 0x61, // 0: ld a1, 0x0(a0)
        0x2e, 0x96, // 2: add a2, a2, a1
        0x08, 0x62, // 4: ld a0, 0x0(a2)
        0x82, 0x80, // 6: ret
    ];
    assert_eq!(rv64(&address), [(0x4, Kind::Address)]);
    let division = [
        0x0c, 0x41, // 0: lw a1, 0x0(a0)
        0x33, 0x55, 0xb6, 0x02, // 2: divu a0, a2, a1
        0x82, 0x80, // 6: ret
    ];
    assert_eq!(rv64(&division), [(0x2, Kind::Division)]);
    let compressed = [
        0x0c, 0x41, // 0: lw a1, 0x0(a0)
        0x91, 0xc1, // 2: beqz a1, 0x6
        0x05, 0x45, // 4: li a0, 0x1
        0x82, 0x80, // 6: ret
    ];
    assert_eq!(rv32(&compressed), [(0x2, Kind::Branch)]);
}

/// RISC-V: the stack keeps what it holds, constant data that `auipc` addresses is public, a loop
/// with a public counter branches on nothing secret, and `czero` selects.
#[test]
fn riscv_what_stays_public() {
    let stack = [
        0x41, 0x11, // 0: addi sp, sp, -0x10
        0x32, 0xe4, // 2: sd a2, 0x8(sp)
        0x0c, 0x61, // 4: ld a1, 0x0(a0)
        0x2e, 0xe0, // 6: sd a1, 0x0(sp)
        0xa2, 0x66, // 8: ld a3, 0x8(sp)
        0x98, 0x62, // a: ld a4, 0x0(a3)
        0x82, 0x66, // c: ld a3, 0x0(sp)
        0x98, 0x62, // e: ld a4, 0x0(a3)
        0x41, 0x01, // 10: addi sp, sp, 0x10
        0x82, 0x80, // 12: ret
    ];
    assert_eq!(rv64(&stack), [(0xe, Kind::Address)]);
    let constant = [
        0x97, 0x05, 0x00, 0x00, // 0: auipc a1, 0x0
        0x90, 0x69, // 4: ld a2, 0x10(a1)
        0xb2, 0x96, // 6: add a3, a3, a2
        0x88, 0x62, // 8: ld a0, 0x0(a3)
        0x82, 0x80, // a: ret
    ];
    assert_eq!(rv64(&constant), vec![]);
    let counted = [
        0x01, 0x46, // 0: li a2, 0x0
        0xb3, 0x06, 0xc5, 0x00, // 2: add a3, a0, a2
        0x03, 0xc7, 0x06, 0x00, // 6: lbu a4, 0x0(a3)
        0x05, 0x06, // a: addi a2, a2, 0x1
        0xc1, 0x47, // c: li a5, 0x10
        0xe3, 0x1a, 0xf6, 0xfe, // e: bne a2, a5, 0x3a
        0x82, 0x80, // 12: ret
    ];
    assert_eq!(rv64(&counted), vec![]);
    let select = [
        0x0c, 0x61, // 0: ld a1, 0x0(a0)
        0x33, 0x56, 0xb6, 0x0e, // 2: czero.eqz a2, a2, a1
        0x90, 0xe2, // 6: sd a2, 0x0(a3)
        0x82, 0x80, // 8: ret
    ];
    assert_eq!(rv64(&select), vec![]);
}

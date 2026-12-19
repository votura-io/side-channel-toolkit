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
/// AArch64: a move of an address on the stack keeps it exact. yaxpeax-arm gives `mov x12, x10` as
/// `orr x12, xzr, x10, lsl #0`, which up to 0.2.4 made the address one that may lie anywhere: the
/// secret stored through it then reached the word that the function loads its pointer from.
#[test]
fn a64_a_moved_address_stays_exact() {
    let code = [
        0xd10083ff, // 0: sub sp, sp, #0x20
        0xf9400009, // 4: ldr x9, [x0]
        0x910043ea, // 8: add x10, sp, #0x10
        0xaa0a03ec, // c: mov x12, x10
        0xf9000189, // 10: str x9, [x12]
        0xf9000fe1, // 14: str x1, [sp, #0x18]
        0xf9400feb, // 18: ldr x11, [sp, #0x18]
        0xf940016d, // 1c: ldr x13, [x11]
        0x910083ff, // 20: add sp, sp, #0x20
        0xd65f03c0, // 24: ret
    ];
    assert_eq!(a64(&code), vec![]);
}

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

/// Thumb: the 16-bit `b` without a condition jumps over an instruction that would make the
/// secret public, to a load at the secret address. ct-asmcheck 0.1.10 took its target 2 bytes
/// short, ran the skipped instruction, and missed the load.
#[test]
fn thumb_short_branch_lands_on_its_target() {
    let code = [
        0x00, 0x68, // 0: ldr r0, [r0]
        0x00, 0xe0, // 2: b 0x6
        0x00, 0x20, // 4: movs r0, #0
        0x09, 0x58, // 6: ldr r1, [r1, r0]
        0x70, 0x47, // 8: bx lr
    ];
    assert_eq!(thumb(&code), [(0x6, Kind::Address)]);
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

/// The registers of the floating-point and vector unit, apart: a secret in d16 leaves a public
/// value that goes through d17 public, in A32 and in Thumb, with the VFP, Advanced SIMD and a
/// single register, and a comparison of the unit is secret as its operands are. Up to 0.2.5 the
/// unit was one register: the first secret in it made every value that went through it secret, so
/// that each of the public cases below was a finding. Assembled by GNU as for ARMv7-A.
#[test]
fn arm_vector_registers_apart() {
    let a32_public = [
        0x00, 0x0b, 0xd0, 0xed, // 0: vldr d16, [r0]
        0x31, 0x2b, 0x43, 0xec, // 4: vmov d17, r2, r3
        0x31, 0x4b, 0x55, 0xec, // 8: vmov r4, r5, d17
        0x04, 0x60, 0x91, 0xe7, // c: ldr r6, [r1, r4]
        0x1e, 0xff, 0x2f, 0xe1, // 10: bx lr
    ];
    assert_eq!(a32(&a32_public), vec![]);
    let a32_secret = [
        0x00, 0x0b, 0xd0, 0xed, // 0: vldr d16, [r0]
        0x30, 0x4b, 0x55, 0xec, // 4: vmov r4, r5, d16
        0x04, 0x60, 0x91, 0xe7, // 8: ldr r6, [r1, r4]
        0x1e, 0xff, 0x2f, 0xe1, // c: bx lr
    ];
    assert_eq!(a32(&a32_secret), [(0x8, Kind::Address)]);
    let compare = |first: u8| {
        [
            0x00, 0x0b, 0xd0, 0xed, // 0: vldr d16, [r0]
            0x31, 0x2b, 0x43, 0xec, // 4: vmov d17, r2, r3
            0x61, 0x1b, 0xf4, first, // 8: vcmp.f64 d17, d17, or d16, d17 with 0xee
            0x10, 0xfa, 0xf1, 0xee, // c: vmrs APSR_nzcv, fpscr
            0x00, 0x00, 0x00, 0x0a, // 10: beq 0x18
            0x00, 0xf0, 0x20, 0xe3, // 14: nop
            0x1e, 0xff, 0x2f, 0xe1, // 18: bx lr
        ]
    };
    let mut secret_compare = compare(0xee);
    secret_compare[9] = 0x0b;
    assert_eq!(a32(&compare(0xee)), vec![]);
    assert_eq!(a32(&secret_compare), [(0x10, Kind::Branch)]);
    let neon = |n: u8| {
        [
            0x0f, 0x07, 0x60, 0xf4, // 0: vld1.8 {d16}, [r0]
            0xb2, 0x11, n, 0xf3, // 4: veor d17, d18, d18 (0x42) or d16, d18 (0x40)
            0x31, 0x4b, 0x55, 0xec, // 8: vmov r4, r5, d17
            0x04, 0x60, 0x91, 0xe7, // c: ldr r6, [r1, r4]
            0x1e, 0xff, 0x2f, 0xe1, // 10: bx lr
        ]
    };
    assert_eq!(a32(&neon(0x42)), vec![]);
    assert_eq!(a32(&neon(0x40)), [(0xc, Kind::Address)]);
    let single = [
        0x00, 0x0a, 0x90, 0xed, // 0: vldr s0, [r0]
        0x90, 0x2a, 0x00, 0xee, // 4: vmov s1, r2
        0x90, 0x4a, 0x10, 0xee, // 8: vmov r4, s1
        0x04, 0x60, 0x91, 0xe7, // c: ldr r6, [r1, r4]
        0x1e, 0xff, 0x2f, 0xe1, // 10: bx lr
    ];
    assert_eq!(a32(&single), vec![]);
    let thumb_public = [
        0xd0, 0xed, 0x00, 0x0b, // 0: vldr d16, [r0]
        0x43, 0xec, 0x31, 0x2b, // 4: vmov d17, r2, r3
        0x55, 0xec, 0x31, 0x4b, // 8: vmov r4, r5, d17
        0x0e, 0x59, // c: ldr r6, [r1, r4]
        0x70, 0x47, // e: bx lr
    ];
    assert_eq!(thumb(&thumb_public), vec![]);
    let thumb_secret = [
        0xd0, 0xed, 0x00, 0x0b, // 0: vldr d16, [r0]
        0x55, 0xec, 0x30, 0x4b, // 4: vmov r4, r5, d16
        0x0e, 0x59, // 8: ldr r6, [r1, r4]
        0x70, 0x47, // a: bx lr
    ];
    assert_eq!(thumb(&thumb_secret), [(0x8, Kind::Address)]);
}

/// The vector extension of RISC-V, which ct-asmcheck 0.2.5 did not decode (every case below was a
/// finding of undecodable bytes): a loop of a public length over secret bytes is clean, and a
/// secret length, a secret vector of indices, a branch on an element of a secret vector and a
/// division of secrets are findings, while an element of a vector that a move of a public value
/// filled is public. Assembled by GNU as for rv64gcv.
#[test]
fn rv64_vector_extension() {
    let public_loop = [
        0xd7, 0x72, 0x06, 0x0c, // 0: vsetvli t0, a2, e8, m1, ta, ma
        0x07, 0x04, 0x05, 0x02, // 4: vle8.v v8, (a0)
        0x57, 0x04, 0x84, 0x02, // 8: vadd.vv v8, v8, v8
        0x27, 0x84, 0x05, 0x02, // c: vse8.v v8, (a1)
        0x67, 0x80, 0x00, 0x00, // 10: ret
    ];
    assert_eq!(rv64(&public_loop), vec![]);
    let secret_length = [
        0x03, 0xc6, 0x06, 0x00, // 0: lbu a2, 0(a3)
        0xd7, 0x72, 0x06, 0x0c, // 4: vsetvli t0, a2, e8, m1, ta, ma
        0x07, 0x04, 0x05, 0x02, // 8: vle8.v v8, (a0)
        0x67, 0x80, 0x00, 0x00, // c: ret
    ];
    assert_eq!(rv64(&secret_length), [(0x8, Kind::Address)]);
    let secret_index = [
        0xd7, 0x72, 0x06, 0x0c, // 0: vsetvli t0, a2, e8, m1, ta, ma
        0x07, 0x04, 0x05, 0x02, // 4: vle8.v v8, (a0)
        0x87, 0x84, 0x85, 0x06, // 8: vluxei8.v v9, (a1), v8
        0x67, 0x80, 0x00, 0x00, // c: ret
    ];
    assert_eq!(rv64(&secret_index), [(0x8, Kind::Address)]);
    let scalar_secret = [
        0xd7, 0x72, 0x06, 0x0c, // 0: vsetvli t0, a2, e8, m1, ta, ma
        0x07, 0x04, 0x05, 0x02, // 4: vle8.v v8, (a0)
        0x57, 0x23, 0x80, 0x42, // 8: vmv.x.s t1, v8
        0x63, 0x04, 0x03, 0x00, // c: beqz t1, 0x14
        0x13, 0x00, 0x00, 0x00, // 10: nop
        0x67, 0x80, 0x00, 0x00, // 14: ret
    ];
    assert_eq!(rv64(&scalar_secret), [(0xc, Kind::Branch)]);
    let scalar_public = [
        0xd7, 0x72, 0x00, 0x0c, // 0: vsetvli t0, zero, e8, m1, ta, ma
        0x07, 0x04, 0x05, 0x02, // 4: vle8.v v8, (a0)
        0xd7, 0x34, 0x00, 0x5e, // 8: vmv.v.i v9, 0
        0x57, 0x23, 0x90, 0x42, // c: vmv.x.s t1, v9
        0x63, 0x04, 0x03, 0x00, // 10: beqz t1, 0x18
        0x13, 0x00, 0x00, 0x00, // 14: nop
        0x67, 0x80, 0x00, 0x00, // 18: ret
    ];
    assert_eq!(rv64(&scalar_public), vec![]);
    let divide = [
        0xd7, 0x72, 0x06, 0x0d, // 0: vsetvli t0, a2, e32, m1, ta, ma
        0x07, 0x64, 0x05, 0x02, // 4: vle32.v v8, (a0)
        0xd7, 0x24, 0x84, 0x86, // 8: vdiv.vv v9, v8, v8
        0x67, 0x80, 0x00, 0x00, // c: ret
    ];
    assert_eq!(rv64(&divide), [(0x8, Kind::Division)]);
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

// A secret stored through another register that holds an address on the stack, then loaded
// through the stack pointer and branched on. ct-asmcheck 0.1.10 and earlier did not record such a
// store and took the value loaded back as public, on every architecture.

#[test]
fn x86_a_store_through_an_address_of_the_stack() {
    let code = [
        0x48, 0x83, 0xec, 0x10, // 0: sub rsp, 0x10
        0x48, 0x8d, 0x74, 0x24, 0x08, // 4: lea rsi, [rsp + 0x8]
        0x48, 0x8b, 0x07, // 9: mov rax, [rdi]
        0x48, 0x89, 0x06, // c: mov [rsi], rax
        0x48, 0x8b, 0x54, 0x24, 0x08, // f: mov rdx, [rsp + 0x8]
        0x48, 0x85, 0xd2, // 14: test rdx, rdx
        0x74, 0x05, // 17: je 0x1e
        0xb9, 0x01, 0x00, 0x00, 0x00, // 19: mov ecx, 0x1
        0x48, 0x83, 0xc4, 0x10, // 1e: add rsp, 0x10
        0xc3, // 22: ret
    ];
    assert_eq!(x86(&code), [(0x17, Kind::Branch)]);
}

#[test]
fn a64_a_store_through_an_address_of_the_stack() {
    let code = [
        0xd10043ff, // 0: sub sp, sp, #0x10
        0x910023e1, // 4: add x1, sp, #0x8
        0xf9400000, // 8: ldr x0, [x0]
        0xf9000020, // c: str x0, [x1]
        0xf94007e2, // 10: ldr x2, [sp, #0x8]
        0xb4000042, // 14: cbz x2, 0x1c
        0xd2800023, // 18: mov x3, #0x1
        0x910043ff, // 1c: add sp, sp, #0x10
        0xd65f03c0, // 20: ret
    ];
    assert_eq!(a64(&code), [(0x14, Kind::Branch)]);
}

#[test]
fn thumb_a_store_through_an_address_of_the_stack() {
    let code = [
        0x84, 0xb0, // 0: sub sp, #0x10
        0x02, 0xa9, // 2: add r1, sp, #0x8
        0x00, 0x68, // 4: ldr r0, [r0]
        0x08, 0x60, // 6: str r0, [r1]
        0x02, 0x9a, // 8: ldr r2, [sp, #0x8]
        0x00, 0x2a, // a: cmp r2, #0x0
        0x00, 0xd0, // c: beq 0x10
        0x01, 0x23, // e: movs r3, #0x1
        0x04, 0xb0, // 10: add sp, #0x10
        0x70, 0x47, // 12: bx lr
    ];
    assert_eq!(thumb(&code), [(0xc, Kind::Branch)]);
}

/// Thumb: `stm` puts its lowest register at the address in its base and the next ones above it,
/// in the 16-bit encoding as in the 32-bit `stmdb`. The secret goes into the word that the first
/// load reads, and the public zero into the word that the second one reads. yaxpeax-arm 0.5
/// decodes the 16-bit `stm` as one that adds before it stores, which put each word 4 bytes higher:
/// ct-asmcheck 0.1.10 to 0.2.1 missed the first load and flagged the second.
#[test]
fn thumb_a_store_multiple_puts_each_register_in_its_word() {
    let short = [
        0x10, 0xb5, // 0: push {r4, lr}
        0x82, 0xb0, // 2: sub sp, #0x8
        0x01, 0x68, // 4: ldr r1, [r0]
        0x00, 0x22, // 6: movs r2, #0x0
        0x6b, 0x46, // 8: mov r3, sp
        0x06, 0xc3, // a: stm r3!, {r1, r2}
        0x00, 0x9c, // c: ldr r4, [sp]
        0x24, 0x68, // e: ldr r4, [r4]
        0x01, 0x9c, // 10: ldr r4, [sp, #0x4]
        0x24, 0x68, // 12: ldr r4, [r4]
        0x02, 0xb0, // 14: add sp, #0x8
        0x10, 0xbd, // 16: pop {r4, pc}
    ];
    assert_eq!(thumb(&short), [(0xe, Kind::Address)]);
    let wide = [
        0x10, 0xb5, // 0: push {r4, lr}
        0x82, 0xb0, // 2: sub sp, #0x8
        0x01, 0x68, // 4: ldr r1, [r0]
        0x00, 0x22, // 6: movs r2, #0x0
        0x02, 0xab, // 8: add r3, sp, #0x8
        0x23, 0xe9, 0x06, 0x00, // a: stmdb r3!, {r1, r2}
        0x00, 0x9c, // e: ldr r4, [sp]
        0x24, 0x68, // 10: ldr r4, [r4]
        0x01, 0x9c, // 12: ldr r4, [sp, #0x4]
        0x24, 0x68, // 14: ldr r4, [r4]
        0x02, 0xb0, // 16: add sp, #0x8
        0x10, 0xbd, // 18: pop {r4, pc}
    ];
    assert_eq!(thumb(&wide), [(0x10, Kind::Address)]);
}

/// A branch on an address on the stack that the analysis does not know exactly, compared with an
/// exact one, may go either way: what follows on each edge is checked. Up to 0.2.4 both edges
/// were dropped, and the two branches on the secret were not found.
#[test]
fn rv64_an_unknown_address_compared_with_an_exact_one() {
    let code = [
        0x39, 0x71, // 0: addi sp, sp, -0x40
        0x0c, 0x61, // 2: ld a1, 0x0(a0)
        0x0a, 0x86, // 4: mv a2, sp
        0x36, 0x96, // 6: add a2, a2, a3
        0x18, 0x10, // 8: addi a4, sp, 0x20
        0x63, 0x13, 0xe6, 0x00, // a: bne a2, a4, 0x10
        0x91, 0xc1, // e: beqz a1, 0x12
        0x89, 0xc1, // 10: beqz a1, 0x12
        0x21, 0x61, // 12: addi sp, sp, 0x40
        0x82, 0x80, // 14: ret
    ];
    assert_eq!(rv64(&code), [(0xe, Kind::Branch), (0x10, Kind::Branch)]);
}

#[test]
fn rv64_a_store_through_an_address_of_the_stack() {
    let code = [
        0x41, 0x11, // 0: addi sp, sp, -0x10
        0x2c, 0x00, // 2: addi a1, sp, 0x8
        0x08, 0x61, // 4: ld a0, 0x0(a0)
        0x88, 0xe1, // 6: sd a0, 0x0(a1)
        0x22, 0x66, // 8: ld a2, 0x8(sp)
        0x11, 0xc2, // a: beqz a2, 0xe
        0x85, 0x46, // c: li a3, 0x1
        0x41, 0x01, // e: addi sp, sp, 0x10
        0x82, 0x80, // 10: ret
    ];
    assert_eq!(rv64(&code), [(0xa, Kind::Branch)]);
}

/// An address on the stack spilled and loaded back is still one: a secret stored through it
/// reaches the stack.
#[test]
fn rv64_an_address_of_the_stack_spilled_and_loaded_back() {
    let code = [
        0x01, 0x11, // 0: addi sp, sp, -0x20
        0x0c, 0x08, // 2: addi a1, sp, 0x10
        0x2e, 0xe0, // 4: sd a1, 0x0(sp)
        0x02, 0x66, // 6: ld a2, 0x0(sp)
        0x08, 0x61, // 8: ld a0, 0x0(a0)
        0x08, 0xe2, // a: sd a0, 0x0(a2)
        0xc2, 0x66, // c: ld a3, 0x10(sp)
        0x91, 0xc2, // e: beqz a3, 0x12
        0x05, 0x47, // 10: li a4, 0x1
        0x05, 0x61, // 12: addi sp, sp, 0x20
        0x82, 0x80, // 14: ret
    ];
    assert_eq!(rv64(&code), [(0xe, Kind::Branch)]);
}

/// A secret stored at an index that the analysis does not know may land anywhere on the stack,
/// below the address it is added to too, since a compiler may index an array from its end: the
/// public word stored at the bottom of the frame may then hold it.
#[test]
fn thumb_a_store_at_an_unknown_index_may_land_anywhere() {
    let code = [
        0x88, 0xb0, // 0: sub sp, #0x20
        0x00, 0x23, // 2: movs r3, #0x0
        0x00, 0x93, // 4: str r3, [sp]
        0x04, 0xa9, // 6: add r1, sp, #0x10
        0x00, 0x68, // 8: ldr r0, [r0]
        0x88, 0x50, // a: str r0, [r1, r2]
        0x00, 0x9b, // c: ldr r3, [sp]
        0x00, 0x2b, // e: cmp r3, #0x0
        0x00, 0xd0, // 10: beq 0x14
        0x01, 0x23, // 12: movs r3, #0x1
        0x08, 0xb0, // 14: add sp, #0x20
        0x70, 0x47, // 16: bx lr
    ];
    assert_eq!(thumb(&code), [(0x10, Kind::Branch)]);
}

/// A loop that stores a secret at the indices 0 and 1 of an array on the stack, by a counter
/// compared with 2: the analysis knows the indices, so a public pointer spilled above the array
/// stays public when it is loaded back and used as an address.
#[test]
fn x86_a_loop_with_known_indices_into_the_stack() {
    let code = [
        0x48, 0x83, 0xec, 0x28, // 0: sub rsp, 0x28
        0x48, 0x89, 0x74, 0x24, 0x20, // 4: mov [rsp + 0x20], rsi
        0x8b, 0x07, // 9: mov eax, [rdi]
        0x31, 0xc9, // b: xor ecx, ecx
        0x89, 0x44, 0x8c, 0x08, // d: mov [rsp + 4*rcx + 0x8], eax
        0x48, 0x83, 0xc1, 0x01, // 11: add rcx, 0x1
        0x48, 0x83, 0xf9, 0x02, // 15: cmp rcx, 0x2
        0x75, 0xf2, // 19: jne 0xd
        0x48, 0x8b, 0x54, 0x24, 0x20, // 1b: mov rdx, [rsp + 0x20]
        0x8b, 0x12, // 20: mov edx, [rdx]
        0x48, 0x83, 0xc4, 0x28, // 22: add rsp, 0x28
        0xc3, // 26: ret
    ];
    assert_eq!(x86(&code), []);
}

/// ARMv6-M branches far within a function with `bl`, which does not return: the analysis goes on
/// at its target, past the `movs` that would make the index public, and reports no call.
#[test]
fn thumb_a_far_branch_by_bl_is_no_call() {
    let code = [
        0x80, 0xb5, // 0: push {r7, lr}
        0x00, 0x68, // 2: ldr r0, [r0]
        0x00, 0xf0, 0x01, 0xf8, // 4: bl 0xa
        0x00, 0x20, // 8: movs r0, #0x0
        0x09, 0x58, // a: ldr r1, [r1, r0]
        0x80, 0xbd, // c: pop {r7, pc}
    ];
    assert_eq!(thumb(&code), [(0xa, Kind::Address)]);
}

/// A counted loop that stores a secret at the indices 0 to 3 of an array on the stack, below a
/// public pointer spilled above it, which is loaded back and followed: the checker knows the
/// indices, from the counter and the branch that tests it, so the pointer stays public.
#[test]
fn thumb_a_counted_loop_keeps_the_stack_above_its_array() {
    let code = [
        0x88, 0xb0, // 0: sub sp, #0x20
        0x07, 0x91, // 2: str r1, [sp, #0x1c]
        0x00, 0x68, // 4: ldr r0, [r0]
        0x00, 0x22, // 6: movs r2, #0x0
        0x93, 0x00, // 8: lsls r3, r2, #0x2
        0x6b, 0x44, // a: add r3, sp, r3
        0x18, 0x60, // c: str r0, [r3]
        0x01, 0x32, // e: adds r2, #0x1
        0x04, 0x2a, // 10: cmp r2, #0x4
        0xf9, 0xd1, // 12: bne 0x8
        0x07, 0x99, // 14: ldr r1, [sp, #0x1c]
        0x09, 0x68, // 16: ldr r1, [r1]
        0x08, 0xb0, // 18: add sp, #0x20
        0x70, 0x47, // 1a: bx lr
    ];
    assert_eq!(thumb(&code), []);
}

/// A pointer that steps through an array on the stack until it meets the address of its end,
/// storing a secret, below a public pointer spilled above the array: two addresses on the stack
/// compare as their offsets do, so the loop stops at the end and the spilled pointer stays public.
#[test]
fn thumb_a_pointer_loop_stops_at_the_end_of_its_array() {
    let code = [
        0x88, 0xb0, // 0: sub sp, #0x20
        0x07, 0x91, // 2: str r1, [sp, #0x1c]
        0x00, 0x68, // 4: ldr r0, [r0]
        0x69, 0x46, // 6: mov r1, sp
        0x04, 0xaa, // 8: add r2, sp, #0x10
        0x08, 0x60, // a: str r0, [r1]
        0x04, 0x31, // c: adds r1, #0x4
        0x91, 0x42, // e: cmp r1, r2
        0xfb, 0xd1, // 10: bne 0xa
        0x07, 0x99, // 12: ldr r1, [sp, #0x1c]
        0x09, 0x68, // 14: ldr r1, [r1]
        0x08, 0xb0, // 16: add sp, #0x20
        0x70, 0x47, // 18: bx lr
    ];
    assert_eq!(thumb(&code), []);
}

/// A loop that counts down a counter kept on the stack and compares it before it loads the next
/// value into the same register, as rustc does in the masked shuffle: the flags still hold the
/// comparison of the old value, so the loop stops after its four passes, and its stores stay below
/// the spilled pointer.
#[test]
fn thumb_a_comparison_outlives_its_register() {
    let code = [
        0x88, 0xb0, // 0: sub sp, #0x20
        0x07, 0x91, // 2: str r1, [sp, #0x1c]
        0x00, 0x68, // 4: ldr r0, [r0]
        0x04, 0x22, // 6: movs r2, #0x4
        0x06, 0x92, // 8: str r2, [sp, #0x18]
        0x06, 0x9a, // a: ldr r2, [sp, #0x18]
        0x53, 0x1e, // c: subs r3, r2, #0x1
        0x99, 0x00, // e: lsls r1, r3, #0x2
        0x69, 0x44, // 10: add r1, sp, r1
        0x08, 0x60, // 12: str r0, [r1]
        0x01, 0x2a, // 14: cmp r2, #0x1
        0x06, 0x93, // 16: str r3, [sp, #0x18]
        0x06, 0x9a, // 18: ldr r2, [sp, #0x18]
        0xf6, 0xd8, // 1a: bhi 0xa
        0x07, 0x99, // 1c: ldr r1, [sp, #0x1c]
        0x09, 0x68, // 1e: ldr r1, [r1]
        0x08, 0xb0, // 20: add sp, #0x20
        0x70, 0x47, // 22: bx lr
    ];
    assert_eq!(thumb(&code), []);
}

/// `vst1` with a register after the brackets stores at the base and then moves it by that
/// register, 8 here: the secret stored through the moved base lands right after the 16 zero bytes,
/// below the spilled pointer.
#[test]
fn thumb_a_vector_store_moves_its_base_by_a_register() {
    let code = [
        0x88, 0xb0, // 0: sub sp, #0x20
        0x07, 0x91, // 2: str r1, [sp, #0x1c]
        0x00, 0x68, // 4: ldr r0, [r0]
        0x6e, 0x46, // 6: mov r6, sp
        0x08, 0x22, // 8: movs r2, #0x8
        0xc0, 0xef, 0x50, 0x00, // a: vmov.i32 q8, #0x0
        0x46, 0xf9, 0xc2, 0x0a, // e: vst1.64 {d16, d17}, [r6], r2
        0x30, 0x60, // 12: str r0, [r6]
        0x07, 0x99, // 14: ldr r1, [sp, #0x1c]
        0x09, 0x68, // 16: ldr r1, [r1]
        0x08, 0xb0, // 18: add sp, #0x20
        0x70, 0x47, // 1a: bx lr
    ];
    assert_eq!(thumb(&code), []);
}

/// An address minus an index of known value, as a loop counts down from the end of an array: the
/// secret lands at an exact place below the spilled pointer.
#[test]
fn thumb_an_address_minus_a_known_index_stays_exact() {
    let code = [
        0x88, 0xb0, // 0: sub sp, #0x20
        0x07, 0x91, // 2: str r1, [sp, #0x1c]
        0x00, 0x68, // 4: ldr r0, [r0]
        0x02, 0x22, // 6: movs r2, #0x2
        0x04, 0xab, // 8: add r3, sp, #0x10
        0xa3, 0xeb, 0xc2, 0x03, // a: sub.w r3, r3, r2, lsl #3
        0x18, 0x60, // e: str r0, [r3]
        0x07, 0x99, // 10: ldr r1, [sp, #0x1c]
        0x09, 0x68, // 12: ldr r1, [r1]
        0x08, 0xb0, // 14: add sp, #0x20
        0x70, 0x47, // 16: bx lr
    ];
    assert_eq!(thumb(&code), []);
}

/// A counter that runs down to a negative bound, checked with `cmn`, and a store at the base
/// minus the counter, as rustc 1.85 fills an array on A32: `cmn` sets the flags of the sum, so
/// the loop stops after its four passes, below the spilled pointer.
#[test]
fn a32_a_loop_that_ends_on_cmn() {
    let code = [
        0x20, 0xd0, 0x4d, 0xe2, // 0: sub sp, sp, #32
        0x1c, 0x10, 0x8d, 0xe5, // 4: str r1, [sp, #0x1c]
        0x00, 0x00, 0x90, 0xe5, // 8: ldr r0, [r0]
        0x00, 0x40, 0xa0, 0xe3, // c: mov r4, #0
        0x0d, 0x30, 0xa0, 0xe1, // 10: mov r3, sp
        0x04, 0x00, 0x03, 0xe7, // 14: str r0, [r3, -r4]
        0x04, 0x40, 0x44, 0xe2, // 18: sub r4, r4, #4
        0x10, 0x00, 0x74, 0xe3, // 1c: cmn r4, #16
        0xfb, 0xff, 0xff, 0x1a, // 20: bne 0x14
        0x1c, 0x10, 0x9d, 0xe5, // 24: ldr r1, [sp, #0x1c]
        0x00, 0x10, 0x91, 0xe5, // 28: ldr r1, [r1]
        0x20, 0xd0, 0x8d, 0xe2, // 2c: add sp, sp, #32
        0x1e, 0xff, 0x2f, 0xe1, // 30: bx lr
    ];
    assert_eq!(a32(&code), []);
}

/// The same loop with its bound in a register that `movw` and `movt` make, as rustc 1.85 keeps it
/// when it fills the random words of the three-share conversion to arithmetic shares on A32: the
/// value of the pair, -16, stops the loop after its four passes.
#[test]
fn a32_a_loop_that_ends_on_a_bound_of_movw_and_movt() {
    let code = [
        0x20, 0xd0, 0x4d, 0xe2, // 0: sub sp, sp, #32
        0x1c, 0x10, 0x8d, 0xe5, // 4: str r1, [sp, #0x1c]
        0x00, 0x00, 0x90, 0xe5, // 8: ldr r0, [r0]
        0x00, 0x40, 0xa0, 0xe3, // c: mov r4, #0
        0xf0, 0x2f, 0x0f, 0xe3, // 10: movw r2, #0xfff0
        0xff, 0x2f, 0x4f, 0xe3, // 14: movt r2, #0xffff
        0x0d, 0x30, 0xa0, 0xe1, // 18: mov r3, sp
        0x04, 0x00, 0x03, 0xe7, // 1c: str r0, [r3, -r4]
        0x04, 0x40, 0x44, 0xe2, // 20: sub r4, r4, #4
        0x02, 0x00, 0x54, 0xe1, // 24: cmp r4, r2
        0xfb, 0xff, 0xff, 0x1a, // 28: bne 0x1c
        0x1c, 0x10, 0x9d, 0xe5, // 2c: ldr r1, [sp, #0x1c]
        0x00, 0x10, 0x91, 0xe5, // 30: ldr r1, [r1]
        0x20, 0xd0, 0x8d, 0xe2, // 34: add sp, sp, #32
        0x1e, 0xff, 0x2f, 0xe1, // 38: bx lr
    ];
    assert_eq!(a32(&code), []);
}

/// The same on Thumb-2, with an index that counts down from the middle of the array.
#[test]
fn thumb_a_loop_that_ends_on_a_bound_of_movw_and_movt() {
    let code = [
        0x88, 0xb0, // 0: sub sp, #0x20
        0x07, 0x91, // 2: str r1, [sp, #0x1c]
        0x00, 0x68, // 4: ldr r0, [r0]
        0x00, 0x24, // 6: movs r4, #0x0
        0x4f, 0xf6, 0xf0, 0x72, // 8: movw r2, #0xfff0
        0xcf, 0xf6, 0xff, 0x72, // c: movt r2, #0xffff
        0x04, 0xab, // 10: add r3, sp, #0x10
        0x18, 0x51, // 12: str r0, [r3, r4]
        0x04, 0x3c, // 14: subs r4, #0x4
        0x94, 0x42, // 16: cmp r4, r2
        0xfb, 0xd1, // 18: bne 0x12
        0x07, 0x99, // 1a: ldr r1, [sp, #0x1c]
        0x09, 0x68, // 1c: ldr r1, [r1]
        0x08, 0xb0, // 1e: add sp, #0x20
        0x70, 0x47, // 20: bx lr
    ];
    assert_eq!(thumb(&code), []);
}

/// `vmrs` moves the flags of a floating-point comparison into the flags, which no longer hold the
/// comparison of `r0` before it: the branch may go either way, and the load at a secret address
/// after it runs.
#[test]
fn thumb_vmrs_replaces_the_comparison_in_the_flags() {
    let code = [
        0x02, 0x68, // 0: ldr r2, [r0]
        0x05, 0x20, // 2: movs r0, #0x5
        0x05, 0x28, // 4: cmp r0, #0x5
        0xb4, 0xee, 0x60, 0x0a, // 6: vcmp.f32 s0, s1
        0xf1, 0xee, 0x10, 0xfa, // a: vmrs APSR_nzcv, fpscr
        0x00, 0xd0, // e: beq 0x12
        0x89, 0x58, // 10: ldr r1, [r1, r2]
        0x70, 0x47, // 12: bx lr
    ];
    assert_eq!(thumb(&code), [(0x10, Kind::Address)]);
}

#[test]
fn a64_a_counted_loop_keeps_the_stack_above_its_array() {
    let code = [
        0xd10103ff, // 0: sub sp, sp, #0x40
        0xf9001fe1, // 4: str x1, [sp, #0x38]
        0xf9400000, // 8: ldr x0, [x0]
        0xd2800002, // c: mov x2, #0x0
        0xf8227be0, // 10: str x0, [sp, x2, lsl #3]
        0x91000442, // 14: add x2, x2, #0x1
        0xf100105f, // 18: cmp x2, #0x4
        0x54ffffa1, // 1c: b.ne 0x10
        0xf9401fe1, // 20: ldr x1, [sp, #0x38]
        0xf9400021, // 24: ldr x1, [x1]
        0x910103ff, // 28: add sp, sp, #0x40
        0xd65f03c0, // 2c: ret
    ];
    assert_eq!(a64(&code), []);
}

#[test]
fn a64_a_pointer_loop_stops_at_the_end_of_its_array() {
    let code = [
        0xd10103ff, // 0: sub sp, sp, #0x40
        0xf9001fe1, // 4: str x1, [sp, #0x38]
        0xf9400000, // 8: ldr x0, [x0]
        0x910003e1, // c: mov x1, sp
        0x910083e2, // 10: add x2, sp, #0x20
        0xf8008420, // 14: str x0, [x1], #0x8
        0xeb02003f, // 18: cmp x1, x2
        0x54ffffc1, // 1c: b.ne 0x14
        0xf9401fe1, // 20: ldr x1, [sp, #0x38]
        0xf9400021, // 24: ldr x1, [x1]
        0x910103ff, // 28: add sp, sp, #0x40
        0xd65f03c0, // 2c: ret
    ];
    assert_eq!(a64(&code), []);
}

/// An address plus an index of known value, shifted: an exact place.
#[test]
fn a64_an_address_plus_a_known_index_stays_exact() {
    let code = [
        0xd10103ff, // 0: sub sp, sp, #0x40
        0xf9001fe1, // 4: str x1, [sp, #0x38]
        0xf9400000, // 8: ldr x0, [x0]
        0xd2800042, // c: mov x2, #0x2
        0x8b226fe3, // 10: add x3, sp, x2, lsl #3
        0xf9000060, // 14: str x0, [x3]
        0xf9401fe1, // 18: ldr x1, [sp, #0x38]
        0xf9400021, // 1c: ldr x1, [x1]
        0x910103ff, // 20: add sp, sp, #0x40
        0xd65f03c0, // 24: ret
    ];
    assert_eq!(a64(&code), []);
}

/// The same with `cmn`, an `adds` into the zero register.
#[test]
fn a64_a_loop_that_ends_on_cmn() {
    let code = [
        0xd10103ff, // 0: sub sp, sp, #0x40
        0xf9001fe1, // 4: str x1, [sp, #0x38]
        0xf9400000, // 8: ldr x0, [x0]
        0xd2800004, // c: mov x4, #0x0
        0x910003e3, // 10: mov x3, sp
        0xcb040065, // 14: sub x5, x3, x4
        0xf90000a0, // 18: str x0, [x5]
        0xd1002084, // 1c: sub x4, x4, #0x8
        0xb100809f, // 20: cmn x4, #0x20
        0x54ffff81, // 24: b.ne 0x14
        0xf9401fe1, // 28: ldr x1, [sp, #0x38]
        0xf9400021, // 2c: ldr x1, [x1]
        0x910103ff, // 30: add sp, sp, #0x40
        0xd65f03c0, // 34: ret
    ];
    assert_eq!(a64(&code), []);
}

#[test]
fn a64_a_comparison_outlives_its_register() {
    let code = [
        0xd10103ff, // 0: sub sp, sp, #0x40
        0xf9001fe1, // 4: str x1, [sp, #0x38]
        0xf9400000, // 8: ldr x0, [x0]
        0xd2800082, // c: mov x2, #0x4
        0xf9001be2, // 10: str x2, [sp, #0x30]
        0xf9401be2, // 14: ldr x2, [sp, #0x30]
        0xd1000443, // 18: sub x3, x2, #0x1
        0xf8237be0, // 1c: str x0, [sp, x3, lsl #3]
        0xf100045f, // 20: cmp x2, #0x1
        0xf9001be3, // 24: str x3, [sp, #0x30]
        0xf9401be2, // 28: ldr x2, [sp, #0x30]
        0x54ffff48, // 2c: b.hi 0x14
        0xf9401fe1, // 30: ldr x1, [sp, #0x38]
        0xf9400021, // 34: ldr x1, [x1]
        0x910103ff, // 38: add sp, sp, #0x40
        0xd65f03c0, // 3c: ret
    ];
    assert_eq!(a64(&code), []);
}

/// A counter set by `mov x2, xzr`, which yaxpeax-arm gives as an `orr` of the zero register
/// shifted by nothing, starts at 0 as one set by `mov x2, #0` does.
#[test]
fn a64_a_counter_from_the_zero_register() {
    let code = [
        0xd10103ff, // 0: sub sp, sp, #0x40
        0xf9001fe1, // 4: str x1, [sp, #0x38]
        0xf9400000, // 8: ldr x0, [x0]
        0xaa1f03e2, // c: mov x2, xzr
        0xf8227be0, // 10: str x0, [sp, x2, lsl #3]
        0x91000442, // 14: add x2, x2, #0x1
        0xf100105f, // 18: cmp x2, #0x4
        0x54ffffa1, // 1c: b.ne 0x10
        0xf9401fe1, // 20: ldr x1, [sp, #0x38]
        0xf9400021, // 24: ldr x1, [x1]
        0x910103ff, // 28: add sp, sp, #0x40
        0xd65f03c0, // 2c: ret
    ];
    assert_eq!(a64(&code), []);
}

/// A counter that the loop moves back from its increment, which the flags compared, as rustc
/// 1.100 makes the loops of voleith's AES: the branch narrows the copy with the increment. The
/// counter starts at 0 or 1, so the states at the head of the loop are joined, and without the
/// narrowing the counter would grow past the array to the public pointer above it.
#[test]
fn a64_a_counter_moved_back_from_its_increment() {
    let code = [
        0xd10083ff, // 0: sub sp, sp, #0x20
        0xf9000fe1, // 4: str x1, [sp, #0x18]
        0x39400000, // 8: ldrb w0, [x0]
        0xd2800029, // c: mov x9, #0x1
        0xf100005f, // 10: cmp x2, #0x0
        0x9a9f1130, // 14: csel x16, x9, xzr, ne
        0x9100060c, // 18: add x12, x16, #0x1
        0x38306be0, // 1c: strb w0, [sp, x16]
        0xf100419f, // 20: cmp x12, #0x10
        0xaa0c03f0, // 24: mov x16, x12
        0x54ffff81, // 28: b.ne 0x18
        0xf9400fe1, // 2c: ldr x1, [sp, #0x18]
        0xf9400021, // 30: ldr x1, [x1]
        0x910083ff, // 34: add sp, sp, #0x20
        0xd65f03c0, // 38: ret
    ];
    assert_eq!(a64(&code), []);
}

/// The loop of `a64_a_counter_moved_back_from_its_increment` on x86-64: a conditional move starts
/// the counter at 0 or 1, and the branch on the increment narrows the copy that `mov` made of it.
/// Without the narrowing the counter would reach 16 and put the secret byte into the public pointer
/// above the array.
#[test]
fn x86_a_counter_moved_back_from_its_increment() {
    let code = [
        0x48, 0x83, 0xec, 0x18, // 0: sub rsp, 0x18
        0x48, 0x89, 0x74, 0x24, 0x10, // 4: mov qword ptr [rsp + 0x10], rsi
        0x0f, 0xb6, 0x3f, // 9: movzx edi, byte ptr [rdi]
        0x31, 0xc0, // c: xor eax, eax
        0xb9, 0x01, 0x00, 0x00, 0x00, // e: mov ecx, 0x1
        0x48, 0x85, 0xd2, // 13: test rdx, rdx
        0x48, 0x0f, 0x45, 0xc1, // 16: cmovne rax, rcx
        0x48, 0x8d, 0x48, 0x01, // 1a: lea rcx, [rax + 0x1]
        0x40, 0x88, 0x3c, 0x04, // 1e: mov byte ptr [rsp + rax], dil
        0x48, 0x83, 0xf9, 0x10, // 22: cmp rcx, 0x10
        0x48, 0x89, 0xc8, // 26: mov rax, rcx
        0x75, 0xef, // 29: jne 0x1a
        0x48, 0x8b, 0x74, 0x24, 0x10, // 2b: mov rsi, qword ptr [rsp + 0x10]
        0x48, 0x8b, 0x36, // 30: mov rsi, qword ptr [rsi]
        0x48, 0x83, 0xc4, 0x18, // 33: add rsp, 0x18
        0xc3, // 37: ret
    ];
    assert_eq!(x86(&code), []);
}

/// The same loop in Thumb, the counter started at 0 or 1 by an `it` block.
#[test]
fn thumb_a_counter_moved_back_from_its_increment() {
    let code = [
        0x10, 0xb5, // 0: push {r4, lr}
        0x86, 0xb0, // 2: sub sp, #0x18
        0x04, 0x91, // 4: str r1, [sp, #0x10]
        0x00, 0x78, // 6: ldrb r0, [r0]
        0x6c, 0x46, // 8: mov r4, sp
        0x00, 0x23, // a: movs r3, #0x0
        0x00, 0x2a, // c: cmp r2, #0x0
        0x18, 0xbf, // e: it ne
        0x01, 0x23, // 10: movne r3, #0x1
        0x5a, 0x1c, // 12: adds r2, r3, #0x1
        0xe0, 0x54, // 14: strb r0, [r4, r3]
        0x10, 0x2a, // 16: cmp r2, #0x10
        0x13, 0x46, // 18: mov r3, r2
        0xfa, 0xd1, // 1a: bne 0x12
        0x04, 0x99, // 1c: ldr r1, [sp, #0x10]
        0x09, 0x68, // 1e: ldr r1, [r1]
        0x06, 0xb0, // 20: add sp, #0x18
        0x10, 0xbd, // 22: pop {r4, pc}
    ];
    assert_eq!(thumb(&code), []);
}

/// The same loop on RV64, the counter started at 0 or 1 by Zicond's `czero.eqz`, and compared
/// with a register that holds the bound.
#[test]
fn rv64_a_counter_moved_back_from_its_increment() {
    let code = [
        0x01, 0x11, // 0: addi sp, sp, -0x20
        0x2e, 0xe8, // 2: sd a1, 0x10(sp)
        0x03, 0x45, 0x05, 0x00, // 4: lbu a0, 0x0(a0)
        0x85, 0x46, // 8: li a3, 0x1
        0xb3, 0xd6, 0xc6, 0x0e, // a: czero.eqz a3, a3, a2
        0x13, 0x87, 0x16, 0x00, // e: addi a4, a3, 0x1
        0xb3, 0x07, 0xd1, 0x00, // 12: add a5, sp, a3
        0x23, 0x80, 0xa7, 0x00, // 16: sb a0, 0x0(a5)
        0x41, 0x48, // 1a: li a6, 0x10
        0xba, 0x86, // 1c: mv a3, a4
        0xe3, 0x18, 0x07, 0xff, // 1e: bne a4, a6, 0xe
        0xc2, 0x65, // 22: ld a1, 0x10(sp)
        0x8c, 0x61, // 24: ld a1, 0x0(a1)
        0x05, 0x61, // 26: addi sp, sp, 0x20
        0x82, 0x80, // 28: ret
    ];
    assert_eq!(rv64(&code), []);
}

/// The end of the array in a word on the stack, as rustc spills it.
#[test]
fn x86_a_pointer_loop_stops_at_the_end_of_its_array() {
    let code = [
        0x48, 0x83, 0xec, 0x48, // sub rsp, 0x48
        0x48, 0x89, 0x74, 0x24, 0x40, // mov qword ptr [rsp + 0x40], rsi
        0x48, 0x8d, 0x44, 0x24, 0x20, // lea rax, [rsp + 0x20]
        0x48, 0x89, 0x44, 0x24, 0x30, // mov qword ptr [rsp + 0x30], rax
        0x48, 0x8b, 0x07, // mov rax, qword ptr [rdi]
        0x48, 0x89, 0xe1, // mov rcx, rsp
        0x48, 0x89, 0x01, // mov qword ptr [rcx], rax
        0x48, 0x83, 0xc1, 0x08, // add rcx, 0x8
        0x48, 0x3b, 0x4c, 0x24, 0x30, // cmp rcx, qword ptr [rsp + 0x30]
        0x75, 0xf2, // jne 0x19
        0x48, 0x8b, 0x74, 0x24, 0x40, // mov rsi, qword ptr [rsp + 0x40]
        0x48, 0x8b, 0x36, // mov rsi, qword ptr [rsi]
        0x48, 0x83, 0xc4, 0x48, // add rsp, 0x48
        0xc3, // ret
    ];
    assert_eq!(x86(&code), []);
}

#[test]
fn x86_a_comparison_outlives_its_register() {
    let code = [
        0x48, 0x83, 0xec, 0x48, // sub rsp, 0x48
        0x48, 0x89, 0x74, 0x24, 0x40, // mov qword ptr [rsp + 0x40], rsi
        0x48, 0x8b, 0x07, // mov rax, qword ptr [rdi]
        0x48, 0xc7, 0x44, 0x24, 0x30, 0x04, 0x00, 0x00,
        0x00, // mov qword ptr [rsp + 0x30], 0x4
        0x48, 0x8b, 0x54, 0x24, 0x30, // mov rdx, qword ptr [rsp + 0x30]
        0x48, 0x8d, 0x4a, 0xff, // lea rcx, [rdx - 0x1]
        0x48, 0x89, 0x04, 0xcc, // mov qword ptr [rsp + 8*rcx], rax
        0x48, 0x83, 0xfa, 0x01, // cmp rdx, 0x1
        0x48, 0x89, 0x4c, 0x24, 0x30, // mov qword ptr [rsp + 0x30], rcx
        0x48, 0x8b, 0x54, 0x24, 0x30, // mov rdx, qword ptr [rsp + 0x30]
        0x77, 0xe3, // ja 0x15
        0x48, 0x8b, 0x74, 0x24, 0x40, // mov rsi, qword ptr [rsp + 0x40]
        0x48, 0x8b, 0x36, // mov rsi, qword ptr [rsi]
        0x48, 0x83, 0xc4, 0x48, // add rsp, 0x48
        0xc3, // ret
    ];
    assert_eq!(x86(&code), []);
}

/// AArch64 aligns its stack pointer with `and sp, x9, #-32` from a register that holds an address
/// below it. A public pointer spilled next to a secret on the aligned stack comes back public, and
/// the secret comes back secret.
#[test]
fn a64_a_realigned_stack_keeps_its_words_apart() {
    let apart = [
        0xa9bf7bfd, // 0: stp x29, x30, [sp, #-0x10]!
        0x910003fd, // 4: mov x29, sp
        0xd10103e9, // 8: sub x9, sp, #0x40
        0x927be93f, // c: and sp, x9, #0xffffffffffffffe0
        0xf90007e1, // 10: str x1, [sp, #0x8]
        0xf9400008, // 14: ldr x8, [x0]
        0xf9000be8, // 18: str x8, [sp, #0x10]
        0xf94007ea, // 1c: ldr x10, [sp, #0x8]
        0xf9000148, // 20: str x8, [x10]
        0x910003bf, // 24: mov sp, x29
        0xa8c17bfd, // 28: ldp x29, x30, [sp], #0x10
        0xd65f03c0, // 2c: ret
    ];
    assert_eq!(a64(&apart), []);
    let spilled = [
        0xa9bf7bfd, // 0: stp x29, x30, [sp, #-0x10]!
        0x910003fd, // 4: mov x29, sp
        0xd10103e9, // 8: sub x9, sp, #0x40
        0x927be93f, // c: and sp, x9, #0xffffffffffffffe0
        0xf90007e1, // 10: str x1, [sp, #0x8]
        0xf9400008, // 14: ldr x8, [x0]
        0xf9000be8, // 18: str x8, [sp, #0x10]
        0xf94007ea, // 1c: ldr x10, [sp, #0x8]
        0xf9400beb, // 20: ldr x11, [sp, #0x10]
        0xf86b694c, // 24: ldr x12, [x10, x11]
        0x910003bf, // 28: mov sp, x29
        0xa8c17bfd, // 2c: ldp x29, x30, [sp], #0x10
        0xd65f03c0, // 30: ret
    ];
    assert_eq!(a64(&spilled), [(0x24, Kind::Address)]);
}

/// Thumb-2 aligns a copy of its stack pointer with `bfc` and moves it back, and Thumb-1 shifts the
/// copy right and left by as many bits: the words on the aligned stack stay apart.
#[test]
fn thumb_a_realigned_stack_keeps_its_words_apart() {
    let cleared = [
        0xd0, 0xb5, // 0: push {r4, r6, r7, lr}
        0x02, 0xaf, // 2: add r7, sp, #0x8
        0x8a, 0xb0, // 4: sub sp, #0x28
        0x6c, 0x46, // 6: mov r4, sp
        0x6f, 0xf3, 0x04, 0x04, // 8: bfc r4, #0, #5
        0xa5, 0x46, // c: mov sp, r4
        0x01, 0x91, // e: str r1, [sp, #0x4]
        0x02, 0x68, // 10: ldr r2, [r0]
        0x02, 0x92, // 12: str r2, [sp, #0x8]
        0x01, 0x9b, // 14: ldr r3, [sp, #0x4]
        0x1a, 0x60, // 16: str r2, [r3]
        0xa7, 0xf1, 0x08, 0x04, // 18: sub.w r4, r7, #0x8
        0xa5, 0x46, // 1c: mov sp, r4
        0xd0, 0xbd, // 1e: pop {r4, r6, r7, pc}
    ];
    assert_eq!(thumb(&cleared), []);
    let shifted = [
        0x90, 0xb5, // 0: push {r4, r7, lr}
        0x01, 0xaf, // 2: add r7, sp, #0x4
        0x8b, 0xb0, // 4: sub sp, #0x2c
        0x6c, 0x46, // 6: mov r4, sp
        0x64, 0x09, // 8: lsrs r4, r4, #0x5
        0x64, 0x01, // a: lsls r4, r4, #0x5
        0xa5, 0x46, // c: mov sp, r4
        0x01, 0x91, // e: str r1, [sp, #0x4]
        0x02, 0x68, // 10: ldr r2, [r0]
        0x02, 0x92, // 12: str r2, [sp, #0x8]
        0x01, 0x9b, // 14: ldr r3, [sp, #0x4]
        0x1a, 0x60, // 16: str r2, [r3]
        0x3c, 0x1f, // 18: subs r4, r7, #0x4
        0xa5, 0x46, // 1a: mov sp, r4
        0x90, 0xbd, // 1c: pop {r4, r7, pc}
    ];
    assert_eq!(thumb(&shifted), []);
    let spilled = [
        0x90, 0xb5, // 0: push {r4, r7, lr}
        0x01, 0xaf, // 2: add r7, sp, #0x4
        0x8b, 0xb0, // 4: sub sp, #0x2c
        0x6c, 0x46, // 6: mov r4, sp
        0x64, 0x09, // 8: lsrs r4, r4, #0x5
        0x64, 0x01, // a: lsls r4, r4, #0x5
        0xa5, 0x46, // c: mov sp, r4
        0x01, 0x91, // e: str r1, [sp, #0x4]
        0x02, 0x68, // 10: ldr r2, [r0]
        0x02, 0x92, // 12: str r2, [sp, #0x8]
        0x01, 0x9b, // 14: ldr r3, [sp, #0x4]
        0x02, 0x9a, // 16: ldr r2, [sp, #0x8]
        0x98, 0x58, // 18: ldr r0, [r3, r2]
        0x3c, 0x1f, // 1a: subs r4, r7, #0x4
        0xa5, 0x46, // 1c: mov sp, r4
        0x90, 0xbd, // 1e: pop {r4, r7, pc}
    ];
    assert_eq!(thumb(&spilled), [(0x18, Kind::Address)]);
}

/// A32 aligns its stack pointer with `bfc sp, #0, #5`, which yaxpeax-arm leaves to the checker's
/// own decoder.
#[test]
fn a32_a_realigned_stack_keeps_its_words_apart() {
    let apart = [
        0x10, 0x48, 0x2d, 0xe9, // 0: push {r4, r11, lr}
        0x04, 0xb0, 0x8d, 0xe2, // 4: add r11, sp, #4
        0x2c, 0xd0, 0x4d, 0xe2, // 8: sub sp, sp, #44
        0x1f, 0xd0, 0xc4, 0xe7, // c: bfc sp, #0, #5
        0x04, 0x10, 0x8d, 0xe5, // 10: str r1, [sp, #0x4]
        0x00, 0x20, 0x90, 0xe5, // 14: ldr r2, [r0]
        0x08, 0x20, 0x8d, 0xe5, // 18: str r2, [sp, #0x8]
        0x04, 0x30, 0x9d, 0xe5, // 1c: ldr r3, [sp, #0x4]
        0x00, 0x20, 0x83, 0xe5, // 20: str r2, [r3]
        0x04, 0xd0, 0x4b, 0xe2, // 24: sub sp, r11, #4
        0x10, 0x88, 0xbd, 0xe8, // 28: pop {r4, r11, pc}
    ];
    assert_eq!(a32(&apart), []);
    let spilled = [
        0x10, 0x48, 0x2d, 0xe9, // 0: push {r4, r11, lr}
        0x04, 0xb0, 0x8d, 0xe2, // 4: add r11, sp, #4
        0x2c, 0xd0, 0x4d, 0xe2, // 8: sub sp, sp, #44
        0x1f, 0xd0, 0xc4, 0xe7, // c: bfc sp, #0, #5
        0x04, 0x10, 0x8d, 0xe5, // 10: str r1, [sp, #0x4]
        0x00, 0x20, 0x90, 0xe5, // 14: ldr r2, [r0]
        0x08, 0x20, 0x8d, 0xe5, // 18: str r2, [sp, #0x8]
        0x04, 0x30, 0x9d, 0xe5, // 1c: ldr r3, [sp, #0x4]
        0x08, 0x20, 0x9d, 0xe5, // 20: ldr r2, [sp, #0x8]
        0x02, 0x00, 0x93, 0xe7, // 24: ldr r0, [r3, r2]
        0x04, 0xd0, 0x4b, 0xe2, // 28: sub sp, r11, #4
        0x10, 0x88, 0xbd, 0xe8, // 2c: pop {r4, r11, pc}
    ];
    assert_eq!(a32(&spilled), [(0x24, Kind::Address)]);
}

/// RISC-V aligns its stack pointer with `andi sp, sp, -32`, and restores `ra` through the frame
/// pointer, whose place the alignment leaves known to 31 bytes: the return is no finding.
#[test]
fn rv64_a_realigned_stack_keeps_its_words_apart() {
    let apart = [
        0x41, 0x11, // 0: addi sp, sp, -0x10
        0x06, 0xe4, // 2: sd ra, 0x8(sp)
        0x22, 0xe0, // 4: sd s0, 0x0(sp)
        0x00, 0x08, // 6: addi s0, sp, 0x10
        0x39, 0x71, // 8: addi sp, sp, -0x40
        0x13, 0x71, 0x01, 0xfe, // a: andi sp, sp, -0x20
        0x2e, 0xe4, // e: sd a1, 0x8(sp)
        0x10, 0x61, // 10: ld a2, 0x0(a0)
        0x32, 0xe8, // 12: sd a2, 0x10(sp)
        0xa2, 0x66, // 14: ld a3, 0x8(sp)
        0x90, 0xe2, // 16: sd a2, 0x0(a3)
        0x13, 0x01, 0x04, 0xff, // 18: addi sp, s0, -0x10
        0xa2, 0x60, // 1c: ld ra, 0x8(sp)
        0x02, 0x64, // 1e: ld s0, 0x0(sp)
        0x41, 0x01, // 20: addi sp, sp, 0x10
        0x82, 0x80, // 22: ret
    ];
    assert_eq!(rv64(&apart), []);
    let spilled = [
        0x41, 0x11, // 0: addi sp, sp, -0x10
        0x06, 0xe4, // 2: sd ra, 0x8(sp)
        0x22, 0xe0, // 4: sd s0, 0x0(sp)
        0x00, 0x08, // 6: addi s0, sp, 0x10
        0x39, 0x71, // 8: addi sp, sp, -0x40
        0x13, 0x71, 0x01, 0xfe, // a: andi sp, sp, -0x20
        0x2e, 0xe4, // e: sd a1, 0x8(sp)
        0x10, 0x61, // 10: ld a2, 0x0(a0)
        0x32, 0xe8, // 12: sd a2, 0x10(sp)
        0xa2, 0x66, // 14: ld a3, 0x8(sp)
        0x42, 0x66, // 16: ld a2, 0x10(sp)
        0x33, 0x87, 0xc6, 0x00, // 18: add a4, a3, a2
        0x08, 0x63, // 1c: ld a0, 0x0(a4)
        0x13, 0x01, 0x04, 0xff, // 1e: addi sp, s0, -0x10
        0xa2, 0x60, // 22: ld ra, 0x8(sp)
        0x02, 0x64, // 24: ld s0, 0x0(sp)
        0x41, 0x01, // 26: addi sp, sp, 0x10
        0x82, 0x80, // 28: ret
    ];
    assert_eq!(rv64(&spilled), [(0x1c, Kind::Address)]);
}

/// The prologue that LLVM gives a function that spills 32-byte vectors on x86-64 aligns the stack
/// pointer down by an amount that the checker does not know. The words that the function
/// addresses from the aligned stack pointer stay apart, so that a public address spilled next to a
/// secret is public when loaded back, and a secret spilled there, or pushed before the alignment
/// and loaded through the frame pointer, is still secret.
#[test]
fn x86_a_realigned_stack_keeps_its_words_apart() {
    let apart = [
        0x55, // push rbp
        0x48, 0x89, 0xe5, // mov rbp, rsp
        0x53, // push rbx
        0x48, 0x83, 0xe4, 0xe0, // and rsp, -0x20
        0x48, 0x83, 0xec, 0x40, // sub rsp, 0x40
        0x48, 0x89, 0x74, 0x24, 0x08, // mov qword ptr [rsp + 0x8], rsi
        0x48, 0x8b, 0x07, // mov rax, qword ptr [rdi]
        0x48, 0x89, 0x44, 0x24, 0x10, // mov qword ptr [rsp + 0x10], rax
        0x48, 0x8b, 0x4c, 0x24, 0x08, // mov rcx, qword ptr [rsp + 0x8]
        0x48, 0x89, 0x01, // mov qword ptr [rcx], rax
        0x48, 0x8b, 0x54, 0x24, 0x10, // mov rdx, qword ptr [rsp + 0x10]
        0x48, 0x89, 0x51, 0x08, // mov qword ptr [rcx + 0x8], rdx
        0x48, 0x8d, 0x65, 0xf8, // lea rsp, [rbp - 0x8]
        0x5b, // pop rbx
        0x5d, // pop rbp
        0xc3, // ret
    ];
    assert_eq!(x86(&apart), []);
    let spilled = [
        0x55, // push rbp
        0x48, 0x89, 0xe5, // mov rbp, rsp
        0x53, // push rbx
        0x48, 0x83, 0xe4, 0xe0, // and rsp, -0x20
        0x48, 0x83, 0xec, 0x40, // sub rsp, 0x40
        0x48, 0x89, 0x74, 0x24, 0x08, // mov qword ptr [rsp + 0x8], rsi
        0x48, 0x8b, 0x07, // mov rax, qword ptr [rdi]
        0x48, 0x89, 0x44, 0x24, 0x10, // mov qword ptr [rsp + 0x10], rax
        0x48, 0x8b, 0x4c, 0x24, 0x08, // mov rcx, qword ptr [rsp + 0x8]
        0x48, 0x8b, 0x54, 0x24, 0x10, // mov rdx, qword ptr [rsp + 0x10]
        0x48, 0x8b, 0x1c, 0x11, // mov rbx, qword ptr [rcx + rdx]
        0x48, 0x8d, 0x65, 0xf8, // lea rsp, [rbp - 0x8]
        0x5b, // pop rbx
        0x5d, // pop rbp
        0xc3, // ret
    ];
    assert_eq!(x86(&spilled), [(0x24, Kind::Address)]);
    let pushed = [
        0x55, // push rbp
        0x48, 0x89, 0xe5, // mov rbp, rsp
        0x48, 0x8b, 0x07, // mov rax, qword ptr [rdi]
        0x50, // push rax
        0x48, 0x83, 0xe4, 0xe0, // and rsp, -0x20
        0x48, 0x83, 0xec, 0x20, // sub rsp, 0x20
        0x48, 0x89, 0x74, 0x24, 0x18, // mov qword ptr [rsp + 0x18], rsi
        0x48, 0x8b, 0x4d, 0xf8, // mov rcx, qword ptr [rbp - 0x8]
        0x48, 0x8b, 0x54, 0x24, 0x18, // mov rdx, qword ptr [rsp + 0x18]
        0x4c, 0x8b, 0x02, // mov r8, qword ptr [rdx]
        0x4c, 0x8b, 0x0c, 0x0e, // mov r9, qword ptr [rsi + rcx]
        0x48, 0x89, 0xec, // mov rsp, rbp
        0x5d, // pop rbp
        0xc3, // ret
    ];
    assert_eq!(x86(&pushed), [(0x21, Kind::Address)]);
}

#[test]
fn rv64_a_counted_loop_keeps_the_stack_above_its_array() {
    let code = [
        0x39, 0x71, // 0: addi sp, sp, -0x40
        0x2e, 0xfc, // 2: sd a1, 0x38(sp)
        0x08, 0x61, // 4: ld a0, 0x0(a0)
        0x01, 0x46, // 6: li a2, 0x0
        0x11, 0x47, // 8: li a4, 0x4
        0x93, 0x16, 0x36, 0x00, // a: slli a3, a2, 0x3
        0x8a, 0x96, // e: add a3, a3, sp
        0x88, 0xe2, // 10: sd a0, 0x0(a3)
        0x05, 0x06, // 12: addi a2, a2, 0x1
        0xe3, 0x1b, 0xe6, 0xfe, // 14: bne a2, a4, 0xa
        0xe2, 0x75, // 18: ld a1, 0x38(sp)
        0x8c, 0x61, // 1a: ld a1, 0x0(a1)
        0x21, 0x61, // 1c: addi sp, sp, 0x40
        0x82, 0x80, // 1e: ret
    ];
    assert_eq!(rv64(&code), []);
}

/// An address minus an index of known value: an exact place.
#[test]
fn rv64_an_address_minus_a_known_index_stays_exact() {
    let code = [
        0x39, 0x71, // 0: addi sp, sp, -0x40
        0x2e, 0xfc, // 2: sd a1, 0x38(sp)
        0x08, 0x61, // 4: ld a0, 0x0(a0)
        0x41, 0x46, // 6: li a2, 0x10
        0x14, 0x10, // 8: addi a3, sp, 0x20
        0x91, 0x8e, // a: sub a3, a3, a2
        0x88, 0xe2, // c: sd a0, 0x0(a3)
        0xe2, 0x75, // e: ld a1, 0x38(sp)
        0x8c, 0x61, // 10: ld a1, 0x0(a1)
        0x21, 0x61, // 12: addi sp, sp, 0x40
        0x82, 0x80, // 14: ret
    ];
    assert_eq!(rv64(&code), []);
}

/// A pointer loop that ends on the unsigned order of two addresses on the stack, `bltu`.
#[test]
fn rv64_a_pointer_loop_stops_at_the_end_of_its_array() {
    let code = [
        0x39, 0x71, // 0: addi sp, sp, -0x40
        0x2e, 0xfc, // 2: sd a1, 0x38(sp)
        0x08, 0x61, // 4: ld a0, 0x0(a0)
        0x8a, 0x85, // 6: mv a1, sp
        0x10, 0x10, // 8: addi a2, sp, 0x20
        0x88, 0xe1, // a: sd a0, 0x0(a1)
        0xa1, 0x05, // c: addi a1, a1, 0x8
        0xe3, 0xee, 0xc5, 0xfe, // e: bltu a1, a2, 0xa
        0xe2, 0x75, // 12: ld a1, 0x38(sp)
        0x8c, 0x61, // 14: ld a1, 0x0(a1)
        0x21, 0x61, // 16: addi sp, sp, 0x40
        0x82, 0x80, // 18: ret
    ];
    assert_eq!(rv64(&code), []);
}

/// A pointer stepped with a counter, `stm r3!` and `subs r2, #1`: the checker keeps the passes of
/// the loop apart, so the pointer stays exact and the pointer spilled above the array public.
#[test]
fn thumb_a_pointer_stepped_with_a_counter_stays_exact() {
    let code = [
        0x88, 0xb0, // 0: sub sp, #0x20
        0x07, 0x91, // 2: str r1, [sp, #0x1c]
        0x00, 0x68, // 4: ldr r0, [r0]
        0x6b, 0x46, // 6: mov r3, sp
        0x04, 0x22, // 8: movs r2, #0x4
        0x01, 0xc3, // a: stm r3!, {r0}
        0x01, 0x3a, // c: subs r2, #0x1
        0xfc, 0xd1, // e: bne 0xa
        0x07, 0x99, // 10: ldr r1, [sp, #0x1c]
        0x09, 0x68, // 12: ldr r1, [r1]
        0x08, 0xb0, // 14: add sp, #0x20
        0x70, 0x47, // 16: bx lr
    ];
    assert_eq!(thumb(&code), []);
}

/// Once an address on the stack has escaped, a word that the checker keeps no address for may
/// hold one that points anywhere, since the code that got the address may have stored it there. A
/// store of another address that may miss the word, through an index or on one of two paths,
/// leaves that possible: a secret stored through the address loaded from the word may land
/// anywhere, and the load from below the stored address is secret. ct-asmcheck 0.2.1 read the
/// word as one that holds no address and kept only the address stored, so it missed that load.
/// Where nothing escaped, the word holds no address before the store, and the load stays public.
/// In the second case x8 holds one of two addresses, which the checker keeps as a range, and both
/// paths clear x0, so that their states agree and meet as one.
#[test]
fn a64_a_word_of_an_escaped_stack_may_point_anywhere() {
    let indexed = [
        0xd10103ff, // 0: sub sp, sp, #0x40
        0x9100c3e8, // 4: add x8, sp, #0x30
        0xf9000048, // 8: str x8, [x2]
        0xf100001f, // c: cmp x0, #0x0
        0xd2800103, // 10: mov x3, #0x8
        0x9a9f1063, // 14: csel x3, x3, xzr, ne
        0x910043e9, // 18: add x9, sp, #0x10
        0x9100a3ea, // 1c: add x10, sp, #0x28
        0xf823692a, // 20: str x10, [x9, x3]
        0xf9400beb, // 24: ldr x11, [sp, #0x10]
        0xf940002c, // 28: ldr x12, [x1]
        0xf900016c, // 2c: str x12, [x11]
        0xf94013ed, // 30: ldr x13, [sp, #0x20]
        0xf94001ae, // 34: ldr x14, [x13]
        0x910103ff, // 38: add sp, sp, #0x40
        0xd65f03c0, // 3c: ret
    ];
    assert_eq!(a64(&indexed), [(0x34, Kind::Address)]);
    let mut kept = indexed;
    kept[2] = 0xd503201f; // 8: nop
    assert_eq!(a64(&kept), []);
    let joined = [
        0xd10103ff, // 0: sub sp, sp, #0x40
        0xf100007f, // 4: cmp x3, #0x0
        0xd2800104, // 8: mov x4, #0x8
        0x9a9f1084, // c: csel x4, x4, xzr, ne
        0x9100a3e9, // 10: add x9, sp, #0x28
        0x8b040128, // 14: add x8, x9, x4
        0xb4000080, // 18: cbz x0, 0x28
        0xf9000be8, // 1c: str x8, [sp, #0x10]
        0xaa1f03e0, // 20: mov x0, xzr
        0x14000003, // 24: b 0x30
        0xf9000049, // 28: str x9, [x2]
        0xaa1f03e0, // 2c: mov x0, xzr
        0xf9400beb, // 30: ldr x11, [sp, #0x10]
        0xf940002c, // 34: ldr x12, [x1]
        0xf900016c, // 38: str x12, [x11]
        0xf94013ed, // 3c: ldr x13, [sp, #0x20]
        0xf94001ae, // 40: ldr x14, [x13]
        0x910103ff, // 44: add sp, sp, #0x40
        0xd65f03c0, // 48: ret
    ];
    assert_eq!(a64(&joined), [(0x40, Kind::Address)]);
    let mut kept = joined;
    kept[10] = 0xd503201f; // 28: nop
    assert_eq!(a64(&kept), []);
}

/// The same in Thumb for a store in an `IT` block, which may not happen.
#[test]
fn thumb_a_word_of_an_escaped_stack_may_point_anywhere() {
    let code = [
        0x90, 0xb0, // 0: sub sp, #0x40
        0x0c, 0xab, // 2: add r3, sp, #0x30
        0x13, 0x60, // 4: str r3, [r2]
        0x0a, 0xab, // 6: add r3, sp, #0x28
        0x00, 0x28, // 8: cmp r0, #0x0
        0x18, 0xbf, // a: it ne
        0x04, 0x93, // c: strne r3, [sp, #0x10]
        0x04, 0x9b, // e: ldr r3, [sp, #0x10]
        0x08, 0x68, // 10: ldr r0, [r1]
        0x18, 0x60, // 12: str r0, [r3]
        0x08, 0x9b, // 14: ldr r3, [sp, #0x20]
        0x1b, 0x68, // 16: ldr r3, [r3]
        0x10, 0xb0, // 18: add sp, #0x40
        0x70, 0x47, // 1a: bx lr
    ];
    assert_eq!(thumb(&code), [(0x16, Kind::Address)]);
}

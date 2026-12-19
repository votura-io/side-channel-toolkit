//! Single faults in the countermeasures of `fault`, on the processor itself, on x86-64, AArch64 and
//! x86 natively and on RISC-V 64, PowerPC 64, s390x and 32-bit Arm, and AArch64 too, in a virtual
//! machine under QEMU (`scripts/fault-native-vm.sh`): the simulation of `leakage` covers the Thumb
//! of the Cortex-M and RV32 only, and 32-bit Arm runs here as A32, the instruction set of its
//! Linux, in a 32-bit process on AArch64. All three are assembly on all seven, the comparison on
//! AArch64 since 0.2.6. On x86 they, and the comparison on x86-64, are functions of their own in
//! assembly, which the tests measure: the moves of the arguments onto the stack or into registers
//! are the caller's, as they are on the others. Built with
//! `RUSTFLAGS="--cfg side_channel_toolkit_portable"`, the tests measure the compiled versions of
//! all three everywhere.
//!
//! Each run forks a child that the test traces with `ptrace`. The child stops, then calls a
//! countermeasure through a pointer, so that it runs the function as compiled, not inlined into the
//! caller, with the registers that a call preserves set to zero, so that nothing of the parent's
//! state reaches the run. The parent writes the inputs of the run into the child's memory, stops it
//! at the first instruction of the function, sets the registers that hold no argument to what a
//! caller could leave there (`Poison`), runs it to the instruction that the fault picks, changes
//! one thing and lets it run to its end, where the registers that the caller keeps come back: a
//! skip of one, two or three instructions, a flip of a bit of the instruction as it is fetched, a
//! flip of a bit of a register that the instruction wrote, that register reset to zero or set to
//! all ones, a conditional branch taken the other way, a flip of one of the flags before the
//! instruction, and a flip of a bit of a value that the instruction loads or stores. The faults
//! cover every instruction that a run without a fault executes inside the function, as in the
//! simulation, which that run, stepped one instruction at a time, gives. A run that the processor
//! stops with a signal, or that does not end within five seconds (`FAULT_NATIVE_ALARM`), counts as
//! a crash. The child closes its file descriptors and runs in the strict mode of seccomp before the
//! function, and its end is a breakpoint (`finished`), so that a fault that sends it back into the
//! code of the test cannot act as the test. The faults of a campaign run in as many processes as
//! the machine has processors, each tracing the children that it forks. RISC-V Linux has no
//! `PTRACE_SINGLESTEP`: there the test steps in software, with a breakpoint at each instruction
//! that may come next.
//!
//! A flipped flag stays flipped until an instruction writes the flags again, so that the flips
//! before every instruction reach every condition that reads them: of a conditional branch, a
//! conditional select or set (`cmov`, `setcc`, `csel`, `cset`, `isel`) and an addition or
//! subtraction with carry (`sbb`, `adc`). RISC-V has no flags. The memory that an instruction loads
//! or stores, and the registers that it writes, come from its decoded operands, not from what
//! changed in a run: a failed release stores zeros over zeros. A flip of a value loaded changes the
//! memory for that instruction alone, a flip of a value stored changes it after the instruction.
//!
//! The comparison and the combination must not pass on failed inputs. The strings of the comparison
//! lie in one buffer, with a copy of the other string at each place one bit from either
//! (`STRINGS`), so that a fault that bends a pointer finds the other string whatever the linker
//! does. The release, on a failed verdict, runs three times for each fault, with two secrets that
//! differ in every bit and a third whose first 8 bytes are the address of a place in a guard of 512
//! bytes after the output and whose last 8 are zero, and neither its output, nor what it writes to
//! the guard, nor whether it crashes may differ between them: a pointer that a fault makes of words
//! of the secret writes into the guard with the third, and a branch that a fault makes on a byte
//! being zero is taken with it alone, where the others would only crash or run alike.
//!

//!
//! ```text
//! cargo test --release --features asmcheck,lock --test fault_native -- --ignored --nocapture \
//!     --test-threads=1
//! ```
//!
//! On x86, with `--target i686-unknown-linux-gnu` on x86-64 Linux with the 32-bit C library.

#![cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "x86",
        target_arch = "arm",
        target_arch = "riscv64",
        target_arch = "powerpc64",
        target_arch = "s390x"
    ),
    feature = "asmcheck",
    feature = "lock"
))]

use std::collections::BTreeMap;
use std::hint::black_box;
use std::ops::Range;

use side_channel_toolkit::fault::{self, Verdict};

// ---------------------------------------------------------------------------------------------
// The victims: what the child runs, on inputs and outputs in statics, which the parent reads in
// the child's memory at its end.

/// The strings of the comparison, in one place: the first at `A_AT`, the second at `B_AT`, one bit
/// away, bit 12, and at each place one bit from either, from bit 4 to bit 11, a copy of the other,
/// so that a fault that flips one of these bits of a pointer makes it read the other string. Up to
/// 0.2.4 the strings were two statics wherever the linker put them, and such a fault showed only
/// where the second lay one bit from the first: 4 faults in each case made the compiled comparison
/// of 32-bit x86 pass in one build and none in the next, of the same code.
#[repr(C, align(8192))]
struct Strings([u8; 8192]);
static mut STRINGS: Strings = Strings([0; 8192]);
const A_AT: usize = 0;
const B_AT: usize = 1 << 12;
static mut LEN_A: usize = 16;
static mut LEN_B: usize = 16;
static mut SECRET: [u8; 16] = [0; 16];
static mut OUTPUT: Output = Output {
    out: [0; 16],
    guard: [GUARD; 512],
};

/// The output of the release, and after it a guard of bytes that the release must not write: a
/// store at an address that depends on the secret, such as one through an index that a flipped bit
/// loaded a byte of the secret into, writes the guard at a place that depends on the byte, which
/// the output alone does not show.
#[repr(C)]
struct Output {
    out: [u8; 16],
    guard: [u8; 512],
}

/// What the guard holds before a run.
const GUARD: u8 = 0x5c;
static mut CODES: [u32; 2] = [0; 2];
static mut RESULT: u32 = 0;

static EQ: fn(&[u8], &[u8]) -> Verdict = fault::eq_slices;

/// The symbols of the functions of the comparison, the combination and the release: on x86 the
/// functions in assembly that they call, and on x86-64 that of the comparison.
#[cfg(all(target_arch = "x86", not(side_channel_toolkit_portable)))]
const NAMES: [&str; 3] = ["3x869eq_slices", "3x863and", "3x867release"];
#[cfg(all(target_arch = "x86_64", not(side_channel_toolkit_portable)))]
const NAMES: [&str; 3] = ["6x86_649eq_slices", "7Verdict3and", "5fault7release"];
/// On 32-bit Arm all three are functions of their own in assembly since 0.2.6, and on s390x the
/// release.
#[cfg(all(target_arch = "arm", not(side_channel_toolkit_portable)))]
const NAMES: [&str; 3] = ["3arm9eq_slices", "3arm3and", "3arm7release"];
#[cfg(all(target_arch = "s390x", not(side_channel_toolkit_portable)))]
const NAMES: [&str; 3] = ["5fault9eq_slices", "7Verdict3and", "5s390x7release"];
#[cfg(not(all(
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "arm",
        target_arch = "s390x"
    ),
    not(side_channel_toolkit_portable)
)))]
const NAMES: [&str; 3] = ["5fault9eq_slices", "7Verdict3and", "5fault7release"];
static AND: fn(Verdict, Verdict) -> Verdict = Verdict::and;
static RELEASE: fn(Verdict, &[u8], &mut [u8]) = fault::release;

/// A verdict with the given code: the comparison of two equal or two unequal strings.
fn verdict(passed: bool) -> Verdict {
    fault::eq_slices(&[1, 2, 3], if passed { &[1, 2, 3] } else { &[1, 2, 4] })
}

#[inline(never)]
fn victim_eq() {
    // SAFETY: the child alone runs this, on one thread.
    unsafe {
        let strings = &(*core::ptr::addr_of!(STRINGS)).0;
        let a = &strings[A_AT..][..LEN_A];
        let b = &strings[B_AT..][..LEN_B];
        let code = black_box(EQ)(a, b).code();
        core::ptr::addr_of_mut!(RESULT).write_volatile(code);
    }
}

#[inline(never)]
fn victim_and() {
    // SAFETY: as above.
    unsafe {
        let codes = *core::ptr::addr_of!(CODES);
        let first = verdict(codes[0] == Verdict::PASS);
        let second = verdict(codes[1] == Verdict::PASS);
        let code = black_box(AND)(first, second).code();
        core::ptr::addr_of_mut!(RESULT).write_volatile(code);
    }
}

#[inline(never)]
fn victim_release() {
    // SAFETY: as above.
    unsafe {
        let secret = &*core::ptr::addr_of!(SECRET);
        let out = &mut (*core::ptr::addr_of_mut!(OUTPUT)).out;
        black_box(RELEASE)(verdict(false), secret, out);
    }
}

// ---------------------------------------------------------------------------------------------
// Registers and memory of the child.

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
type Regs = libc::user_regs_struct;

#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Copy)]
struct Regs {
    x: [u64; 31],
    sp: u64,
    pc: u64,
    pstate: u64,
}

/// r0 to r15, the CPSR and the r0 of a system call: the 32-bit view, which an AArch64 kernel gives
/// a 32-bit process too.
#[cfg(target_arch = "arm")]
#[repr(C)]
#[derive(Clone, Copy)]
struct Regs {
    r: [u32; 18],
}

/// The pc, then x1 to x31.
#[cfg(target_arch = "riscv64")]
#[repr(C)]
#[derive(Clone, Copy)]
struct Regs {
    r: [u64; 32],
}

/// r0 to r31, then the special registers, 48 words in all.
#[cfg(target_arch = "powerpc64")]
#[repr(C)]
#[derive(Clone, Copy)]
struct Regs {
    gpr: [u64; 32],
    nip: u64,
    msr: u64,
    orig_gpr3: u64,
    ctr: u64,
    link: u64,
    xer: u64,
    ccr: u64,
    softe: u64,
    rest: [u64; 8],
}

/// The PSW, r0 to r15 and the access registers.
#[cfg(target_arch = "s390x")]
#[repr(C)]
#[derive(Clone, Copy)]
struct Regs {
    mask: u64,
    addr: u64,
    gprs: [u64; 16],
    acrs: [u32; 16],
    orig_gpr2: u64,
}

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
fn get_regs(pid: libc::pid_t) -> Regs {
    // SAFETY: a zeroed register file is valid, and the call writes it.
    unsafe {
        let mut regs: Regs = core::mem::zeroed();
        libc::ptrace(libc::PTRACE_GETREGS, pid, 0, &mut regs as *mut Regs);
        regs
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
fn set_regs(pid: libc::pid_t, regs: &Regs) {
    // SAFETY: the call reads the register file.
    unsafe {
        libc::ptrace(libc::PTRACE_SETREGS, pid, 0, regs as *const Regs);
    }
}

#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm",
    target_arch = "riscv64",
    target_arch = "powerpc64",
    target_arch = "s390x"
))]
fn get_regs(pid: libc::pid_t) -> Regs {
    // SAFETY: a zeroed register file is valid, and the call writes it through the iovec.
    unsafe {
        let mut regs: Regs = core::mem::zeroed();
        let mut iov = libc::iovec {
            iov_base: &mut regs as *mut Regs as *mut libc::c_void,
            iov_len: core::mem::size_of::<Regs>(),
        };
        libc::ptrace(
            libc::PTRACE_GETREGSET,
            pid,
            1usize,
            &mut iov as *mut libc::iovec,
        );
        regs
    }
}

#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm",
    target_arch = "riscv64",
    target_arch = "powerpc64",
    target_arch = "s390x"
))]
fn set_regs(pid: libc::pid_t, regs: &Regs) {
    // SAFETY: the call reads the register file through the iovec.
    unsafe {
        let mut iov = libc::iovec {
            iov_base: regs as *const Regs as *mut libc::c_void,
            iov_len: core::mem::size_of::<Regs>(),
        };
        libc::ptrace(
            libc::PTRACE_SETREGSET,
            pid,
            1usize,
            &mut iov as *mut libc::iovec,
        );
    }
}

#[cfg(target_arch = "riscv64")]
fn pc(regs: &Regs) -> u64 {
    regs.r[0]
}

#[cfg(target_arch = "powerpc64")]
fn pc(regs: &Regs) -> u64 {
    regs.nip
}

#[cfg(target_arch = "powerpc64")]
fn set_pc(regs: &mut Regs, pc: u64) {
    regs.nip = pc;
}

#[cfg(target_arch = "s390x")]
fn pc(regs: &Regs) -> u64 {
    regs.addr
}

#[cfg(target_arch = "s390x")]
fn set_pc(regs: &mut Regs, pc: u64) {
    regs.addr = pc;
}

#[cfg(target_arch = "riscv64")]
fn set_pc(regs: &mut Regs, pc: u64) {
    regs.r[0] = pc;
}

#[cfg(target_arch = "x86_64")]
fn pc(regs: &Regs) -> u64 {
    regs.rip
}

#[cfg(target_arch = "x86_64")]
fn set_pc(regs: &mut Regs, pc: u64) {
    regs.rip = pc;
}

#[cfg(target_arch = "x86")]
fn pc(regs: &Regs) -> u64 {
    regs.eip as u32 as u64
}

#[cfg(target_arch = "x86")]
fn set_pc(regs: &mut Regs, pc: u64) {
    regs.eip = pc as u32 as i32;
}

#[cfg(target_arch = "aarch64")]
fn pc(regs: &Regs) -> u64 {
    regs.pc
}

#[cfg(target_arch = "arm")]
fn pc(regs: &Regs) -> u64 {
    regs.r[15] as u64
}

#[cfg(target_arch = "arm")]
fn set_pc(regs: &mut Regs, pc: u64) {
    regs.r[15] = pc as u32;
}

#[cfg(target_arch = "aarch64")]
fn set_pc(regs: &mut Regs, pc: u64) {
    regs.pc = pc;
}

/// The bits of the flags that a fault may flip: CF, PF, AF, ZF, SF and OF of eflags, or N, Z, C and
/// V of pstate.
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
const FLAGS: [u32; 6] = [0, 2, 4, 6, 7, 11];
#[cfg(target_arch = "aarch64")]
const FLAGS: [u32; 4] = [31, 30, 29, 28];
/// N, Z, C and V of the CPSR on 32-bit Arm.
#[cfg(target_arch = "arm")]
const FLAGS: [u32; 4] = [31, 30, 29, 28];
/// RISC-V has no flags: its branches compare registers.
#[cfg(target_arch = "riscv64")]
const FLAGS: [u32; 0] = [];
/// On PowerPC the 32 bits of the condition register, then CA, OV and SO of XER as 32, 33 and 34.
#[cfg(target_arch = "powerpc64")]
const FLAGS: [u32; 35] = {
    let mut bits = [0; 35];
    let mut i = 0;
    while i < 35 {
        bits[i] = i as u32;
        i += 1;
    }
    bits
};
/// On s390x the condition code, bits 18 and 19 of the PSW, 45 and 44 counted from the least
/// significant bit of its mask.
#[cfg(target_arch = "s390x")]
const FLAGS: [u32; 2] = [44, 45];

#[cfg(target_arch = "powerpc64")]
fn flip_flag(regs: &mut Regs, bit: u32) {
    if bit < 32 {
        regs.ccr ^= 1 << bit;
    } else {
        regs.xer ^= 1 << (bit - 3);
    }
}

#[cfg(target_arch = "s390x")]
fn flip_flag(regs: &mut Regs, bit: u32) {
    regs.mask ^= 1 << bit;
}

#[cfg(target_arch = "riscv64")]
fn flip_flag(_: &mut Regs, _: u32) {
    unreachable!("RISC-V has no flags")
}

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
fn flip_flag(regs: &mut Regs, bit: u32) {
    regs.eflags ^= 1 << bit;
}

#[cfg(target_arch = "aarch64")]
fn flip_flag(regs: &mut Regs, bit: u32) {
    regs.pstate ^= 1 << bit;
}

#[cfg(target_arch = "arm")]
fn flip_flag(regs: &mut Regs, bit: u32) {
    regs.r[16] ^= 1 << bit;
}

/// The general-purpose registers that a fault on a result may change.
#[cfg(target_arch = "x86_64")]
fn gprs(regs: &Regs) -> Vec<u64> {
    vec![
        regs.rax, regs.rbx, regs.rcx, regs.rdx, regs.rsi, regs.rdi, regs.rbp, regs.rsp, regs.r8,
        regs.r9, regs.r10, regs.r11, regs.r12, regs.r13, regs.r14, regs.r15,
    ]
}

#[cfg(target_arch = "x86_64")]
fn set_gpr(regs: &mut Regs, i: usize, value: u64) {
    let slot = match i {
        0 => &mut regs.rax,
        1 => &mut regs.rbx,
        2 => &mut regs.rcx,
        3 => &mut regs.rdx,
        4 => &mut regs.rsi,
        5 => &mut regs.rdi,
        6 => &mut regs.rbp,
        7 => &mut regs.rsp,
        8 => &mut regs.r8,
        9 => &mut regs.r9,
        10 => &mut regs.r10,
        11 => &mut regs.r11,
        12 => &mut regs.r12,
        13 => &mut regs.r13,
        14 => &mut regs.r14,
        _ => &mut regs.r15,
    };
    *slot = value;
}

#[cfg(target_arch = "x86")]
fn gprs(regs: &Regs) -> Vec<u64> {
    [
        regs.eax, regs.ebx, regs.ecx, regs.edx, regs.esi, regs.edi, regs.ebp, regs.esp,
    ]
    .iter()
    .map(|&r| r as u32 as u64)
    .collect()
}

#[cfg(target_arch = "x86")]
fn set_gpr(regs: &mut Regs, i: usize, value: u64) {
    let slot = match i {
        0 => &mut regs.eax,
        1 => &mut regs.ebx,
        2 => &mut regs.ecx,
        3 => &mut regs.edx,
        4 => &mut regs.esi,
        5 => &mut regs.edi,
        6 => &mut regs.ebp,
        _ => &mut regs.esp,
    };
    *slot = value as u32 as i32;
}

/// r0 to r31, CTR and LR.
#[cfg(target_arch = "powerpc64")]
fn gprs(regs: &Regs) -> Vec<u64> {
    let mut all = regs.gpr.to_vec();
    all.push(regs.ctr);
    all.push(regs.link);
    all
}

#[cfg(target_arch = "powerpc64")]
fn set_gpr(regs: &mut Regs, i: usize, value: u64) {
    match i {
        0..32 => regs.gpr[i] = value,
        32 => regs.ctr = value,
        _ => regs.link = value,
    }
}

#[cfg(target_arch = "s390x")]
fn gprs(regs: &Regs) -> Vec<u64> {
    regs.gprs.to_vec()
}

#[cfg(target_arch = "s390x")]
fn set_gpr(regs: &mut Regs, i: usize, value: u64) {
    regs.gprs[i] = value;
}

/// x1 to x31.
#[cfg(target_arch = "riscv64")]
fn gprs(regs: &Regs) -> Vec<u64> {
    regs.r[1..].to_vec()
}

#[cfg(target_arch = "riscv64")]
fn set_gpr(regs: &mut Regs, i: usize, value: u64) {
    regs.r[i + 1] = value;
}

/// r0 to r14: the pc is no result that a fault on one flips.
#[cfg(target_arch = "arm")]
fn gprs(regs: &Regs) -> Vec<u64> {
    regs.r[..15].iter().map(|&r| r as u64).collect()
}

#[cfg(target_arch = "arm")]
fn set_gpr(regs: &mut Regs, i: usize, value: u64) {
    regs.r[i] = value as u32;
}

#[cfg(target_arch = "aarch64")]
fn gprs(regs: &Regs) -> Vec<u64> {
    let mut all = regs.x.to_vec();
    all.push(regs.sp);
    all
}

#[cfg(target_arch = "aarch64")]
fn set_gpr(regs: &mut Regs, i: usize, value: u64) {
    if i < 31 {
        regs.x[i] = value;
    } else {
        regs.sp = value;
    }
}

/// The bytes of a word that `ptrace` reads or writes.
const WORD: u64 = core::mem::size_of::<usize>() as u64;

fn peek(pid: libc::pid_t, address: u64) -> usize {
    // SAFETY: a read of a word of the child's memory.
    unsafe { libc::ptrace(libc::PTRACE_PEEKDATA, pid, address as usize, 0usize) as usize }
}

fn poke(pid: libc::pid_t, address: u64, word: usize) {
    // SAFETY: a write of a word of the child's memory, its code included.
    unsafe {
        libc::ptrace(libc::PTRACE_POKEDATA, pid, address as usize, word);
    }
}

/// The `len` bytes at `address`, which may lie anywhere, such as where a fault sent the pc: the
/// words are counted, not compared with the end, which wraps past the top of the address space.
fn read_bytes(pid: libc::pid_t, address: u64, len: usize) -> Vec<u8> {
    let start = address & !(WORD - 1);
    let skip = (address - start) as usize;
    let words = (skip + len).div_ceil(WORD as usize);
    let mut bytes = Vec::with_capacity(words * WORD as usize);
    for k in 0..words as u64 {
        bytes.extend_from_slice(&peek(pid, start.wrapping_add(k * WORD)).to_ne_bytes());
    }
    bytes[skip..skip + len].to_vec()
}

/// Writes `data` at `address`, counting words and offsets as `read_bytes` does.
fn write_bytes(pid: libc::pid_t, address: u64, data: &[u8]) {
    let start = address & !(WORD - 1);
    let skip = (address - start) as usize;
    let words = (skip + data.len()).div_ceil(WORD as usize);
    for k in 0..words {
        let at = start.wrapping_add((k * WORD as usize) as u64);
        let mut word = peek(pid, at).to_ne_bytes();
        for (i, b) in word.iter_mut().enumerate() {
            let offset = k * WORD as usize + i;
            if (skip..skip + data.len()).contains(&offset) {
                *b = data[offset - skip];
            }
        }
        poke(pid, at, usize::from_ne_bytes(word));
    }
}

// ---------------------------------------------------------------------------------------------
// The instructions, decoded from this process's own copy of the code, which is the child's.

/// The bytes of the code at `address` in this process.
fn code(address: u64, len: usize) -> Vec<u8> {
    // SAFETY: the address is inside a function of this program, whose code is mapped and
    // readable, and `len` bytes stay inside its text.
    unsafe { core::slice::from_raw_parts(address as *const u8, len).to_vec() }
}

/// Memory that an instruction reads or writes: its first byte, how many bytes, and whether the
/// instruction loads them, stores them or both.
#[derive(Clone, Copy, Debug)]
struct Access {
    address: u64,
    size: usize,
    load: bool,
    store: bool,
}

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
fn instruction(address: u64) -> iced_x86::Instruction {
    use iced_x86::{Decoder, DecoderOptions};
    let bytes = code(address, 15);
    let bitness = usize::BITS;
    Decoder::with_ip(bitness, &bytes, address, DecoderOptions::NONE).decode()
}

/// The length of the instruction at `address`, and the target of a conditional branch there.
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
fn decode(address: u64) -> (usize, Option<u64>) {
    use iced_x86::FlowControl;
    let instruction = instruction(address);
    let target = (instruction.flow_control() == FlowControl::ConditionalBranch)
        .then(|| instruction.near_branch_target());
    (instruction.len(), target)
}

/// The place in `gprs` of a general-purpose register, or of the register that contains it.
#[cfg(target_arch = "x86_64")]
fn gpr_index(register: iced_x86::Register) -> Option<usize> {
    use iced_x86::Register::*;
    [
        RAX, RBX, RCX, RDX, RSI, RDI, RBP, RSP, R8, R9, R10, R11, R12, R13, R14, R15,
    ]
    .iter()
    .position(|&r| r == register.full_register())
}

#[cfg(target_arch = "x86")]
fn gpr_index(register: iced_x86::Register) -> Option<usize> {
    use iced_x86::Register::*;
    [EAX, EBX, ECX, EDX, ESI, EDI, EBP, ESP]
        .iter()
        .position(|&r| r == register.full_register32())
}

/// The general-purpose registers, by their places in `gprs`, that the instruction at `address`
/// writes, whether or not their values change.
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
fn writes(address: u64) -> Vec<usize> {
    use iced_x86::{InstructionInfoFactory, OpAccess};
    let instruction = instruction(address);
    let mut factory = InstructionInfoFactory::new();
    factory
        .info(&instruction)
        .used_registers()
        .iter()
        .filter(|used| {
            matches!(
                used.access(),
                OpAccess::Write
                    | OpAccess::ReadWrite
                    | OpAccess::CondWrite
                    | OpAccess::ReadCondWrite
            )
        })
        .filter_map(|used| gpr_index(used.register()))
        .collect()
}

/// The memory that the instruction at `at` reads or writes when it runs with `regs`. On x86 the
/// base of fs or gs is not at hand, and an access through either panics.
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
fn accesses(at: u64, regs: &Regs) -> Vec<Access> {
    use iced_x86::{InstructionInfoFactory, OpAccess, Register};
    let instruction = instruction(at);
    let values = gprs(regs);
    let mut factory = InstructionInfoFactory::new();
    factory
        .info(&instruction)
        .used_memory()
        .iter()
        .filter_map(|used| {
            let (load, store) = match used.access() {
                OpAccess::Read | OpAccess::CondRead => (true, false),
                OpAccess::Write | OpAccess::CondWrite => (false, true),
                OpAccess::ReadWrite | OpAccess::ReadCondWrite => (true, true),
                _ => return None,
            };
            let size = used.memory_size().size();
            if size == 0 {
                return None;
            }
            let address = used
                .virtual_address(0, |register, _, _| match register {
                    Register::ES | Register::CS | Register::SS | Register::DS => Some(0),
                    #[cfg(target_arch = "x86_64")]
                    Register::FS => Some(regs.fs_base),
                    #[cfg(target_arch = "x86_64")]
                    Register::GS => Some(regs.gs_base),
                    _ => {
                        let value = values[gpr_index(register)?];
                        match register.size() {
                            8 => Some(value),
                            4 => Some(value as u32 as u64),
                            2 => Some(value as u16 as u64),
                            _ => None,
                        }
                    }
                })
                .unwrap_or_else(|| panic!("the address of `{instruction}` at {at:#x}"));
            Some(Access {
                address,
                size,
                load,
                store,
            })
        })
        .collect()
}

/// The RISC-V instruction at `address` in this process: 16 bits when compressed, 32 otherwise.
#[cfg(target_arch = "riscv64")]
fn parcel(address: u64) -> u32 {
    let low = u16::from_le_bytes(code(address, 2).try_into().expect("2 bytes")) as u32;
    if low & 3 != 3 {
        low
    } else {
        u32::from_le_bytes(code(address, 4).try_into().expect("4 bytes"))
    }
}

/// The length of the RISC-V instruction at `address`, and the target of a conditional branch there.
#[cfg(target_arch = "riscv64")]
fn decode(address: u64) -> (usize, Option<u64>) {
    let i = parcel(address);
    if i & 3 != 3 {
        // c.beqz, c.bnez
        (2, (i & 0xc003 == 0xc001).then(|| cb_target(i, address)))
    } else {
        (4, (i & 0x7f == 0x63).then(|| b_target(i, address)))
    }
}

/// The general-purpose registers, by their places in `gprs` (x1 at 0), that the RISC-V instruction
/// at `address` writes, whether or not their values change: the destination of the formats that
/// have one.
#[cfg(target_arch = "riscv64")]
fn writes(address: u64) -> Vec<usize> {
    let i = parcel(address);
    let reg = |r: u32| {
        if r == 0 {
            Vec::new()
        } else {
            vec![r as usize - 1]
        }
    };
    if i & 3 != 3 {
        let rd = (i >> 7) & 31;
        let rd_low = 8 + ((i >> 2) & 7);
        let rd_high = 8 + ((i >> 7) & 7);
        let rs2 = (i >> 2) & 31;
        match (i & 3, i >> 13) {
            // c.addi4spn, c.lw, c.ld
            (0, 0 | 2 | 3) => reg(rd_low),
            // c.addi, c.addiw, c.li, c.lui, c.addi16sp
            (1, 0..=3) => reg(rd),
            // c.srli, c.srai, c.andi, c.sub, c.xor, c.or, c.and, c.subw, c.addw
            (1, 4) => reg(rd_high),
            // c.slli, c.lwsp, c.ldsp
            (2, 0 | 2 | 3) => reg(rd),
            // c.jr, c.mv, c.ebreak, c.jalr, c.add
            (2, 4) => match ((i >> 12) & 1, rs2) {
                (0, 0) => Vec::new(),
                (1, 0) if rd != 0 => reg(1),
                (1, 0) => Vec::new(),
                _ => reg(rd),
            },
            _ => Vec::new(),
        }
    } else {
        match i & 0x7f {
            // loads, OP-IMM, AUIPC, OP-IMM-32, AMO, OP, LUI, OP-32, JALR, JAL
            0x03 | 0x13 | 0x17 | 0x1b | 0x2f | 0x33 | 0x37 | 0x3b | 0x67 | 0x6f => {
                reg((i >> 7) & 31)
            }
            _ => Vec::new(),
        }
    }
}

/// The memory that the RISC-V instruction at `at` reads or writes when it runs with `regs`: the
/// loads and stores of the base set, of the floating-point registers and their compressed forms,
/// and the atomics. Panics on vector loads and stores, so that none is left out unsaid.
#[cfg(target_arch = "riscv64")]
fn accesses(at: u64, regs: &Regs) -> Vec<Access> {
    let i = parcel(at);
    let x = |r: u32| if r == 0 { 0 } else { regs.r[r as usize] };
    let one = |address: u64, size: usize, load: bool| {
        vec![Access {
            address,
            size,
            load,
            store: !load,
        }]
    };
    let unknown =
        || -> Vec<Access> { panic!("a load or store that the decoder does not know: {i:#010x}") };
    if i & 3 != 3 {
        let base = x(8 + ((i >> 7) & 7));
        let sp = regs.r[2];
        // c.lw, c.sw: offset[5:3] at 12:10, offset[2] at 6, offset[6] at 5
        let word = (((i >> 10) & 7) << 3 | ((i >> 6) & 1) << 2 | ((i >> 5) & 1) << 6) as u64;
        // c.ld, c.sd, c.fld, c.fsd: offset[5:3] at 12:10, offset[7:6] at 6:5
        let double = (((i >> 10) & 7) << 3 | ((i >> 5) & 3) << 6) as u64;
        match (i & 3, i >> 13) {
            (0, 1 | 3) => one(base + double, 8, true),
            (0, 2) => one(base + word, 4, true),
            (0, 4) => unknown(),
            (0, 5 | 7) => one(base + double, 8, false),
            (0, 6) => one(base + word, 4, false),
            // c.lwsp: offset[5] at 12, offset[4:2] at 6:4, offset[7:6] at 3:2
            (2, 2) => {
                let offset = ((i >> 12) & 1) << 5 | ((i >> 4) & 7) << 2 | ((i >> 2) & 3) << 6;
                one(sp + offset as u64, 4, true)
            }
            // c.ldsp, c.fldsp: offset[5] at 12, offset[4:3] at 6:5, offset[8:6] at 4:2
            (2, 1 | 3) => {
                let offset = ((i >> 12) & 1) << 5 | ((i >> 5) & 3) << 3 | ((i >> 2) & 7) << 6;
                one(sp + offset as u64, 8, true)
            }
            // c.swsp: offset[5:2] at 12:9, offset[7:6] at 8:7
            (2, 6) => one(
                sp + (((i >> 9) & 0xf) << 2 | ((i >> 7) & 3) << 6) as u64,
                4,
                false,
            ),
            // c.sdsp, c.fsdsp: offset[5:3] at 12:10, offset[8:6] at 9:7
            (2, 5 | 7) => one(
                sp + (((i >> 10) & 7) << 3 | ((i >> 7) & 7) << 6) as u64,
                8,
                false,
            ),
            _ => Vec::new(),
        }
    } else {
        let base = x((i >> 15) & 31);
        let funct3 = (i >> 12) & 7;
        let load = base.wrapping_add(sign(i >> 20, 12) as u64);
        let store = base.wrapping_add(sign((i >> 25) << 5 | ((i >> 7) & 31), 12) as u64);
        match i & 0x7f {
            0x03 => match funct3 {
                0 | 4 => one(load, 1, true),
                1 | 5 => one(load, 2, true),
                2 | 6 => one(load, 4, true),
                3 => one(load, 8, true),
                _ => unknown(),
            },
            0x07 => match funct3 {
                1 => one(load, 2, true),
                2 => one(load, 4, true),
                3 => one(load, 8, true),
                4 => one(load, 16, true),
                _ => unknown(),
            },
            0x23 => match funct3 {
                0 => one(store, 1, false),
                1 => one(store, 2, false),
                2 => one(store, 4, false),
                3 => one(store, 8, false),
                _ => unknown(),
            },
            0x27 => match funct3 {
                1 => one(store, 2, false),
                2 => one(store, 4, false),
                3 => one(store, 8, false),
                4 => one(store, 16, false),
                _ => unknown(),
            },
            // lr loads, sc stores, the others both
            0x2f => {
                let size = match funct3 {
                    2 => 4,
                    3 => 8,
                    _ => return unknown(),
                };
                let f5 = i >> 27;
                vec![Access {
                    address: base,
                    size,
                    load: f5 != 3,
                    store: f5 != 2,
                }]
            }
            _ => Vec::new(),
        }
    }
}

/// Whether the PowerPC branch `w`, with its field BO, branches always.
#[cfg(target_arch = "powerpc64")]
fn always(w: u32) -> bool {
    (w >> 21) & 0b10100 == 0b10100
}

/// The length of the PowerPC instruction at `address`, and the target of a conditional branch
/// there that does not come from a register.
#[cfg(target_arch = "powerpc64")]
fn decode(address: u64) -> (usize, Option<u64>) {
    let w = word(address);
    let target = (w >> 26 == 16 && !always(w)).then(|| {
        let displacement = sign(w & 0xfffc, 16) as u64;
        if (w >> 1) & 1 == 1 {
            displacement
        } else {
            address.wrapping_add(displacement)
        }
    });
    (4, target)
}

/// The target of a conditional branch at `address` with `regs`, those to LR and CTR included.
#[cfg(target_arch = "powerpc64")]
fn branch_target(address: u64, regs: &Regs) -> Option<u64> {
    let w = word(address);
    match (w >> 26, (w >> 1) & 0x3ff) {
        (19, 16) if !always(w) => Some(regs.link & !3),
        (19, 528) if !always(w) => Some(regs.ctr & !3),
        _ => decode(address).1,
    }
}

/// The general-purpose registers, by their places in `gprs` (r0 to r31, then CTR and LR), that
/// the PowerPC instruction at `address` writes, whether or not their values change: RT of loads and
/// arithmetic, RA of logical instructions, rotates, shifts and of the forms with update, LR of the
/// forms that link and CTR of those that count. Others are found by what changes in a run.
#[cfg(target_arch = "powerpc64")]
fn writes(address: u64) -> Vec<usize> {
    let w = word(address);
    let rt = ((w >> 21) & 31) as usize;
    let ra = ((w >> 16) & 31) as usize;
    let (ctr, link) = (32, 33);
    let lk = w & 1 == 1;
    match w >> 26 {
        32 | 34 | 40 | 42 | 7 | 8 | 12 | 13 | 14 | 15 => vec![rt],
        33 | 35 | 41 | 43 => vec![rt, ra],
        46 => (rt..32).collect(),
        37 | 39 | 45 | 49 | 51 | 53 | 55 => vec![ra],
        58 if w & 3 == 1 => vec![rt, ra],
        58 => vec![rt],
        62 if w & 3 == 1 => vec![ra],
        20 | 21 | 23 | 24..=30 => vec![ra],
        18 if lk => vec![link],
        16 => {
            let mut written = Vec::new();
            if lk {
                written.push(link);
            }
            if (w >> 21) & 4 == 0 {
                written.push(ctr);
            }
            written
        }
        19 if lk && matches!((w >> 1) & 0x3ff, 16 | 528 | 560) => vec![link],
        31 => match (w >> 1) & 0x3ff {
            // logical, shifts, extensions, counts: RA
            24 | 26 | 27 | 28 | 58 | 60 | 122 | 124 | 154 | 186 | 284 | 316 | 378 | 412 | 444
            | 476 | 506 | 536 | 539 | 792 | 794 | 824 | 826 | 827 | 922 | 954 | 986 => vec![ra],
            // mtspr to LR or CTR
            467 => match ((w >> 16) & 31) | ((w >> 11) & 31) << 5 {
                8 => vec![link],
                9 => vec![ctr],
                _ => Vec::new(),
            },
            // stores with update
            181 | 183 | 247 | 439 | 695 | 759 => vec![ra],
            // loads with update
            53 | 55 | 119 | 311 | 373 | 375 => vec![rt, ra],
            567 | 631 => vec![ra],
            // compares, stores, barriers and cache instructions
            0 | 32 | 54 | 86 | 149 | 150 | 151 | 214 | 215 | 231 | 246 | 396 | 407 | 598 | 660
            | 662 | 663 | 694 | 716 | 726 | 727 | 854 | 908 | 918 | 972 | 1014 => Vec::new(),
            // arithmetic, the other loads, mfspr, mfcr, isel: RT
            _ => vec![rt],
        },
        _ => Vec::new(),
    }
}

/// The memory that the PowerPC instruction at `at` reads or writes when it runs with `regs`: the
/// loads and stores of the D, DS and X forms, those with update and of floating-point and vector
/// registers, and the reserved loads and conditional stores. Panics on the forms of the primary
/// opcodes 56, 57, 61 and 62 that it does not know.
#[cfg(target_arch = "powerpc64")]
fn accesses(at: u64, regs: &Regs) -> Vec<Access> {
    let w = word(at);
    let rt = ((w >> 21) & 31) as u64;
    let ra = ((w >> 16) & 31) as usize;
    let rb = ((w >> 11) & 31) as usize;
    let base = if ra == 0 { 0 } else { regs.gpr[ra] };
    let d = base.wrapping_add(sign(w & 0xffff, 16) as u64);
    let ds = base.wrapping_add(sign(w & 0xfffc, 16) as u64);
    let x = base.wrapping_add(regs.gpr[rb]);
    let one = |address: u64, size: usize, load: bool| {
        vec![Access {
            address,
            size,
            load,
            store: !load,
        }]
    };
    let words = |load: bool| {
        (0..32 - rt)
            .map(|k| Access {
                address: d + 4 * k,
                size: 4,
                load,
                store: !load,
            })
            .collect()
    };
    let unknown =
        || -> Vec<Access> { panic!("a load or store that the decoder does not know: {w:#010x}") };
    match w >> 26 {
        32 | 33 => one(d, 4, true),
        34 | 35 => one(d, 1, true),
        36 | 37 => one(d, 4, false),
        38 | 39 => one(d, 1, false),
        40..=43 => one(d, 2, true),
        44 | 45 => one(d, 2, false),
        46 => words(true),
        47 => words(false),
        48 | 49 => one(d, 4, true),
        50 | 51 => one(d, 8, true),
        52 | 53 => one(d, 4, false),
        54 | 55 => one(d, 8, false),
        58 => match w & 3 {
            0 | 1 => one(ds, 8, true),
            2 => one(ds, 4, true),
            _ => unknown(),
        },
        62 => match w & 3 {
            0 | 1 => one(ds, 8, false),
            _ => unknown(),
        },
        56 | 57 | 61 => unknown(),
        31 => match (w >> 1) & 0x3ff {
            23 | 55 | 341 | 373 | 534 | 20 => one(x, 4, true),
            87 | 119 | 52 => one(x, 1, true),
            279 | 311 | 343 | 375 | 790 | 116 => one(x, 2, true),
            21 | 53 | 532 | 84 => one(x, 8, true),
            151 | 183 | 662 | 150 => one(x, 4, false),
            215 | 247 | 694 => one(x, 1, false),
            407 | 439 | 918 | 726 => one(x, 2, false),
            149 | 181 | 660 | 214 => one(x, 8, false),
            535 | 567 => one(x, 4, true),
            599 | 631 | 588 => one(x, 8, true),
            663 | 695 => one(x, 4, false),
            727 | 759 | 716 => one(x, 8, false),
            103 => one(x & !15, 16, true),
            231 => one(x & !15, 16, false),
            268 | 780 | 844 => one(x, 16, true),
            396 | 908 | 972 => one(x, 16, false),
            _ => Vec::new(),
        },
        _ => Vec::new(),
    }
}

/// The length of an s390x instruction from its first byte.
#[cfg(target_arch = "s390x")]
fn length(first: u8) -> usize {
    match first >> 6 {
        0 => 2,
        3 => 6,
        _ => 4,
    }
}

/// The length of the s390x instruction at `address`, and the target of a conditional branch there
/// that is relative to it.
#[cfg(target_arch = "s390x")]
fn decode(address: u64) -> (usize, Option<u64>) {
    let b = code(address, 6);
    let half =
        |i: usize| address.wrapping_add((i16::from_be_bytes([b[i], b[i + 1]]) as i64 * 2) as u64);
    let long =
        address.wrapping_add((i32::from_be_bytes([b[2], b[3], b[4], b[5]]) as i64 * 2) as u64);
    let m1 = b[1] >> 4;
    let conditional = m1 != 0 && m1 != 15;
    // the mask of a compare and branch, whose bit 3 nothing reads
    let compares = |m3: u8| m3 & 14 != 0 && m3 & 14 != 14;
    let target = match (b[0], b[1] & 15, b[5]) {
        (0xa7, 4, _) if conditional => Some(half(2)),
        (0xa7, 6 | 7, _) => Some(half(2)),
        (0xc0, 4, _) if conditional => Some(long),
        (0x84 | 0x85, _, _) => Some(half(2)),
        (0xec, _, 0x64 | 0x65 | 0x76 | 0x77) if compares(b[4] >> 4) => Some(half(2)),
        (0xec, m3, 0x7c..=0x7f) if compares(m3) => Some(half(2)),
        _ => None,
    };
    (length(b[0]), target)
}

/// The target of a conditional branch at `address` with `regs`, those to an address in registers
/// included (`bcr`, `bc`).
#[cfg(target_arch = "s390x")]
fn branch_target(address: u64, regs: &Regs) -> Option<u64> {
    let b = code(address, 4);
    let m1 = b[1] >> 4;
    let g = |r: u8| if r == 0 { 0 } else { regs.gprs[r as usize] };
    match b[0] {
        0x07 if m1 != 0 && m1 != 15 && b[1] & 15 != 0 => Some(g(b[1] & 15)),
        0x47 if m1 != 0 && m1 != 15 => Some(
            g(b[1] & 15)
                .wrapping_add(g(b[2] >> 4))
                .wrapping_add(((b[2] as u64 & 15) << 8) | b[3] as u64),
        ),
        _ => decode(address).1,
    }
}

/// The registers from `first` to `last`, as load and store multiple count them, around 15.
#[cfg(target_arch = "s390x")]
fn register_range(first: u8, last: u8) -> Vec<usize> {
    let count = (last as usize + 16 - first as usize) % 16 + 1;
    (0..count).map(|k| (first as usize + k) % 16).collect()
}

/// The general-purpose registers that the s390x instruction at `address` writes, whether or not
/// their values change: R1 of the loads, the arithmetic, the logical instructions, the shifts and
/// rotates, the links of calls and the counts of branches on count, and the ranges of load
/// multiple. Others are found by what changes in a run.
#[cfg(target_arch = "s390x")]
fn writes(address: u64) -> Vec<usize> {
    let b = code(address, 6);
    let r1 = vec![(b[1] >> 4) as usize];
    match b[0] {
        // RR: lpr, lnr, ltr, lcr, nr, or, xr, lr, ar, sr, alr, slr, basr
        0x10..=0x14 | 0x16..=0x18 | 0x1a | 0x1b | 0x1e | 0x1f | 0x0d => r1,
        // RX: la, ic, lh, ah, sh, mh, n, o, x, l, a, s, al, sl
        0x41
        | 0x43
        | 0x48
        | 0x4a..=0x4c
        | 0x54
        | 0x56
        | 0x57
        | 0x58
        | 0x5a
        | 0x5b
        | 0x5e
        | 0x5f => r1,
        // RS: srl, sll, sra, sla, icm
        0x88..=0x8b | 0xbf => r1,
        0x98 => register_range(b[1] >> 4, b[1] & 15),
        // RI: bras, brct, brctg, lhi, lghi, ahi, aghi, mhi, mghi
        0xa7 if matches!(b[1] & 15, 5..=0xd) => r1,
        // RIL: larl, lgfi, brasl, xihf, xilf, iihf, iilf, nihf, nilf, oihf, oilf, llihf, llilf,
        // and the immediate arithmetic of c2
        0xc0 if b[1] & 15 != 4 => r1,
        0xc2 if !matches!(b[1] & 15, 0xc..=0xf) => r1,
        // the loads and arithmetic of RRE b9, but its compares and stores
        0xb9 if !matches!(b[1], 0x20 | 0x21 | 0x30 | 0x31) => r1,
        // the loads and arithmetic of RXY e3, but its stores and compares
        0xe3 if !matches!(
            b[5],
            0x24 | 0x50 | 0x70 | 0x72 | 0x3e | 0x2f | 0x20 | 0x21 | 0x30 | 0x31 | 0x59 | 0x55
        ) =>
        {
            r1
        }
        // RSY eb: the shifts and rotates, load multiple
        0xeb if matches!(b[5], 0x0a..=0x0d | 0x1c | 0x1d | 0xdc..=0xdf) => r1,
        0xeb if matches!(b[5], 0x04 | 0x98) => register_range(b[1] >> 4, b[1] & 15),
        // RIE ec: rotate then insert or AND, OR, XOR selected bits
        0xec if matches!(b[5], 0x54..=0x57 | 0x59 | 0x5d) => r1,
        _ => Vec::new(),
    }
}

/// The memory that the s390x instruction at `at` reads or writes when it runs with `regs`: the RX,
/// RXY, RS, RSY, SI, SIY, SIL, SS and relative long forms that load or store. Panics on the
/// instructions of the RXY, RSY and relative long families that it does not know.
#[cfg(target_arch = "s390x")]
fn accesses(at: u64, regs: &Regs) -> Vec<Access> {
    let b = code(at, 6);
    let g = |r: u8| if r == 0 { 0 } else { regs.gprs[r as usize] };
    let short =
        |base: u8, high: u8, low: u8| g(base).wrapping_add(((high as u64 & 15) << 8) | low as u64);
    let rx = g(b[1] & 15).wrapping_add(short(b[2] >> 4, b[2], b[3]));
    let long_displacement =
        ((b[2] as i64 & 15) << 8 | b[3] as i64 | (b[4] as i8 as i64) << 12) as u64;
    let rxy = g(b[1] & 15)
        .wrapping_add(g(b[2] >> 4))
        .wrapping_add(long_displacement);
    let rsy = g(b[2] >> 4).wrapping_add(long_displacement);
    let rs = short(b[2] >> 4, b[2], b[3]);
    let relative =
        at.wrapping_add((i32::from_be_bytes([b[2], b[3], b[4], b[5]]) as i64 * 2) as u64);
    let one = |address: u64, size: usize, load: bool, store: bool| {
        vec![Access {
            address,
            size,
            load,
            store,
        }]
    };
    let multiple = |address: u64, size: usize, load: bool| {
        register_range(b[1] >> 4, b[1] & 15)
            .iter()
            .enumerate()
            .map(|(k, _)| Access {
                address: address + (k * size) as u64,
                size,
                load,
                store: !load,
            })
            .collect()
    };
    let unknown =
        || -> Vec<Access> { panic!("a load or store that the decoder does not know: {b:02x?}") };
    match b[0] {
        0x58 | 0x54 | 0x55 | 0x56 | 0x57 | 0x59 | 0x5a..=0x5f | 0x78 => one(rx, 4, true, false),
        0x50 | 0x70 => one(rx, 4, false, true),
        0x48..=0x4c => one(rx, 2, true, false),
        0x40 => one(rx, 2, false, true),
        0x43 => one(rx, 1, true, false),
        0x42 => one(rx, 1, false, true),
        0x68 => one(rx, 8, true, false),
        0x60 => one(rx, 8, false, true),
        0x98 => multiple(rs, 4, true),
        0x90 => multiple(rs, 4, false),
        0x92 => one(rs, 1, false, true),
        0x91 | 0x95 => one(rs, 1, true, false),
        0x94 | 0x96 | 0x97 => one(rs, 1, true, true),
        // SS: mvc, clc, nc, xc, oc, L + 1 bytes from B2 + D2 and at B1 + D1
        0xd2 | 0xd4..=0xd7 => {
            let size = b[1] as usize + 1;
            let first = short(b[2] >> 4, b[2], b[3]);
            let second = short(b[4] >> 4, b[4], b[5]);
            let (load, store) = match b[0] {
                0xd2 => (false, true),
                0xd5 => (true, false),
                _ => (true, true),
            };
            vec![
                Access {
                    address: second,
                    size,
                    load: true,
                    store: false,
                },
                Access {
                    address: first,
                    size,
                    load,
                    store,
                },
            ]
        }
        0xe3 => match b[5] {
            0x02 | 0x04 | 0x08..=0x0c | 0x0f | 0x20 | 0x21 | 0x80..=0x82 | 0x88 | 0x89 => {
                one(rxy, 8, true, false)
            }
            0x24 | 0x2f => one(rxy, 8, false, true),
            0x12
            | 0x14
            | 0x16
            | 0x18
            | 0x19
            | 0x1c
            | 0x1e
            | 0x30..=0x32
            | 0x54..=0x59
            | 0x5a..=0x5f => one(rxy, 4, true, false),
            0x50 | 0x3e => one(rxy, 4, false, true),
            0x15 | 0x78 | 0x7a | 0x7b | 0x91 | 0x95 | 0x1f => one(rxy, 2, true, false),
            0x70 | 0x3f => one(rxy, 2, false, true),
            0x73 | 0x76 | 0x77 | 0x90 | 0x94 => one(rxy, 1, true, false),
            0x72 => one(rxy, 1, false, true),
            0x71 => Vec::new(),
            _ => unknown(),
        },
        0xeb => match b[5] {
            0x04 => multiple(rsy, 8, true),
            0x24 => multiple(rsy, 8, false),
            0x98 => multiple(rsy, 4, true),
            0x90 => multiple(rsy, 4, false),
            0x52 => one(rsy, 1, false, true),
            0x51 | 0x55 => one(rsy, 1, true, false),
            0x54 | 0x56 | 0x57 => one(rsy, 1, true, true),
            0x0a..=0x0d | 0x1c | 0x1d | 0xdc..=0xdf => Vec::new(),
            _ => unknown(),
        },
        0xc4 => match b[1] & 15 {
            0x8 => one(relative, 8, true, false),
            0xc..=0xe => one(relative, 4, true, false),
            0x2 | 0x4..=0x6 => one(relative, 2, true, false),
            0xb => one(relative, 8, false, true),
            0xf => one(relative, 4, false, true),
            0x7 => one(relative, 2, false, true),
            _ => unknown(),
        },
        0xe5 => match b[1] {
            0x44 => one(rs, 2, false, true),
            0x4c => one(rs, 4, false, true),
            0x48 => one(rs, 8, false, true),
            0x54 | 0x55 => one(rs, 2, true, false),
            0x5c | 0x5d => one(rs, 4, true, false),
            0x58 | 0x59 => one(rs, 8, true, false),
            _ => unknown(),
        },
        _ => Vec::new(),
    }
}

#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm",
    target_arch = "powerpc64"
))]
fn word(address: u64) -> u32 {
    u32::from_le_bytes(code(address, 4).try_into().expect("4 bytes"))
}

/// The sign extension of the low `bits` bits of `value`.
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm",
    target_arch = "riscv64",
    target_arch = "powerpc64"
))]
fn sign(value: u32, bits: u32) -> i64 {
    ((value << (32 - bits)) as i32 >> (32 - bits)) as i64
}

/// Where a load or a store of AArch64 finds its address: a base register, 31 for sp, or the pc,
/// plus an offset, a constant or a register extended and shifted.
#[cfg(target_arch = "aarch64")]
#[derive(Debug)]
enum Offset {
    Constant(i64),
    Register { rm: usize, option: u32, shift: u32 },
}

/// A load or a store of AArch64, from the encodings of the group "Loads and Stores" of the Arm
/// Architecture Reference Manual: `count` consecutive accesses of `size` bytes each, at the base
/// plus the offset (the base alone for a post-index), the general-purpose registers that a load
/// writes, and whether the base is written back.
#[cfg(target_arch = "aarch64")]
#[derive(Debug)]
struct Form {
    base: Option<usize>,
    offset: Offset,
    size: usize,
    count: usize,
    load: bool,
    store: bool,
    targets: Vec<usize>,
    writeback: bool,
}

/// The load or store that `w` encodes, if it is one that accesses memory. Panics on the forms that
/// it does not know (single structures, atomics, exclusives, memory tags, pointer
/// authentication), so that no campaign leaves an access out without saying so.
#[cfg(target_arch = "aarch64")]
fn form(w: u32) -> Option<Form> {
    if (w >> 25) & 0b101 != 0b100 {
        return None;
    }
    fn unknown(w: u32) -> ! {
        panic!("a load or store that the decoder does not know: {w:#010x}")
    }
    let rt = (w & 31) as usize;
    let rn = ((w >> 5) & 31) as usize;
    let vector = (w >> 26) & 1 == 1;
    let op2 = (w >> 23) & 3;
    // as a register that a load writes, 31 is the zero register
    let gpr = |r: usize| (!vector && r != 31).then_some(r);
    match (w >> 28) & 3 {
        // a single register
        0b11 => {
            let size = (w >> 30) & 3;
            let (bytes, load) = match ((w >> 22) & 3, vector, size) {
                (0, _, s) => (1usize << s, false),
                (1, _, s) => (1 << s, true),
                // PRFM, PRFUM: a hint, no access
                (2, false, 3) => return None,
                (2, false, s) => (1 << s, true),
                (3, false, s) if s < 2 => (1 << s, true),
                (2, true, 0) => (16, false),
                (3, true, 0) => (16, true),
                _ => unknown(w),
            };
            let targets = if load {
                gpr(rt).into_iter().collect()
            } else {
                Vec::new()
            };
            let (offset, writeback) = if op2 & 2 == 2 {
                // unsigned immediate, scaled
                (
                    Offset::Constant(((w >> 10) & 0xfff) as i64 * bytes as i64),
                    false,
                )
            } else if (w >> 21) & 1 == 0 {
                let imm9 = sign((w >> 12) & 0x1ff, 9);
                match (w >> 10) & 3 {
                    // unscaled, unprivileged
                    0 | 2 => (Offset::Constant(imm9), false),
                    // post-index
                    1 => (Offset::Constant(0), true),
                    // pre-index
                    _ => (Offset::Constant(imm9), true),
                }
            } else if (w >> 10) & 3 == 2 {
                let shift = if (w >> 12) & 1 == 1 {
                    bytes.trailing_zeros()
                } else {
                    0
                };
                let offset = Offset::Register {
                    rm: ((w >> 16) & 31) as usize,
                    option: (w >> 13) & 7,
                    shift,
                };
                (offset, false)
            } else {
                unknown(w)
            };
            Some(Form {
                base: Some(rn),
                offset,
                size: bytes,
                count: 1,
                load,
                store: !load,
                targets,
                writeback,
            })
        }
        // a pair of registers
        0b10 => {
            let load = (w >> 22) & 1 == 1;
            let bytes: usize = match ((w >> 30) & 3, vector) {
                (0, _) => 4,
                // LDPSW
                (1, false) if load => 4,
                (1, true) => 8,
                (2, false) => 8,
                (2, true) => 16,
                _ => unknown(w),
            };
            let imm7 = sign((w >> 15) & 0x7f, 7) * bytes as i64;
            let (offset, writeback) = match op2 {
                // no-allocate, signed offset
                0 | 2 => (imm7, false),
                // post-index
                1 => (0, true),
                // pre-index
                _ => (imm7, true),
            };
            let rt2 = ((w >> 10) & 31) as usize;
            let targets = if load {
                [rt, rt2].into_iter().filter_map(gpr).collect()
            } else {
                Vec::new()
            };
            Some(Form {
                base: Some(rn),
                offset: Offset::Constant(offset),
                size: bytes,
                count: 2,
                load,
                store: !load,
                targets,
                writeback,
            })
        }
        // a load of a literal
        0b01 if op2 & 2 == 0 => {
            let bytes = match ((w >> 30) & 3, vector) {
                (0, _) => 4,
                (1, _) => 8,
                // LDRSW
                (2, false) => 4,
                (2, true) => 16,
                // PRFM: a hint, no access
                _ => return None,
            };
            Some(Form {
                base: None,
                offset: Offset::Constant(sign((w >> 5) & 0x7_ffff, 19) * 4),
                size: bytes,
                count: 1,
                load: true,
                store: false,
                targets: gpr(rt).into_iter().collect(),
                writeback: false,
            })
        }
        // several registers of Advanced SIMD, LD1 to LD4 and ST1 to ST4 of multiple structures
        0b00 if vector && w >> 31 == 0 && op2 & 2 == 0 => {
            let registers = match (w >> 12) & 0xf {
                0b0111 => 1,
                0b1000 | 0b1010 => 2,
                0b0100 | 0b0110 => 3,
                0b0000 | 0b0010 => 4,
                _ => unknown(w),
            };
            let load = (w >> 22) & 1 == 1;
            Some(Form {
                base: Some(rn),
                offset: Offset::Constant(0),
                size: registers * if (w >> 30) & 1 == 1 { 16 } else { 8 },
                count: 1,
                load,
                store: !load,
                targets: Vec::new(),
                writeback: op2 == 1,
            })
        }
        _ => unknown(w),
    }
}

/// The general-purpose registers, by their places in `gprs`, that the instruction at `address`
/// writes, whether or not their values change: the destinations of loads and of data processing,
/// a base written back, and the link register of a call. Others, such as moves from vector
/// registers, are found by what changes in a run.
#[cfg(target_arch = "aarch64")]
fn writes(address: u64) -> Vec<usize> {
    let w = word(address);
    if let Some(form) = form(w) {
        let mut written = form.targets;
        if form.writeback {
            written.extend(form.base);
        }
        return written;
    }
    let rd = (w & 31) as usize;
    let flags = (w >> 29) & 1 == 1;
    // the zero register, or sp where the encoding says so
    let destination =
        |sp: bool| -> Vec<usize> { if rd != 31 || sp { vec![rd] } else { Vec::new() } };
    if (w >> 26) & 7 == 0b100 {
        // data processing with an immediate
        match (w >> 23) & 7 {
            // add, sub: sp unless they set the flags
            0b010 | 0b011 => destination(!flags),
            // and, orr, eor: sp, ands: the zero register
            0b100 => destination((w >> 29) & 3 != 3),
            _ => destination(false),
        }
    } else if (w >> 25) & 7 == 0b101 {
        // data processing on registers
        if (w >> 21) & 0xff == 0b1101_0010 {
            // ccmp, ccmn: the flags alone
            Vec::new()
        } else if (w >> 24) & 0x1f == 0b01011 && (w >> 21) & 1 == 1 {
            // add, sub with an extended register: sp unless they set the flags
            destination(!flags)
        } else {
            destination(false)
        }
    } else if w >> 26 == 0b10_0101 || w & 0xffff_fc1f == 0xd63f_0000 {
        // bl, blr
        vec![30]
    } else {
        Vec::new()
    }
}

/// The memory that the instruction at `at` reads or writes when it runs with `regs`.
#[cfg(target_arch = "aarch64")]
fn accesses(at: u64, regs: &Regs) -> Vec<Access> {
    let Some(form) = form(word(at)) else {
        return Vec::new();
    };
    let value = |r: usize| if r == 31 { regs.sp } else { regs.x[r] };
    let base = form.base.map_or(at, value);
    let offset = match form.offset {
        Offset::Constant(offset) => offset as u64,
        Offset::Register { rm, option, shift } => {
            let index = if rm == 31 { 0 } else { regs.x[rm] };
            let extended = match option {
                // UXTW
                0b010 => index as u32 as u64,
                // SXTW
                0b110 => index as u32 as i32 as i64 as u64,
                // LSL, SXTX
                _ => index,
            };
            extended << shift
        }
    };
    let address = base.wrapping_add(offset);
    (0..form.count)
        .map(|i| Access {
            address: address + (i * form.size) as u64,
            size: form.size,
            load: form.load,
            store: form.store,
        })
        .collect()
}

#[cfg(target_arch = "aarch64")]
fn decode(address: u64) -> (usize, Option<u64>) {
    let word = word(address);
    let target = if word & 0xff00_0010 == 0x5400_0000 {
        // b.cond: imm19 at 5
        Some((address as i64 + 4 * sign((word >> 5) & 0x7_ffff, 19)) as u64)
    } else if word & 0x7e00_0000 == 0x3400_0000 {
        // cbz, cbnz: imm19 at 5
        Some((address as i64 + 4 * sign((word >> 5) & 0x7_ffff, 19)) as u64)
    } else if word & 0x7e00_0000 == 0x3600_0000 {
        // tbz, tbnz: imm14 at 5
        Some((address as i64 + 4 * sign((word >> 5) & 0x3fff, 14)) as u64)
    } else {
        None
    };
    (4, target)
}

/// Where a load or a store of A32 finds its first address: the base register plus an offset, an
/// immediate or a register shifted by a constant, or for a block of registers the base plus a
/// constant that the mode gives.
#[cfg(target_arch = "arm")]
#[derive(Debug)]
enum A32Offset {
    Constant(i64),
    Register {
        rm: usize,
        kind: u32,
        amount: u32,
        negative: bool,
    },
}

/// A load or a store of A32, from the encodings of the Arm Architecture Reference Manual for
/// ARMv7-A: `count` consecutive accesses of `size` bytes each from the base plus the offset, the
/// registers that a load writes, and the base if it is written back.
#[cfg(target_arch = "arm")]
#[derive(Debug)]
struct Form {
    base: usize,
    offset: A32Offset,
    size: usize,
    count: usize,
    load: bool,
    store: bool,
    targets: Vec<usize>,
    writeback: bool,
}

/// The load or store that `w` encodes, if it is one that accesses memory. Panics on the forms that
/// it does not know (exclusives, the unconditional space, coprocessors other than the VFP), so that
/// no campaign leaves an access out without saying so.
#[cfg(target_arch = "arm")]
fn form(w: u32) -> Option<Form> {
    fn unknown(w: u32) -> ! {
        panic!("an A32 load or store that the decoder does not know: {w:#010x}")
    }
    let bit = |n: u32| (w >> n) & 1 == 1;
    let rn = ((w >> 16) & 15) as usize;
    let rt = ((w >> 12) & 15) as usize;
    // a register that a load writes: not the pc, whose change is a branch
    let gpr = |r: usize| (r != 15).then_some(r);
    let (p, u, wb, l) = (bit(24), bit(23), bit(21), bit(20));
    if w >> 28 == 0b1111 {
        return match (w >> 24) & 15 {
            // the loads and stores of elements and structures of Advanced SIMD
            0b0100 if !bit(20) => unknown(w),
            // SRS, RFE, LDC2, STC2, MCRR2, MRRC2
            0b1000 | 0b1001 | 0b1100 | 0b1101 => unknown(w),
            // data processing of Advanced SIMD, hints, barriers, CPS, SETEND, BLX, CDP2, MCR2,
            // MRC2: no access
            _ => None,
        };
    }
    match (w >> 25) & 7 {
        // LDR, STR, LDRB, STRB with an immediate or a register, unprivileged or not
        0b010 | 0b011 if (w >> 25) & 7 == 0b010 || !bit(4) => {
            let offset = if (w >> 25) & 7 == 0b010 {
                let imm = (w & 0xfff) as i64;
                A32Offset::Constant(if u { imm } else { -imm })
            } else {
                A32Offset::Register {
                    rm: (w & 15) as usize,
                    kind: (w >> 5) & 3,
                    amount: (w >> 7) & 31,
                    negative: !u,
                }
            };
            Some(Form {
                base: rn,
                offset: if p { offset } else { A32Offset::Constant(0) },
                size: if bit(22) { 1 } else { 4 },
                count: 1,
                load: l,
                store: !l,
                targets: if l {
                    gpr(rt).into_iter().collect()
                } else {
                    Vec::new()
                },
                writeback: !p || wb,
            })
        }
        // the exclusives, SWP and the other synchronization primitives
        0b000 if (w >> 24) & 15 == 0b0001 && (w >> 4) & 15 == 0b1001 => unknown(w),
        // the extra loads and stores: LDRH, STRH, LDRSB, LDRSH, LDRD, STRD
        0b000 if bit(7) && bit(4) && (w >> 5) & 3 != 0 => {
            let op2 = (w >> 5) & 3;
            let (size, count, load) = match (op2, l) {
                (0b01, false) => (2, 1, false),
                (0b01, true) => (2, 1, true),
                (0b10, false) => (4, 2, true),
                (0b10, true) => (1, 1, true),
                (0b11, false) => (4, 2, false),
                _ => (2, 1, true),
            };
            let offset = if bit(22) {
                let imm = (((w >> 8) & 15) << 4 | (w & 15)) as i64;
                A32Offset::Constant(if u { imm } else { -imm })
            } else {
                A32Offset::Register {
                    rm: (w & 15) as usize,
                    kind: 0,
                    amount: 0,
                    negative: !u,
                }
            };
            let targets = match (load, count) {
                (false, _) => Vec::new(),
                (true, 2) => [rt, rt + 1].into_iter().filter_map(gpr).collect(),
                _ => gpr(rt).into_iter().collect(),
            };
            Some(Form {
                base: rn,
                offset: if p { offset } else { A32Offset::Constant(0) },
                size,
                count,
                load,
                store: !load,
                targets,
                writeback: !p || wb,
            })
        }
        // LDM, STM, PUSH, POP: the registers of the list at consecutive words, from the base
        // up (IA), up past the base (IB), down to it (DA) or down below it (DB)
        0b100 => {
            let list = w & 0xffff;
            let n = list.count_ones() as i64;
            let start = match (p, u) {
                (false, true) => 0,
                (true, true) => 4,
                (false, false) => 4 - 4 * n,
                (true, false) => -4 * n,
            };
            let targets = if l {
                (0..15).filter(|r| list >> r & 1 == 1).collect()
            } else {
                Vec::new()
            };
            Some(Form {
                base: rn,
                offset: A32Offset::Constant(start),
                size: 4,
                count: n as usize,
                load: l,
                store: !l,
                targets,
                writeback: wb,
            })
        }
        // the loads and stores of the coprocessors: VLDR, VSTR, VLDM, VSTM, VPUSH, VPOP of the VFP,
        // and MCRR, MRRC, which access no memory
        0b110 => {
            if !p && !u && !wb {
                return None;
            }
            let coprocessor = (w >> 8) & 15;
            if coprocessor & 0b1110 != 0b1010 {
                unknown(w);
            }
            let words = (w & 0xff) as i64;
            let double = coprocessor == 0b1011;
            if p && !wb {
                // VLDR, VSTR: one register at the base plus or minus four times the immediate
                Some(Form {
                    base: rn,
                    offset: A32Offset::Constant(if u { 4 * words } else { -4 * words }),
                    size: if double { 8 } else { 4 },
                    count: 1,
                    load: l,
                    store: !l,
                    targets: Vec::new(),
                    writeback: false,
                })
            } else {
                // VLDM, VSTM: `words` words up from the base, or down below it
                Some(Form {
                    base: rn,
                    offset: A32Offset::Constant(if u { 0 } else { -4 * words }),
                    size: 4,
                    count: words as usize,
                    load: l,
                    store: !l,
                    targets: Vec::new(),
                    writeback: wb,
                })
            }
        }
        _ => None,
    }
}

/// The registers, by their places in `gprs`, that the A32 instruction at `address` writes, whether
/// or not their values change: the destinations of loads, data processing, multiplications and
/// moves from the VFP, a base written back, and the link register of a call. Others are found by
/// what changes in a run.
#[cfg(target_arch = "arm")]
fn writes(address: u64) -> Vec<usize> {
    let w = word(address);
    if let Some(form) = form(w) {
        let mut written = form.targets;
        if form.writeback && form.base != 15 {
            written.push(form.base);
        }
        return written;
    }
    let bit = |n: u32| (w >> n) & 1 == 1;
    let rd = ((w >> 12) & 15) as usize;
    let rn = ((w >> 16) & 15) as usize;
    let some = |rs: &[usize]| rs.iter().copied().filter(|&r| r != 15).collect::<Vec<_>>();
    if w >> 28 == 0b1111 {
        // BLX with an immediate writes lr, the rest of the unconditional space no register
        return if (w >> 25) & 7 == 0b101 {
            vec![14]
        } else {
            Vec::new()
        };
    }
    let op1 = (w >> 20) & 0x1f;
    match (w >> 25) & 7 {
        0b000 | 0b001 => {
            let immediate = bit(25);
            if immediate && op1 & 0b11011 == 0b10000 {
                // MOVW, MOVT
                some(&[rd])
            } else if immediate && op1 & 0b11011 == 0b10010 {
                // MSR with an immediate, hints
                Vec::new()
            } else if !immediate && op1 & 0b11001 == 0b10000 && !bit(7) {
                // the miscellaneous instructions
                match (w >> 4) & 7 {
                    // MRS
                    0b000 if !bit(21) => some(&[rd]),
                    // CLZ
                    0b001 if (w >> 21) & 3 == 3 => some(&[rd]),
                    // BLX with a register
                    0b011 if (w >> 21) & 3 == 1 => vec![14],
                    // QADD, QSUB, QDADD, QDSUB
                    0b101 => some(&[rd]),
                    _ => Vec::new(),
                }
            } else if !immediate && op1 & 0b11001 == 0b10000 && bit(7) && !bit(4) {
                // the multiplications of halfwords: SMLAL<x><y> writes two registers
                if (w >> 21) & 3 == 0b10 {
                    some(&[rn, rd])
                } else {
                    some(&[rn])
                }
            } else if !immediate && (w >> 24) & 15 == 0 && (w >> 4) & 15 == 0b1001 {
                // MUL, MLA, MLS to the register at 16, UMAAL and the long ones to two
                match (w >> 21) & 7 {
                    0b000 | 0b001 | 0b011 => some(&[rn]),
                    _ => some(&[rn, rd]),
                }
            } else if (w >> 21) & 15 >= 0b1000 && (w >> 21) & 15 <= 0b1011 {
                // TST, TEQ, CMP, CMN: the flags alone
                Vec::new()
            } else {
                some(&[rd])
            }
        }
        // the media instructions: the signed multiplications, the divisions and USAD8 write the
        // register at 16, UDF none, the others the register at 12
        0b011 => match op1 {
            0b11111 if (w >> 5) & 7 == 0b111 => Vec::new(),
            0b10100 => some(&[rn, rd]),
            _ if op1 & 0b11000 == 0b10000 || op1 == 0b11000 => some(&[rn]),
            _ => some(&[rd]),
        },
        // BL
        0b101 if bit(24) => vec![14],
        // VMOV and VMRS to core registers, VMOV of a double to two
        0b111 if !bit(24) && bit(20) && bit(4) => some(&[rd]),
        0b110 if (w >> 21) & 15 == 0b0010 && bit(20) => some(&[rd, rn]),
        _ => Vec::new(),
    }
}

/// The value of an A32 register for an address: the pc reads as the instruction's address plus 8.
#[cfg(target_arch = "arm")]
fn a32_register(regs: &Regs, at: u64, r: usize) -> u32 {
    if r == 15 { at as u32 + 8 } else { regs.r[r] }
}

/// The memory that the A32 instruction at `at` reads or writes when it runs with `regs`.
#[cfg(target_arch = "arm")]
fn accesses(at: u64, regs: &Regs) -> Vec<Access> {
    let Some(form) = form(word(at)) else {
        return Vec::new();
    };
    let base = a32_register(regs, at, form.base);
    let offset = match form.offset {
        A32Offset::Constant(offset) => offset as u32,
        A32Offset::Register {
            rm,
            kind,
            amount,
            negative,
        } => {
            let x = a32_register(regs, at, rm);
            let carry = regs.r[16] >> 29 & 1;
            let shifted = match (kind, amount) {
                (0, n) => x << n,
                (1, 0) => 0,
                (1, n) => x >> n,
                (2, 0) => ((x as i32) >> 31) as u32,
                (2, n) => ((x as i32) >> n) as u32,
                (_, 0) => carry << 31 | x >> 1,
                (_, n) => x.rotate_right(n),
            };
            if negative {
                shifted.wrapping_neg()
            } else {
                shifted
            }
        }
    };
    let address = base.wrapping_add(offset) as u64;
    (0..form.count)
        .map(|i| Access {
            address: address + (i * form.size) as u64,
            size: form.size,
            load: form.load,
            store: form.store,
        })
        .collect()
}

/// An A32 instruction is 4 bytes, and the target of a conditional B or BL is the instruction's
/// address plus 8 plus four times the offset.
#[cfg(target_arch = "arm")]
fn decode(address: u64) -> (usize, Option<u64>) {
    let w = word(address);
    let target = (w >> 28 < 0b1110 && (w >> 25) & 7 == 0b101)
        .then(|| (address as i64 + 8 + 4 * sign(w & 0xff_ffff, 24)) as u64);
    (4, target)
}

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
const BREAKPOINT: &[u8] = &[0xcc];
#[cfg(target_arch = "aarch64")]
const BREAKPOINT: &[u8] = &[0x00, 0x00, 0x20, 0xd4];
/// The undefined A32 instruction 0xe7f001f0, which Linux on 32-bit Arm and on AArch64 both report
/// to the tracer as a breakpoint.
#[cfg(target_arch = "arm")]
const BREAKPOINT: &[u8] = &[0xf0, 0x01, 0xf0, 0xe7];
/// `c.ebreak`, which fits the place of a compressed instruction too.
#[cfg(target_arch = "riscv64")]
const BREAKPOINT: &[u8] = &[0x02, 0x90];
/// `trap`.
#[cfg(target_arch = "powerpc64")]
const BREAKPOINT: &[u8] = &[0x08, 0x00, 0xe0, 0x7f];
/// The halfword 0x0001, which the kernel reports as a breakpoint to the tracer.
#[cfg(target_arch = "s390x")]
const BREAKPOINT: &[u8] = &[0x00, 0x01];

// ---------------------------------------------------------------------------------------------
// The functions, by their names in the symbol table of this program.

fn range_of(name: &str) -> Range<u64> {
    use object::{Object, ObjectSymbol};
    let data = std::fs::read("/proc/self/exe").expect("the program");
    let file = object::File::parse(&*data).expect("an ELF file");
    let anchor = victim_eq as fn() as usize as u64;
    let mut bias = None;
    let mut found = None;
    for symbol in file.symbols() {
        let Ok(symbol_name) = symbol.name() else {
            continue;
        };
        if symbol_name.contains("9victim_eq") {
            bias = Some(anchor.wrapping_sub(symbol.address()));
        }
        if symbol_name.contains(name) && symbol.size() > 0 {
            found = Some((symbol.address(), symbol.size()));
        }
    }
    let bias = bias.expect("victim_eq in the symbols");
    let (address, size) = found.unwrap_or_else(|| panic!("{name} in the symbols"));
    address.wrapping_add(bias)..address.wrapping_add(bias) + size
}

// ---------------------------------------------------------------------------------------------
// One run.

#[derive(Clone, Copy, Debug)]
enum Fault {
    None,
    Skip {
        step: usize,
        count: usize,
    },
    Flip {
        step: usize,
        bit: usize,
    },
    Result {
        step: usize,
        reg: usize,
        bit: usize,
    },
    Zero {
        step: usize,
        reg: usize,
    },
    Ones {
        step: usize,
        reg: usize,
    },
    Condition {
        step: usize,
    },
    Flag {
        step: usize,
        bit: u32,
    },
    Load {
        step: usize,
        access: usize,
        bit: usize,
    },
    Store {
        step: usize,
        access: usize,
        bit: usize,
    },
}

impl Fault {
    fn step(self) -> usize {
        match self {
            Fault::None => usize::MAX,
            Fault::Skip { step, .. }
            | Fault::Flip { step, .. }
            | Fault::Result { step, .. }
            | Fault::Zero { step, .. }
            | Fault::Ones { step, .. }
            | Fault::Condition { step }
            | Fault::Flag { step, .. }
            | Fault::Load { step, .. }
            | Fault::Store { step, .. } => step,
        }
    }

    fn model(self) -> &'static str {
        match self {
            Fault::None => "none",
            Fault::Skip { count: 1, .. } => "skip of one instruction",
            Fault::Skip { count: 2, .. } => "skip of two instructions",
            Fault::Skip { .. } => "skip of three instructions",
            Fault::Flip { .. } => "flip of a bit of an instruction",
            Fault::Result { .. } => "flip of a bit of a result",
            Fault::Zero { .. } => "result reset to zero",
            Fault::Ones { .. } => "result set to all ones",
            Fault::Condition { .. } => "condition taken the other way",
            Fault::Flag { .. } => "flip of a flag",
            Fault::Load { .. } => "flip of a bit of a value loaded",
            Fault::Store { .. } => "flip of a bit of a value stored",
        }
    }
}

/// One step of a run without a fault, inside the function: where it was, which registers it
/// wrote, the target of a conditional branch, and the memory that it read or wrote.
struct Step {
    pc: u64,
    written: Vec<usize>,
    branch: Option<u64>,
    accesses: Vec<Access>,
}

enum Outcome {
    Done,
    Crash,
}

/// How long a worker waits for its child at most, in seconds, twice the alarm of a run and 10 more,
/// and 0, no limit, in the test's own process, which runs the run without a fault. The alarm of the
/// child alone cannot bound a run: a flipped bit can make the child run `rt_sigreturn`, which the
/// sandbox allows, and block its own alarm with the mask that the call takes from the stack. A
/// shard of the campaign on PowerPC 64 once waited for its child until it was stopped by hand, and
/// ran through in 13 seconds when run again, for a cause not found: the watchdog makes such a wait
/// a crash.
static WATCHDOG: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// What a worker does when the watchdog fires: nothing, so that `waitpid` returns.
extern "C" fn on_alarm(_: libc::c_int) {}

/// Waits for the traced child, at most `WATCHDOG` seconds. Past that, the status of a child that
/// SIGKILL ended, which the caller, as for any end but a breakpoint, ends with `kill`.
fn wait(pid: libc::pid_t) -> libc::c_int {
    let mut status = 0;
    let limit = WATCHDOG.load(std::sync::atomic::Ordering::Relaxed);
    // SAFETY: waits for the traced child, the alarm armed and disarmed around the wait.
    let r = unsafe {
        libc::alarm(limit);
        let r = libc::waitpid(pid, &mut status, 0);
        libc::alarm(0);
        r
    };
    if r < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
        return libc::SIGKILL;
    }
    status
}

/// The seconds that a run with a fault may take, `FAULT_NATIVE_ALARM`, 5 by default.
fn alarm_seconds() -> u32 {
    std::env::var("FAULT_NATIVE_ALARM")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(5)
}

fn stopped_by(status: libc::c_int, signal: libc::c_int) -> bool {
    libc::WIFSTOPPED(status) && libc::WSTOPSIG(status) == signal
}

#[cfg(not(target_arch = "riscv64"))]
fn single_step(pid: libc::pid_t) -> libc::c_int {
    // SAFETY: steps the traced child.
    let r = unsafe { libc::ptrace(libc::PTRACE_SINGLESTEP, pid, 0usize, 0usize) };
    // A kernel for 32-bit Arm has no PTRACE_SINGLESTEP: the test runs there as a 32-bit process on
    // an AArch64 kernel, whose ptrace steps it.
    assert!(
        r == 0 || cfg!(not(target_arch = "arm")),
        "PTRACE_SINGLESTEP: {}: run the test on an AArch64 kernel",
        std::io::Error::last_os_error()
    );
    wait(pid)
}

/// One instruction of the child, in software: RISC-V Linux has no `PTRACE_SINGLESTEP`. The
/// instruction is decoded from the child's memory, where a fault may have flipped a bit of it, a
/// breakpoint goes at every address that it can go on to, and the child runs to one of them. A
/// trap anywhere else, such as at an `ebreak` that a flipped bit made, is reported as SIGILL, which
/// the callers count as a crash.
#[cfg(target_arch = "riscv64")]
fn single_step(pid: libc::pid_t) -> libc::c_int {
    let regs = get_regs(pid);
    let here = pc(&regs);
    let bytes = read_bytes(pid, here, 4);
    let low = u16::from_le_bytes([bytes[0], bytes[1]]) as u32;
    let i = if low & 3 != 3 {
        low
    } else {
        u32::from_le_bytes(bytes[..4].try_into().expect("4 bytes"))
    };
    let next = next_pcs(i, here, &regs);
    let saved: Vec<(u64, Vec<u8>)> = next
        .iter()
        .filter(|&&a| a != here)
        .map(|&a| (a, read_bytes(pid, a, BREAKPOINT.len())))
        .collect();
    for (a, _) in &saved {
        write_bytes(pid, *a, BREAKPOINT);
    }
    // SAFETY: continues the traced child.
    unsafe { libc::ptrace(libc::PTRACE_CONT, pid, 0usize, 0usize) };
    let status = wait(pid);
    for (a, original) in saved.iter().rev() {
        write_bytes(pid, *a, original);
    }
    if stopped_by(status, libc::SIGTRAP) && !saved.iter().any(|(a, _)| *a == pc(&get_regs(pid))) {
        return libc::SIGILL << 8 | 0x7f;
    }
    status
}

/// Where the RISC-V instruction `i` at `here` can go on to, with `regs`: the next instruction,
/// and the target of a branch or a jump.
#[cfg(target_arch = "riscv64")]
fn next_pcs(i: u32, here: u64, regs: &Regs) -> Vec<u64> {
    let x = |r: u32| if r == 0 { 0 } else { regs.r[r as usize] };
    if i & 3 != 3 {
        let next = here + 2;
        let rd = (i >> 7) & 31;
        let rs2 = (i >> 2) & 31;
        match (i & 3, i >> 13) {
            // c.j: offset[11|4|9:8|10|6|7|3:1|5] at 12:2
            (1, 5) => {
                let imm = ((i >> 12) & 1) << 11
                    | ((i >> 11) & 1) << 4
                    | ((i >> 9) & 3) << 8
                    | ((i >> 8) & 1) << 10
                    | ((i >> 7) & 1) << 6
                    | ((i >> 6) & 1) << 7
                    | ((i >> 3) & 7) << 1
                    | ((i >> 2) & 1) << 5;
                vec![here.wrapping_add(sign(imm, 12) as u64)]
            }
            (1, 6 | 7) => vec![next, cb_target(i, here)],
            // c.jr, c.jalr
            (2, 4) if rs2 == 0 && rd != 0 => vec![x(rd) & !1],
            _ => vec![next],
        }
    } else {
        let next = here + 4;
        let rs1 = (i >> 15) & 31;
        match i & 0x7f {
            0x63 => vec![next, b_target(i, here)],
            // jal: offset[20|10:1|11|19:12]
            0x6f => {
                let imm = (i >> 31) << 20
                    | ((i >> 21) & 0x3ff) << 1
                    | ((i >> 20) & 1) << 11
                    | ((i >> 12) & 0xff) << 12;
                vec![here.wrapping_add(sign(imm, 21) as u64)]
            }
            0x67 => vec![x(rs1).wrapping_add(sign(i >> 20, 12) as u64) & !1],
            _ => vec![next],
        }
    }
}

/// The target of a compressed branch, `c.beqz` or `c.bnez`, at `here`.
#[cfg(target_arch = "riscv64")]
fn cb_target(i: u32, here: u64) -> u64 {
    let imm = ((i >> 12) & 1) << 8
        | ((i >> 10) & 3) << 3
        | ((i >> 5) & 3) << 6
        | ((i >> 3) & 3) << 1
        | ((i >> 2) & 1) << 5;
    here.wrapping_add(sign(imm, 9) as u64)
}

/// The target of a branch of the base set at `here`.
#[cfg(target_arch = "riscv64")]
fn b_target(i: u32, here: u64) -> u64 {
    let imm =
        (i >> 31) << 12 | ((i >> 7) & 1) << 11 | ((i >> 25) & 0x3f) << 5 | ((i >> 8) & 0xf) << 1;
    here.wrapping_add(sign(imm, 13) as u64)
}

fn kill(pid: libc::pid_t) {
    // A pid of zero or below would signal the process group of the test, or every process that it
    // may signal, the user's other work included.
    assert!(pid > 0, "no child to end: pid {pid}");
    // SAFETY: ends the traced child, which this process forked.
    unsafe {
        libc::kill(pid, libc::SIGKILL);
        libc::waitpid(pid, core::ptr::null_mut(), 0);
    }
}

/// The address that the function returns to, at its first instruction.
#[cfg(target_arch = "x86_64")]
fn return_address(pid: libc::pid_t, regs: &Regs) -> u64 {
    peek(pid, regs.rsp) as u64
}

#[cfg(target_arch = "x86")]
fn return_address(pid: libc::pid_t, regs: &Regs) -> u64 {
    peek(pid, regs.esp as u32 as u64) as u64
}

#[cfg(target_arch = "riscv64")]
fn return_address(_pid: libc::pid_t, regs: &Regs) -> u64 {
    regs.r[1]
}

#[cfg(target_arch = "powerpc64")]
fn return_address(_pid: libc::pid_t, regs: &Regs) -> u64 {
    regs.link
}

#[cfg(target_arch = "s390x")]
fn return_address(_pid: libc::pid_t, regs: &Regs) -> u64 {
    regs.gprs[14]
}

#[cfg(target_arch = "aarch64")]
fn return_address(_pid: libc::pid_t, regs: &Regs) -> u64 {
    regs.x[30]
}

#[cfg(target_arch = "arm")]
fn return_address(_pid: libc::pid_t, regs: &Regs) -> u64 {
    regs.r[14] as u64
}

/// The stack pointer at the function's first instruction.
fn stack_pointer(regs: &Regs) -> u64 {
    #[cfg(target_arch = "x86_64")]
    return regs.rsp;
    #[cfg(target_arch = "x86")]
    return regs.esp as u32 as u64;
    #[cfg(target_arch = "aarch64")]
    return regs.sp;
    #[cfg(target_arch = "arm")]
    return regs.r[13] as u64;
    #[cfg(target_arch = "riscv64")]
    return regs.r[2];
    #[cfg(target_arch = "powerpc64")]
    return regs.gpr[1];
    #[cfg(target_arch = "s390x")]
    return regs.gprs[15];
}

/// Calls `victim` with the registers that a call preserves set to zero. The child inherits them
/// from the thread that forked it, as they were in its loop over the faults and the inputs, and a
/// fault that turns an instruction into an access through one of them, such as rbp, then crashes
/// or not by the state of the parent: a run with the same secret twice found 19 such crashes in
/// the release on x86-64. With these zero, a run depends on its inputs alone.
#[cfg(target_arch = "x86_64")]
unsafe fn call_clean(victim: fn()) {
    // SAFETY: the block saves the registers that it zeroes and restores them, keeps the stack
    // aligned for the call (six pushes) and declares what the call may clobber.
    unsafe {
        core::arch::asm!(
            "push rbx",
            "push rbp",
            "push r12",
            "push r13",
            "push r14",
            "push r15",
            "xor ebx, ebx",
            "xor ebp, ebp",
            "xor r12d, r12d",
            "xor r13d, r13d",
            "xor r14d, r14d",
            "xor r15d, r15d",
            "call rax",
            "pop r15",
            "pop r14",
            "pop r13",
            "pop r12",
            "pop rbp",
            "pop rbx",
            inout("rax") victim as usize => _,
            clobber_abi("C"),
        );
    }
}

/// As on x86-64, with ebx, esi, edi and ebp.
#[cfg(target_arch = "x86")]
unsafe fn call_clean(victim: fn()) {
    // SAFETY: as on x86-64, with four pushes.
    unsafe {
        core::arch::asm!(
            "push ebx",
            "push esi",
            "push edi",
            "push ebp",
            "xor ebx, ebx",
            "xor esi, esi",
            "xor edi, edi",
            "xor ebp, ebp",
            "call eax",
            "pop ebp",
            "pop edi",
            "pop esi",
            "pop ebx",
            inout("eax") victim as usize => _,
            clobber_abi("C"),
        );
    }
}

/// As on x86-64, with r14 to r31, in a frame of its own: the header of 32 bytes, r14 to r31 and
/// LR, which `bctrl` overwrites. The callee finds its address in r12, and the TOC pointer comes back
/// from its place in the header.
#[cfg(target_arch = "powerpc64")]
unsafe fn call_clean(victim: fn()) {
    // SAFETY: as on x86-64, with a frame that keeps r1 aligned to 16 bytes.
    unsafe {
        core::arch::asm!(
            "stdu 1, -192(1)",
            "std 2, 24(1)",
            "mflr 0",
            "std 0, 176(1)",
            "std 14, 32(1)",
            "std 15, 40(1)",
            "std 16, 48(1)",
            "std 17, 56(1)",
            "std 18, 64(1)",
            "std 19, 72(1)",
            "std 20, 80(1)",
            "std 21, 88(1)",
            "std 22, 96(1)",
            "std 23, 104(1)",
            "std 24, 112(1)",
            "std 25, 120(1)",
            "std 26, 128(1)",
            "std 27, 136(1)",
            "std 28, 144(1)",
            "std 29, 152(1)",
            "std 30, 160(1)",
            "std 31, 168(1)",
            "li 14, 0",
            "li 15, 0",
            "li 16, 0",
            "li 17, 0",
            "li 18, 0",
            "li 19, 0",
            "li 20, 0",
            "li 21, 0",
            "li 22, 0",
            "li 23, 0",
            "li 24, 0",
            "li 25, 0",
            "li 26, 0",
            "li 27, 0",
            "li 28, 0",
            "li 29, 0",
            "li 30, 0",
            "li 31, 0",
            "mtctr 12",
            "bctrl",
            "ld 2, 24(1)",
            "ld 14, 32(1)",
            "ld 15, 40(1)",
            "ld 16, 48(1)",
            "ld 17, 56(1)",
            "ld 18, 64(1)",
            "ld 19, 72(1)",
            "ld 20, 80(1)",
            "ld 21, 88(1)",
            "ld 22, 96(1)",
            "ld 23, 104(1)",
            "ld 24, 112(1)",
            "ld 25, 120(1)",
            "ld 26, 128(1)",
            "ld 27, 136(1)",
            "ld 28, 144(1)",
            "ld 29, 152(1)",
            "ld 30, 160(1)",
            "ld 31, 168(1)",
            "ld 0, 176(1)",
            "mtlr 0",
            "addi 1, 1, 192",
            inout("r12") victim as usize => _,
            clobber_abi("C"),
        );
    }
}

/// As on x86-64, with r6 to r13, in a frame of its own: the 160 bytes that a callee may save
/// registers to, then r6 to r13.
#[cfg(target_arch = "s390x")]
unsafe fn call_clean(victim: fn()) {
    // SAFETY: as on x86-64, with a frame that keeps r15 aligned to 8 bytes.
    unsafe {
        core::arch::asm!(
            "aghi %r15, -224",
            "stmg %r6, %r13, 160(%r15)",
            "lghi %r6, 0",
            "lghi %r7, 0",
            "lghi %r8, 0",
            "lghi %r9, 0",
            "lghi %r10, 0",
            "lghi %r11, 0",
            "lghi %r12, 0",
            "lghi %r13, 0",
            "basr %r14, %r1",
            "lmg %r6, %r13, 160(%r15)",
            "aghi %r15, 224",
            inout("r1") victim as usize => _,
            clobber_abi("C"),
        );
    }
}

/// As on x86-64, with s0 to s11.
#[cfg(target_arch = "riscv64")]
unsafe fn call_clean(victim: fn()) {
    // SAFETY: as on x86-64, with a frame of 96 bytes that keeps sp aligned to 16.
    unsafe {
        core::arch::asm!(
            "addi sp, sp, -96",
            "sd s0, 0(sp)",
            "sd s1, 8(sp)",
            "sd s2, 16(sp)",
            "sd s3, 24(sp)",
            "sd s4, 32(sp)",
            "sd s5, 40(sp)",
            "sd s6, 48(sp)",
            "sd s7, 56(sp)",
            "sd s8, 64(sp)",
            "sd s9, 72(sp)",
            "sd s10, 80(sp)",
            "sd s11, 88(sp)",
            "li s0, 0",
            "li s1, 0",
            "li s2, 0",
            "li s3, 0",
            "li s4, 0",
            "li s5, 0",
            "li s6, 0",
            "li s7, 0",
            "li s8, 0",
            "li s9, 0",
            "li s10, 0",
            "li s11, 0",
            "jalr t0",
            "ld s0, 0(sp)",
            "ld s1, 8(sp)",
            "ld s2, 16(sp)",
            "ld s3, 24(sp)",
            "ld s4, 32(sp)",
            "ld s5, 40(sp)",
            "ld s6, 48(sp)",
            "ld s7, 56(sp)",
            "ld s8, 64(sp)",
            "ld s9, 72(sp)",
            "ld s10, 80(sp)",
            "ld s11, 88(sp)",
            "addi sp, sp, 96",
            inout("t0") victim as usize => _,
            clobber_abi("C"),
        );
    }
}

/// As on x86-64, with r4 to r11.
#[cfg(target_arch = "arm")]
unsafe fn call_clean(victim: fn()) {
    // SAFETY: as on x86-64, with eight pushes, which keep sp aligned to 8 bytes.
    unsafe {
        core::arch::asm!(
            "push {{r4, r5, r6, r7, r8, r9, r10, r11}}",
            "mov r4, #0",
            "mov r5, #0",
            "mov r6, #0",
            "mov r7, #0",
            "mov r8, #0",
            "mov r9, #0",
            "mov r10, #0",
            "mov r11, #0",
            "blx r12",
            "pop {{r4, r5, r6, r7, r8, r9, r10, r11}}",
            inout("r12") victim as usize => _,
            clobber_abi("C"),
        );
    }
}

/// As on x86-64, with x19 to x29.
#[cfg(target_arch = "aarch64")]
unsafe fn call_clean(victim: fn()) {
    // SAFETY: as on x86-64, with a frame that keeps sp aligned to 16 bytes.
    unsafe {
        core::arch::asm!(
            "stp x19, x20, [sp, #-96]!",
            "stp x21, x22, [sp, #16]",
            "stp x23, x24, [sp, #32]",
            "stp x25, x26, [sp, #48]",
            "stp x27, x28, [sp, #64]",
            "stp x29, x30, [sp, #80]",
            "mov x19, #0",
            "mov x20, #0",
            "mov x21, #0",
            "mov x22, #0",
            "mov x23, #0",
            "mov x24, #0",
            "mov x25, #0",
            "mov x26, #0",
            "mov x27, #0",
            "mov x28, #0",
            "mov x29, #0",
            "blr x8",
            "ldp x29, x30, [sp, #80]",
            "ldp x27, x28, [sp, #64]",
            "ldp x25, x26, [sp, #48]",
            "ldp x23, x24, [sp, #32]",
            "ldp x21, x22, [sp, #16]",
            "ldp x19, x20, [sp], #96",
            inout("x8") victim as usize => _,
            clobber_abi("C"),
        );
    }
}

/// What the registers that hold no argument hold at the first instruction of a countermeasure, in
/// place of what the code of the test left there: `values` in turn, from the `rotation`-th, so
/// that a fault that makes the code read one of them, in place of an argument or of a copy of one,
/// finds a value that harms, where zero, a code that fails and a pointer that faults, would hide
/// it. The registers that the caller keeps come back when the function returns, through a
/// breakpoint at its return address. Up to 0.2.4 they were zero, and the code that calls the
/// function left the others: a load of an argument from the stack, turned by a flipped bit into a
/// store of its register over the argument, made the assembly comparison of 32-bit x86 pass when
/// the caller had left the pointer of the other string there.
#[derive(Clone, Copy)]
struct Poison {
    /// The arguments in registers, which keep their values.
    args: usize,
    values: [u64; 5],
    rotation: usize,
    /// Bytes for every floating-point and vector register, the secret of the run for the release:
    /// a caller that copied the secret with vector instructions leaves it there, and a flipped bit
    /// that turns the store of a byte into a store of a vector register, as bit 26 of `strb` on
    /// AArch64 does, writes it out.
    vectors: Option<[u8; 16]>,
    /// The bytes of each value in the stack below the function's frame (`STACK_POISON`): the
    /// width of a pointer for pointers and lengths, 4 for a code.
    unit: usize,
}

/// How many bytes below the stack pointer at the first instruction of a countermeasure hold the
/// poison values, in turn: what the caller's earlier calls could leave on the stack, such as the
/// copies of the pointers and lengths of another comparison or the pass code of another verdict.
/// A store of a copy of an argument that a flipped bit turns into a load replaces the argument with
/// what lies there, and the copy keeps it: every check then uses it. Up to 0.2.5 that memory held
/// what the test's own code had left, mostly zeros, and on 32-bit Arm, where the flipped bit turns
/// the `push {r0-r3}` of the comparison into a load of all four arguments from below the stack
/// pointer, those zeros were two empty strings, which passed.
const STACK_POISON: u64 = 512;

impl Poison {
    /// The pass code in every register and every word below the stack pointer, for the
    /// combination and the release.
    fn pass(args: usize) -> Self {
        Self {
            args,
            values: [u64::from(Verdict::PASS); 5],
            rotation: 0,
            vectors: None,
            unit: 4,
        }
    }

    fn value(&self, n: usize) -> u64 {
        self.values[(n + self.rotation) % self.values.len()]
    }
}

/// The registers, by their index in `gprs`, that hold neither one of the first `args` arguments
/// nor the stack pointer or the return address: rax to r15 but rsp and the arguments.
#[cfg(target_arch = "x86_64")]
fn poisonable(args: usize) -> Vec<usize> {
    let arguments = [5, 4, 3, 2, 8, 9];
    (0..16)
        .filter(|i| *i != 7 && !arguments[..args].contains(i))
        .collect()
}

/// eax to ebp: the arguments are on the stack.
#[cfg(target_arch = "x86")]
fn poisonable(_args: usize) -> Vec<usize> {
    (0..7).collect()
}

/// x0 to x29 but the arguments and x18, the platform register.
#[cfg(target_arch = "aarch64")]
fn poisonable(args: usize) -> Vec<usize> {
    (args..30).filter(|&i| i != 18).collect()
}

/// r0 to r12 but the arguments, of which r0 to r3 hold four at most: not sp, lr or the pc.
#[cfg(target_arch = "arm")]
fn poisonable(args: usize) -> Vec<usize> {
    (args.min(4)..13).collect()
}

/// x5 to x31 but the arguments from a0: not ra, sp, gp or tp.
#[cfg(target_arch = "riscv64")]
fn poisonable(args: usize) -> Vec<usize> {
    (4..31).filter(|&i| !(9..9 + args).contains(&i)).collect()
}

/// r0, r3 to r11 but the arguments, r14 to r31 and CTR: not r1, the TOC pointer in r2, r12, where
/// the function finds its own address, the thread pointer in r13 or LR.
#[cfg(target_arch = "powerpc64")]
fn poisonable(args: usize) -> Vec<usize> {
    [0].into_iter().chain(3 + args..12).chain(14..33).collect()
}

/// r0 to r13 but the arguments from r2: not the return address in r14 or r15.
#[cfg(target_arch = "s390x")]
fn poisonable(args: usize) -> Vec<usize> {
    [0, 1].into_iter().chain(2 + args..14).collect()
}

/// The arguments of the release in registers: on 32-bit Arm r0 to r3, the fifth on the stack, and
/// on s390x the four of the function in assembly, r2 to r5.
const RELEASE_ARGS: usize = if cfg!(any(
    target_arch = "arm",
    all(target_arch = "s390x", not(side_channel_toolkit_portable))
)) {
    4
} else {
    5
};

/// The register of the result, by its index in `gprs`, which keeps it at the return.
#[cfg(any(
    target_arch = "x86_64",
    target_arch = "x86",
    target_arch = "aarch64",
    target_arch = "arm"
))]
const RESULT_REGISTER: usize = 0;
#[cfg(target_arch = "riscv64")]
const RESULT_REGISTER: usize = 9;
#[cfg(target_arch = "powerpc64")]
const RESULT_REGISTER: usize = 3;
#[cfg(target_arch = "s390x")]
const RESULT_REGISTER: usize = 2;

/// Gives back the registers that `poison` set, as they were at the first instruction, but the
/// result.
fn unpoison(pid: libc::pid_t, entry: &Regs, vectors: &Option<Vec<Vec<u8>>>, poison: Poison) {
    let saved = gprs(entry);
    let mut regs = get_regs(pid);
    for i in poisonable(poison.args) {
        if i != RESULT_REGISTER {
            set_gpr(&mut regs, i, saved[i]);
        }
    }
    set_regs(pid, &regs);
    if let Some(notes) = vectors {
        for (note, bytes) in VECTORS.iter().zip(notes) {
            set_vectors(pid, note.0, bytes);
        }
    }
}

/// The notes of `PTRACE_GETREGSET` that hold the floating-point and vector registers, each with
/// its size and the bytes of it that hold their values: the x87 and XMM registers of the layout of
/// FXSAVE on x86, the V registers on AArch64, the F registers on RISC-V, on PowerPC the F
/// registers, the VMX registers and the halves of the VSX registers that neither holds, and on
/// s390x the F registers and the rest of the 32 vector registers, the lower halves of the first 16,
/// whose upper halves are the F registers, and the last 16. Up to 0.2.5 the campaigns set the F
/// registers alone on PowerPC and s390x.
#[cfg(target_arch = "x86_64")]
const VECTORS: &[(u32, usize, Range<usize>)] = &[(2, 512, 32..416)];
#[cfg(target_arch = "x86")]
const VECTORS: &[(u32, usize, Range<usize>)] = &[(0x46e6_2b7f, 512, 32..288)];
#[cfg(target_arch = "aarch64")]
const VECTORS: &[(u32, usize, Range<usize>)] = &[(2, 528, 0..512)];
/// NT_ARM_VFP: d0 to d31, then the FPSCR.
#[cfg(target_arch = "arm")]
const VECTORS: &[(u32, usize, Range<usize>)] = &[(0x400, 260, 0..256)];
#[cfg(target_arch = "riscv64")]
const VECTORS: &[(u32, usize, Range<usize>)] = &[(2, 264, 0..256)];
#[cfg(target_arch = "powerpc64")]
const VECTORS: &[(u32, usize, Range<usize>)] = &[
    (2, 264, 0..256),
    // NT_PPC_VMX: vr0 to vr31, then VSCR and VRSAVE.
    (0x100, 544, 0..512),
    // NT_PPC_VSX: the second doublewords of vs0 to vs31.
    (0x102, 256, 0..256),
];
#[cfg(target_arch = "s390x")]
const VECTORS: &[(u32, usize, Range<usize>)] = &[
    (2, 136, 8..136),
    // NT_S390_VXRS_LOW: the lower halves of v0 to v15.
    (0x309, 128, 0..128),
    // NT_S390_VXRS_HIGH: v16 to v31.
    (0x30a, 256, 0..256),
];

fn get_vectors(pid: libc::pid_t, note: u32, size: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; size];
    // SAFETY: the call writes at most `size` bytes through the iovec.
    let done = unsafe {
        let mut iov = libc::iovec {
            iov_base: bytes.as_mut_ptr().cast(),
            iov_len: size,
        };
        let r = libc::ptrace(
            libc::PTRACE_GETREGSET,
            pid,
            note as usize,
            &mut iov as *mut libc::iovec,
        );
        (r == 0).then_some(iov.iov_len)
    };
    let len = done.unwrap_or_else(|| {
        panic!(
            "the floating-point and vector registers of note {note:#x}: {}",
            std::io::Error::last_os_error()
        )
    });
    bytes.truncate(len);
    bytes
}

fn set_vectors(pid: libc::pid_t, note: u32, bytes: &[u8]) {
    // SAFETY: the call reads the bytes through the iovec.
    let r = unsafe {
        let mut iov = libc::iovec {
            iov_base: bytes.as_ptr() as *mut libc::c_void,
            iov_len: bytes.len(),
        };
        libc::ptrace(
            libc::PTRACE_SETREGSET,
            pid,
            note as usize,
            &mut iov as *mut libc::iovec,
        )
    };
    assert_eq!(
        r,
        0,
        "the floating-point and vector registers of note {note:#x}: {}",
        std::io::Error::last_os_error()
    );
}

/// Runs `victim` in a traced child with `fault` inside `range`: writes the inputs of the run into
/// the child with `poke_inputs`, steps it from the first instruction of the function, counting the
/// steps inside it, and applies the fault at step `fault.step()`, then lets the child run to its
/// end. Returns the outcome and, when `trace`, the steps inside the function of a whole run, and
/// reads the child's statics at its end with `read`. With `place`, the instruction of the fault's
/// step and how many times the run met it before (from [`place`]), the child runs at full speed to
/// that step instead, through a breakpoint there.
#[allow(clippy::too_many_arguments)]
fn run(
    victim: fn(),
    range: &Range<u64>,
    fault: Fault,
    trace: bool,
    place: Option<(u64, usize)>,
    poison: Poison,
    poke_inputs: &dyn Fn(libc::pid_t),
    read: &mut dyn FnMut(libc::pid_t),
) -> (Outcome, Vec<Step>) {
    // No alarm for the run without a fault, which steps through every instruction and has a
    // bound of its own, and FAULT_NATIVE_ALARM seconds, 5 by default, for the others: a slow
    // machine, such as an emulated one, must not end a run that a fault made bad as a hang.
    let seconds = if trace { 0 } else { alarm_seconds() };
    // SAFETY: the child traces itself, stops, runs the victim, which allocates nothing and takes
    // no lock, stops again and exits. The parent alone touches it in between.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
    if pid == 0 {
        // SAFETY: in the child, calls that are safe after a fork, and the victim, as above. A
        // fault can send the victim into a panic, whose message would only fill the output.
        unsafe {
            // A group of its own: a fault can send the child back into the code of the parent after
            // the fork, where its pid is zero, and a signal to its group then reaches itself alone.
            libc::setpgid(0, 0);
            let null = libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY);
            libc::dup2(null, 2);
            // killed if the thread that traces it ends first, so that no child outlives the test
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            libc::ptrace(libc::PTRACE_TRACEME, 0, 0usize, 0usize);
            libc::signal(libc::SIGALRM, libc::SIG_DFL);
            libc::alarm(seconds);
            libc::raise(libc::SIGSTOP);
            // A sandbox before the victim runs: no file descriptor but the standard ones, and no
            // system call but read, write, exit and sigreturn. A fault can send the child back
            // into the code of the test, as a corrupted return address does, where it would fork,
            // signal, trace or write into the pipe of a worker as if it were one.
            libc::close_range(3, u32::MAX, 0);
            libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_STRICT);
            call_clean(victim);
            finished();
            libc::syscall(libc::SYS_exit, 0);
        }
    }
    let mut steps = Vec::new();
    let status = wait(pid);
    assert!(
        stopped_by(status, libc::SIGSTOP),
        "the child stops first: status {status:#x}, {}",
        std::io::Error::last_os_error()
    );
    poke_inputs(pid);
    // a breakpoint at the first instruction of the function
    let original = read_bytes(pid, range.start, BREAKPOINT.len());
    write_bytes(pid, range.start, BREAKPOINT);
    // SAFETY: continues the traced child.
    unsafe { libc::ptrace(libc::PTRACE_CONT, pid, 0usize, 0usize) };
    let status = wait(pid);
    if !stopped_by(status, libc::SIGTRAP) {
        kill(pid);
        return (Outcome::Crash, steps);
    }
    write_bytes(pid, range.start, &original);
    let mut regs = get_regs(pid);
    set_pc(&mut regs, range.start);
    let back = return_address(pid, &regs);
    let entry = regs;
    for (n, i) in poisonable(poison.args).into_iter().enumerate() {
        set_gpr(&mut regs, i, poison.value(n));
    }
    set_regs(pid, &regs);
    // The stack below the frame: the values in turn, from the lowest address up, each in the byte
    // order of the machine.
    let below: Vec<u8> = (0..STACK_POISON as usize / poison.unit)
        .flat_map(|k| match poison.unit {
            4 => (poison.value(k) as u32).to_ne_bytes().to_vec(),
            _ => poison.value(k).to_ne_bytes()[..poison.unit].to_vec(),
        })
        .collect();
    write_bytes(pid, stack_pointer(&regs) - STACK_POISON, &below);
    let vectors = poison.vectors.map(|secret| {
        let mut saved = Vec::new();
        for (note, size, values) in VECTORS {
            let bytes = get_vectors(pid, *note, *size);
            let mut filled = bytes.clone();
            for (k, i) in values.clone().enumerate() {
                if i < filled.len() {
                    filled[i] = secret[k % secret.len()];
                }
            }
            set_vectors(pid, *note, &filled);
            // what the registers hold now, read back, so that a note that the kernel takes only in
            // part, or not at all, shows
            let read = get_vectors(pid, *note, *size);
            assert_eq!(
                read, filled,
                "the vector registers of note {note:#x} take the secret"
            );
            saved.push(bytes);
        }
        saved
    });

    let target = fault.step();
    let mut index = 0usize;
    if let Some((at, occurrence)) = place {
        let original = read_bytes(pid, at, BREAKPOINT.len());
        let mut met = 0;
        loop {
            if pc(&get_regs(pid)) == at {
                if met == occurrence {
                    break;
                }
                met += 1;
                if !stopped_by(single_step(pid), libc::SIGTRAP) {
                    kill(pid);
                    return (Outcome::Crash, steps);
                }
                continue;
            }
            write_bytes(pid, at, BREAKPOINT);
            // SAFETY: continues the traced child.
            unsafe { libc::ptrace(libc::PTRACE_CONT, pid, 0usize, 0usize) };
            let status = wait(pid);
            write_bytes(pid, at, &original);
            if !stopped_by(status, libc::SIGTRAP) {
                kill(pid);
                return (Outcome::Crash, steps);
            }
            let mut regs = get_regs(pid);
            set_pc(&mut regs, at);
            set_regs(pid, &regs);
        }
        index = target;
    }
    let mut total = 0usize;
    let mut returned = false;
    loop {
        let regs = get_regs(pid);
        let here = pc(&regs);
        if here == back {
            unpoison(pid, &entry, &vectors, poison);
            returned = true;
            break;
        }
        let inside = range.contains(&here);
        if inside && index == target {
            if let Some(status) = apply(pid, fault, here)
                && !stopped_by(status, libc::SIGTRAP)
            {
                kill(pid);
                return (Outcome::Crash, steps);
            }
            break;
        }
        let before = gprs(&regs);
        let branch = if inside {
            branch_target(here, &regs)
        } else {
            None
        };
        let memory = if inside && trace {
            accesses(here, &regs)
        } else {
            Vec::new()
        };
        let status = single_step(pid);
        if !stopped_by(status, libc::SIGTRAP) {
            kill(pid);
            return (Outcome::Crash, steps);
        }
        if inside {
            if trace {
                let after = gprs(&get_regs(pid));
                let mut written: Vec<usize> = (0..before.len())
                    .filter(|&i| before[i] != after[i])
                    .chain(writes(here))
                    .collect();
                written.sort_unstable();
                written.dedup();
                steps.push(Step {
                    pc: here,
                    written,
                    branch,
                    accesses: memory,
                });
            }
            index += 1;
        }
        total += 1;
        if total > 200_000 {
            kill(pid);
            return (Outcome::Crash, steps);
        }
    }
    let end = END.get_or_init(|| range_of("8finished"));
    if !returned {
        // the rest of the function, untraced, to its return, where the registers that the caller
        // keeps come back, or to the end if a fault made it return elsewhere
        let original = read_bytes(pid, back, BREAKPOINT.len());
        write_bytes(pid, back, BREAKPOINT);
        // SAFETY: continues the traced child.
        unsafe { libc::ptrace(libc::PTRACE_CONT, pid, 0usize, 0usize) };
        let status = wait(pid);
        if !stopped_by(status, libc::SIGTRAP) {
            kill(pid);
            return (Outcome::Crash, steps);
        }
        let mut regs = get_regs(pid);
        let here = pc(&regs);
        if end.contains(&here) {
            read(pid);
            kill(pid);
            return (Outcome::Done, steps);
        }
        if here != back && here != back + BREAKPOINT.len() as u64 {
            kill(pid);
            return (Outcome::Crash, steps);
        }
        write_bytes(pid, back, &original);
        set_pc(&mut regs, back);
        set_regs(pid, &regs);
        unpoison(pid, &entry, &vectors, poison);
    }
    // the rest of the run, untraced, to the breakpoint of `finished`
    // SAFETY: continues the traced child.
    unsafe { libc::ptrace(libc::PTRACE_CONT, pid, 0usize, 0usize) };
    let status = wait(pid);
    if stopped_by(status, libc::SIGTRAP) && end.contains(&pc(&get_regs(pid))) {
        read(pid);
        kill(pid);
        (Outcome::Done, steps)
    } else {
        kill(pid);
        (Outcome::Crash, steps)
    }
}

/// Where `finished` lies, once.
static END: std::sync::OnceLock<Range<u64>> = std::sync::OnceLock::new();

/// The end of a run: a breakpoint, which stops the traced child at a place that the parent knows,
/// since the sandbox of the child allows no signal to itself.
#[inline(never)]
fn finished() {
    // SAFETY: a breakpoint, which stops the traced child, and returns where no tracer is.
    unsafe {
        #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
        core::arch::asm!("int3", options(nomem, nostack));
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("brk #0", options(nomem, nostack));
        // `udf #16`, in A32 the instruction 0xe7f001f0 of `BREAKPOINT`. A build in Thumb mode
        // (thumbv7neon), where `.inst` of a word does not assemble, makes it 0xde10, but runs no
        // campaign: the campaign steps A32 code.
        #[cfg(target_arch = "arm")]
        core::arch::asm!("udf #16", options(nomem, nostack));
        #[cfg(target_arch = "riscv64")]
        core::arch::asm!("ebreak", options(nomem, nostack));
        #[cfg(target_arch = "powerpc64")]
        core::arch::asm!("trap", options(nomem, nostack));
        #[cfg(target_arch = "s390x")]
        core::arch::asm!(".2byte 0x0001", options(nomem, nostack));
    }
}

/// Applies `fault` at the instruction at `here`, which the child is about to run. Returns the
/// status of a step that it made, if it made one.
fn apply(pid: libc::pid_t, fault: Fault, here: u64) -> Option<libc::c_int> {
    match fault {
        Fault::None => None,
        Fault::Skip { count, .. } => {
            let mut at = here;
            for _ in 0..count {
                at += decode(at).0 as u64;
            }
            let mut regs = get_regs(pid);
            set_pc(&mut regs, at);
            set_regs(pid, &regs);
            None
        }
        Fault::Flip { bit, .. } => {
            let len = decode(here).0;
            let original = read_bytes(pid, here, len);
            let mut flipped = original.clone();
            flipped[bit / 8] ^= 1 << (bit % 8);
            write_bytes(pid, here, &flipped);
            let status = single_step(pid);
            write_bytes(pid, here, &original);
            assert_eq!(
                code(here, len),
                original,
                "the code of the tracer changed with the child's"
            );
            Some(status)
        }
        Fault::Result { reg, .. } | Fault::Zero { reg, .. } | Fault::Ones { reg, .. } => {
            let status = single_step(pid);
            if stopped_by(status, libc::SIGTRAP) {
                let mut regs = get_regs(pid);
                let value = gprs(&regs)[reg];
                let new = match fault {
                    Fault::Result { bit, .. } => value ^ (1 << bit),
                    Fault::Zero { .. } => 0,
                    _ => u64::MAX,
                };
                set_gpr(&mut regs, reg, new);
                set_regs(pid, &regs);
            }
            Some(status)
        }
        #[cfg(target_arch = "arm")]
        Fault::Condition { .. } => {
            // bit 28 of an A32 instruction inverts its condition, from EQ to NE and so on: the
            // instruction then runs where it would not, and not where it would, a branch included
            let original = read_bytes(pid, here, 4);
            let mut flipped = original.clone();
            flipped[3] ^= 0x10;
            write_bytes(pid, here, &flipped);
            let status = single_step(pid);
            write_bytes(pid, here, &original);
            Some(status)
        }
        #[cfg(not(target_arch = "arm"))]
        Fault::Condition { .. } => {
            let len = decode(here).0;
            let target = branch_target(here, &get_regs(pid));
            let status = single_step(pid);
            if stopped_by(status, libc::SIGTRAP) {
                let mut regs = get_regs(pid);
                let fall = here + len as u64;
                let taken = target.expect("a conditional branch");
                let other = if pc(&regs) == fall { taken } else { fall };
                set_pc(&mut regs, other);
                set_regs(pid, &regs);
            }
            Some(status)
        }
        Fault::Flag { bit, .. } => {
            let mut regs = get_regs(pid);
            flip_flag(&mut regs, bit);
            set_regs(pid, &regs);
            None
        }
        Fault::Load { access, bit, .. } => {
            let at = accesses(here, &get_regs(pid))[access].address + bit as u64 / 8;
            let original = read_bytes(pid, at, 1)[0];
            let flipped = original ^ 1 << (bit % 8);
            write_bytes(pid, at, &[flipped]);
            let status = single_step(pid);
            // the flipped bit for this instruction alone, unless it wrote the byte itself
            if stopped_by(status, libc::SIGTRAP) && read_bytes(pid, at, 1)[0] == flipped {
                write_bytes(pid, at, &[original]);
            }
            Some(status)
        }
        Fault::Store { access, bit, .. } => {
            let at = accesses(here, &get_regs(pid))[access].address + bit as u64 / 8;
            let status = single_step(pid);
            if stopped_by(status, libc::SIGTRAP) {
                let stored = read_bytes(pid, at, 1)[0];
                write_bytes(pid, at, &[stored ^ 1 << (bit % 8)]);
            }
            Some(status)
        }
    }
}
// ---------------------------------------------------------------------------------------------
// Campaigns.

#[derive(Default)]
struct Tally {
    faults: usize,
    bad: usize,
    crashes: usize,
    examples: Vec<String>,
}

/// The target of a conditional branch at `address`, where it does not come from a register.
#[cfg(not(any(target_arch = "powerpc64", target_arch = "s390x", target_arch = "arm")))]
fn branch_target(address: u64, _: &Regs) -> Option<u64> {
    decode(address).1
}

/// On 32-bit Arm, where an instruction of any kind may have a condition: the target of a
/// conditional branch, and for any other conditional instruction its own address, which marks it
/// as one that a fault of the condition reaches (`apply`).
#[cfg(target_arch = "arm")]
fn branch_target(address: u64, _: &Regs) -> Option<u64> {
    let w = word(address);
    if w >> 28 >= 0b1110 {
        return None;
    }
    decode(address).1.or(Some(address))
}

/// The instruction of the step of `fault` in the run without a fault, and how many times that run
/// met it before, which [`run`] runs to at full speed.
fn place(steps: &[Step], fault: Fault) -> Option<(u64, usize)> {
    // FAULT_NATIVE_STEP=1 steps every run from the start instead, to compare.
    if std::env::var_os("FAULT_NATIVE_STEP").is_some() {
        return None;
    }
    let k = fault.step();
    let at = steps.get(k)?.pc;
    Some((at, steps[..k].iter().filter(|s| s.pc == at).count()))
}

/// Every single fault of every model at every step of a run without a fault.
fn faults_of(steps: &[Step]) -> Vec<Fault> {
    let mut faults = Vec::new();
    for (step, s) in steps.iter().enumerate() {
        for count in 1..=3 {
            faults.push(Fault::Skip { step, count });
        }
        for bit in 0..decode(s.pc).0 * 8 {
            faults.push(Fault::Flip { step, bit });
        }
        for &reg in &s.written {
            for bit in 0..usize::BITS as usize {
                faults.push(Fault::Result { step, reg, bit });
            }
            faults.push(Fault::Zero { step, reg });
            faults.push(Fault::Ones { step, reg });
        }
        if s.branch.is_some() {
            faults.push(Fault::Condition { step });
        }
        for bit in FLAGS {
            faults.push(Fault::Flag { step, bit });
        }
        for (access, a) in s.accesses.iter().enumerate() {
            for bit in 0..a.size * 8 {
                if a.load {
                    faults.push(Fault::Load { step, access, bit });
                }
                if a.store {
                    faults.push(Fault::Store { step, access, bit });
                }
            }
        }
    }
    // FAULT_NATIVE_SHARD=k/n keeps every n-th fault from the k-th, so that n runs, such as n
    // virtual machines side by side, share a campaign.
    if let Ok(shard) = std::env::var("FAULT_NATIVE_SHARD") {
        let (k, n) = shard
            .split_once('/')
            .and_then(|(k, n)| Some((k.parse::<usize>().ok()?, n.parse::<usize>().ok()?)))
            .filter(|&(k, n)| k < n)
            .expect("FAULT_NATIVE_SHARD is k/n with k < n");
        faults = faults.into_iter().skip(k).step_by(n).collect();
    }
    faults
}

/// What a run gives back, as bytes, from the process of a worker to the test.
trait Wire: Sized {
    fn put(&self, out: &mut Vec<u8>);
    fn take(input: &mut &[u8]) -> Self;
}

fn take_bytes<'a>(input: &mut &'a [u8], n: usize) -> &'a [u8] {
    let (head, tail) = input.split_at(n);
    *input = tail;
    head
}

impl Wire for (Outcome, u32) {
    fn put(&self, out: &mut Vec<u8>) {
        out.push(matches!(self.0, Outcome::Done) as u8);
        out.extend_from_slice(&self.1.to_ne_bytes());
    }

    fn take(input: &mut &[u8]) -> Self {
        let done = take_bytes(input, 1)[0] == 1;
        let code = u32::from_ne_bytes(take_bytes(input, 4).try_into().expect("4 bytes"));
        (if done { Outcome::Done } else { Outcome::Crash }, code)
    }
}

impl Wire for ([bool; 3], [Vec<u8>; 3]) {
    fn put(&self, out: &mut Vec<u8>) {
        for i in 0..3 {
            out.push(self.0[i] as u8);
            out.extend_from_slice(&(self.1[i].len() as u32).to_ne_bytes());
            out.extend_from_slice(&self.1[i]);
        }
    }

    fn take(input: &mut &[u8]) -> Self {
        let mut done = [false; 3];
        let mut outs = [Vec::new(), Vec::new(), Vec::new()];
        for i in 0..3 {
            done[i] = take_bytes(input, 1)[0] == 1;
            let len = u32::from_ne_bytes(take_bytes(input, 4).try_into().expect("4 bytes"));
            outs[i] = take_bytes(input, len as usize).to_vec();
        }
        (done, outs)
    }
}

/// `job` on every fault, in as many processes as the machine has processors, or
/// `FAULT_NATIVE_WORKERS`, each forked from the test, taking every `workers`-th fault and tracing
/// the children that it forks itself, the results in the order of `faults`. Processes and not
/// threads: the forks of the threads of one process wait for each other on its memory map, which
/// held a campaign to two or three processors natively and to one or two in a virtual machine.
fn in_parallel<R: Wire>(faults: &[Fault], job: &dyn Fn(Fault) -> R) -> Vec<R> {
    let workers = std::env::var("FAULT_NATIVE_WORKERS")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()))
        .clamp(1, faults.len().max(1));
    let mut pipes = Vec::new();
    for worker in 0..workers {
        let mut fds = [0; 2];
        // SAFETY: creates a pipe into the array.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0, "pipe");
        // SAFETY: the worker runs the job, which forks and traces children of its own, writes its
        // results to the pipe and exits without returning.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
        if pid == 0 {
            // SAFETY: calls that are safe in the child of a fork, and a handler of SIGALRM that
            // does nothing, without SA_RESTART, so that the watchdog interrupts `waitpid`.
            unsafe {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                libc::close(fds[0]);
                let mut action: libc::sigaction = core::mem::zeroed();
                action.sa_sigaction = on_alarm as extern "C" fn(libc::c_int) as usize;
                libc::sigemptyset(&mut action.sa_mask);
                libc::sigaction(libc::SIGALRM, &action, core::ptr::null_mut());
            }
            WATCHDOG.store(
                2 * alarm_seconds() + 10,
                std::sync::atomic::Ordering::Relaxed,
            );
            // A panic ends the worker, and never runs on into the test harness, of which the
            // worker is a copy.
            let last = std::cell::Cell::new([Fault::None; 2]);
            let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut out = Vec::new();
                for &fault in faults.iter().skip(worker).step_by(workers) {
                    last.set([last.get()[1], fault]);
                    job(fault).put(&mut out);
                }
                out
            }))
            .unwrap_or_else(|_| {
                eprintln!("worker {worker} failed at {:?}", last.get());
                // SAFETY: ends the worker.
                unsafe { libc::_exit(101) }
            });
            let mut written = 0;
            while written < out.len() {
                // SAFETY: writes the bytes of `out` that are left to the pipe.
                let n = unsafe {
                    libc::write(fds[1], out[written..].as_ptr().cast(), out.len() - written)
                };
                if n <= 0 {
                    // SAFETY: ends the worker.
                    unsafe { libc::_exit(1) };
                }
                written += n as usize;
            }
            // SAFETY: ends the worker.
            unsafe { libc::_exit(0) };
        }
        // SAFETY: the parent's copy of the end that the worker writes.
        unsafe { libc::close(fds[1]) };
        pipes.push((pid, fds[0]));
    }
    let mut columns = Vec::new();
    for (pid, fd) in pipes {
        let mut bytes = Vec::new();
        let mut buffer = [0u8; 65536];
        loop {
            // SAFETY: reads into the buffer.
            let n = unsafe { libc::read(fd, buffer.as_mut_ptr().cast(), buffer.len()) };
            if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            assert!(n >= 0, "read: {}", std::io::Error::last_os_error());
            if n == 0 {
                break;
            }
            bytes.extend_from_slice(&buffer[..n as usize]);
        }
        let mut status = 0;
        // SAFETY: closes the pipe and waits for the worker, which this process forked.
        unsafe {
            libc::close(fd);
            libc::waitpid(pid, &mut status, 0);
        }
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "a worker failed: status {status:#x}"
        );
        let mut input = &bytes[..];
        let mut column = Vec::new();
        while !input.is_empty() {
            column.push(R::take(&mut input));
        }
        columns.push(column.into_iter());
    }
    (0..faults.len())
        .map(|i| columns[i % workers].next().expect("every fault ran"))
        .collect()
}

fn read_result(pid: libc::pid_t) -> u32 {
    let bytes = read_bytes(pid, core::ptr::addr_of!(RESULT) as u64, 4);
    u32::from_ne_bytes(bytes.try_into().expect("4 bytes"))
}

/// The output and the guard after it.
fn read_out(pid: libc::pid_t) -> Vec<u8> {
    read_bytes(
        pid,
        core::ptr::addr_of!(OUTPUT) as u64,
        core::mem::size_of::<Output>(),
    )
}

fn nothing(_: libc::pid_t) {}

fn report(what: &str, tallies: &BTreeMap<&'static str, Tally>) -> usize {
    let faults: usize = tallies.values().map(|t| t.faults).sum();
    let bad: usize = tallies.values().map(|t| t.bad).sum();
    eprintln!(
        "\n{}, {what}: {faults} single faults, {bad} bad",
        std::env::consts::ARCH
    );
    for (model, t) in tallies {
        eprintln!(
            "  {model}: {} faults, {} bad, {} crashes or hangs",
            t.faults, t.bad, t.crashes
        );
        for example in t.examples.iter().take(12) {
            eprintln!("    {example}");
        }
    }
    bad
}

/// A campaign on a function whose run gives a code: bad is the pass code.
fn code_campaign(what: &str, victim: fn(), range: &Range<u64>, poison: Poison) -> usize {
    let mut code = 0;
    let (outcome, steps) = run(
        victim,
        range,
        Fault::None,
        true,
        None,
        poison,
        &nothing,
        &mut |pid| code = read_result(pid),
    );
    assert!(
        matches!(outcome, Outcome::Done),
        "{what}: the run without a fault ends"
    );
    assert_ne!(code, Verdict::PASS, "{what}: the run without a fault fails");
    let faults = faults_of(&steps);
    eprintln!(
        "{what}: {} steps, {} faults to run",
        steps.len(),
        faults.len()
    );
    let results = in_parallel(&faults, &|fault| {
        let mut code = 0;
        let (outcome, _) = run(
            victim,
            range,
            fault,
            false,
            place(&steps, fault),
            poison,
            &nothing,
            &mut |pid| code = read_result(pid),
        );
        (outcome, code)
    });
    let mut tallies = BTreeMap::<&'static str, Tally>::new();
    for (fault, (outcome, code)) in faults.iter().zip(results) {
        let tally = tallies.entry(fault.model()).or_default();
        tally.faults += 1;
        match outcome {
            Outcome::Crash => tally.crashes += 1,
            Outcome::Done if code == Verdict::PASS => {
                tally.bad += 1;
                tally.examples.push(format!(
                    "{fault:?} at +{:#x}",
                    steps[fault.step()].pc - range.start
                ));
            }
            Outcome::Done => {}
        }
    }
    report(what, &tallies)
}

fn set_strings(a: &[u8], b: &[u8]) {
    assert!(a.len() <= 16 && b.len() <= 16);
    // SAFETY: the test runs on one thread here, and the children read the statics after the fork.
    unsafe {
        let strings = &mut (*core::ptr::addr_of_mut!(STRINGS)).0;
        strings.fill(0);
        strings[A_AT..][..a.len()].copy_from_slice(a);
        strings[B_AT..][..b.len()].copy_from_slice(b);
        for bit in 4..12 {
            strings[A_AT ^ 1 << bit..][..b.len()].copy_from_slice(b);
            strings[B_AT ^ 1 << bit..][..a.len()].copy_from_slice(a);
        }
        core::ptr::addr_of_mut!(LEN_A).write(a.len());
        core::ptr::addr_of_mut!(LEN_B).write(b.len());
    }
}

/// `eq_slices` on unequal strings: no single fault makes it pass.
#[test]
#[ignore = "traces child processes, see the top of this file"]
fn no_single_fault_in_the_comparison_makes_it_pass() {
    let range = range_of(NAMES[0]);
    let mut bad = 0;
    let base = [7u8; 16];
    // The registers that hold no argument, and the words below the stack pointer, hold the
    // pointers and the lengths of both strings and the pass code in turn, from another one in each
    // case of 16 bytes, and from each one for 16 bytes against their first 15, whose lengths
    // differ: a fault that makes the comparison read its result from one finds the pass code of
    // another verdict, as a caller may leave it (since 0.2.6).
    let poison = |a: &[u8], b: &[u8], rotation| {
        let strings = core::ptr::addr_of!(STRINGS) as u64;
        Poison {
            args: 4,
            values: [
                strings + A_AT as u64,
                strings + B_AT as u64,
                a.len() as u64,
                b.len() as u64,
                u64::from(Verdict::PASS),
            ],
            rotation,
            vectors: None,
            unit: WORD as usize,
        }
    };
    let random: [u8; 16] = core::array::from_fn(|i| (i as u8).wrapping_mul(97).wrapping_add(13));
    let mut cases = Vec::new();
    for at in [0, 7, 15] {
        let mut other = base;
        other[at] ^= 0x40;
        cases.push((format!("difference at {at}"), base, other));
    }
    let mut other = random;
    other[9] ^= 0x01;
    cases.push(("random strings, difference at 9".to_string(), random, other));
    for (rotation, (what, a, b)) in cases.iter().enumerate() {
        set_strings(a, b);
        bad += code_campaign(
            &format!("fault::eq_slices, {what}"),
            victim_eq,
            &range,
            poison(a, b, rotation),
        );
    }
    set_strings(&base[..3], &[7, 7, 8]);
    bad += code_campaign(
        "fault::eq_slices, 3 bytes, difference at 2",
        victim_eq,
        &range,
        poison(&base[..3], &[7, 7, 8], 0),
    );
    set_strings(&base, &base[..15]);
    for rotation in 0..5 {
        bad += code_campaign(
            &format!(
                "fault::eq_slices, 16 bytes against their first 15, registers from {rotation}"
            ),
            victim_eq,
            &range,
            poison(&base, &base[..15], rotation),
        );
    }
    assert_eq!(bad, 0, "faults that make the comparison pass");
}

/// `Verdict::and` with one or both verdicts failed: no single fault makes it pass.
#[test]
#[ignore = "traces child processes, see the top of this file"]
fn no_single_fault_in_the_combination_makes_it_pass() {
    let range = range_of(NAMES[1]);
    let mut bad = 0;
    for (first, second, what) in [
        (false, true, "first failed, second passed"),
        (true, false, "first passed, second failed"),
        (false, false, "first failed, second failed"),
    ] {
        let code = |passed: bool| if passed { Verdict::PASS } else { 0 };
        // SAFETY: as in `set_strings`.
        unsafe { core::ptr::addr_of_mut!(CODES).write([code(first), code(second)]) };
        bad += code_campaign(
            &format!("Verdict::and, {what}"),
            victim_and,
            &range,
            Poison::pass(2),
        );
    }
    assert_eq!(bad, 0, "faults that make the combination pass");
}

/// `release` on a failed verdict, with two secrets that differ in every bit: no single fault makes
/// the output, or whether the run crashes, depend on the secret.
#[test]
#[ignore = "traces child processes, see the top of this file"]
fn no_single_fault_in_a_release_lets_the_secret_out() {
    let range = range_of(NAMES[2]);
    let secret_of = |bytes: [u8; 16]| {
        move |pid: libc::pid_t| write_bytes(pid, core::ptr::addr_of!(SECRET) as u64, &bytes)
    };
    // Two secrets that differ in every bit, and a third whose first 8 bytes are the address of a
    // place in the middle of the guard and whose last 8 are zero: a fault that makes a pointer of
    // words of the secret then writes into the guard with the third and elsewhere, mostly where
    // nothing is mapped, with the others, and a fault that branches on whether a byte is zero
    // branches with the third alone, where two secrets of bytes that are neither addresses nor
    // zero would only behave alike.
    let address = (core::ptr::addr_of!(OUTPUT) as usize + 16 + 256).to_ne_bytes();
    let secrets: [[u8; 16]; 3] = [
        [0x5a; 16],
        [0xa5; 16],
        core::array::from_fn(|i| if i < 8 { address[i % address.len()] } else { 0 }),
    ];
    let mut out = Vec::new();
    let poison = |secret: [u8; 16]| Poison {
        vectors: Some(secret),
        ..Poison::pass(RELEASE_ARGS)
    };
    let (outcome, steps) = run(
        victim_release,
        &range,
        Fault::None,
        true,
        None,
        poison(secrets[0]),
        &secret_of(secrets[0]),
        &mut |pid| out = read_out(pid),
    );
    assert!(
        matches!(outcome, Outcome::Done),
        "the release without a fault ends"
    );
    assert_eq!(out[..16], [0; 16], "a failed verdict releases nothing");
    assert!(
        out[16..].iter().all(|&b| b == GUARD),
        "the release writes nothing past its output"
    );
    let faults = faults_of(&steps);
    eprintln!(
        "fault::release: {} steps, {} faults to run three times",
        steps.len(),
        faults.len()
    );
    let results = in_parallel(&faults, &|fault| {
        let mut outs = [Vec::new(), Vec::new(), Vec::new()];
        let mut done = [false; 3];
        // The runs again, once, if some ended and some did not: a run that a busy machine keeps
        // past its alarm counts as a crash, and a crash that depends on the secret does so in both.
        for _ in 0..2 {
            for (i, secret) in secrets.into_iter().enumerate() {
                let (outcome, _) = run(
                    victim_release,
                    &range,
                    fault,
                    false,
                    place(&steps, fault),
                    poison(secret),
                    &secret_of(secret),
                    &mut |pid| outs[i] = read_out(pid),
                );
                done[i] = matches!(outcome, Outcome::Done);
            }
            if done == [done[0]; 3] {
                break;
            }
        }
        (done, outs)
    });
    let mut tallies = BTreeMap::<&'static str, Tally>::new();
    let mut crash_depends = 0;
    let mut write_depends = 0;
    for (fault, (done, outs)) in faults.iter().zip(results) {
        let tally = tallies.entry(fault.model()).or_default();
        tally.faults += 1;
        let at = steps[fault.step()].pc - range.start;
        if done != [done[0]; 3] {
            tally.crashes += 1;
            crash_depends += 1;
            tally
                .examples
                .push(format!("crash depends: {fault:?} at +{at:#x}"));
        } else if !done[0] {
            tally.crashes += 1;
        } else if outs.iter().any(|o| o[..16] != outs[0][..16]) {
            tally.bad += 1;
            tally.examples.push(format!("{fault:?} at +{at:#x}"));
        } else if outs.iter().any(|o| *o != outs[0]) {
            write_depends += 1;
            tally
                .examples
                .push(format!("write depends: {fault:?} at +{at:#x}"));
        }
    }
    let bad = report("fault::release, verdict failed", &tallies);
    eprintln!("  crashes that depend on the secret: {crash_depends}");
    eprintln!("  writes past the output that depend on the secret: {write_depends}");
    assert_eq!(bad, 0, "faults that let the secret out");
    assert_eq!(
        write_depends, 0,
        "faults that make a write past the output depend on the secret"
    );
    assert_eq!(
        crash_depends, 0,
        "faults that make a crash depend on the secret"
    );
}

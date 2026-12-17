//! Single faults in the countermeasures of `fault` on x86-64, AArch64 and x86, on the processor
//! itself: the simulation of `leakage` covers 32-bit Arm and RV32 only. On x86-64 and AArch64,
//! `Verdict::and` and `release` are assembly and `eq_slices` compiled code, on x86 all three are
//! compiled code. Built with `RUSTFLAGS="--cfg side_channel_toolkit_portable"`, the tests measure
//! the compiled versions of all three instead.
//!
//! Each run forks a child that the test traces with `ptrace`. The child stops, then calls a
//! countermeasure through a pointer, so that it runs the function as compiled, not inlined into
//! the caller, with the registers that a call preserves set to zero, so that nothing of the
//! parent's state reaches the run. The parent writes the inputs of the run into the child's
//! memory, stops it at the first instruction of the function, steps it one instruction at a time
//! to the one that the fault picks, changes one thing and lets it run to its end: a skip of one,
//! two or three instructions, a flip of a bit of the instruction as it is fetched, a flip of a bit
//! of a register that the instruction wrote, that register reset to zero or set to all ones, a
//! conditional branch taken the other way, a flip of one of the flags before the instruction, and
//! a flip of a bit of a value that the instruction loads or stores. The faults cover every
//! instruction that a run executes inside the function, as in the simulation. A run that the
//! processor stops with a signal, or that does not end within five seconds, counts as a crash. The
//! faults of a campaign run on all the processors of the machine, each thread tracing the children
//! that it forks.
//!
//! A flipped flag stays flipped until an instruction writes the flags again, so that the flips
//! before every instruction reach every condition that reads them: of a conditional branch, a
//! conditional select or set (`cmov`, `setcc`, `csel`, `cset`) and an addition or subtraction with
//! carry (`sbb`, `adc`). The memory that an instruction loads or stores, and the registers that it
//! writes, come from its decoded operands, not from what changed in a run: a failed release
//! stores zeros over zeros. A flip of a value loaded changes the memory for that instruction alone,
//! a flip of a value stored changes it after the instruction.
//!
//! The comparison and the combination must not pass on failed inputs. The release, on a failed
//! verdict, runs twice for each fault, with two secrets that differ in every bit, and neither its
//! output, nor what it writes to a guard of 512 bytes after the output, nor whether it crashes may
//! differ between the two.
//!
//! ```text
//! cargo test --release --features asmcheck,lock --test fault_native -- --ignored --nocapture \
//!     --test-threads=1
//! ```
//!
//! On x86, with `--target i686-unknown-linux-gnu` on x86-64 Linux with the 32-bit C library.

#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "x86"),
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

static mut A: [u8; 16] = [0; 16];
static mut B: [u8; 16] = [0; 16];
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
        let a = &*core::ptr::addr_of!(A);
        let b = &*core::ptr::addr_of!(B);
        let code = black_box(EQ)(&a[..LEN_A], &b[..LEN_B]).code();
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

#[cfg(target_arch = "aarch64")]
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

#[cfg(target_arch = "aarch64")]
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

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
fn flip_flag(regs: &mut Regs, bit: u32) {
    regs.eflags ^= 1 << bit;
}

#[cfg(target_arch = "aarch64")]
fn flip_flag(regs: &mut Regs, bit: u32) {
    regs.pstate ^= 1 << bit;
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

fn read_bytes(pid: libc::pid_t, address: u64, len: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(len + 2 * WORD as usize);
    let start = address & !(WORD - 1);
    let mut at = start;
    while at < address + len as u64 {
        bytes.extend_from_slice(&peek(pid, at).to_le_bytes());
        at += WORD;
    }
    let skip = (address - start) as usize;
    bytes[skip..skip + len].to_vec()
}

fn write_bytes(pid: libc::pid_t, address: u64, data: &[u8]) {
    let start = address & !(WORD - 1);
    let end = (address + data.len() as u64 + WORD - 1) & !(WORD - 1);
    let mut at = start;
    while at < end {
        let mut word = peek(pid, at).to_le_bytes();
        for (i, b) in word.iter_mut().enumerate() {
            let a = at + i as u64;
            if a >= address && a < address + data.len() as u64 {
                *b = data[(a - address) as usize];
            }
        }
        poke(pid, at, usize::from_le_bytes(word));
        at += WORD;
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

#[cfg(target_arch = "aarch64")]
fn word(address: u64) -> u32 {
    u32::from_le_bytes(code(address, 4).try_into().expect("4 bytes"))
}

/// The sign extension of the low `bits` bits of `value`.
#[cfg(target_arch = "aarch64")]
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

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
const BREAKPOINT: &[u8] = &[0xcc];
#[cfg(target_arch = "aarch64")]
const BREAKPOINT: &[u8] = &[0x00, 0x00, 0x20, 0xd4];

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

fn wait(pid: libc::pid_t) -> libc::c_int {
    let mut status = 0;
    // SAFETY: waits for the traced child.
    unsafe { libc::waitpid(pid, &mut status, 0) };
    status
}

fn stopped_by(status: libc::c_int, signal: libc::c_int) -> bool {
    libc::WIFSTOPPED(status) && libc::WSTOPSIG(status) == signal
}

fn single_step(pid: libc::pid_t) -> libc::c_int {
    // SAFETY: steps the traced child.
    unsafe { libc::ptrace(libc::PTRACE_SINGLESTEP, pid, 0usize, 0usize) };
    wait(pid)
}

fn kill(pid: libc::pid_t) {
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

#[cfg(target_arch = "aarch64")]
fn return_address(_pid: libc::pid_t, regs: &Regs) -> u64 {
    regs.x[30]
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

/// Runs `victim` in a traced child with `fault` inside `range`: writes the inputs of the run into
/// the child with `poke_inputs`, steps it from the first instruction of the function, counting the
/// steps inside it, and applies the fault at step `fault.step()`, then lets the child run to its
/// end. Returns the outcome and, when `trace`, the steps inside the function of a whole run, and
/// reads the child's statics at its end with `read`.
fn run(
    victim: fn(),
    range: &Range<u64>,
    fault: Fault,
    trace: bool,
    poke_inputs: &dyn Fn(libc::pid_t),
    read: &mut dyn FnMut(libc::pid_t),
) -> (Outcome, Vec<Step>) {
    // SAFETY: the child traces itself, stops, runs the victim, which allocates nothing and takes
    // no lock, stops again and exits. The parent alone touches it in between.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        // SAFETY: in the child, calls that are safe after a fork, and the victim, as above. A
        // fault can send the victim into a panic, whose message would only fill the output.
        unsafe {
            let null = libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY);
            libc::dup2(null, 2);
            // killed if the thread that traces it ends first, so that no child outlives the test
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            libc::ptrace(libc::PTRACE_TRACEME, 0, 0usize, 0usize);
            libc::alarm(5);
            libc::raise(libc::SIGSTOP);
            call_clean(victim);
            libc::raise(libc::SIGSTOP);
            libc::_exit(0);
        }
    }
    let mut steps = Vec::new();
    let status = wait(pid);
    assert!(stopped_by(status, libc::SIGSTOP), "the child stops first");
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
    set_regs(pid, &regs);
    let back = return_address(pid, &regs);

    let target = fault.step();
    let mut index = 0usize;
    let mut total = 0usize;
    loop {
        let regs = get_regs(pid);
        let here = pc(&regs);
        if here == back {
            break;
        }
        let inside = range.contains(&here);
        if inside && index == target {
            if let Some(status) = apply(pid, fault, here) {
                if !stopped_by(status, libc::SIGTRAP) {
                    kill(pid);
                    return (Outcome::Crash, steps);
                }
            }
            break;
        }
        let before = gprs(&regs);
        let branch = if inside { decode(here).1 } else { None };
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
    // the rest of the run, untraced, to the second stop
    // SAFETY: continues the traced child.
    unsafe { libc::ptrace(libc::PTRACE_CONT, pid, 0usize, 0usize) };
    let status = wait(pid);
    if stopped_by(status, libc::SIGSTOP) {
        read(pid);
        kill(pid);
        (Outcome::Done, steps)
    } else {
        kill(pid);
        (Outcome::Crash, steps)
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
        Fault::Condition { .. } => {
            let (len, target) = decode(here);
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
    faults
}

/// `job` on every fault, on as many threads as the machine has, each tracing the children that it
/// forks itself, in the order of `faults`.
fn in_parallel<R: Send>(faults: &[Fault], job: &(dyn Fn(Fault) -> R + Sync)) -> Vec<R> {
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    let mut results: Vec<Option<R>> = (0..faults.len()).map(|_| None).collect();
    let chunks: Vec<(usize, &mut [Option<R>])> = {
        let size = faults.len().div_ceil(threads).max(1);
        results
            .chunks_mut(size)
            .enumerate()
            .map(|(i, c)| (i * size, c))
            .collect()
    };
    std::thread::scope(|scope| {
        for (offset, chunk) in chunks {
            scope.spawn(move || {
                for (i, slot) in chunk.iter_mut().enumerate() {
                    *slot = Some(job(faults[offset + i]));
                }
            });
        }
    });
    results
        .into_iter()
        .map(|r| r.expect("every fault ran"))
        .collect()
}

fn read_result(pid: libc::pid_t) -> u32 {
    peek(pid, core::ptr::addr_of!(RESULT) as u64) as u32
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
fn code_campaign(what: &str, victim: fn(), range: &Range<u64>) -> usize {
    let mut code = 0;
    let (outcome, steps) = run(victim, range, Fault::None, true, &nothing, &mut |pid| {
        code = read_result(pid)
    });
    assert!(
        matches!(outcome, Outcome::Done),
        "{what}: the run without a fault ends"
    );
    assert_ne!(code, Verdict::PASS, "{what}: the run without a fault fails");
    let faults = faults_of(&steps);
    let results = in_parallel(&faults, &|fault| {
        let mut code = 0;
        let (outcome, _) = run(victim, range, fault, false, &nothing, &mut |pid| {
            code = read_result(pid)
        });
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
    // SAFETY: the test runs on one thread here, and the children read the statics after the fork.
    unsafe {
        let pa = &mut *core::ptr::addr_of_mut!(A);
        let pb = &mut *core::ptr::addr_of_mut!(B);
        pa[..a.len()].copy_from_slice(a);
        pb[..b.len()].copy_from_slice(b);
        core::ptr::addr_of_mut!(LEN_A).write(a.len());
        core::ptr::addr_of_mut!(LEN_B).write(b.len());
    }
}

/// The compiled `eq_slices` on unequal strings: no single fault makes it pass.
#[test]
#[ignore = "traces child processes, see the top of this file"]
fn no_single_fault_in_the_compiled_comparison_makes_it_pass() {
    let range = range_of("5fault9eq_slices");
    let mut bad = 0;
    let base = [7u8; 16];
    for at in [0, 7, 15] {
        let mut other = base;
        other[at] ^= 0x40;
        set_strings(&base, &other);
        bad += code_campaign(
            &format!("fault::eq_slices, difference at {at}"),
            victim_eq,
            &range,
        );
    }
    let random: [u8; 16] = core::array::from_fn(|i| (i as u8).wrapping_mul(97).wrapping_add(13));
    let mut other = random;
    other[9] ^= 0x01;
    set_strings(&random, &other);
    bad += code_campaign(
        "fault::eq_slices, random strings, difference at 9",
        victim_eq,
        &range,
    );
    set_strings(&base[..3], &[7, 7, 8]);
    bad += code_campaign(
        "fault::eq_slices, 3 bytes, difference at 2",
        victim_eq,
        &range,
    );
    set_strings(&base, &base[..15]);
    bad += code_campaign(
        "fault::eq_slices, 16 bytes against their first 15",
        victim_eq,
        &range,
    );
    assert_eq!(bad, 0, "faults that make the compiled comparison pass");
}

/// `Verdict::and` with one or both verdicts failed: no single fault makes it pass.
#[test]
#[ignore = "traces child processes, see the top of this file"]
fn no_single_fault_in_the_combination_makes_it_pass() {
    let range = range_of("7Verdict3and");
    let mut bad = 0;
    for (first, second, what) in [
        (false, true, "first failed, second passed"),
        (true, false, "first passed, second failed"),
        (false, false, "first failed, second failed"),
    ] {
        let code = |passed: bool| if passed { Verdict::PASS } else { 0 };
        // SAFETY: as in `set_strings`.
        unsafe { core::ptr::addr_of_mut!(CODES).write([code(first), code(second)]) };
        bad += code_campaign(&format!("Verdict::and, {what}"), victim_and, &range);
    }
    assert_eq!(bad, 0, "faults that make the combination pass");
}

/// `release` on a failed verdict, with two secrets that differ in every bit: no single fault makes
/// the output, or whether the run crashes, depend on the secret.
#[test]
#[ignore = "traces child processes, see the top of this file"]
fn no_single_fault_in_a_release_lets_the_secret_out() {
    let range = range_of("5fault7release");
    let secret_of = |byte: u8| {
        move |pid: libc::pid_t| write_bytes(pid, core::ptr::addr_of!(SECRET) as u64, &[byte; 16])
    };
    let mut out = Vec::new();
    let (outcome, steps) = run(
        victim_release,
        &range,
        Fault::None,
        true,
        &secret_of(0x5a),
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
    let results = in_parallel(&faults, &|fault| {
        let mut outs = [Vec::new(), Vec::new()];
        let mut done = [false; 2];
        for (i, byte) in [0x5a, 0xa5].into_iter().enumerate() {
            let (outcome, _) = run(
                victim_release,
                &range,
                fault,
                false,
                &secret_of(byte),
                &mut |pid| outs[i] = read_out(pid),
            );
            done[i] = matches!(outcome, Outcome::Done);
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
        match done {
            [true, true] if outs[0][..16] != outs[1][..16] => {
                tally.bad += 1;
                tally.examples.push(format!("{fault:?} at +{at:#x}"));
            }
            [true, true] if outs[0] != outs[1] => {
                write_depends += 1;
                tally
                    .examples
                    .push(format!("write depends: {fault:?} at +{at:#x}"));
            }
            [true, true] => {}
            [false, false] => tally.crashes += 1,
            _ => {
                tally.crashes += 1;
                crash_depends += 1;
                tally
                    .examples
                    .push(format!("crash depends: {fault:?} at +{at:#x}"));
            }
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

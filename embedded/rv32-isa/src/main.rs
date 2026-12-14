//! The instructions of RV32 that the interpreter of `side_channel_toolkit::leakage` runs, each on
//! random registers and memory, for a comparison of the interpreter with QEMU. Under
//! qemu-system-riscv32 the program prints what goes into every round of every case and what
//! comes out, and tests/leakage_qemu.rs runs the same function of the same file in the
//! interpreter and compares (scripts/leakage-qemu.sh). The cases cover RV32I, M, A, C, Zba, Zbb,
//! Zbc, Zbs, Zbkb, Zbkc, Zbkx, Zicond, Zcb and Zcmp, so the program is built for all of them:
//!
//! ```text
//! RUSTFLAGS="-C link-arg=-T$PWD/../boards/riscv-virt.ld \
//!     -C target-feature=+zba,+zbb,+zbc,+zbs,+zbkb,+zbkc,+zbkx,+zicond,+zcb,+zcmp" \
//!     cargo build --release --target riscv32imac-unknown-none-elf
//! ```
//!
//! The 32-bit instructions are assembled with `.option norvc`, so that they keep their encodings
//! of 32 bits whatever registers the compiler gives them, and the compressed ones are named as
//! such, on the registers that their encodings allow. Accesses are aligned: the interpreter traps
//! on the others, as microcontrollers do, where QEMU emulates them.

#![no_std]
#![no_main]

use core::arch::{asm, global_asm};
use core::fmt::{self, Write};

/// The semihosting operation that writes a string ending in 0.
const SYS_WRITE0: usize = 0x04;
/// The semihosting operation that ends the program.
const SYS_EXIT: usize = 0x18;
/// `ADP_Stopped_ApplicationExit`: QEMU exits with status 0.
const EXIT_SUCCESS: usize = 0x2_0026;
/// `ADP_Stopped_RunTimeErrorUnknown`: QEMU exits with status 1.
const EXIT_FAILURE: usize = 0x2_0023;

/// The seed of the run under QEMU, which the test reads from the first line it prints.
const SEED: u32 = 0x5eed_2026;

/// The words of a round: what goes in, then what comes out.
const WORDS: usize = 12;

/// The rounds of a case.
const ROUNDS: usize = 64;

global_asm!(
    ".section .text.start, \"ax\"",
    ".globl _start",
    "_start:",
    "la sp, _stack_top",
    "la t0, 4f",
    "csrw mtvec, t0",
    "la t0, _sbss",
    "la t1, _ebss",
    "1:",
    "bgeu t0, t1, 2f",
    "sw zero, 0(t0)",
    "addi t0, t0, 4",
    "j 1b",
    "2:",
    "call {main}",
    "3:",
    "j 3b",
    ".balign 4",
    "4:",
    "la sp, _stack_top",
    "call {trap}",
    main = sym main,
    trap = sym trap,
);

/// A trap, which no case should cause: it reports the cause and the address and ends the run, so
/// that a case that faults under QEMU fails at once rather than hangs.
extern "C" fn trap() -> ! {
    let (cause, pc, value): (u32, u32, u32);
    // SAFETY: reads of the machine trap registers, in machine mode.
    unsafe {
        asm!(
            "csrr {0}, mcause",
            "csrr {1}, mepc",
            "csrr {2}, mtval",
            out(reg) cause,
            out(reg) pc,
            out(reg) value,
            options(nomem, nostack),
        );
    }
    panic!("trap: mcause {cause:#x} at {pc:#010x}, mtval {value:#010x}");
}

/// A semihosting call: `ebreak` between the two marker instructions, uncompressed, with the
/// operation in `a0` and its argument in `a1`.
fn semihost(op: usize, arg: usize) -> usize {
    let result;
    // SAFETY: under QEMU with semihosting the debugger side handles the call, which reads only the
    // memory that the operation names.
    unsafe {
        asm!(
            ".option push",
            ".option norvc",
            ".balign 16",
            "slli zero, zero, 0x1f",
            "ebreak",
            "srai zero, zero, 7",
            ".option pop",
            inout("a0") op => result,
            in("a1") arg,
            options(nostack),
        )
    };
    result
}

/// Text written through semihosting, a line at a time.
struct Out {
    buf: [u8; 160],
    len: usize,
}

impl Out {
    fn flush(&mut self) {
        self.buf[self.len] = 0;
        semihost(SYS_WRITE0, self.buf.as_ptr() as usize);
        self.len = 0;
    }
}

impl Write for Out {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for &b in s.as_bytes() {
            if self.len == self.buf.len() - 1 {
                self.flush();
            }
            self.buf[self.len] = b;
            self.len += 1;
        }
        Ok(())
    }
}

fn exit(reason: usize) -> ! {
    semihost(SYS_EXIT, reason);
    loop {
        core::hint::spin_loop();
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    let mut out = Out {
        buf: [0; 160],
        len: 0,
    };
    let _ = writeln!(out, "FAIL: {info}");
    out.flush();
    exit(EXIT_FAILURE)
}

/// xorshift32: the same words in QEMU and in the interpreter.
struct Rng(u32);

impl Rng {
    fn next(&mut self) -> u32 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.0 = x;
        x
    }

    /// A word: one in four from the edges, where carries, signs and overflows happen, one in
    /// eight small, one in eight zero, and the others random.
    fn value(&mut self) -> u32 {
        const EDGES: [u32; 16] = [
            0,
            1,
            2,
            31,
            32,
            0x7f,
            0x80,
            0xff,
            0x7fff,
            0x8000,
            0xffff,
            0x7fff_ffff,
            0x8000_0000,
            0x8000_0001,
            0xffff_fffe,
            u32::MAX,
        ];
        let x = self.next();
        match x & 7 {
            0 | 1 => EDGES[((x >> 3) & 15) as usize],
            2 => x >> (x & 31 | 16),
            3 => 0,
            _ => self.next(),
        }
    }

    /// Two words, equal one time in eight.
    fn pair(&mut self) -> (u32, u32) {
        let n = self.value();
        if self.next() & 7 == 0 {
            (n, n)
        } else {
            (n, self.value())
        }
    }
}

type Round = [u32; WORDS];

/// The words of a round, the rest zero.
fn round(words: &[u32]) -> Round {
    let mut w = [0; WORDS];
    w[..words.len()].copy_from_slice(words);
    w
}

/// A case: its instruction, and one round of it on random values.
struct Case {
    name: &'static str,
    run: fn(&mut Rng) -> Round,
}

/// `op d, n, m`: two registers to one.
macro_rules! rr {
    ($op:literal) => {
        Case {
            name: concat!($op, " d, n, m"),
            run: {
                fn run(r: &mut Rng) -> Round {
                    let (n, m) = r.pair();
                    let d: u32;
                    // SAFETY: one instruction on registers.
                    unsafe {
                        asm!(
                            ".option push",
                            ".option norvc",
                            concat!($op, " {d}, {n}, {m}"),
                            ".option pop",
                            d = lateout(reg) d,
                            n = in(reg) n,
                            m = in(reg) m,
                            options(pure, nomem, nostack),
                        );
                    }
                    round(&[n, m, d])
                }
                run
            },
        }
    };
}

/// `op d, n`: one register to one.
macro_rules! r1 {
    ($op:literal) => {
        Case {
            name: concat!($op, " d, n"),
            run: {
                fn run(r: &mut Rng) -> Round {
                    let n = r.value();
                    let d: u32;
                    // SAFETY: one instruction on registers.
                    unsafe {
                        asm!(
                            ".option push",
                            ".option norvc",
                            concat!($op, " {d}, {n}"),
                            ".option pop",
                            d = lateout(reg) d,
                            n = in(reg) n,
                            options(pure, nomem, nostack),
                        );
                    }
                    round(&[n, d])
                }
                run
            },
        }
    };
}

/// `op d, n, imm`: a register and an immediate to a register.
macro_rules! ri {
    ($op:literal, $imm:literal) => {
        Case {
            name: concat!($op, " d, n, ", $imm),
            run: {
                fn run(r: &mut Rng) -> Round {
                    let n = r.value();
                    let d: u32;
                    // SAFETY: one instruction on registers.
                    unsafe {
                        asm!(
                            ".option push",
                            ".option norvc",
                            concat!($op, " {d}, {n}, ", $imm),
                            ".option pop",
                            d = lateout(reg) d,
                            n = in(reg) n,
                            options(pure, nomem, nostack),
                        );
                    }
                    round(&[n, d])
                }
                run
            },
        }
    };
}

/// `op d, imm`: an immediate, and for `auipc` the address of the instruction, to a register.
macro_rules! ui {
    ($op:literal, $imm:literal) => {
        Case {
            name: concat!($op, " d, ", $imm),
            run: {
                fn run(_: &mut Rng) -> Round {
                    let d: u32;
                    // SAFETY: one instruction on a register.
                    unsafe {
                        asm!(
                            ".option push",
                            ".option norvc",
                            concat!($op, " {d}, ", $imm),
                            ".option pop",
                            d = lateout(reg) d,
                            options(pure, nomem, nostack),
                        );
                    }
                    round(&[d])
                }
                run
            },
        }
    };
}

/// A branch on two registers: whether it branches.
macro_rules! br {
    ($op:literal) => {
        Case {
            name: concat!($op, " n, m"),
            run: {
                fn run(r: &mut Rng) -> Round {
                    let (n, m) = r.pair();
                    let d: u32;
                    // SAFETY: a branch within the block, and moves of immediates.
                    unsafe {
                        asm!(
                            ".option push",
                            ".option norvc",
                            concat!($op, " {n}, {m}, 2f"),
                            "li {d}, 0",
                            "j 3f",
                            "2:",
                            "li {d}, 1",
                            "3:",
                            ".option pop",
                            d = lateout(reg) d,
                            n = in(reg) n,
                            m = in(reg) m,
                            options(nomem, nostack),
                        );
                    }
                    round(&[n, m, d])
                }
                run
            },
        }
    };
}

/// A load at an offset from the second of four random words.
macro_rules! ld {
    ($op:literal, $off:literal) => {
        Case {
            name: concat!($op, " d, ", $off, "(p)"),
            run: {
                fn run(r: &mut Rng) -> Round {
                    let buf = [r.next(), r.next(), r.next(), r.next()];
                    let d: u32;
                    // SAFETY: a load within `buf`.
                    unsafe {
                        asm!(
                            ".option push",
                            ".option norvc",
                            concat!($op, " {d}, ", $off, "({p})"),
                            ".option pop",
                            d = lateout(reg) d,
                            p = in(reg) buf.as_ptr().add(1),
                            options(readonly, nostack),
                        );
                    }
                    round(&[buf[0], buf[1], buf[2], buf[3], d])
                }
                run
            },
        }
    };
}

/// A store at an offset from the second of four random words: the words before and after.
macro_rules! st {
    ($op:literal, $off:literal) => {
        Case {
            name: concat!($op, " n, ", $off, "(p)"),
            run: {
                fn run(r: &mut Rng) -> Round {
                    let mut buf = [r.next(), r.next(), r.next(), r.next()];
                    let before = buf;
                    let n = r.value();
                    // SAFETY: a store within `buf`.
                    unsafe {
                        asm!(
                            ".option push",
                            ".option norvc",
                            concat!($op, " {n}, ", $off, "({p})"),
                            ".option pop",
                            n = in(reg) n,
                            p = in(reg) buf.as_mut_ptr().add(1),
                            options(nostack),
                        );
                    }
                    let b = core::hint::black_box(buf);
                    round(&[
                        n, before[0], before[1], before[2], before[3], b[0], b[1], b[2], b[3],
                    ])
                }
                run
            },
        }
    };
}

/// An atomic operation on a word: the old value, and the word after.
macro_rules! amo {
    ($op:literal) => {
        Case {
            name: concat!($op, " d, m, (p)"),
            run: {
                fn run(r: &mut Rng) -> Round {
                    let mut w = [r.value(), r.next()];
                    let before = w[0];
                    let m = r.value();
                    let d: u32;
                    // SAFETY: an atomic operation on the first word of `w`, which is aligned.
                    unsafe {
                        asm!(
                            concat!($op, " {d}, {m}, ({p})"),
                            d = lateout(reg) d,
                            m = in(reg) m,
                            p = in(reg) w.as_mut_ptr(),
                            options(nostack),
                        );
                    }
                    let w = core::hint::black_box(w);
                    round(&[m, before, d, w[0], w[1]])
                }
                run
            },
        }
    };
}

/// A load-reserved and a store-conditional to the same word: the value loaded, the status of the
/// store, and the word after.
macro_rules! lrsc {
    ($lr:literal, $sc:literal) => {
        Case {
            name: concat!($lr, " d, (p), then ", $sc, " e, m, (p)"),
            run: {
                fn run(r: &mut Rng) -> Round {
                    let mut w = [r.value(), r.next()];
                    let before = w[0];
                    let m = r.value();
                    let (d, e): (u32, u32);
                    // SAFETY: a load-reserved and a store-conditional of the first word of `w`.
                    unsafe {
                        asm!(
                            concat!($lr, " {d}, ({p})"),
                            concat!($sc, " {e}, {m}, ({p})"),
                            d = out(reg) d,
                            e = lateout(reg) e,
                            m = in(reg) m,
                            p = in(reg) w.as_mut_ptr(),
                            options(nostack),
                        );
                    }
                    let w = core::hint::black_box(w);
                    round(&[m, before, d, e, w[0], w[1]])
                }
                run
            },
        }
    };
}

/// `op a0, a1`, compressed: two registers to the first.
macro_rules! c2 {
    ($op:literal) => {
        Case {
            name: concat!($op, " a0, a1"),
            run: {
                fn run(r: &mut Rng) -> Round {
                    let (n, m) = r.pair();
                    let d: u32;
                    // SAFETY: one instruction on registers.
                    unsafe {
                        asm!(
                            concat!($op, " a0, a1"),
                            inout("a0") n => d,
                            in("a1") m,
                            options(pure, nomem, nostack),
                        );
                    }
                    round(&[n, m, d])
                }
                run
            },
        }
    };
}

/// `op a0`, compressed: one register in place.
macro_rules! c1 {
    ($op:literal) => {
        Case {
            name: concat!($op, " a0"),
            run: {
                fn run(r: &mut Rng) -> Round {
                    let n = r.value();
                    let d: u32;
                    // SAFETY: one instruction on a register.
                    unsafe {
                        asm!(
                            concat!($op, " a0"),
                            inout("a0") n => d,
                            options(pure, nomem, nostack),
                        );
                    }
                    round(&[n, d])
                }
                run
            },
        }
    };
}

/// `op a0, imm`, compressed: a register and an immediate to the register.
macro_rules! ci {
    ($op:literal, $imm:literal) => {
        Case {
            name: concat!($op, " a0, ", $imm),
            run: {
                fn run(r: &mut Rng) -> Round {
                    let n = r.value();
                    let d: u32;
                    // SAFETY: one instruction on a register.
                    unsafe {
                        asm!(
                            concat!($op, " a0, ", $imm),
                            inout("a0") n => d,
                            options(pure, nomem, nostack),
                        );
                    }
                    round(&[n, d])
                }
                run
            },
        }
    };
}

/// `op a0, imm`, compressed: an immediate to a register.
macro_rules! cu {
    ($op:literal, $imm:literal) => {
        Case {
            name: concat!($op, " a0, ", $imm),
            run: {
                fn run(_: &mut Rng) -> Round {
                    let d: u32;
                    // SAFETY: one instruction on a register.
                    unsafe {
                        asm!(
                            concat!($op, " a0, ", $imm),
                            out("a0") d,
                            options(pure, nomem, nostack),
                        );
                    }
                    round(&[d])
                }
                run
            },
        }
    };
}

/// A compressed load at an offset from the first of four random words.
macro_rules! cld {
    ($op:literal, $off:literal) => {
        Case {
            name: concat!($op, " a0, ", $off, "(a1)"),
            run: {
                fn run(r: &mut Rng) -> Round {
                    let buf = [r.next(), r.next(), r.next(), r.next()];
                    let d: u32;
                    // SAFETY: a load within `buf`.
                    unsafe {
                        asm!(
                            concat!($op, " a0, ", $off, "(a1)"),
                            out("a0") d,
                            in("a1") buf.as_ptr(),
                            options(readonly, nostack),
                        );
                    }
                    round(&[buf[0], buf[1], buf[2], buf[3], d])
                }
                run
            },
        }
    };
}

/// A compressed store at an offset from the first of four random words.
macro_rules! cst {
    ($op:literal, $off:literal) => {
        Case {
            name: concat!($op, " a0, ", $off, "(a1)"),
            run: {
                fn run(r: &mut Rng) -> Round {
                    let mut buf = [r.next(), r.next(), r.next(), r.next()];
                    let before = buf;
                    let n = r.value();
                    // SAFETY: a store within `buf`.
                    unsafe {
                        asm!(
                            concat!($op, " a0, ", $off, "(a1)"),
                            in("a0") n,
                            in("a1") buf.as_mut_ptr(),
                            options(nostack),
                        );
                    }
                    let b = core::hint::black_box(buf);
                    round(&[
                        n, before[0], before[1], before[2], before[3], b[0], b[1], b[2], b[3],
                    ])
                }
                run
            },
        }
    };
}

/// A compressed branch on a register: whether it branches.
macro_rules! cbr {
    ($op:literal) => {
        Case {
            name: concat!($op, " a0"),
            run: {
                fn run(r: &mut Rng) -> Round {
                    let n = r.value();
                    let d: u32;
                    // SAFETY: a branch within the block, and moves of immediates.
                    unsafe {
                        asm!(
                            concat!($op, " a0, 2f"),
                            "li a1, 0",
                            "j 3f",
                            "2:",
                            "li a1, 1",
                            "3:",
                            in("a0") n,
                            out("a1") d,
                            options(nomem, nostack),
                        );
                    }
                    round(&[n, d])
                }
                run
            },
        }
    };
}

/// `jal`: the link, and that it jumps over the instruction after it.
fn jal(_: &mut Rng) -> Round {
    let (d, skipped): (u32, u32);
    // SAFETY: a jump within the block.
    unsafe {
        asm!(
            ".option push",
            ".option norvc",
            "li {s}, 0",
            "jal {d}, 2f",
            "li {s}, 1",
            "2:",
            ".option pop",
            d = out(reg) d,
            s = out(reg) skipped,
            options(nomem, nostack),
        );
    }
    round(&[d, skipped])
}

/// `jalr` to a label: the link, and that it jumps over the instruction after it.
fn jalr(_: &mut Rng) -> Round {
    let (d, skipped): (u32, u32);
    // SAFETY: a jump within the block.
    unsafe {
        asm!(
            ".option push",
            ".option norvc",
            "lla {t}, 2f",
            "li {s}, 0",
            "jalr {d}, 0({t})",
            "li {s}, 1",
            "2:",
            ".option pop",
            d = out(reg) d,
            s = out(reg) skipped,
            t = out(reg) _,
            options(nomem, nostack),
        );
    }
    round(&[d, skipped])
}

/// `jalr` with an offset, to a label.
fn jalr_offset(_: &mut Rng) -> Round {
    let (d, skipped): (u32, u32);
    // SAFETY: a jump within the block.
    unsafe {
        asm!(
            ".option push",
            ".option norvc",
            "lla {t}, 2f",
            "addi {t}, {t}, -20",
            "li {s}, 0",
            "jalr {d}, 20({t})",
            "li {s}, 1",
            "2:",
            ".option pop",
            d = out(reg) d,
            s = out(reg) skipped,
            t = out(reg) _,
            options(nomem, nostack),
        );
    }
    round(&[d, skipped])
}

/// `jalr` to an odd address, whose low bit it clears.
fn jalr_odd(_: &mut Rng) -> Round {
    let (d, skipped): (u32, u32);
    // SAFETY: a jump within the block.
    unsafe {
        asm!(
            ".option push",
            ".option norvc",
            "lla {t}, 2f",
            "addi {t}, {t}, 1",
            "li {s}, 0",
            "jalr {d}, 0({t})",
            "li {s}, 1",
            "2:",
            ".option pop",
            d = out(reg) d,
            s = out(reg) skipped,
            t = out(reg) _,
            options(nomem, nostack),
        );
    }
    round(&[d, skipped])
}

/// A store-conditional without a reservation, which fails and stores nothing.
fn sc_alone(r: &mut Rng) -> Round {
    let mut w = [r.value(), r.next()];
    let before = w[0];
    let m = r.value();
    let e: u32;
    // SAFETY: a store-conditional of the first word of `w`, which is aligned.
    unsafe {
        asm!(
            "sc.w {e}, {m}, ({p})",
            e = lateout(reg) e,
            m = in(reg) m,
            p = in(reg) w.as_mut_ptr(),
            options(nostack),
        );
    }
    let w = core::hint::black_box(w);
    round(&[m, before, e, w[0], w[1]])
}

/// `c.addi4spn`: the stack pointer plus an immediate, less the stack pointer.
macro_rules! addi4spn {
    ($imm:literal) => {
        Case {
            name: concat!("c.addi4spn a0, sp, ", $imm),
            run: {
                fn run(_: &mut Rng) -> Round {
                    let d: u32;
                    // SAFETY: arithmetic on the stack pointer, which stays as it was.
                    unsafe {
                        asm!(
                            concat!("c.addi4spn a0, sp, ", $imm),
                            "sub a0, a0, sp",
                            out("a0") d,
                            options(pure, nomem, nostack),
                        );
                    }
                    round(&[d])
                }
                run
            },
        }
    };
}

/// `c.addi16sp`: how far it moves the stack pointer, which the block then puts back.
macro_rules! addi16sp {
    ($imm:literal) => {
        Case {
            name: concat!("c.addi16sp sp, ", $imm),
            run: {
                fn run(_: &mut Rng) -> Round {
                    let d: u32;
                    // SAFETY: the stack pointer moves and comes back, nothing is stored.
                    unsafe {
                        asm!(
                            "mv a1, sp",
                            concat!("c.addi16sp sp, ", $imm),
                            "sub a0, sp, a1",
                            "mv sp, a1",
                            out("a0") d,
                            out("a1") _,
                            options(nomem),
                        );
                    }
                    round(&[d])
                }
                run
            },
        }
    };
}

/// `c.swsp` and `c.lwsp`: a word through the stack.
fn swsp_lwsp(r: &mut Rng) -> Round {
    let n = r.value();
    let d: u32;
    // SAFETY: a frame of 16 bytes below the stack pointer, given back.
    unsafe {
        asm!(
            "addi sp, sp, -16",
            "c.swsp a1, 8(sp)",
            "c.lwsp a0, 8(sp)",
            "addi sp, sp, 16",
            out("a0") d,
            in("a1") n,
        );
    }
    round(&[n, d])
}

/// `c.lwsp` of a word that `sw` stored, at the largest offset of the frame.
fn lwsp(r: &mut Rng) -> Round {
    let n = r.value();
    let d: u32;
    // SAFETY: a frame of 16 bytes below the stack pointer, given back.
    unsafe {
        asm!(
            "addi sp, sp, -16",
            ".option push",
            ".option norvc",
            "sw a1, 12(sp)",
            ".option pop",
            "c.lwsp a0, 12(sp)",
            "addi sp, sp, 16",
            out("a0") d,
            in("a1") n,
        );
    }
    round(&[n, d])
}

/// `c.j`: that it jumps over the instruction after it.
fn c_j(_: &mut Rng) -> Round {
    let skipped: u32;
    // SAFETY: a jump within the block.
    unsafe {
        asm!(
            "li a0, 0",
            "c.j 2f",
            "li a0, 1",
            "2:",
            out("a0") skipped,
            options(nomem, nostack),
        );
    }
    round(&[skipped])
}

/// `c.jal`: the link.
fn c_jal(_: &mut Rng) -> Round {
    let (d, skipped): (u32, u32);
    // SAFETY: a jump within the block, which writes `ra`.
    unsafe {
        asm!(
            "li a1, 0",
            "c.jal 2f",
            "li a1, 1",
            "2:",
            "mv a0, ra",
            out("a0") d,
            out("a1") skipped,
            out("ra") _,
            options(nomem, nostack),
        );
    }
    round(&[d, skipped])
}

/// `c.jr`: that it jumps over the instruction after it.
fn c_jr(_: &mut Rng) -> Round {
    let skipped: u32;
    // SAFETY: a jump within the block.
    unsafe {
        asm!(
            "lla a1, 2f",
            "li a0, 0",
            "c.jr a1",
            "li a0, 1",
            "2:",
            out("a0") skipped,
            out("a1") _,
            options(nomem, nostack),
        );
    }
    round(&[skipped])
}

/// `c.jalr`: the link.
fn c_jalr(_: &mut Rng) -> Round {
    let (d, skipped): (u32, u32);
    // SAFETY: a jump within the block, which writes `ra`.
    unsafe {
        asm!(
            "lla a1, 2f",
            "li a2, 0",
            "c.jalr a1",
            "li a2, 1",
            "2:",
            "mv a0, ra",
            out("a0") d,
            out("a1") _,
            out("a2") skipped,
            out("ra") _,
            options(nomem, nostack),
        );
    }
    round(&[d, skipped])
}

/// `c.nop`, which changes nothing.
fn c_nop(r: &mut Rng) -> Round {
    let n = r.value();
    let d: u32;
    // SAFETY: an instruction that does nothing.
    unsafe {
        asm!("c.nop", inout("a0") n => d, options(pure, nomem, nostack));
    }
    round(&[n, d])
}

/// `cm.mvsa01`: `a0` and `a1` to two saved registers.
fn mvsa01(r: &mut Rng) -> Round {
    let (n, m) = (r.value(), r.value());
    let (d, e): (u32, u32);
    // SAFETY: moves between registers.
    unsafe {
        asm!(
            "cm.mvsa01 s2, s3",
            in("a0") n,
            in("a1") m,
            out("s2") d,
            out("s3") e,
            options(pure, nomem, nostack),
        );
    }
    round(&[n, m, d, e])
}

/// `cm.mva01s`: two saved registers to `a0` and `a1`.
fn mva01s(r: &mut Rng) -> Round {
    let (n, m) = (r.value(), r.value());
    let (d, e): (u32, u32);
    // SAFETY: moves between registers.
    unsafe {
        asm!(
            "cm.mva01s s4, s7",
            in("s4") n,
            in("s7") m,
            out("a0") d,
            out("a1") e,
            options(pure, nomem, nostack),
        );
    }
    round(&[n, m, d, e])
}

/// `cm.push {ra}, -32` and `cm.pop {ra}, 32`: the word pushed, and `ra` popped.
fn push_pop_ra(r: &mut Rng) -> Round {
    let a = r.value();
    let (x, y): (u32, u32);
    // SAFETY: the push and the pop move the stack pointer down and back, `ra` is a clobber.
    unsafe {
        asm!(
            "mv ra, {a}",
            "cm.push {{ra}}, -32",
            "lw {x}, 28(sp)",
            "li ra, 0",
            "cm.pop {{ra}}, 32",
            "mv {y}, ra",
            a = in(reg) a,
            x = out(reg) x,
            y = out(reg) y,
            out("ra") _,
        );
    }
    round(&[a, x, y])
}

/// `cm.push {ra, s0-s1}, -32` and `cm.pop {ra, s0-s1}, 32`: the words pushed, and the
/// registers popped. The block keeps `s0` and `s1` on the stack, and its operands are in registers
/// that it names, since the compiler may give an operand `s0`, which the block restores at its end.
fn push_pop_3(r: &mut Rng) -> Round {
    let (a, b, c) = (r.value(), r.value(), r.value());
    let (x0, x1, x2, y0, y1, y2): (u32, u32, u32, u32, u32, u32);
    // SAFETY: `s0` and `s1` are saved and restored, the push and the pop move the stack pointer
    // down and back, `ra` is a clobber.
    unsafe {
        asm!(
            "addi sp, sp, -16",
            "sw s0, 0(sp)",
            "sw s1, 4(sp)",
            "mv ra, t3",
            "mv s0, t4",
            "mv s1, t5",
            "cm.push {{ra, s0-s1}}, -32",
            "lw a0, 20(sp)",
            "lw a1, 24(sp)",
            "lw a2, 28(sp)",
            "li ra, 0",
            "li s0, 0",
            "li s1, 0",
            "cm.pop {{ra, s0-s1}}, 32",
            "mv a3, ra",
            "mv a4, s0",
            "mv a5, s1",
            "lw s0, 0(sp)",
            "lw s1, 4(sp)",
            "addi sp, sp, 16",
            in("t3") a,
            in("t4") b,
            in("t5") c,
            out("a0") x0,
            out("a1") x1,
            out("a2") x2,
            out("a3") y0,
            out("a4") y1,
            out("a5") y2,
            out("ra") _,
        );
    }
    round(&[a, b, c, x0, x1, x2, y0, y1, y2])
}

/// `cm.push {ra, s0-s2}, -64` and `cm.pop {ra, s0-s2}, 64`, with the extra frame, as
/// `push_pop_3` does it.
fn push_pop_4(r: &mut Rng) -> Round {
    let (a, b, c, e) = (r.value(), r.value(), r.value(), r.value());
    let (x0, x1, x2, x3, y0, y1, y2, y3): (u32, u32, u32, u32, u32, u32, u32, u32);
    // SAFETY: as in `push_pop_3`, and `s2` is an operand.
    unsafe {
        asm!(
            "addi sp, sp, -16",
            "sw s0, 0(sp)",
            "sw s1, 4(sp)",
            "mv ra, t3",
            "mv s0, t4",
            "mv s1, t5",
            "cm.push {{ra, s0-s2}}, -64",
            "lw a0, 48(sp)",
            "lw a1, 52(sp)",
            "lw a2, 56(sp)",
            "lw a3, 60(sp)",
            "li ra, 0",
            "li s0, 0",
            "li s1, 0",
            "li s2, 0",
            "cm.pop {{ra, s0-s2}}, 64",
            "mv a4, ra",
            "mv a5, s0",
            "mv a6, s1",
            "lw s0, 0(sp)",
            "lw s1, 4(sp)",
            "addi sp, sp, 16",
            in("t3") a,
            in("t4") b,
            in("t5") c,
            out("a0") x0,
            out("a1") x1,
            out("a2") x2,
            out("a3") x3,
            out("a4") y0,
            out("a5") y1,
            out("a6") y2,
            inout("s2") e => y3,
            out("ra") _,
        );
    }
    round(&[a, b, c, e, x0, x1, x2, x3, y0, y1, y2, y3])
}

/// `cm.popret {ra, s0}, 16`: it returns to the address pushed, with `s0` popped. Its operands
/// are in registers that it names, as in `push_pop_3`.
fn popret(r: &mut Rng) -> Round {
    let b = r.value();
    let (y0, y1): (u32, u32);
    // SAFETY: `s0` is saved and restored, the push and the pop move the stack pointer down and
    // back, and the return lands on the label after it. `ra` is a clobber.
    unsafe {
        asm!(
            "addi sp, sp, -16",
            "sw s0, 0(sp)",
            "lla ra, 2f",
            "mv s0, t3",
            "cm.push {{ra, s0}}, -16",
            "li ra, 0",
            "li s0, 0",
            "cm.popret {{ra, s0}}, 16",
            "c.unimp",
            "2:",
            "mv a0, ra",
            "mv a1, s0",
            "lw s0, 0(sp)",
            "addi sp, sp, 16",
            in("t3") b,
            out("a0") y0,
            out("a1") y1,
            out("ra") _,
        );
    }
    round(&[b, y0, y1])
}

/// `cm.popretz {ra}, 32`: it returns to the address pushed, with `a0` zero.
fn popretz(r: &mut Rng) -> Round {
    let n = r.value();
    let (y0, d): (u32, u32);
    // SAFETY: the push and the pop move the stack pointer down and back, and the return lands on
    // the label after it. `ra` is a clobber.
    unsafe {
        asm!(
            "lla ra, 2f",
            "cm.push {{ra}}, -32",
            "li ra, 0",
            "cm.popretz {{ra}}, 32",
            "c.unimp",
            "2:",
            "mv {y0}, ra",
            y0 = out(reg) y0,
            inout("a0") n => d,
            out("ra") _,
        );
    }
    round(&[n, y0, d])
}

/// Every case, in the order of their indices.
static CASES: &[Case] = &[
    // RV32I: registers.
    rr!("add"),
    rr!("sub"),
    rr!("sll"),
    rr!("slt"),
    rr!("sltu"),
    rr!("xor"),
    rr!("srl"),
    rr!("sra"),
    rr!("or"),
    rr!("and"),
    // RV32I: immediates.
    ri!("addi", "-2048"),
    ri!("addi", "-1"),
    ri!("addi", "0"),
    ri!("addi", "1"),
    ri!("addi", "2047"),
    ri!("addi", "1234"),
    ri!("slti", "-2048"),
    ri!("slti", "-1"),
    ri!("slti", "0"),
    ri!("slti", "1"),
    ri!("slti", "2047"),
    ri!("sltiu", "-2048"),
    ri!("sltiu", "-1"),
    ri!("sltiu", "0"),
    ri!("sltiu", "1"),
    ri!("sltiu", "2047"),
    ri!("xori", "-1"),
    ri!("xori", "0"),
    ri!("xori", "1365"),
    ri!("xori", "-1366"),
    ri!("ori", "-1"),
    ri!("ori", "0"),
    ri!("ori", "2047"),
    ri!("ori", "-2048"),
    ri!("andi", "-1"),
    ri!("andi", "0"),
    ri!("andi", "255"),
    ri!("andi", "-2048"),
    ri!("slli", "0"),
    ri!("slli", "1"),
    ri!("slli", "13"),
    ri!("slli", "31"),
    ri!("srli", "0"),
    ri!("srli", "1"),
    ri!("srli", "13"),
    ri!("srli", "31"),
    ri!("srai", "0"),
    ri!("srai", "1"),
    ri!("srai", "13"),
    ri!("srai", "31"),
    ui!("lui", "0"),
    ui!("lui", "1"),
    ui!("lui", "0x80000"),
    ui!("lui", "0xfffff"),
    ui!("lui", "0x12345"),
    ui!("auipc", "0"),
    ui!("auipc", "1"),
    ui!("auipc", "0x80000"),
    ui!("auipc", "0xfffff"),
    // RV32I: control.
    br!("beq"),
    br!("bne"),
    br!("blt"),
    br!("bge"),
    br!("bltu"),
    br!("bgeu"),
    Case {
        name: "jal d, label",
        run: jal,
    },
    Case {
        name: "jalr d, 0(t)",
        run: jalr,
    },
    Case {
        name: "jalr d, 20(t)",
        run: jalr_offset,
    },
    Case {
        name: "jalr d, 0(t) to an odd address",
        run: jalr_odd,
    },
    // RV32I: memory.
    ld!("lb", "-4"),
    ld!("lb", "-1"),
    ld!("lb", "0"),
    ld!("lb", "3"),
    ld!("lb", "9"),
    ld!("lh", "-4"),
    ld!("lh", "-2"),
    ld!("lh", "0"),
    ld!("lh", "2"),
    ld!("lh", "10"),
    ld!("lw", "-4"),
    ld!("lw", "0"),
    ld!("lw", "4"),
    ld!("lw", "8"),
    ld!("lbu", "-3"),
    ld!("lbu", "0"),
    ld!("lbu", "1"),
    ld!("lbu", "11"),
    ld!("lhu", "-2"),
    ld!("lhu", "0"),
    ld!("lhu", "2"),
    ld!("lhu", "6"),
    st!("sb", "-4"),
    st!("sb", "-1"),
    st!("sb", "0"),
    st!("sb", "3"),
    st!("sb", "11"),
    st!("sh", "-4"),
    st!("sh", "-2"),
    st!("sh", "0"),
    st!("sh", "2"),
    st!("sh", "10"),
    st!("sw", "-4"),
    st!("sw", "0"),
    st!("sw", "4"),
    st!("sw", "8"),
    // M.
    rr!("mul"),
    rr!("mulh"),
    rr!("mulhsu"),
    rr!("mulhu"),
    rr!("div"),
    rr!("divu"),
    rr!("rem"),
    rr!("remu"),
    // A.
    amo!("amoswap.w"),
    amo!("amoadd.w"),
    amo!("amoxor.w"),
    amo!("amoand.w"),
    amo!("amoor.w"),
    amo!("amomin.w"),
    amo!("amomax.w"),
    amo!("amominu.w"),
    amo!("amomaxu.w"),
    amo!("amoadd.w.aqrl"),
    amo!("amoswap.w.aq"),
    lrsc!("lr.w", "sc.w"),
    lrsc!("lr.w.aq", "sc.w.rl"),
    lrsc!("lr.w.aqrl", "sc.w.aqrl"),
    Case {
        name: "sc.w e, m, (p) without a reservation",
        run: sc_alone,
    },
    // Zba.
    rr!("sh1add"),
    rr!("sh2add"),
    rr!("sh3add"),
    // Zbb.
    rr!("andn"),
    rr!("orn"),
    rr!("xnor"),
    rr!("min"),
    rr!("minu"),
    rr!("max"),
    rr!("maxu"),
    rr!("rol"),
    rr!("ror"),
    r1!("clz"),
    r1!("ctz"),
    r1!("cpop"),
    r1!("sext.b"),
    r1!("sext.h"),
    r1!("zext.h"),
    r1!("orc.b"),
    r1!("rev8"),
    ri!("rori", "0"),
    ri!("rori", "1"),
    ri!("rori", "13"),
    ri!("rori", "31"),
    // Zbc and Zbkc.
    rr!("clmul"),
    rr!("clmulh"),
    rr!("clmulr"),
    // Zbs.
    rr!("bclr"),
    rr!("bset"),
    rr!("binv"),
    rr!("bext"),
    ri!("bclri", "0"),
    ri!("bclri", "7"),
    ri!("bclri", "31"),
    ri!("bseti", "0"),
    ri!("bseti", "7"),
    ri!("bseti", "31"),
    ri!("binvi", "0"),
    ri!("binvi", "7"),
    ri!("binvi", "31"),
    ri!("bexti", "0"),
    ri!("bexti", "7"),
    ri!("bexti", "31"),
    // Zbkb.
    rr!("pack"),
    rr!("packh"),
    r1!("brev8"),
    r1!("zip"),
    r1!("unzip"),
    // Zbkx.
    rr!("xperm4"),
    rr!("xperm8"),
    // Zicond.
    rr!("czero.eqz"),
    rr!("czero.nez"),
    // C.
    addi4spn!("4"),
    addi4spn!("16"),
    addi4spn!("1020"),
    addi16sp!("-64"),
    addi16sp!("-512"),
    addi16sp!("496"),
    cld!("c.lw", "0"),
    cld!("c.lw", "4"),
    cld!("c.lw", "12"),
    cst!("c.sw", "0"),
    cst!("c.sw", "4"),
    cst!("c.sw", "12"),
    ci!("c.addi", "-32"),
    ci!("c.addi", "-1"),
    ci!("c.addi", "1"),
    ci!("c.addi", "31"),
    cu!("c.li", "-32"),
    cu!("c.li", "0"),
    cu!("c.li", "31"),
    cu!("c.lui", "1"),
    cu!("c.lui", "31"),
    cu!("c.lui", "0xfffe0"),
    cu!("c.lui", "0xfffff"),
    ci!("c.srli", "1"),
    ci!("c.srli", "31"),
    ci!("c.srai", "1"),
    ci!("c.srai", "31"),
    ci!("c.andi", "-32"),
    ci!("c.andi", "-1"),
    ci!("c.andi", "0"),
    ci!("c.andi", "31"),
    c2!("c.sub"),
    c2!("c.xor"),
    c2!("c.or"),
    c2!("c.and"),
    cbr!("c.beqz"),
    cbr!("c.bnez"),
    ci!("c.slli", "1"),
    ci!("c.slli", "13"),
    ci!("c.slli", "31"),
    c2!("c.mv"),
    c2!("c.add"),
    Case {
        name: "c.swsp a1, 8(sp), then c.lwsp a0, 8(sp)",
        run: swsp_lwsp,
    },
    Case {
        name: "c.lwsp a0, 12(sp)",
        run: lwsp,
    },
    Case {
        name: "c.j label",
        run: c_j,
    },
    Case {
        name: "c.jal label",
        run: c_jal,
    },
    Case {
        name: "c.jr a1",
        run: c_jr,
    },
    Case {
        name: "c.jalr a1",
        run: c_jalr,
    },
    Case {
        name: "c.nop",
        run: c_nop,
    },
    // Zcb.
    cld!("c.lbu", "0"),
    cld!("c.lbu", "1"),
    cld!("c.lbu", "2"),
    cld!("c.lbu", "3"),
    cld!("c.lhu", "0"),
    cld!("c.lhu", "2"),
    cld!("c.lh", "0"),
    cld!("c.lh", "2"),
    cst!("c.sb", "0"),
    cst!("c.sb", "1"),
    cst!("c.sb", "3"),
    cst!("c.sh", "0"),
    cst!("c.sh", "2"),
    c1!("c.zext.b"),
    c1!("c.sext.b"),
    c1!("c.zext.h"),
    c1!("c.sext.h"),
    c1!("c.not"),
    c2!("c.mul"),
    // Zcmp.
    Case {
        name: "cm.mvsa01 s2, s3",
        run: mvsa01,
    },
    Case {
        name: "cm.mva01s s4, s7",
        run: mva01s,
    },
    Case {
        name: "cm.push {ra}, -32, then cm.pop {ra}, 32",
        run: push_pop_ra,
    },
    Case {
        name: "cm.push {ra, s0-s1}, -32, then cm.pop {ra, s0-s1}, 32",
        run: push_pop_3,
    },
    Case {
        name: "cm.push {ra, s0-s2}, -64, then cm.pop {ra, s0-s2}, 64",
        run: push_pop_4,
    },
    Case {
        name: "cm.popret {ra, s0}, 16",
        run: popret,
    },
    Case {
        name: "cm.popretz {ra}, 32",
        run: popretz,
    },
];

/// The number of cases.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn isa_count() -> u32 {
    CASES.len() as u32
}

/// Runs the rounds of case `index` from `seed` into `out`, each round its words in and out, and
/// returns the number of rounds, 0 for an index beyond the cases.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn isa_case(index: u32, seed: u32, out: &mut [u32; ROUNDS * WORDS]) -> u32 {
    let Some(case) = CASES.get(index as usize) else {
        return 0;
    };
    let mut rng = Rng(seed ^ index.wrapping_add(1).wrapping_mul(0x9e37_79b9) | 1);
    for round in out.chunks_exact_mut(WORDS) {
        round.copy_from_slice(&(case.run)(&mut rng));
    }
    ROUNDS as u32
}

/// Prints every round of every case: a line with the seed and the shape, then for each case a
/// line with its index and its name and a line of hexadecimal words for each round.
extern "C" fn main() -> ! {
    let mut out = Out {
        buf: [0; 160],
        len: 0,
    };
    let _ = writeln!(
        out,
        "seed {SEED:08x} cases {} rounds {ROUNDS} words {WORDS}",
        isa_count()
    );
    out.flush();
    let mut rounds = [0u32; ROUNDS * WORDS];
    for (i, case) in CASES.iter().enumerate() {
        if isa_case(i as u32, SEED, &mut rounds) != ROUNDS as u32 {
            panic!("case {i} ran no rounds");
        }
        let _ = writeln!(out, "case {i} {}", case.name);
        out.flush();
        for round in rounds.chunks_exact(WORDS) {
            for (k, w) in round.iter().enumerate() {
                let _ = write!(out, "{}{w:08x}", if k == 0 { "" } else { " " });
            }
            let _ = out.write_str("\n");
            out.flush();
        }
    }
    let _ = out.write_str("end\n");
    out.flush();
    exit(EXIT_SUCCESS)
}

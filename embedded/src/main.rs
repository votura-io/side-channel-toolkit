//! The bare-metal test of side-channel-toolkit under qemu-system: every primitive of `ct`, and
//! `spec::index`, against plain Rust, the stack wipes and measurements of `wipe`, and the masking
//! gadgets of `mask`, in assembly on Cortex-M, on Cortex-M0, M3, M4 and M33 and on RV32. It reports through semihosting and exits with status 0 when every
//! check holds (`scripts/qemu-system-test.sh`).
//!
//! On RV32 it also counts the instructions that each primitive retires, with `minstret`, which
//! QEMU's `-icount` makes exact, and fails unless the count is the same on every input, while
//! leaky twins with branches must show different counts. QEMU's Cortex-M machines have no counter
//! to read: they model neither the DWT nor DEMCR.
//!
//! It brings its own minimal runtime: a vector table and a reset handler on Cortex-M, a start
//! routine on RISC-V, and the board's linker script from `boards/`.

#![no_std]
#![no_main]

use core::fmt::{self, Write};

use side_channel_toolkit::{
    ct::{self, Mask},
    fault,
    mask::{Arithmetic, Boolean, Modular},
    shuffle::Permutation,
    spec, wipe,
};

/// The semihosting operation that writes a string ending in 0.
const SYS_WRITE0: usize = 0x04;
/// The semihosting operation that ends the program.
const SYS_EXIT: usize = 0x18;
/// `ADP_Stopped_ApplicationExit`: QEMU exits with status 0.
const EXIT_SUCCESS: usize = 0x2_0026;
/// `ADP_Stopped_RunTimeErrorUnknown`: QEMU exits with status 1.
const EXIT_FAILURE: usize = 0x2_0023;

#[cfg(target_arch = "arm")]
mod arch {
    unsafe extern "C" {
        static mut _sbss: u32;
        static mut _ebss: u32;
        static mut _sdata: u32;
        static mut _edata: u32;
        static _sidata: u32;
        static _stack_top: u32;
    }

    /// The Cortex-M vector table: the initial stack pointer, then the reset handler and the
    /// system exceptions.
    #[repr(C)]
    pub struct Vectors {
        stack: *const u32,
        handlers: [unsafe extern "C" fn() -> !; 15],
    }

    // SAFETY: the table is read only, by the processor.
    unsafe impl Sync for Vectors {}

    #[unsafe(link_section = ".vector_table")]
    #[unsafe(no_mangle)]
    pub static VECTORS: Vectors = Vectors {
        stack: &raw const _stack_top,
        handlers: [
            reset, fault, fault, fault, fault, fault, fault, fault, fault, fault, fault, fault,
            fault, fault, fault,
        ],
    };

    /// Copies `.data`, zeroes `.bss`, turns the FPU on where the target uses it, and runs the
    /// test.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn reset() -> ! {
        // SAFETY: the symbols come from the linker script, which places `.data` and `.bss` in RAM
        // and their initial values in FLASH, word-aligned, and nothing reads them before this.
        unsafe {
            let mut src = &raw const _sidata;
            let mut dst = &raw mut _sdata;
            while dst < &raw mut _edata {
                dst.write_volatile(src.read());
                dst = dst.add(1);
                src = src.add(1);
            }
            let mut dst = &raw mut _sbss;
            while dst < &raw mut _ebss {
                dst.write_volatile(0);
                dst = dst.add(1);
            }
            #[cfg(target_abi = "eabihf")]
            {
                // CPACR: full access to the coprocessors 10 and 11, the FPU.
                let cpacr = 0xE000_ED88 as *mut u32;
                cpacr.write_volatile(cpacr.read_volatile() | (0xF << 20));
                core::arch::asm!("dsb", "isb");
            }
        }
        crate::main()
    }

    unsafe extern "C" fn fault() -> ! {
        crate::print(format_args!("FAIL: an exception\n"));
        crate::exit(super::EXIT_FAILURE)
    }

    /// A semihosting call: `bkpt 0xab` with the operation in `r0` and its argument in `r1`.
    pub fn semihost(op: usize, arg: usize) -> usize {
        let result;
        // SAFETY: under QEMU with semihosting the debugger side handles the call, which reads only
        // the memory that the operation names.
        unsafe {
            core::arch::asm!("bkpt #0xab", inout("r0") op => result, in("r1") arg, options(nostack))
        };
        result
    }
}

#[cfg(target_arch = "riscv32")]
mod arch {
    core::arch::global_asm!(
        ".section .text.start, \"ax\"",
        ".globl _start",
        "_start:",
        "la sp, _stack_top",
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
        main = sym crate::main,
    );

    /// A semihosting call: `ebreak` between the two marker instructions, uncompressed, with the
    /// operation in `a0` and its argument in `a1`.
    pub fn semihost(op: usize, arg: usize) -> usize {
        let result;
        // SAFETY: under QEMU with semihosting the debugger side handles the call, which reads only
        // the memory that the operation names.
        unsafe {
            core::arch::asm!(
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
}

/// The instructions that `op` retires on `x`, read from `minstret`, which counts exactly under
/// QEMU's `-icount` and reads the host's clock without it. The calls of `black_box` keep `op`
/// between the two reads: the reads and `black_box` are assembly with side effects, which the
/// compiler keeps in order.
#[cfg(target_arch = "riscv32")]
#[inline(never)]
fn instructions<T, R>(op: impl Fn(T) -> R, x: T) -> u32 {
    fn minstret() -> u32 {
        let n: u32;
        // SAFETY: reading the counter has no effect, and the test runs in machine mode.
        unsafe { core::arch::asm!("csrr {}, minstret", out(reg) n, options(nostack)) };
        n
    }
    let start = minstret();
    core::hint::black_box(op(core::hint::black_box(x)));
    minstret().wrapping_sub(start)
}

/// The counts of `op` on every input: one count if it runs the same instructions on all of them.
#[cfg(target_arch = "riscv32")]
fn counts<T: Copy, R>(op: impl Fn(T) -> R + Copy, inputs: &[T]) -> (u32, u32) {
    let first = instructions(op, inputs[0]);
    let (mut low, mut high) = (first, first);
    for &x in inputs {
        let n = instructions(op, x);
        low = low.min(n);
        high = high.max(n);
    }
    (low, high)
}

/// Every primitive of `ct` on every type retires the same number of instructions on every input,
/// and the leaky twins do not, which shows that the check can fail.
#[cfg(target_arch = "riscv32")]
fn instruction_counts(rng: &mut Rng) {
    // the same count twice for an empty region, which fails without `-icount`
    let empty = |_: ()| ();
    let (a, b) = (instructions(empty, ()), instructions(empty, ()));
    assert!(
        a == b && a < 64,
        "minstret is not exact: run QEMU with -icount shift=0"
    );

    let mut checked = 0;
    macro_rules! constant {
        ($name:expr, $op:expr, $inputs:expr) => {{
            let (low, high) = counts($op, $inputs);
            assert_eq!(
                low, high,
                "{} retires {}..={} instructions",
                $name, low, high
            );
            checked += 1;
        }};
    }
    macro_rules! types {
        ($($t:ty),*) => {$({
            let mut pairs = [(0 as $t, 0 as $t); 48];
            let edges = [0 as $t, 1 as $t, <$t>::MAX, <$t>::MIN, <$t>::MAX / 2];
            for (i, pair) in pairs.iter_mut().enumerate() {
                let r = (u128::from(rng.next()) << 64 | u128::from(rng.next())) as $t;
                *pair = match i % 4 {
                    0 => (edges[i % 5], edges[(i / 5) % 5]),
                    1 => (r, r),
                    2 => (r, r ^ 1),
                    _ => (r, (u128::from(rng.next()) << 64 | u128::from(rng.next())) as $t),
                };
            }
            let name = stringify!($t);
            constant!(name, |(a, _): ($t, $t)| Mask::nonzero(a), &pairs);
            constant!(name, |(a, b): ($t, $t)| Mask::eq(a, b), &pairs);
            constant!(name, |(a, b): ($t, $t)| Mask::lt(a, b), &pairs);
            constant!(name, |(a, b): ($t, $t)| Mask::ge(a, b), &pairs);
            constant!(name, |(a, b): ($t, $t)| Mask::lt(a, b).select(a, b), &pairs);
            constant!(name, |(a, b): ($t, $t)| {
                let (mut x, mut y) = (a, b);
                Mask::nonzero(a).swap(&mut x, &mut y);
                (x, y)
            }, &pairs);
        })*};
    }
    types!(u8, u16, u32, u64, u128, i32, i64, i128);

    let mut arrays = [([0u8; 16], [0u8; 16]); 34];
    for (i, (a, b)) in arrays.iter_mut().enumerate() {
        for x in a.iter_mut() {
            *x = rng.next() as u8;
        }
        *b = *a;
        // the first difference at every position, and none
        if i < 16 {
            b[i] ^= 1;
        } else if i < 32 {
            b[i - 16] = b[i - 16].wrapping_add(1);
            a[15 - (i - 16)] = 0;
        }
    }
    constant!(
        "eq_slices",
        |(a, b): ([u8; 16], [u8; 16])| Mask::eq_slices(&a, &b),
        &arrays
    );
    constant!(
        "lt_slices",
        |(a, b): ([u8; 16], [u8; 16])| Mask::lt_slices(&a, &b),
        &arrays
    );
    constant!(
        "swap_slices",
        |(a, b): ([u8; 16], [u8; 16])| {
            let (mut x, mut y) = (a, b);
            Mask::nonzero(a[0]).swap_slices(&mut x, &mut y);
            (x, y)
        },
        &arrays
    );
    let table: [u32; 37] = core::array::from_fn(|i| (i as u32).wrapping_mul(0x9e37_79b9));
    let indices: [usize; 42] = core::array::from_fn(|i| if i < 40 { i } else { usize::MAX - i });
    constant!("lookup", |i: usize| ct::lookup(&table, i), &indices);
    constant!(
        "lookup_into",
        |i: usize| {
            let mut row = [0u32; 4];
            ct::lookup_into(&table[..36], i, &mut row);
            row
        },
        &indices
    );
    constant!("spec::index", |i: usize| spec::index(i, 37), &indices);

    // leaky twins: the same operations with branches
    let mut leaky = 0;
    macro_rules! varies {
        ($name:expr, $op:expr, $inputs:expr) => {{
            let (low, high) = counts($op, $inputs);
            assert!(
                low < high,
                "the leaky twin {} retires {} instructions on every input",
                $name,
                low
            );
            leaky += 1;
        }};
    }
    varies!(
        "leaky eq_slices",
        |(a, b): ([u8; 16], [u8; 16])| {
            for i in 0..16 {
                if a[i] != b[i] {
                    return false;
                }
            }
            true
        },
        &arrays
    );
    varies!(
        "leaky lookup",
        |i: usize| if i < table.len() { table[i] } else { 0 },
        &indices
    );
    print(format_args!(
        "ok: {checked} primitives retire the same number of instructions on every input, \
         {leaky} leaky twins do not\n"
    ));
}

/// Text written through semihosting, a line at a time.
struct Out {
    buf: [u8; 160],
    len: usize,
}

impl Out {
    fn flush(&mut self) {
        self.buf[self.len] = 0;
        arch::semihost(SYS_WRITE0, self.buf.as_ptr() as usize);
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

fn print(args: fmt::Arguments<'_>) {
    let mut out = Out {
        buf: [0; 160],
        len: 0,
    };
    let _ = out.write_fmt(args);
    out.flush();
}

fn exit(reason: usize) -> ! {
    arch::semihost(SYS_EXIT, reason);
    loop {
        core::hint::spin_loop();
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    print(format_args!("FAIL: {info}\n"));
    exit(EXIT_FAILURE)
}

/// xorshift64, for test values.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// The comparisons, the nonzero test and the selections of one pair, against plain Rust.
macro_rules! pair {
    ($a:expr, $b:expr) => {{
        let (a, b) = ($a, $b);
        assert_eq!(Mask::eq(a, b).declassify(), a == b, "eq({a:?}, {b:?})");
        assert_eq!(Mask::ne(a, b).declassify(), a != b, "ne({a:?}, {b:?})");
        assert_eq!(Mask::lt(a, b).declassify(), a < b, "lt({a:?}, {b:?})");
        assert_eq!(Mask::le(a, b).declassify(), a <= b, "le({a:?}, {b:?})");
        assert_eq!(Mask::gt(a, b).declassify(), a > b, "gt({a:?}, {b:?})");
        assert_eq!(Mask::ge(a, b).declassify(), a >= b, "ge({a:?}, {b:?})");
        assert_eq!(Mask::nonzero(a).declassify(), a != 0, "nonzero({a:?})");
        assert_eq!(
            Mask::lt(a, b).select(a, b),
            a.min(b),
            "select({a:?}, {b:?})"
        );
        let (mut x, mut y) = (a, b);
        Mask::lt(b, a).swap(&mut x, &mut y);
        assert_eq!((x, y), (a.min(b), a.max(b)), "swap({a:?}, {b:?})");
        let mut z = b;
        Mask::nonzero(a).assign(&mut z, a);
        assert_eq!(z, if a != 0 { a } else { b }, "assign({a:?}, {b:?})");
    }};
}

/// Every pair of edge values and of pseudo-random ones of a type.
macro_rules! types {
    ($rng:expr; $($t:ty),*) => {$({
        let edges: [$t; 8] = [
            0,
            1,
            2,
            <$t>::MAX,
            <$t>::MAX - 1,
            <$t>::MIN,
            <$t>::MIN.wrapping_add(1),
            <$t>::MAX / 2,
        ];
        for &a in &edges {
            for &b in &edges {
                pair!(a, b);
            }
        }
        for _ in 0..300 {
            let a = (u128::from($rng.next()) << 64 | u128::from($rng.next())) as $t;
            let b = (u128::from($rng.next()) << 64 | u128::from($rng.next())) as $t;
            pair!(a, b);
            pair!(a, a);
            // a pair that differs only in the low half
            pair!(a, a ^ 1);
        }
    })*};
}

fn slices(rng: &mut Rng) {
    for _ in 0..400 {
        let len_a = (rng.next() % 6) as usize;
        let len_b = (rng.next() % 6) as usize;
        let mut a = [0u16; 6];
        let mut b = [0u16; 6];
        for i in 0..6 {
            // few distinct values, so that equal elements and prefixes come up often
            a[i] = (rng.next() % 3) as u16;
            b[i] = if rng.next() & 1 == 0 {
                a[i]
            } else {
                (rng.next() % 3) as u16
            };
        }
        let (a, b) = (&a[..len_a], &b[..len_b]);
        assert_eq!(Mask::eq_slices(a, b).declassify(), a == b, "eq_slices");
        assert_eq!(Mask::lt_slices(a, b).declassify(), a < b, "lt_slices");
        assert_eq!(Mask::le_slices(a, b).declassify(), a <= b, "le_slices");
        assert_eq!(Mask::gt_slices(a, b).declassify(), a > b, "gt_slices");
        assert_eq!(Mask::ge_slices(a, b).declassify(), a >= b, "ge_slices");
    }
    let (mut x, mut y) = ([1u32, 2, 3], [4u32, 5, 6]);
    Mask::FALSE.swap_slices(&mut x, &mut y);
    assert_eq!((x, y), ([1, 2, 3], [4, 5, 6]), "swap_slices false");
    Mask::TRUE.swap_slices(&mut x, &mut y);
    assert_eq!((x, y), ([4, 5, 6], [1, 2, 3]), "swap_slices true");
    Mask::nonzero(7u8).assign_slice(&mut x, &[9, 9, 9]);
    assert_eq!(x, [9, 9, 9], "assign_slice");
}

fn tables() {
    let table: [u32; 37] = core::array::from_fn(|i| (i as u32).wrapping_mul(0x9e37_79b9) ^ 0x55);
    for i in 0..45 {
        let expected = if i < table.len() { table[i] } else { 0 };
        assert_eq!(ct::lookup(&table, i), expected, "lookup({i})");
    }
    let rows: [u8; 12] = core::array::from_fn(|i| i as u8 * 3 + 1);
    for i in 0..6 {
        let mut row = [0u8; 3];
        ct::lookup_into(&rows, i, &mut row);
        let expected = if i < 4 {
            [rows[3 * i], rows[3 * i + 1], rows[3 * i + 2]]
        } else {
            [0; 3]
        };
        assert_eq!(row, expected, "lookup_into({i})");
    }
}

fn masks() {
    for (a, b) in [(false, false), (false, true), (true, false), (true, true)] {
        let (x, y) = (Mask::from_bool(a), Mask::from_bool(b));
        assert_eq!((x & y).declassify(), a & b, "and");
        assert_eq!((x | y).declassify(), a | b, "or");
        assert_eq!((x ^ y).declassify(), a ^ b, "xor");
        assert_eq!((!x).declassify(), !a, "not");
    }
    // a condition other than 0 and 1 selects like 1
    assert_eq!(Mask::nonzero(2u8).select(0xaa_u8, 0x55), 0xaa, "nonzero(2)");
    assert_eq!(Mask::lsb(2u8).select(0xaa_u8, 0x55), 0x55, "lsb(2)");
    assert_eq!(Mask::lsb(3u8).select(0xaa_u8, 0x55), 0xaa, "lsb(3)");
}

fn spec_index() {
    for len in 0..20usize {
        for i in 0..24usize {
            assert_eq!(
                spec::index(i, len),
                if i < len { i } else { 0 },
                "index({i}, {len})"
            );
        }
    }
    assert_eq!(spec::index(usize::MAX, usize::MAX), 0, "index(MAX, MAX)");
    assert_eq!(
        spec::index(usize::MAX - 1, usize::MAX),
        usize::MAX - 1,
        "index(MAX - 1, MAX)"
    );
    spec::barrier();
}

/// A secret that [`leave_on_stack`] copies to the deepest bytes of its frame.
static SECRET: [u8; 16] = *b"\x9e\x37\x79\xb9\x7f\x4a\x7c\x15\xf3\x9c\xc0\x60\x5c\xed\xc8\x34";

/// Copies `secret` to the start of a local array of `L` bytes, the deepest part of its frame, and
/// returns without wiping it.
#[inline(never)]
fn leave_on_stack<const L: usize>(secret: &[u8; 16]) -> u8 {
    let mut frame = [0u8; L];
    frame[..16].copy_from_slice(secret);
    core::hint::black_box(&mut frame);
    frame.iter().fold(0, |acc, &b| acc ^ b)
}

/// The stack: the measured depth of a frame of 1 KiB, and a secret that it left, found there,
/// still there after a wipe too shallow, and gone after one deep enough.
fn stack() {
    let depth = wipe::stack_depth::<4096>(|| {
        core::hint::black_box(leave_on_stack::<1024>(&SECRET));
    });
    assert!((1024..1024 + 256).contains(&depth), "stack depth {depth}");
    core::hint::black_box(leave_on_stack::<1024>(&SECRET));
    let found = wipe::find_on_stack::<4096>(&SECRET);
    assert!(
        found.is_some_and(|d| d > 512 && d <= depth),
        "secret at {found:?}, depth {depth}"
    );
    core::hint::black_box(leave_on_stack::<1024>(&SECRET));
    wipe::wipe_stack::<32>();
    let shallow = wipe::find_on_stack::<4096>(&SECRET);
    assert_eq!(shallow, found, "after a wipe of 32 bytes");
    core::hint::black_box(leave_on_stack::<1024>(&SECRET));
    wipe::wipe_stack::<2048>();
    let deep = wipe::find_on_stack::<4096>(&SECRET);
    assert_eq!(deep, None, "after a wipe of 2048 bytes");
    print(format_args!(
        "stack: a frame of 1024 bytes measured {depth} deep, its secret found {} deep\n",
        found.unwrap_or(0)
    ));
}

/// The masking gadgets on `u32` with two and three shares, in assembly on Cortex-M (`mask::arm`)
/// but the conversions with three shares, which call the assembly for their additions, against
/// plain arithmetic, and the comparison of `fault`.
fn masking(rng: &mut Rng) {
    let mut words = || rng.next();
    for _ in 0..200 {
        let (a, b) = (words() as u32, words() as u32);
        let (ma, mb) = (
            Boolean::<u32, 2>::mask(a, &mut words),
            Boolean::<u32, 2>::mask(b, &mut words),
        );
        assert_eq!(ma.and(&mb, &mut words).unmask(), a & b, "and");
        assert_eq!(ma.add(&mb, &mut words).unmask(), a.wrapping_add(b), "add");
        let arithmetic = ma.to_arithmetic(&mut words);
        assert_eq!(arithmetic.unmask(), a, "to_arithmetic");
        assert_eq!(arithmetic.to_boolean(&mut words).unmask(), a, "to_boolean");
        let aa = Arithmetic::<u32, 2>::mask(a, &mut words);
        assert_eq!(
            aa.to_boolean(&mut words).unmask(),
            a,
            "to_boolean of a fresh masking"
        );
        let (m3a, m3b) = (
            Boolean::<u32, 3>::mask(a, &mut words),
            Boolean::<u32, 3>::mask(b, &mut words),
        );
        assert_eq!(m3a.and(&m3b, &mut words).unmask(), a & b, "and, 3 shares");
        assert_eq!(
            m3a.add(&m3b, &mut words).unmask(),
            a.wrapping_add(b),
            "add, 3 shares"
        );
        let arithmetic3 = m3a.to_arithmetic(&mut words);
        assert_eq!(arithmetic3.unmask(), a, "to_arithmetic, 3 shares");
        assert_eq!(
            arithmetic3.to_boolean(&mut words).unmask(),
            a,
            "to_boolean, 3 shares"
        );
    }
    let tag = [0x3cu8; 16];
    let mut other = tag;
    other[15] ^= 1;
    assert!(fault::eq_slices(&tag, &tag).passed() && !fault::eq_slices(&tag, &other).passed());
    print(format_args!(
        "masking: AND, addition and both conversions on 200 pairs, with 2 and 3 shares\n"
    ));
}

/// The masking modulo `Q` with `N` shares, in assembly on Cortex-M with two shares, the product and
/// the conversion from Boolean shares with three, and the operations on each share with any
/// number, against plain arithmetic modulo `Q`.
fn modular<const Q: u32, const N: usize>(rng: &mut Rng) {
    let mut words = || rng.next();
    let q = u64::from(Q);
    for round in 0..100 {
        let (a, b) = match round {
            0 => (0, Q - 1),
            _ => (words() as u32, words() as u32),
        };
        let (x, y) = (u64::from(a) % q, u64::from(b) % q);
        let r = |v: u64| (v % q) as u32;
        let ma = Modular::<Q, N>::mask(a, &mut words);
        let mb = Modular::<Q, N>::from_shares(*Modular::<Q, N>::mask(b, &mut words).shares());
        assert_eq!(ma.unmask(), r(x), "mask");
        assert_eq!(ma.mul(&mb, &mut words).unmask(), r(x * y), "mul");
        assert_eq!(ma.mul_public(b).unmask(), r(x * y), "mul_public");
        assert_eq!(ma.add(&mb).unmask(), r(x + y), "add");
        assert_eq!(ma.sub(&mb).unmask(), r(x + q - y), "sub");
        assert_eq!(ma.neg().unmask(), r(q - x), "neg");
        assert_eq!(ma.add_public(b).unmask(), r(x + y), "add_public");
        assert_eq!(ma.refresh(&mut words).unmask(), r(x), "refresh");
        let boolean = ma.to_boolean(&mut words);
        assert_eq!(u64::from(boolean.unmask()), x, "to_boolean");
        assert_eq!(
            boolean.to_modular::<Q>(&mut words).unmask(),
            r(x),
            "to_modular"
        );
        let shares = core::array::from_fn(|_| words() as u32);
        let sum = shares.iter().map(|&s| u64::from(s) % q).sum::<u64>();
        assert_eq!(
            Modular::<Q, N>::from_shares(shares).unmask(),
            r(sum),
            "from_shares"
        );
    }
}

/// The masking modulo ML-KEM's and ML-DSA's moduli, with two and three shares.
fn masking_modular(rng: &mut Rng) {
    modular::<3329, 2>(rng);
    modular::<3329, 3>(rng);
    modular::<8380417, 2>(rng);
    modular::<8380417, 3>(rng);
    print(format_args!(
        "masking modulo q: every operation on 100 pairs, modulo 3329 and 8380417, 2 and 3 shares\n"
    ));
}

/// The masked drawing of a shuffle of 16, in assembly on 32-bit Arm and in Rust elsewhere, against
/// the shuffle of Fisher and Yates in the clear on the choices that its first 30 random words make.
fn shuffling(rng: &mut Rng) {
    for _ in 0..50 {
        let mut first = [0u64; 30];
        let mut used = 0;
        let p = {
            let mut words = || {
                let w = rng.next();
                if used < first.len() {
                    first[used] = w;
                }
                used += 1;
                w
            };
            Permutation::<16>::random(&mut words)
        };
        assert_eq!(used, 2896, "shuffle: the random words");
        let mut order: [usize; 16] = core::array::from_fn(|k| k);
        for (step, i) in (1..16).rev().enumerate() {
            let pick = |w: u64| ((u128::from(w) * (i as u128 + 1)) >> 64) as usize;
            let j = (pick(first[2 * step]) + pick(first[2 * step + 1])) % (i + 1);
            order.swap(i, j);
        }
        for (position, &index) in order.iter().enumerate() {
            assert_eq!(p.get(position), index, "shuffle at {position}");
        }
    }
    print(format_args!(
        "shuffle: 50 masked drawings of 16, each the permutation of its choices\n"
    ));
}

#[unsafe(no_mangle)]
extern "C" fn main() -> ! {
    print(format_args!(
        "side-channel-toolkit on {} with the back end {}\n",
        if cfg!(target_arch = "riscv32") {
            "RV32"
        } else {
            "Cortex-M"
        },
        ct::BACKEND
    ));
    let expected = if cfg!(side_channel_toolkit_portable) {
        "portable"
    } else if cfg!(target_arch = "riscv32") {
        "riscv"
    } else {
        "arm"
    };
    assert_eq!(ct::BACKEND, expected, "the back end");
    // every pair of bytes
    for a in 0..=255u8 {
        for b in 0..=255u8 {
            pair!(a, b);
        }
    }
    let mut rng = Rng(0x0123_4567_89ab_cdef);
    types!(rng; u16, u32, u64, u128, usize, i8, i16, i32, i64, i128, isize);
    slices(&mut rng);
    tables();
    masks();
    spec_index();
    stack();
    masking(&mut rng);
    masking_modular(&mut rng);
    shuffling(&mut rng);
    #[cfg(target_arch = "riscv32")]
    instruction_counts(&mut rng);
    print(format_args!("ok: every check holds\n"));
    exit(EXIT_SUCCESS)
}

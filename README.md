# side-channel-toolkit

Defences and checks against timing side channels, for cryptographic code in Rust.

- [`ct`]: constant-time selection, comparison and table lookup on a mask type that the compiler
  cannot see into, in inline assembly on x86-64, AArch64, 32-bit Arm and RISC-V, Cortex-M and
  RV32 microcontrollers included.
- [`dit`]: Arm's data-independent timing (DIT) for the length of a computation. A guard sets
  it and restores it, a future wrapper sets it around every poll, and a rayon thread pool runs
  parallel work with it.
- [`ctgrind`]: the hooks of a constant-time check under Valgrind's Memcheck, on seven
  architectures, or under MemorySanitizer, which then report every branch and every memory
  address that depends on data marked as secret.
- [`spec`]: a speculation barrier, and an index clamped into bounds without a branch for the
  processor to guess on (Spectre variant 1).
- [`asmcheck`] (feature `asmcheck`): a static check of compiled x86-64 and AArch64 code for the
  branches, memory addresses and divisions that depend on secrets, with the binary `ct-asmcheck`.
- [`timing`] (feature `timing`): timing tests in the manner of dudect, with cropping, a
  second-order test and cycle counters, that report the smallest leak they could have missed.
- [`wipe`]: wiping secrets from memory, by hand, on drop, from a vector that grows, and on the
  stack to a measured depth, and memory locked out of swap and core dumps.
- [`zkt`]: whether a RISC-V processor has Zkt, its promise of data-independent latency.

The crate is `no_std` and depends only on `zeroize` by default. Its `unsafe` code is the inline
assembly of `ct` and `spec`, the instructions that set DIT, Valgrind's requests and
MemorySanitizer's interface, the volatile writes that wipe memory, the instructions that read
the stack for `wipe::stack_depth`, the system calls that map and lock the memory of
`wipe::Locked`, the reading of the processor's counters in `timing`, and the system call that
asks Linux for Zkt.

```toml
[dependencies]
side-channel-toolkit = "0.1.6"
```

## Constant-time primitives

A `ct::Mask` is a secret condition that the compiler cannot see. Comparisons make one, and it
selects, assigns and swaps integers and slices without a branch or an address that depends on it.

```rust
use side_channel_toolkit::ct::{self, Mask};

/// `a - q` if `a >= q`, else `a`, without a branch on `a`.
fn reduce(a: u32, q: u32) -> u32 {
    Mask::ge(a, q).select(a.wrapping_sub(q), a)
}
assert_eq!(reduce(12, 7), 5);

// Every entry is read, and a mask keeps the one at the secret index.
let table = [10u64, 20, 30, 40];
assert_eq!(ct::lookup(&table, 2), 30);

let tag = [7u8; 16];
assert!(Mask::eq_slices(&tag, &[7u8; 16]).declassify());
```

The primitives take `u8` to `u128`, `i8` to `i128`, `usize` and `isize`. `Mask::eq`, `ne`, `lt`,
`le`, `gt` and `ge` compare integers, signed ones as signed, and `Mask::eq_slices` and its kin
compare slices in Rust's order. `Mask::nonzero` and `Mask::lsb` read a raw condition by a named
rule, so that 2 counts as true everywhere. `select`, `assign` and `swap` act on a condition, as do
`assign_slice` and `swap_slices` on slices, and `ct::lookup` and `ct::lookup_into` fetch the
entry or the row at a secret index. A mask becomes a `bool` only through `Mask::declassify`, which
also marks it public for `ctgrind`. With the features `subtle` and `ctutils`, it converts both ways
to their `Choice` types, reading any value but 0 as true.

On x86-64, AArch64, 32-bit Arm (A32, Thumb-2, and the Thumb-1 of the Cortex-M0) and RISC-V (32
and 64 bits), each primitive ends in inline assembly with its operands in registers (`sbb` and
`cmovnz` on x86-64, `csetm` and `csel` on AArch64, a borrow through `sbcs` and a masked `eors` on
Arm, `sltu` and a masked `xor` on RISC-V), so the compiler can neither branch on the condition nor
select between addresses. Elsewhere the primitives are mask arithmetic behind a best-effort
barrier: an empty assembly block that keeps each value in its register where stable Rust has
inline assembly for the target, `core::hint::black_box` elsewhere and under Miri. `ct::BACKEND`
names the back end of a build.
CI runs every primitive, on every integer type, on secrets under Valgrind's Memcheck on x86-64 and
arm64 Linux, with both back ends. Memcheck must report nothing for the primitives, and it must
report a leaky twin of each, a variable-time version of the same operation, which shows that it
would see a leak there. Lengths of slices and tables are public. On AArch64 the timing of the
instructions themselves is promised only with DIT, the next section.

On microcontrollers, CI runs every primitive on every integer type against plain Rust on a
Cortex-M0, M3, M4 and M33 and on RV32 under qemu-system (`scripts/qemu-system-test.sh`), with both
back ends. On RV32 it also counts the instructions that each primitive retires, which QEMU's
`-icount` makes exact: the count must be the same on every input, and a leaky twin with a branch
must show different counts. CI also reads the assembly of every primitive on Thumb-1, Thumb-2,
A32, RV32 and RV64, with both back ends, on Rust 1.85 and stable, and fails on a conditional
branch outside the loops over public lengths (`scripts/probe-branches.sh`). The tests run on
32-bit Arm Linux, in A32 and in Thumb-2, and on RISC-V 64 under QEMU's user mode, where a test
compares each back end with the portable one. None of this ran on a real microcontroller: QEMU
executes the instructions, not their timing.

## Data-independent timing

With DIT set, the Arm architecture requires the time of a sequence of data-independent-time
instructions not to depend on their data. Among them are the arithmetic, logical and shift
instructions, multiplications such as `MADD` and `UMULH`, the conditional selects, and the
ordinary loads and stores, whose time then does not depend on the value loaded or stored,
though it still depends on the address. Division is not among them, nor is every load (a load
from a literal, `CAS` and `SWP` are not), so the list in Arm's description of the register
`DIT` is the reference (DDI 0601, version 2026-09). Without DIT the architecture makes no such
promise, so code without branches or addresses that depend on secrets may still take a time
that does.

On Apple's M3, setting DIT also turned off the data memory-dependent prefetcher in the
measurements of the GoFetch authors, which it did not on M1 and M2 (USENIX Security 2024), and
the load value predictor of its performance cores in those of the FLOP authors (USENIX
Security 2025). These are observations of researchers, not guarantees from Apple.

```rust
use side_channel_toolkit::dit::DitGuard;

fn tag(key: &[u8; 32], message: &[u8]) -> u8 {
    let _dit = DitGuard::new();
    // Every instruction until the guard is dropped runs with DIT set, where the processor has it.
    key.iter().chain(message).fold(0, |acc, &b| acc ^ b)
}

assert_eq!(tag(&[1; 32], b"abc"), b'a' ^ b'b' ^ b'c');
```

The guard sets DIT, follows it with a speculation barrier, and restores the previous value when
it is dropped, also when a panic unwinds. Guards nest. DIT is a property of a thread, so the
guard cannot be sent to another one, and the crate covers the two usual ways that work moves
between threads:

- `dit::WithDit` wraps a future and sets DIT around each poll, on whichever thread polls it.
- With the feature `rayon`, `dit::pool()` is a rayon thread pool whose threads all run with DIT,
  for parallel work on secrets, and `dit::pool_builder()` builds such pools.

```rust,ignore
use rayon::prelude::*;
use side_channel_toolkit::dit;

let sum: u64 = dit::pool().install(|| (0..1_000u64).into_par_iter().map(|x| x * x).sum());
```

| Target | DIT |
|---|---|
| AArch64 Linux and Android | detected at run time (feature `std`) |
| AArch64 Apple platforms | detected at run time (feature `std`), and known at compile time on `aarch64-apple-darwin` |
| other AArch64 targets | only with `-C target-feature=+dit`, a guard does nothing otherwise |
| x86-64 and other architectures | none, a guard does nothing |

`dit::is_supported()` tells whether a guard sets DIT on the running processor.

## A constant-time check under Valgrind

Mark the secrets of a computation with `ctgrind::secret`, run it under Valgrind's Memcheck, and
Memcheck reports each branch and each memory address that depends on them. Mark a value with
`ctgrind::public` or `ctgrind::declassify` where the code reveals it on purpose, such as the
result of a check.

```rust
use side_channel_toolkit::ctgrind;

fn select(mask: u64, a: u64, b: u64) -> u64 {
    b ^ (mask & (a ^ b))
}

let mut key = [0x5au8; 32];
ctgrind::secret(&mut key[..]);
let bit = u64::from(key[0] & 1);
let chosen = select(bit.wrapping_neg(), 7, 9);
let chosen = ctgrind::declassify(chosen);
assert_eq!(chosen, 9);
```

With the feature `ctgrind`, on x86-64, AArch64, x86, RISC-V 64, s390x, PowerPC 64 and 32-bit Arm
Linux, the hooks
are Valgrind's client requests, which do nothing outside Valgrind. PowerPC needs Rust 1.95, the
first with stable inline assembly there. Without the feature they compile to nothing, so library
code can call them unconditionally and its users enable the feature for the check alone:

```text
cargo build --release --example my_check --features side-channel-toolkit/ctgrind
valgrind --error-exitcode=1 --track-origins=yes target/release/examples/my_check
```

The check should assert `ctgrind::running_on_valgrind()`, so that a build without the requests
fails instead of passing without checking anything. `ctgrind::error_count()` is the number of
errors that Memcheck has recorded so far, so that a check can tie each report to the code that
caused it without reading Valgrind's log. The hooks take a mutable reference, since through a
shared one the compiler may keep using a copy of the value made before the hook, which the mark
does not reach. They take only types whose bytes are all values (`ctgrind::Plain`): marking a
vector or a reference would mark its pointer instead of the data, so it does not compile.

Memcheck reports what the run executes. It does not report instructions whose time depends on
their operands, such as division on most processors, code that the run does not reach, or
effects of the microarchitecture such as prefetchers. A run without reports is evidence about
the build and inputs that it ran, not a proof. This crate's own CI runs a self-test under
Valgrind on x86-64 and arm64 Linux, in which Memcheck must report a branch and an address that
depend on a secret, and a branch on a value marked after it was computed in a register, and
nothing in the code that does not depend on a secret or decides on a declassified value. The same
self-test runs each primitive of `ct` and its leaky twin.

On the other architectures, CI runs the self-test on 32-bit x86 natively, and with the Valgrind of
PowerPC 64 (3.24), RISC-V 64 (3.27.1) and 32-bit Arm (3.24, the code in Thumb-2) under QEMU's
user mode for want of hardware (`scripts/valgrind-emulated.sh`): every case behaves as on
x86-64. On s390x, Valgrind under QEMU
honors the requests too, reporting every leaky twin and nothing in the cases `clean` and
`declassify`, but it also reports 77 of the 1661 clean cases of the primitives, at a comparison
of a value that a client request has just marked defined, with Valgrind 3.24 and 3.27.1 alike. The
compiled code makes the request before the comparison, the same sequence in a smaller program is
not reported, and the cause, QEMU's emulation of Valgrind's own code or Memcheck on s390x, is not
settled without hardware. The requests on RISC-V 64, PowerPC 64, s390x and 32-bit Arm run in CI
natively, under QEMU, where they must do nothing.

### MemorySanitizer

With `--cfg side_channel_toolkit_msan`, on a nightly compiler, the hooks poison and unpoison
memory for MemorySanitizer instead, which then reports a branch, an address or a divisor that
depends on a secret at its source line, in builds where Valgrind cannot run:

```text
RUSTFLAGS="-Zsanitizer=memory -Zsanitizer-recover=memory -Cllvm-args=-msan-eager-checks=0 \
    -Cllvm-args=-msan-check-access-address=1 --cfg side_channel_toolkit_msan" \
cargo +nightly run -Zbuild-std --target x86_64-unknown-linux-gnu --release --example my_check
```

Without `-msan-eager-checks=0` it reports every secret passed to a function, and without
`-msan-check-access-address=1` it reports no addresses. It reports a secret that enters inline
assembly at the assembly, whatever the code does with the result, so in this build `ct` runs its
portable back end with `core::hint::black_box` as the barrier. CI runs the self-test this way
(`scripts/msan-selftest.sh`): nothing in 1661 clean cases, a report in each of 247 leaky twins,
each checked in a window where MemorySanitizer must see one.

## Speculation barriers

`spec::barrier` keeps the instructions after it from running, even speculatively, before those
in front of it are done: `lfence` on x86, `sb` on AArch64, or `dsb nsh` and `isb` where the
processor lacks it. `spec::index` clamps an index into bounds without a branch, the method of
Linux's `array_index_nospec`, so that the access after a bounds check gets an index in bounds even
when the processor guesses that the check passed:

```rust
use side_channel_toolkit::spec;

fn entry(table: &[u64], i: usize) -> Option<u64> {
    (i < table.len()).then(|| table[spec::index(i, table.len())])
}
assert_eq!(entry(&[1, 2, 3], 2), Some(3));
```

Elsewhere the architecture has no such barrier that this crate knows of, and `spec::HAS_BARRIER`
says so. Neither function shows its effect in a test: the tests run them on an Apple M4, with
FEAT_SB, and an AMD EPYC, and the assembly checker finds no branch or secret address in them.

## RISC-V's Zkt

A RISC-V processor with Zkt promises that its integer arithmetic, logic, shifts, comparisons and
multiplications take a time that does not depend on their data. `zkt::is_supported` asks for it at
compile time or, on Linux, through the system call `riscv_hwprobe`. The primitives of `ct` on
riscv64gc and riscv32imc compile to instructions on Zkt's list only, apart from loads and stores at
public addresses and branches on public lengths, with either back end, which CI checks on Rust
1.85 and stable (`scripts/probe-branches.sh`).
CI tests the detection under QEMU with Zkt and without it. Zkt was not tested on a real processor:
none was at hand.

## An assembly checker

With the feature `asmcheck`, `ct-asmcheck` reads the machine code of chosen functions in an
executable, a library or an object file, x86-64 or AArch64, ELF or Mach-O, and reports each
conditional branch, memory access and division that depends on a secret. It follows secrets through
registers, flags and the stack on every path, follows calls into other functions of the file, and
counts as secret what a function loads through its arguments, which it takes as public pointers. It
sees what the compiler made of the code: the conditional move of addresses that LLVM made of a mask
selection, a branch for a fast path of a division, a table indexed by a secret.

```text
cargo install side-channel-toolkit --features asmcheck --bin ct-asmcheck
ct-asmcheck target/release/libprobes.so --clean probe_ --leaky leaky_
```

Functions whose names start with a `--clean` prefix must have no finding, those with a `--leaky`
prefix at least one, and the exit status says whether all are as expected. This crate's CI runs it
on a probe of every primitive of `ct` on every integer type, with both back ends, on x86-64 and
arm64 Linux and on macOS, whose Apple builds Memcheck cannot check, and on probes that plant a leak
of each kind. The analysis knows nothing of declassification, sees no instruction whose time
depends on its operands other than division, and takes memory outside the stack as secret as a
whole: `asmcheck` documents its rules and limits.

## Timing tests

With the feature `timing`, `timing::Test` runs dudect's test on an operation: a fixed input
against random ones, in a random order, in batches of calls with an input of its own for each.
Welch's t-test compares the two classes on every measurement and on those at or below 20
percentiles of a warm-up run, in the mean and in the spread (the second order). The report gives
the measurements, the difference of the means with its 95 % interval, and the smallest difference
that the run would have found, never a bare pass. The clock is the thread's cycles where Linux
lets the program count them, otherwise the processor's counter.

```rust,ignore
use side_channel_toolkit::{ct::Mask, timing::Test};

let secret = [0x5au8; 32];
let report = Test::new("eq_slices, 32 bytes")
    .run(
        |_| secret,
        |rng| {
            let mut guess = [0u8; 32];
            rng.fill(&mut guess);
            guess
        },
        |guess| {
            let _ = core::hint::black_box(Mask::eq_slices(&secret, guess));
        },
    )
    .expect("a clock");
println!("{report}");
```

Every input is made by the same code whatever its class, and both classes run the same code on
inputs in the same buffer: on an Apple M4, inputs equal in every byte but made by two different
paths of the code that prepared them differed in time by about 4 %, and a control that gives both
classes the fixed input catches a test that treats its classes differently. The same code must do
the same work, too: up to 0.1.6 the preparation swapped the input of a class to the front of a
pair, an input swapped with itself for one class only, and on the M4 with DIT set the control of
a target of about 1 ns flagged in most runs. 0.1.7 reads the input from its place. The example
`timing_selftest` times the primitives of `ct`, four functions with a planted leak, and such a
control for each:

```text
cargo run --release --features timing --example timing_selftest
```

Measured on 2 and 3 December 2026 (rustc 1.100, release build, a million measurements per test, the
default clock): an Apple M4 with DIT set, in desktop use (load average about 4), where the counter
counts nanoseconds in steps of about 42, and an AMD EPYC 7003 (Zen 3) virtual machine on a shared
host under heavy load (load average 122 to 220 on 128 vCPUs), pinned to one core, where it counts
the ticks of the time stamp counter. The table gives the largest |t| of each test and, for the
primitives, the smallest difference of the means per call that the run would have found.

| Target | M4: \|t\| | M4: detectable | EPYC: \|t\| | EPYC: detectable |
|---|---|---|---|---|
| `Mask::eq_slices`, 64 bytes | 2.05 | 0.24 ns | 3.06 | 0.024 ticks |
| `Mask::lt_slices`, 64 bytes | 1.60 | 1.8 ns | 1.22 | 0.68 ticks |
| `Mask::eq` and `select`, `u8` | 2.80 | 0.075 ns | 2.90 | 0.016 ticks |
| `Mask::lt` and `select`, `u64` | 2.33 | 0.064 ns | 1.34 | 0.016 ticks |
| `Mask::nonzero` and `select`, `u128` | 1.48 | 0.043 ns | 2.04 | 0.015 ticks |
| `Mask::swap_slices`, 64 bytes | 2.22 | 1.5 ns | 1.71 | 0.98 ticks |
| `lookup`, 256 entries | 3.09 | 14 ns | 1.90 | 1.6 ticks |
| `lookup_into`, 64 rows | 1.93 | 4.2 ns | 1.58 | 0.79 ticks |
| leaky: comparison that stops early | 23,003 | | 92,117 | |
| leaky: load at a secret index | 2,891 | | 2,529 | |
| leaky: branch on a secret | 19,933 | | 14,921 | |
| leaky: eight divisions by a secret | 794 | | 76,853 | |
| the 12 controls | at most 2.67 | | at most 2.95 | |

Every test behaves as expected on both machines, and did so too with the portable back end on
both, with the cycle counter on the EPYC (as root, 100,000 measurements) and without DIT on the M4
(100,000). Of 261 controls in the runs of that day, one went beyond the threshold, at 4.85. On
GitHub's arm64 runner, the control of `lt_slices` went beyond it in 5 of 30 runs from 3 to 4
December (|t| 8 to 14), with either back end, and once the control of `eq_slices`, never on the
x86-64 runner. The raw measurements of a diagnostic run show the fixed class slower by one step of
that runner's counter (8 ns of a 1.2 µs batch) at the first position of a block, and by about 2 ns
at the next fifteen, the same through the whole run, in the runs that flag, and nothing in the
others. Its cause is not found: a further run that compared two other ways of preparing the inputs
did not show it at all, the unchanged way included. Whether the swap that 0.1.7 removed from the
preparation (above) was its cause is not known, since its pattern differs. So the self-test runs a test whose verdict is
not the expected one once more, with another seed, and fails only if the repeat agrees: a leak, and
a leaky twin that works, shows every time. In your own tests, likewise repeat a test that lands
beyond 4.5 before reading it as a leak.

On the M4, a value that a program loads and then computes with takes a time that depends on
whether it repeats from one call to the next, which a fixed class turns into a difference between
the classes. `timing_repeated_values` swaps two arrays on a condition of 1 against 1 or 3, the same
mask in both classes, so that only the repetition differs. Without DIT it showed |t| 15 to 44 for
the condition loaded as it is and 37 to 38 through `black_box` (300,000 measurements, two runs).
With DIT it showed nothing at 300,000, and at a million only the condition that went through
memory and back (|t| 6.3). With the condition in two fresh random shares, recombined in a register,
it showed nothing, and the EPYC showed nothing at all. A load value predictor is a likely cause,
not checked here. So `timing_selftest` gives every secret that fits in a register in two shares,
and the portable back end of `ct` keeps its values in registers: through `black_box` its
`Mask::eq` had taken longer for a fixed secret on the M4 (|t| 138 to 184).

```text
cargo run --release --features timing --example timing_repeated_values -- [--no-dit]
```

`timing` needs `std`, and a timing test on a microcontroller, on the cycle counter of a Cortex-M's
DWT, waits for a board: none was at hand, and QEMU cannot stand in. Its Cortex-M machines model
neither the DWT nor DEMCR, the register that turns the DWT on (QEMU 10.0 logs both as unassigned),
and QEMU executes instructions without modelling their cycles, so a timing test under it measures
only the host. The instruction counts on RV32 under QEMU, in the section on the primitives, are
the closest check it allows: they show that the instructions do not depend on a secret, not that
their timing does not.

## Wiping secrets

`wipe::wipe` overwrites bytes with zeros by volatile writes, which the compiler may neither
remove nor move after a later access. `wipe::Secret` wraps a value that `zeroize` can wipe and
wipes it when it is dropped, and `wipe::Scratch` (feature `alloc`) is a byte buffer wiped over
its whole allocation when it is dropped. A `Vec` that grows hands its old allocation to the
allocator as it was, inside a `Secret` too, so `wipe::SecretVec` (feature `alloc`) is a vector of
plain values that wipes the allocation it moves out of when it grows, the values it drops when it
shrinks, and its allocation when it is dropped. `wipe::Locked` (feature `lock`) is a byte buffer
in pages of its own that the operating system keeps out of swap and, on Linux, out of core
dumps, wiped before it is unlocked. It reports a refused lock, `RLIMIT_MEMLOCK` for one, rather
than hand out memory that is not locked.

`wipe::wipe_stack` overwrites the stack below its caller's frame, where the functions that the
caller called left copies of secrets that no type owns, such as the key schedule of a cipher.
`wipe::stack_depth` measures how deep a computation writes by painting the stack, so that a test
can hold the wipe to a measured depth and fail when a change deepens the stack, and
`wipe::find_on_stack` looks for a secret that a computation left there. They read the stack by
inline assembly, on x86, x86-64, 32-bit Arm, AArch64, RISC-V and s390x.

```rust
use side_channel_toolkit::wipe::{self, Secret};

#[inline(never)]
fn derive(seed: &[u8; 32]) -> u8 {
    let mut state = Secret::new(*seed);
    state[0] ^= 0x5a;
    state.iter().fold(0, |acc, &b| acc ^ b)
    // `state` is wiped here, when it is dropped.
}

let mut seed = [7u8; 32];
assert_eq!(derive(&seed), 0x5a);
wipe::wipe(&mut seed);
assert_eq!(seed, [0; 32]);

// How deep `derive` writes, measured, and a wipe that covers it with room to spare.
# #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
assert!(wipe::stack_depth::<65536>(|| { core::hint::black_box(derive(&[1; 32])); }) < 2048);
core::hint::black_box(derive(&[1; 32]));
wipe::wipe_stack_after::<4096>();
```

The functions wipe whenever they are called. What wipes by itself, the drops of `Secret`,
`Scratch`, `SecretVec` and `Locked`, what a `SecretVec` leaves when it grows or shrinks, and
`wipe::wipe_stack_after`, does so only with the feature `zeroize`, on by default, so that a build
can trade it for speed (`wipe::ENABLED`). Wiping is best effort: the compiler may copy a secret
into registers and stack slots that no wiped object owns, and nothing but `Locked` keeps the
operating system from copying memory to disk or into a core dump. This crate's tests check, with
an allocator that inspects each freed block, that `Secret`, `Scratch` and `SecretVec` hand their
memory back as zeros with the feature and untouched without it, and that a `Vec` that grows
does not. They check that a secret that a function left on the stack is found there, is still
there after a wipe too shallow and is gone after one deep enough, and on Linux, from
`/proc/self/smaps`, that the pages of `Locked` are locked and left out of core dumps and those
of a vector are not, and under `ulimit -l 0` that `Locked` reports the refusal.

## Features

| Feature | Default | Effect |
|---|---|---|
| `std` | yes | Detects DIT and the speculation barrier (`dit`, `spec`) at run time. Without it, only the target's compile-time features count. |
| `rayon` | no | `dit::pool` and `dit::pool_builder`. Implies `std`. |
| `ctgrind` | no | The Valgrind client requests behind `ctgrind`, on x86-64, AArch64, x86, RISC-V 64, s390x, PowerPC 64 (Rust 1.95 there) and 32-bit Arm Linux. |
| `alloc` | yes, through `std` | `wipe::Scratch`, `wipe::SecretVec`, `wipe::wipe_vec`, and the wiping of vectors by `zeroize`. |
| `zeroize` | yes | What wipes by itself: the drops of `wipe::Secret`, `wipe::Scratch`, `wipe::SecretVec` and `wipe::Locked`, what a `SecretVec` leaves when it grows or shrinks, and `wipe::wipe_stack_after`. |
| `lock` | no | `wipe::Locked`, on Unix and Windows. Implies `std`, adds libc on Unix. |
| `subtle` | no | Conversions between `ct::Mask` and `subtle::Choice`, both ways. |
| `ctutils` | no | Conversions between `ct::Mask` and `ctutils::Choice`, both ways. Needs Rust 1.87. |
| `asmcheck` | no | `asmcheck` and the binary `ct-asmcheck`. Implies `std`. |
| `timing` | no | `timing` and the example `timing_selftest`. Implies `std`, adds libc on Unix. |

## Status

Version 0.1, not audited. The API may change between minor versions before 1.0. The minimum
supported Rust version is 1.85, and raising it is a minor change. The feature `ctutils` needs
Rust 1.87, and the feature `ctgrind` on PowerPC Rust 1.95. Vulnerabilities are reported as
[`SECURITY.md`](https://github.com/votura-io/side-channel-toolkit/blob/main/SECURITY.md)
describes.

## License

Copyright 2026 Votura. Licensed under the [Apache License, Version
2.0](https://github.com/votura-io/side-channel-toolkit/blob/main/LICENSE).

[`ct`]: https://docs.rs/side-channel-toolkit/latest/side_channel_toolkit/ct/
[`dit`]: https://docs.rs/side-channel-toolkit/latest/side_channel_toolkit/dit/
[`ctgrind`]: https://docs.rs/side-channel-toolkit/latest/side_channel_toolkit/ctgrind/
[`asmcheck`]: https://docs.rs/side-channel-toolkit/latest/side_channel_toolkit/asmcheck/
[`timing`]: https://docs.rs/side-channel-toolkit/latest/side_channel_toolkit/timing/
[`wipe`]: https://docs.rs/side-channel-toolkit/latest/side_channel_toolkit/wipe/
[`spec`]: https://docs.rs/side-channel-toolkit/latest/side_channel_toolkit/spec/
[`zkt`]: https://docs.rs/side-channel-toolkit/latest/side_channel_toolkit/zkt/

# side-channel-toolkit

Defences and checks against timing side channels, for cryptographic code in Rust.

- [`ct`]: constant-time selection, comparison and table lookup on a mask type that the compiler
  cannot see into, in inline assembly on x86-64 and AArch64.
- [`dit`]: Arm's data-independent timing (DIT) for the length of a computation. A guard sets
  it and restores it, a future wrapper sets it around every poll, and a rayon thread pool runs
  parallel work with it.
- [`ctgrind`]: the hooks of a constant-time check under Valgrind's Memcheck, which then reports
  every branch and every memory address that depends on data marked as secret.
- [`asmcheck`] (feature `asmcheck`): a static check of compiled x86-64 and AArch64 code for the
  branches, memory addresses and divisions that depend on secrets, with the binary `ct-asmcheck`.
- [`timing`] (feature `timing`): timing tests in the manner of dudect, with cropping, a
  second-order test and cycle counters, that report the smallest leak they could have missed.
- [`wipe`]: wiping secrets from memory, by hand, on drop and on the stack.

The crate is `no_std` and depends only on `zeroize` by default. Its `unsafe` code is the inline
assembly of `ct`, the instructions that set DIT, Valgrind's requests, the volatile writes that
wipe memory, and the reading of the processor's counters in `timing`.

```toml
[dependencies]
side-channel-toolkit = "0.1.3"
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

On x86-64 and AArch64, each primitive ends in inline assembly with its operands in registers
(`sbb` and `cmovnz`, `csetm` and `csel`), so the compiler can neither branch on the condition nor
select between addresses. Elsewhere, and under Miri, the primitives are mask arithmetic behind
`core::hint::black_box`, a best-effort barrier, and `ct::BACKEND` names the back end of a build.
CI runs every primitive, on every integer type, on secrets under Valgrind's Memcheck on x86-64 and
arm64 Linux, with both back ends. Memcheck must report nothing for the primitives, and it must
report a leaky twin of each, a variable-time version of the same operation, which shows that it
would see a leak there. Lengths of slices and tables are public. On AArch64 the timing of the
instructions themselves is promised only with DIT, the next section.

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

With the feature `ctgrind`, on x86-64 and AArch64, the hooks are Valgrind's client requests,
which do nothing outside Valgrind. Without it they compile to nothing, so library code can call
them unconditionally and its users enable the feature for the check alone:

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
        secret,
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
classes the fixed input catches a test that treats its classes differently. The example
`timing_selftest` times the primitives of `ct`, four functions with a planted leak, and such a
control for each:

```text
cargo run --release --features timing --example timing_selftest
```

Measured on 2 December 2026 (rustc 1.100, release build, the default clock, a million
measurements per test): an Apple M4 with DIT set, where the counter counts nanoseconds in steps of
about 42, and an AMD EPYC 7003 (Zen 3) virtual machine on a shared host under heavy load, pinned to
one core, where it counts the ticks of the time stamp counter. The table gives the largest |t| of
each test and, for the primitives, the smallest difference of the means per call that the run
would have found.

| Target | M4: \|t\| | M4: detectable | EPYC: \|t\| | EPYC: detectable |
|---|---|---|---|---|
| `Mask::eq_slices`, 64 bytes | 1.59 | 0.0028 ns | 1.89 | 0.027 ticks |
| `Mask::lt_slices`, 64 bytes | 2.64 | 0.039 ns | 2.91 | 0.52 ticks |
| `Mask::eq` and `select`, `u8` | 2.76 | 0.0014 ns | 1.79 | 0.020 ticks |
| `Mask::lt` and `select`, `u64` | 1.22 | 0.0012 ns | 1.98 | 0.012 ticks |
| `Mask::nonzero` and `select`, `u128` | 1.47 | 0.0013 ns | 1.96 | 0.015 ticks |
| `Mask::swap_slices`, 64 bytes | **34.29** | 0.052 ns | 1.35 | 1.1 ticks |
| `lookup`, 256 entries | 1.27 | 0.17 ns | 2.10 | 1.5 ticks |
| `lookup_into`, 64 rows | 1.93 | 0.096 ns | 1.05 | 0.75 ticks |
| leaky: comparison that stops early | 58,569 | | 135,414 | |
| leaky: load at a secret index | 4,203 | | 8,189 | |
| leaky: branch on a secret | 9,186 | | 22,159 | |
| leaky: division by a secret | 117 | | 3,440 | |
| the 12 controls | at most 3.43, one 4.85 | | at most 3.05 | |

On the EPYC every test behaves as expected. On the M4, `swap_slices` shows a difference in the
spread of its time (the second order). It stays when both classes swap, with conditions of 1
against random odd numbers, which give the same mask, the same flags and the same instructions:
the time depends on the value of the condition byte that is loaded, not on the code of `ct`. It is
stronger with DIT set (|t| 44) than without (13) and absent on the efficiency cores (1.0). Its
cause is not known, a load value predictor is one candidate. The portable back end of `ct`, which
passes values through memory behind `black_box`, shows a larger effect on the M4:
`Mask::eq` and `select` on `u8` gave |t| 138 to 184 at 100,000 measurements, equal inputs about
6 % slower, where the assembly back end keeps the values in registers and shows nothing. On the
EPYC the portable back end passes every test too. Of 105 controls in these runs, on both
machines and both back ends, at 100,000 and a million measurements, one went beyond the threshold,
at 4.85: repeat a test that lands just beyond 4.5, and read one far beyond it as a leak.

## Wiping secrets

`wipe::wipe` overwrites bytes with zeros by volatile writes, which the compiler may neither
remove nor move after a later access. `wipe::Secret` wraps a value that `zeroize` can wipe and
wipes it when it is dropped, and `wipe::Scratch` (feature `alloc`) is a byte buffer wiped over
its whole allocation when it is dropped. `wipe::wipe_stack` overwrites the stack below its
caller's frame, where the functions that the caller called left copies of secrets that no type
owns, such as the key schedule of a cipher.

```rust
use side_channel_toolkit::wipe::{self, Secret};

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
wipe::wipe_stack_after::<4096>();
```

The functions wipe whenever they are called. What wipes by itself, the drops of `Secret` and
`Scratch` and `wipe::wipe_stack_after`, does so only with the feature `zeroize`, on by default,
so that a build can trade it for speed (`wipe::ENABLED`). Wiping is best effort: the compiler
may copy a secret into registers and stack slots that no wiped object owns, a vector that grows
leaves its old buffer to the allocator unwiped, and nothing here reaches pages swapped to disk or
a core dump. This crate's tests check, with an allocator that inspects each freed block, that
`Secret` and `Scratch` hand their memory back as zeros with the feature and untouched without
it.

## Features

| Feature | Default | Effect |
|---|---|---|
| `std` | yes | Detects DIT and the speculation barrier at run time. Without it, only the target's compile-time features count. |
| `rayon` | no | `dit::pool` and `dit::pool_builder`. Implies `std`. |
| `ctgrind` | no | The Valgrind client requests behind `ctgrind`, on x86-64 and AArch64. |
| `alloc` | yes, through `std` | `wipe::Scratch`, `wipe::wipe_vec`, and the wiping of vectors by `zeroize`. |
| `zeroize` | yes | What wipes by itself: the drops of `wipe::Secret` and `wipe::Scratch`, and `wipe::wipe_stack_after`. |
| `subtle` | no | Conversions between `ct::Mask` and `subtle::Choice`, both ways. |
| `ctutils` | no | Conversions between `ct::Mask` and `ctutils::Choice`, both ways. Needs Rust 1.87. |
| `asmcheck` | no | `asmcheck` and the binary `ct-asmcheck`. Implies `std`. |
| `timing` | no | `timing` and the example `timing_selftest`. Implies `std`, adds libc on Linux. |

## Status

Version 0.1, not audited. The API may change between minor versions before 1.0. The minimum
supported Rust version is 1.85, and raising it is a minor change. The feature `ctutils` needs
Rust 1.87. Vulnerabilities are reported as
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

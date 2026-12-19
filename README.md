# side-channel-toolkit

[![crates.io](https://img.shields.io/crates/v/side-channel-toolkit.svg)](https://crates.io/crates/side-channel-toolkit)
[![docs.rs](https://docs.rs/side-channel-toolkit/badge.svg)](https://docs.rs/side-channel-toolkit)
[![CI](https://github.com/votura-io/side-channel-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/votura-io/side-channel-toolkit/actions/workflows/ci.yml)
![MSRV 1.95](https://img.shields.io/badge/rustc-1.95+-blue.svg)
![Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)

Defences and checks against timing side channels in cryptographic Rust code.

Code that looks constant-time can still leak. The compiler may turn a mask into a branch, the
processor may take longer on some values, and a secret may stay in memory after it is used. This
crate gives you building blocks that avoid these leaks, and tools that check for them.

## What's inside

| Module | What it does |
|---|---|
| [`ct`] | Constant-time selection, comparison, swap and table lookup |
| [`dit`] | Arm's data-independent timing (DIT) for the length of a computation |
| [`fault`] | A comparison, a combination of checks and a release of secrets that a single injected fault cannot turn into a pass |
| [`mask`] | Boolean and arithmetic masking of any order, modulo 2^k and modulo a prime for lattice schemes, against power and electromagnetic analysis |
| [`ctgrind`] | Marks secrets for a constant-time check under Valgrind or MemorySanitizer |
| [`shuffle`] | A random order for independent operations, drawn masked |
| [`spec`] | A speculation barrier and an index clamped without a branch (Spectre v1) |
| [`wipe`] | Wipes secrets from memory and the stack, and locks memory out of swap |
| [`zkt`] | Whether a RISC-V processor has Zkt, its promise of data-independent latency |
| [`asmcheck`] | Finds branches, addresses and divisions that depend on secrets in compiled code |
| [`leakage`] | Simulates the power and the faults of compiled Cortex-M and RV32 code, and tests it for leaks |
| [`timing`] | Timing tests in the style of dudect |

The crate is `no_std` and depends only on `zeroize` by default.

## Getting started

```toml
[dependencies]
side-channel-toolkit = "0.2"
```

```rust
use side_channel_toolkit::{
    ct::{self, Mask},
    dit::DitGuard,
    wipe::Secret,
};

/// `a - q` if `a >= q`, else `a`, without a branch on `a`.
fn reduce(a: u32, q: u32) -> u32 {
    Mask::ge(a, q).select(a.wrapping_sub(q), a)
}

// Data-independent timing until the guard is dropped, on Arm processors that have it.
let _dit = DitGuard::new();

assert_eq!(reduce(12, 7), 5);

// Every entry is read, and a mask keeps the one at the secret index.
assert_eq!(ct::lookup(&[10u64, 20, 30, 40], 2), 30);

// A comparison becomes a `bool` only when you ask for it.
let tag = [7u8; 16];
assert!(Mask::eq_slices(&tag, &[7u8; 16]).declassify());

// Wiped when it is dropped.
let key = Secret::new([0x5au8; 32]);
assert_eq!(key[0], 0x5a);
```

On x86-64, AArch64, 32-bit Arm and RISC-V, the primitives of `ct` end in inline assembly, so the
compiler cannot turn them into branches. Elsewhere they use portable mask arithmetic.

## Checking your own code

The checks see different things, so they work best together.

**Under Valgrind.** Mark your secrets with `ctgrind::secret`, build a small check program with
the feature `ctgrind`, and run it under Memcheck. It reports every branch and memory address that
depends on a secret. Without the feature, the hooks compile to nothing, so library code can call
them freely.

```text
cargo build --release --example my_check --features side-channel-toolkit/ctgrind
valgrind --error-exitcode=1 target/release/examples/my_check
```

**In the compiled code.** `ct-asmcheck` reads x86-64, AArch64, 32-bit Arm and RISC-V machine
code and reports the branches, memory accesses and divisions that depend on secrets, including on
macOS and microcontrollers, where Valgrind does not run.

```text
cargo install side-channel-toolkit --features asmcheck --bin ct-asmcheck
ct-asmcheck target/release/libprobes.so --clean probe_ --leaky leaky_
```

Functions whose names start with the `--clean` prefix must have no finding, and those with the
`--leaky` prefix at least one.

**On the clock.** `timing::Test` times an operation on a fixed input against random ones and
reports the smallest difference it could have missed, never a bare pass.

**In simulation.** `leakage` runs a function of a program built for a Cortex-M0, M3, M4, M7 or M33
or for RV32 on an interpreter, models the power of every instruction, and compares a fixed secret
against random ones at every instruction, as laboratories do with measured traces. It also injects
faults, skipped instructions, flipped bits in results, loads, stores and instructions, and branches
sent the wrong way, to check a countermeasure. It found the leaks that this crate's masking and
masked shuffle had in compiled Rust, which their assembly now avoids, and the faults that the first
hardened comparison did not withstand. Its model of buses that keep their last value, after
measurements of a Cortex-M0, shows that two shares of a secret that pass over a bus one after the
other leak it, which this crate's masking did. Its assembly now keeps the shares apart on the buses
too, used in place, without the copies that compiled code makes of a masking.

Each module's documentation says what its check finds and what it cannot see.

## Features

| Feature | Default | Enables |
|---|---|---|
| `std` | yes | Detection of DIT and the speculation barrier at run time |
| `alloc` | yes, through `std` | `wipe::Scratch`, `wipe::SecretVec` and `wipe::wipe_vec` |
| `zeroize` | yes | Wiping by itself: on drop, as a `SecretVec` grows, and in `wipe::wipe_stack_after` |
| `lock` | no | `wipe::Locked`, memory locked out of swap, on Unix and Windows |
| `ctgrind` | no | Valgrind's client requests behind `ctgrind` |
| `asmcheck` | no | The module `asmcheck` and the binary `ct-asmcheck` |
| `timing` | no | The module `timing` |
| `leakage` | no | The module `leakage`, a simulation of compiled Cortex-M and RV32 code |
| `rayon` | no | `dit::pool`, a rayon thread pool whose threads run with DIT |
| `subtle` | no | Conversions between `ct::Mask` and `subtle::Choice` |
| `ctutils` | no | Conversions between `ct::Mask` and `ctutils::Choice` |

## Platforms

| What | Where |
|---|---|
| `ct` in inline assembly | x86-64, AArch64, 32-bit Arm (Cortex-M included), RISC-V 32 and 64 |
| DIT | AArch64 processors that have it. A guard does nothing elsewhere |
| Valgrind hooks | Linux on x86-64, AArch64, x86, 32-bit Arm, RISC-V 64, s390x and PowerPC 64 |
| `wipe::stack_depth` | x86, x86-64, 32-bit Arm, AArch64, RISC-V and s390x |
| `wipe::Locked` | Unix and Windows |
| `ct-asmcheck` reads | x86-64 and AArch64 in ELF, Mach-O, PE and COFF, 32-bit Arm (A32, Thumb) and RISC-V (with V) in ELF |
| `fault` in assembly | 32-bit Arm, RV32, x86, x86-64, AArch64, RISC-V 64, PowerPC 64 and s390x: the comparison, the combination and the release |
| `mask` gadgets and the `shuffle` drawing in assembly | 32-bit Arm: with two shares, with three for AND, the addition, the product and the conversion from Boolean shares modulo a prime, and with any number for the operations on each share modulo a prime. RV32: the gadgets whose compiled Rust leaked, with two and three shares. Rust elsewhere |
| `leakage` simulates | Programs for ARMv6-M, ARMv7-M, ARMv7E-M and ARMv8-M Mainline (Cortex-M0 to M33) and RV32 with M, A, C, Zcb, Zcmp and bit manipulation |

## How it is tested

Every push checks each primitive of `ct`, on every integer type, under Memcheck on x86-64 and arm64
Linux and with the assembly checker on Linux, macOS and Windows, and times a selection of them with
the timing self-test on x86-64 and arm64 Linux, macOS and Windows. Each check also runs code with a
planted leak that it must catch, so a check that stopped working fails the build. The tests also
run under QEMU on five microcontrollers and on 32-bit Arm, RISC-V 64, PowerPC 64 and s390x Linux,
and natively on 32-bit x86. The masking gadgets, modulo 2^k and modulo a prime, also pass a probing
check on every value of their randomness or a sample of it, as does the drawing of a shuffle, and
both a simulation of their compiled code for the Cortex-M0, M3, M4 and M33 and for RV32. The
countermeasures of `fault` pass a campaign of every single fault for the same processors, of every
model of the simulation, flips of the bits of instructions included, and one run on the processor
itself on Linux, of the same models and flips of the flags, on x86-64, AArch64 and 32-bit x86 and
in virtual machines on RISC-V 64, PowerPC 64, s390x and 32-bit Arm. The interpreters of the
simulation run 20 functions compiled for each target to the results that the host computes, the
Thumb-2 one agrees with QEMU on every instruction of the DSP extension, and the RV32 one on every
instruction that it runs.

Nothing has run on a real microcontroller or RISC-V processor yet. See
[`docs/testing.md`](https://github.com/votura-io/side-channel-toolkit/blob/main/docs/testing.md)
for what each check covers and its known gaps, and
[`docs/timing.md`](https://github.com/votura-io/side-channel-toolkit/blob/main/docs/timing.md)
for timing measurements on an Apple M4 and an AMD EPYC.
[`docs/threat-model.md`](https://github.com/votura-io/side-channel-toolkit/blob/main/docs/threat-model.md)
says, for each module, which attacker it assumes, what it protects and what it does not.

`unsafe` is limited to inline assembly, volatile writes, the `memset` of `wipe`, the interfaces of
Valgrind and MemorySanitizer, a few system calls, a move out of an array in `timing` and reads of
bytes below a known length in `fault`, each with a comment that says why it is sound.

## Status

Version 0.2, not audited. The API may change between minor versions before 1.0. The minimum
supported Rust version is 1.95, and a patch release may raise it, as 0.2.5 did. Changes are listed in the
[changelog](https://github.com/votura-io/side-channel-toolkit/blob/main/CHANGELOG.md). Report
vulnerabilities as
[`SECURITY.md`](https://github.com/votura-io/side-channel-toolkit/blob/main/SECURITY.md)
describes.

## License

Copyright 2026 Votura. Licensed under the [Apache License, Version
2.0](https://github.com/votura-io/side-channel-toolkit/blob/main/LICENSE).

[`ct`]: https://docs.rs/side-channel-toolkit/latest/side_channel_toolkit/ct/
[`dit`]: https://docs.rs/side-channel-toolkit/latest/side_channel_toolkit/dit/
[`fault`]: https://docs.rs/side-channel-toolkit/latest/side_channel_toolkit/fault/
[`mask`]: https://docs.rs/side-channel-toolkit/latest/side_channel_toolkit/mask/
[`ctgrind`]: https://docs.rs/side-channel-toolkit/latest/side_channel_toolkit/ctgrind/
[`asmcheck`]: https://docs.rs/side-channel-toolkit/latest/side_channel_toolkit/asmcheck/
[`timing`]: https://docs.rs/side-channel-toolkit/latest/side_channel_toolkit/timing/
[`leakage`]: https://docs.rs/side-channel-toolkit/latest/side_channel_toolkit/leakage/
[`wipe`]: https://docs.rs/side-channel-toolkit/latest/side_channel_toolkit/wipe/
[`shuffle`]: https://docs.rs/side-channel-toolkit/latest/side_channel_toolkit/shuffle/
[`spec`]: https://docs.rs/side-channel-toolkit/latest/side_channel_toolkit/spec/
[`zkt`]: https://docs.rs/side-channel-toolkit/latest/side_channel_toolkit/zkt/

# side-channel-toolkit

Defences and checks against timing side channels, for cryptographic code in Rust.

- [`dit`]: Arm's data-independent timing (DIT) for the length of a computation. A guard sets
  it and restores it, a future wrapper sets it around every poll, and a rayon thread pool runs
  parallel work with it.
- [`ctgrind`]: the hooks of a constant-time check under Valgrind's Memcheck, which then reports
  every branch and every memory address that depends on data marked as secret.

The crate is `no_std`, has no dependencies by default, and has `unsafe` code only for the
instructions that set DIT and make Valgrind's requests.

```toml
[dependencies]
side-channel-toolkit = "0.1"
```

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
fails instead of passing without checking anything. The hooks take a mutable reference, since
through a shared one the compiler may keep using a copy of the value made before the hook,
which the mark does not reach. They take only types whose bytes are all values
(`ctgrind::Plain`): marking a vector or a reference would mark its pointer instead of the data,
so it does not compile.

Memcheck reports what the run executes. It does not report instructions whose time depends on
their operands, such as division on most processors, code that the run does not reach, or
effects of the microarchitecture such as prefetchers. A run without reports is evidence about
the build and inputs that it ran, not a proof. This crate's own CI runs a self-test under
Valgrind on x86-64 and arm64 Linux, in which Memcheck must report a branch and an address that
depend on a secret, and a branch on a value marked after it was computed in a register, and
nothing in the code that does not depend on a secret or decides on a declassified value.

## Features

| Feature | Default | Effect |
|---|---|---|
| `std` | yes | Detects DIT and the speculation barrier at run time. Without it, only the target's compile-time features count. |
| `rayon` | no | `dit::pool` and `dit::pool_builder`. Implies `std`. |
| `ctgrind` | no | The Valgrind client requests behind `ctgrind`, on x86-64 and AArch64. |

## Status

Version 0.1, not audited. The API may change between minor versions before 1.0. The minimum
supported Rust version is 1.85, and raising it is a minor change. Vulnerabilities are reported
as [`SECURITY.md`](https://github.com/votura-io/side-channel-toolkit/blob/main/SECURITY.md)
describes.

## License

Copyright 2026 Votura. Licensed under the [Apache License, Version
2.0](https://github.com/votura-io/side-channel-toolkit/blob/main/LICENSE).

[`dit`]: https://docs.rs/side-channel-toolkit/latest/side_channel_toolkit/dit/
[`ctgrind`]: https://docs.rs/side-channel-toolkit/latest/side_channel_toolkit/ctgrind/

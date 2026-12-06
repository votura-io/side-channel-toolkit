# How side-channel-toolkit is tested

This page lists what the continuous integration (CI) checks on every push, and what has not been
tested. Every check that looks for a leak also runs code with a leak planted on purpose, and the
build fails unless the check reports it. That way a check that silently stopped working cannot
pass.

## Constant-time primitives (`ct`)

- **Memcheck.** Every primitive, on every integer type, runs on secrets under Valgrind's Memcheck
  on x86-64 and arm64 Linux, with the assembly back end and with the portable one. Memcheck must
  report nothing for the 1661 clean cases and must report each of the 247 leaky twins, which are
  variable-time versions of the same operations. Each report is tied to its case through
  Memcheck's error count.
- **Assembly checker.** `ct-asmcheck` reads every primitive on every integer type in release
  builds on x86-64 and arm64 Linux and on macOS, with both back ends. Probes with a planted leak
  of each kind must be reported.
- **Microcontrollers.** A bare-metal test runs every primitive on every integer type against
  plain Rust under qemu-system on a Cortex-M0, M3, M4 and M33 and on RV32, with both back ends
  (`scripts/qemu-system-test.sh`). On RV32 it also counts the instructions each primitive retires
  under QEMU's `-icount`. The count must be the same for every input, and a leaky twin with a
  branch must show different counts.
- **Branch probe.** The assembly of every primitive on Thumb-1, Thumb-2, A32, RV32 and RV64 is
  read on Rust 1.85 and stable, with both back ends, and must have no conditional branch outside
  the loops over public lengths (`scripts/probe-branches.sh`).
- **Other architectures.** The tests run on 32-bit Arm (A32 and Thumb-2), RISC-V 64, PowerPC 64
  and s390x Linux under QEMU's user mode, and on 32-bit x86 natively. Each compares the back end
  of its target with the portable one.

Not tested: a real microcontroller. QEMU executes the instructions but does not model their
timing, so the instruction counts show that the instructions do not depend on a secret, not that
their timing does not.

## Data-independent timing (`dit`)

The tests check that the guard, the future wrapper and the rayon pool set DIT and restore the
previous value, on the Apple M4 and on GitHub's macOS and arm64 Linux runners, and that nothing
is set where the processor lacks DIT. Whether the time of the instructions then stops depending on
their data is up to the processor. Apple's M3 also turned off its data memory-dependent
prefetcher and its load value predictor with DIT set, in the measurements of the GoFetch (USENIX
Security 2024) and FLOP (USENIX Security 2025) authors. These are observations of researchers, not
guarantees from Apple.

## Valgrind and MemorySanitizer hooks (`ctgrind`)

- **Self-test on x86-64 and arm64 Linux.** Memcheck must report a branch and an address that
  depend on a secret, and a branch on a value marked after it was computed in a register. It must
  report nothing in code that does not depend on a secret or that decides on a declassified value.
- **Other architectures.** The same self-test runs on 32-bit x86 natively, and with the Valgrind
  of PowerPC 64 (3.24), RISC-V 64 (3.27.1) and 32-bit Arm (3.24, in Thumb-2) under QEMU's user
  mode, for want of hardware (`scripts/valgrind-emulated.sh`). Every case behaves as on x86-64.
- **s390x, an open question.** Valgrind under QEMU honors the requests there too and reports every
  leaky twin, but it also reports 77 of the 1661 clean cases, at a comparison of a value that a
  request has just marked defined. This happens with Valgrind 3.24 and 3.27.1 alike. Whether QEMU
  or Memcheck on s390x is the cause needs real hardware to settle.
- **MemorySanitizer.** The self-test also runs on nightly under MemorySanitizer
  (`scripts/msan-selftest.sh`). It reports nothing in the 1661 clean cases and reports each of the
  247 leaky twins, each checked in a window where a report must come.

## Speculation barriers (`spec`)

The tests run `spec::barrier` and `spec::index` on an Apple M4, which has FEAT_SB, and on an AMD
EPYC. The assembly checker finds no branch or secret address in them. Their effect against
Spectre cannot be shown by a test.

## RISC-V's Zkt (`zkt`)

The primitives of `ct` on riscv64gc and riscv32imc compile to instructions on Zkt's list only,
apart from loads and stores at public addresses and branches on public lengths, with either back
end, on Rust 1.85 and stable (`scripts/probe-branches.sh`). The detection is tested under QEMU
with Zkt and without it.

Not tested: a real RISC-V processor with Zkt. None was at hand.

## Timing tests (`timing`)

The self-test (`examples/timing_selftest.rs`) runs on x86-64 Linux, arm64 Linux and macOS with
both back ends of `ct`. Clean primitives must show no leak, functions with a planted leak must
show one, and a control that gives both classes the same input must show none. See
[timing.md](timing.md) for the measurements and the false alarms seen so far.

Not tested: timing on a microcontroller. That needs the cycle counter of a Cortex-M's DWT, and
QEMU models neither the DWT nor the register that turns it on.

## Wiping (`wipe`)

- An allocator that inspects each freed block checks that `Secret`, `Scratch` and `SecretVec`
  hand their memory back as zeros with the feature `zeroize`, and untouched without it. It also
  checks that a plain `Vec` that grows leaves its old values behind, which is why `SecretVec`
  exists.
- A secret that a function left on the stack must be found there, must still be there after a
  wipe too shallow, and must be gone after one deep enough. This runs on macOS, Linux and Windows,
  on x86, x86-64, 32-bit Arm, AArch64, RISC-V and s390x, and on the five microcontrollers.
- On Linux, `/proc/self/smaps` must show the pages of `Locked` as locked and left out of core
  dumps, and those of a vector as neither. Under `ulimit -l 0`, `Locked` must report the refusal.
  On Windows the tests check that `Locked` holds its bytes.

Wiping is best effort. The compiler may copy a secret into registers and stack slots that no
wiped object owns, and only `Locked` keeps the operating system from copying memory to swap or a
core dump.

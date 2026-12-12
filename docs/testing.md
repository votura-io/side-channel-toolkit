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
  of each kind must be reported. On Thumb-1, Thumb-2 (with and without NEON), A32, RV32 and RV64 it
  reads the probes of `embedded/probes` as object files, on Rust 1.85 and stable with both back
  ends: none of the 67 to 74 probes may have a finding, the masking, the masking modulo q and the
  shuffle's drawing among them, and each of the 8 leaky twins (a branch, a loop, an early exit, a
  secret index, a division, a remainder modulo q, a branch on a share, a shuffle that swaps at a
  random index) must have one (`scripts/asmcheck-probes.sh`). Its decoding of RISC-V matched
  llvm-objdump on 143 instructions of every kind it reads, and its tests run machine code that
  LLVM assembled for each case: conditional execution in an `IT` block and in A32, the stack,
  loops, table branches, and the vector unit.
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

## Masking (`mask`)

- **Probing check.** The gadgets are written once over the operations on one share. The tests
  run the same code on a word of one to three bits that records every value it takes. For each
  gadget, every secret and every value of the randomness, every set of up to `N - 1` recorded
  values must have the same distribution whatever the secrets, which is security in the probing
  model at order `N - 1`. Where the randomness is too large to enumerate, the check samples
  65,536 runs per secret and flags a frequency that differs by more than seven standard errors.

  | Gadget | Orders | How |
  |---|---|---|
  | AND | 1, 2, 3 | every value of the randomness |
  | refresh | 2 | every value |
  | addition of Boolean maskings | 1 (3-bit words), 2 (2-bit words) | every value |
  | arithmetic to Boolean, Boolean to arithmetic | 1 (3-bit words), 2 (2-bit words) | every value at order 1, sampled at order 2 |
  | AND of `a ^ b` and `a`, refreshed or not | 1, 2, 3 | every value |
  | product modulo q | 1 (q = 2, 3, 5, 7, 11, 13), 2 (q = 3, 5) | every value |
  | refresh modulo q | 2 (q = 5) | every value |
  | a bit to shares modulo q | 1, 2 (q = 3, 5, 7, 13) | every value |
  | Boolean to modulo q | 1 (q = 5, 7 on 3-bit words, 13 on 4-bit words), 2 (q = 3 on 2-bit words, 5 on 3-bit words) | every value, sampled at order 2 for q = 5 |
  | modulo q to Boolean | 1 (q = 3 on 4-bit words, 5 on 5-bit words), 2 (q = 3) | sampled, 16,384 runs per secret at order 1 |

  AND works bit by bit, each bit with random bits of its own, so 1-bit words settle it. Modulo q
  the check enumerates each random value over its q values, and an operation records its sum,
  difference or product before the reduction as well as its result, since every value that the
  reduction of `src/mask/modular.rs` computes is a function of the one before it.
- **Planted flaws.** The check must find four gadgets with a flaw: an AND that combines the cross
  products before adding the random word, one that reuses one random word for every pair, a
  gadget that unmasks and masks again, and a conversion without the refreshes, which leaks
  already at order 1 with three shares. Modulo q it must find five more: a product whose cross
  products meet before the random value (q = 5), one random value for every pair (q = 3, order
  2), a gadget that unmasks and masks again, a conversion of a bit without its refreshes (orders 1
  and 2), and a conversion to Boolean shares without the refreshes of the expanded shares, which
  leaks at order 1 already (sampled).
- **Results.** Every operation runs against plain integer arithmetic on random values, on every
  word type and two to five shares, and modulo nine moduli from 2 to 2^30 - 35, among them
  2^29 and the largest primes below 2^25 and 2^30, with two to five shares, and the conversion
  from Boolean shares of every word type. The reduction of Barrett matches the remainder on every
  input below 2^20 for five moduli, on every `u32` for 3329 and 8380417 (in a release build), and
  on edges and random inputs for the rest.
- **Memcheck and the assembly checker.** Like the primitives of `ct`, the gadgets must not branch
  on secrets or use them as addresses. The Valgrind self-test runs every gadget on shares and
  random words marked as secret, on every word type with two and three shares, and Memcheck must
  report nothing, while a branch on a share must be reported. It runs every gadget modulo 3329
  and 8380417 with two and three shares and modulo 12289 with two too, and two twins modulo 3329,
  a reduction that branches on a share and a load at an address made from one, must each be
  reported, counted apart as the twins of the primitives are. The assembly checker reads
  AND, addition, refresh and both conversions on `u32` and `u64` with two and three shares, and
  the product, the operations on each share, the refresh and both conversions modulo 3329 and
  8380417 with two and three shares, and must flag a branch on a share and a remainder by a
  modulus read at run time, which compiles to a division. On 32-bit Arm (the Cortex-M0, M3, M4,
  M33, and A32 and Thumb-2 on Linux) and on RISC-V 32 and 64 it reads AND, the addition, the
  refresh and both conversions of the Boolean and arithmetic masking with two and three shares of
  `u32` and `u64` in `embedded/probes`, the assembly of the Cortex-M0 among them, with a branch on a
  share as the twin, and the gadgets modulo q too: on 32-bit Arm, where the functions that build a
  masking modulo q stay out of line, it reads those functions by their names, their assembly in
  them, and the product and the conversion to Boolean shares, which are inlined, in probes that
  get their maskings by reference.

  Adding the Boolean probes found that the checker itself missed leaks, from 0.1.3 on: its model
  of the stack recorded a store only through the stack or the frame pointer, so a secret stored
  through another register that held an address on the stack and loaded back through the stack
  pointer counted as public. The fix follows every register and spilled word that holds an address
  on the stack, and the values of loop counters and indices narrowed at the branches that test
  them, so that loops over arrays on the stack keep exact places. To bound the nested loops of the
  shuffle's drawing, whose inner loop steps a pointer to an end that changes with each pass of the
  outer one, the checker keeps the passes of a loop apart by their exact addresses, compares two
  exact addresses as their offsets, and keeps a comparison in the flags after its register
  changes. The drawing then passes on every target.

- **The compiled code, simulated.** AND, the addition and both conversions on `u32` with two
  shares, compiled for the Cortex-M0 (`embedded/leakage`), run on the interpreter of `leakage`,
  which must compute the right values in 200 random cases each. A fixed secret against random
  ones, with fresh shares and random words each run:

  | Gadget | Hamming weight, largest \|t\| | Hamming distance, largest \|t\| |
  |---|---|---|
  | AND | 2.05 | 2.05 |
  | addition | 2.82 | 3.24 |
  | Boolean to arithmetic | 2.05 | 2.79 |
  | arithmetic to Boolean | 3.16 | 3.16 |
  | unmasked AND (the twin) | 1,271 | |

  At 50,000 runs a class. CI runs 5,000, where the twin reaches 405. On 32-bit Arm these gadgets
  run in assembly with every register chosen by hand (`src/mask/arm.rs`). They were in Rust
  first, and the simulation found that rustc's register allocator loaded one share of the carries
  of the addition into the register that held the other (`ldr r0, [sp, #8]`), so that the bits
  that flipped were those of `a & b` (|t| 231), and that the conversion to arithmetic copied its
  input shares through one register (|t| 400). Fresh shares of the carries in every round made it
  worse (405), since the refresh gives the allocator more pairs of shares to place in one
  register. The assembly takes the shares from memory and gives them back there, so no share
  sits in a register at the boundary, but the code that calls the gadgets moves shares too, and
  only a simulation of the whole computation says whether it keeps them apart.
- **Modulo q, simulated.** The product, both conversions, the product with a public value, and a
  chain of the operations on each share with a refresh, modulo 3329 with two shares, compiled for
  the Cortex-M0 and run on the same interpreter, must compute the right values in 100 cases each
  and leak in neither model:

  | Modulo 3329, two shares | Hamming weight, largest \|t\| | Hamming distance, largest \|t\| |
  |---|---|---|
  | product | 2.48 | 2.74 |
  | to Boolean shares | 3.33 | 2.95 |
  | from Boolean shares of `u16` | 3.13 | 3.96 |
  | product with a public value | 2.16 | 2.61 |
  | sum, difference, negation, sum with a public value, refresh | 3.18 | 3.15 |
  | unmasked product (the twin) | 1,862 | 1,862 |

  At 200,000 runs a class. CI runs 5,000, with the same bound of 4.5.

  In Rust they leaked transitions on the Cortex-M0 in three ways. The conversion to Boolean shares
  copied the shares of the sum between its two additions through one register (`ldr r0, [sp,
  #0xc4]`, then `ldr r0, [sp, #0xc0]`, |t| 319 at 50,000 runs a class). Every product into 64
  bits is a call of `__aeabi_lmul` there, which keeps its first operand in a slot of its stack
  frame, so the reductions of two shares wrote one over the other (|t| 100 in `from_shares`, 13
  between the cross products of the product). And `from_shares`, inlined, reduced the shares into
  a place of its own, from which the caller moved them through one register (|t| 159). The
  conversion from Boolean shares, in Rust, put the products of the two shares of the top bit with
  its sign into one register one after the other (`mov r4, r0` after each call), |t| 12 at
  200,000 runs a class, which a test whose secrets stayed below 3329 had missed, since the top
  bit of the word was then always zero. So on 32-bit Arm the product and both conversions of two
  shares, and the operations on each share, the refresh and the reduction in `from_shares` for
  any number, run in assembly (`src/mask/arm.rs`) with four products of 16-bit halves instead of
  the call, and the functions that build a masking stay out of line, so that each writes its
  result where the caller wants it.
- **Three shares, simulated.** The masking with three shares runs on the Cortex-M0: AND, the
  addition and the conversion to arithmetic shares of Boolean shares of `u32`, and the product and
  the conversion from Boolean shares modulo 3329, in the assembly of `mask::arm`, and in Rust the
  conversion of arithmetic shares to Boolean ones, the conversion to Boolean shares and the
  operations on each share with a refresh modulo 3329, which call the assembly for their ANDs and
  additions. Each must compute the right values in 50 cases. A fixed secret against random ones
  finds no instruction that depends on the secret in either model, the largest |t| 4.41 at 5,000
  runs a class over traces of up to 24,243 instructions. With three shares a probe that sees two
  of them sees nothing, but an instruction that depends on two shares of a secret at once gives,
  with any instruction that depends on the third, an attack of the second order. The test of pairs
  looks for such instructions: it fixes how two shares of an input combine, to 0 and to all ones,
  with the third share random, so that the secret is uniform in both classes, and finds what
  depends on that pair. Its twin, a sum of two shares in a register, gives |t| 25.3 and 32.2:

  | Three shares, pairs of shares | Hamming weight | Hamming distance | Hamming distance, all in Rust |
  |---|---|---|---|
  | product modulo 3329 | 3.08 | 3.21 | 8.23 |
  | to Boolean shares modulo 3329 | 4.43 | 4.43 | 4.29 |
  | from Boolean shares of `u16` modulo 3329 | 4.13 | 4.13 | 283.60 |
  | operations on each share modulo 3329, refresh | 3.26 | 3.42 | 3.42 |
  | AND of `u32` | 1.95 | 2.85 | 398.10 |
  | addition of `u32` | 3.42 | 3.93 | 407.02 |
  | Boolean to arithmetic | 3.90 | 3.98 | 404.25 |
  | arithmetic to Boolean | 3.70 | 3.65 | 3.81 |

  The largest |t| at 5,000 runs a class, over every pair of shares of every input and both
  constants. All in Rust, five of the gadgets wrote one share of a secret into a register that held
  another, which the model of the transitions finds: the code between the ANDs of the addition,
  which computed `x ^ y` share by share in one register, the 64-bit products of the reduction,
  which the Cortex-M0 computes with `__aeabi_lmul`, which keeps its operand in a slot of its stack
  frame, and the bit of each share that the conversion from Boolean shares takes in turn. Those now
  run in assembly with three shares, as with two, the shares of the addition in memory between its
  blocks, and every gadget keeps the second order in both models. The probe of the conversion from
  Boolean shares had the same flaw, two shares loaded into one register in turn to cut them to 16
  bits, a leak of the probe and not of the library, which it now avoids. These tests take a leak
  above 6 rather than 4.5: they compute close to a million values of t, of which a few would pass
  4.5 by chance, and almost none 6.
- **On every Cortex-M.** The bare-metal test under qemu-system runs AND, the addition and both
  conversions with two and three shares on 200 pairs against plain arithmetic on the Cortex-M0,
  M3, M4 and M33, the same assembly in Thumb-1 and Thumb-2, and every operation modulo 3329 and
  8380417 with two and three shares on 100 pairs, and the tests run on A32 and Thumb-2 Linux under
  QEMU, `u32` with three shares among them.

Not covered: real hardware. A processor leaks more than these two models, through its pipeline,
its buses and glitches, and only a measurement on a board says how much.

## Fault countermeasures (`fault`)

- **Every single fault, simulated.** `fault::eq_slices` compiled for the Cortex-M0 runs on the
  interpreter of `leakage` on unequal 16-byte strings, differing in the first, the eighth or the
  last byte. For each instruction of the run, the simulation skips it, and separately flips each
  bit of the register it writes: 15,840 faults a run. None of the faults in the comparison makes
  it return the pass code. Three faults in the caller's moves of the arguments do, by making both
  lengths zero or both pointers equal: the operands are only as safe as the code that computes
  them.
- **The twin.** The plain constant-time comparison of `ct`, faulted the same way, returns "equal"
  under 86 to 107 of its 4,356 faults a run.
- **The code.** Unit tests check that the parts of the verdict give the pass code, that every set
  of failed checks changes it by at least 12 bits, and the verdicts of equal and unequal strings.
- **Constant time.** Memcheck reports nothing when the comparison runs on secret bytes, and the
  assembly checker finds no branch or address that depends on them.

Not covered: faults that hit two instructions, faults on memory rather than registers, and the
branch of the caller on the verdict, which a fault can skip. Real fault injection, by clock or
voltage glitches, may do things these two models do not, and only a board says which.

## Shuffling (`shuffle`)

- **Uniformity, exactly.** Each step of the drawing turns one choice in `0..=i` into a swap. A
  test runs every sequence of choices for `N` up to 7 and checks that they give every permutation
  exactly once, so uniform choices give a uniform permutation. Each choice is the sum modulo
  `i + 1` of two shares, each from a 64-bit random word by a multiplication, within `N / 2^64` of
  uniform.
- **The masked drawing gives the same permutation.** For every sequence of choices up to `N = 7`,
  each shared at random, the drawing on masked 32-bit and 8-bit words gives the permutation of the
  shuffle in the clear. `Permutation::random` draws the shares of the choices first and then the
  masks, 2,896 random words in all for 16.
- **Uniformity, by sampling.** 240,000 drawn permutations of 5 pass Pearson's chi-square test at
  a false alarm rate of about one in a million (statistic 130.8 against a limit of 207.5), and
  the naive shuffle that swaps each entry with any entry fails it (12,043).
- **Probing, order 1.** The code of the drawing runs on words that record every value they take,
  on every sequence of choices, for shuffles of 2, 3 and 4 on words of 2 and 3 bits, with its
  randomness sampled, 16,384 to 65,536 runs for each sequence. No recorded value has a
  distribution that depends on the choices. The zero test that finds the chosen entry passes the
  exhaustive check with two and three shares. Two flawed drawings must fail: a zero test without
  the refresh of its rotated copy, whose cross product of one share with the other rotated depends
  on the value, and a drawing that tests the XOR of the two shares of the sum of the choice, the
  word in the clear.
- **The compiled drawing, simulated.** A drawing of 4 compiled for the Cortex-M0 runs on the
  interpreter of `leakage`, a fixed sequence of choices against random ones, with fresh shares and
  masks each run:

  | Drawing | Hamming weight, largest \|t\| | Hamming distance, largest \|t\| |
  |---|---|---|
  | masked, in assembly | 3.58 | 3.58 |
  | the twin: choices in the clear, swaps by `ct::Mask` | 550 | 383 |

  At 50,000 runs a class. CI runs 5,000, where the twin reaches 179 and 123. The masked drawing
  compiled from Rust passed in Hamming weight but not in Hamming distance (|t| 71): rustc copied
  the two shares of the result of an AND of the zero test through one register (`ldr r0, [sp,
  #244]`, then `ldr r0, [sp, #240]`), so the bits that flipped were those of the result. On 32-bit
  Arm the steps of the drawing now run in assembly (`src/shuffle/arm.rs`). A drawing of 16 takes
  97,080 instructions on the Cortex-M0, the same in every run, and gives the permutation of its
  choices.
- **On every board.** The bare-metal test draws 50 permutations of 16 under QEMU on the four
  Cortex-M boards, in assembly, and on RV32, in Rust, and checks each against the shuffle in the
  clear on its choices.
- **Memcheck and the assembly checker** find no branch or address that depends on the random
  words in the drawing, and the checker flags a shuffle that swaps directly at the random index.

Not covered: real hardware, as for masking. The indices that a permutation gives are in the
clear, and the shuffled operations follow them, by design: their memory accesses leak the order
to a cache, and the code that uses an index leaks it as it leaks any value, through its Hamming
weight among others. Shuffling is meant for processors without a cache, together with masking.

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
  (`scripts/msan-selftest.sh`), on x86-64 and arm64 Linux. It reports nothing in the 1661 clean
  cases and reports each of the 247 leaky twins, each checked in a window where a report must
  come.
- **MemorySanitizer on arm64 Linux needs libgcc.** Without it every program that MemorySanitizer
  instruments crashes before `main` there, an empty one too (rustc 1.102.0-nightly of 10 December
  2026 on GitHub's arm64 runner, rust-lang/rust#166163). The standard library rebuilt for it
  (`-Zbuild-std`) instruments the helpers of `compiler_builtins` that atomic operations call on
  AArch64 Linux, and the runtime of MemorySanitizer calls one of them in `__msan_init`, before its
  shadow memory exists: under gdb the crash is in `__aarch64_swp1_acq`, called from
  `ReportFile::SetReportPath`. x86-64 has no such helpers. So the script links libgcc whole on
  arm64, and the program runs on libgcc's helpers, which are not instrumented. That would hide only
  a secret that passes through an atomic operation, and none in the self-test does.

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
  After `wipe_on_fork`, a forked child must read zeros where the parent keeps its bytes, and
  without it the child must read the bytes.
- On Windows, a `Locked` buffer must hold a place among the blocks that Windows Error Reporting
  leaves out: with every place taken, `Locked::zeroed` must fail, with one place free a buffer
  must take it, and its drop must give it back. That a dump really lacks the bytes is not tested,
  since it needs a crash that Windows Error Reporting reports.

Wiping is best effort. The compiler may copy a secret into registers and stack slots that no
wiped object owns, and only `Locked` keeps the operating system from copying memory to swap or a
core dump.

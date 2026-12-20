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
- **Assembly checker.** `ct-asmcheck` reads every primitive on every integer type in release builds
  on x86-64 and arm64 Linux and on macOS, with both back ends. Probes with a planted leak of each
  kind must be reported. On Thumb-1, Thumb-2 (with and without NEON), A32, RV32 and RV64 it reads
  the probes of `embedded/probes` as object files, on Rust 1.95 and stable with both back ends: none
  of the 68 to 70 probes may have a finding, the masking, the masking modulo q and the shuffle's
  drawing among them, and each of the 9 leaky twins (a branch, a loop, an early exit, a secret
  index, a division, a remainder modulo q, a branch on a share, a shuffle that swaps at a random
  index, an index that a callee wrote) must have one (`scripts/asmcheck-probes.sh`). Since 0.2.5 it
  follows a call that an object file names by a relocation and places what the callee writes on the
  caller's stack: a callee out of line writes a secret into an array on the stack, the twin loads at
  an index from that word and must be reported, and a probe that loads at an index from another word
  of the array must not be, on every target of both sets. The checker of 0.2.4 flagged that probe,
  since it took the stack above the array as written by the callee, and with the old rule for
  followed calls put back it fails again on AArch64, Cortex-M0 and RISC-V 64, as do the probes of
  the masking modulo q on 32-bit Arm, which run there now. The probes of `ct` hold the drawings of
  shuffled orders of 64 and 128, and a copy and a fill through the C library of a public length,
  whose twins of a secret length must be found, through the stubs of Mach-O on macOS, the global
  offset table on x86-64 Linux and the procedure linkage table on arm64 Linux. The checker of 0.2.4
  fails all four on macOS on both architectures, and the drawings of 64 and 128 as object files on
  Cortex-M0 and Cortex-M4. Outside CI the drawing of 128 has no finding as an object file on
  Cortex-M0, Cortex-M4, RV32 and RV64 either. Its decoding of RISC-V matched llvm-objdump on 143
  instructions of every kind it reads, and its tests run machine code that LLVM assembled for each
  case: conditional execution in an `IT` block and in A32, the stack, loops, table branches, and the
  vector unit.

  Since 0.2.6 CI's cross job checks the probes of `ct` and `mask` as libraries of 32-bit Arm, A32
  and Thumb-2, and of RISC-V 64 Linux, linked by the GNU cross linkers, with both back ends
  (`scripts/asmcheck-library.sh`): every probe is clean and every twin found, the copy and the fill
  through the procedure linkage table among them, with 16,384 states on 32-bit Arm, which the
  drawing of a shuffled order of 128 needs there (51 and 53 s for both builds of each library of
  32-bit Arm, 26 s on RISC-V 64, on the server, rustc 1.100). The checker of 0.2.5 failed 9 probes
  of the library of A32 with the assembly back end, 5 with the portable one and 5 of each library of
  RISC-V 64: the copy and the fill through the C library, drawings of shuffled orders of 16, 64 and
  128, and on A32 five probes of the masking with three shares, with 638 to 1,302 findings each. It
  had not finished the portable library of Thumb-2 after 28 minutes, when it was stopped. The same
  probes pass as DLLs of Windows that MinGW-w64 links, with their symbols and stripped of them, as
  COFF objects of `embedded/probes` for `x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc`, and
  in CI as a DLL of MSVC on the Windows runner. Built for the SpacemiT X60 (`-C
  target-cpu=spacemit-x60`), whose vector extension LLVM then uses, 19 and 24 times with the two
  back ends, the probes of `embedded/probes` for RISC-V 64 pass as well, three of which the checker
  of 0.2.5 failed. And with `--cfg side_channel_toolkit_asmcheck` a probe that branches on a
  comparison that `ctgrind::declassify` revealed must have no finding, which the checker of 0.2.5
  reports. The checker knows the mark by its name, which the DLL of MSVC, naming only its exports,
  gave it no name in 0.2.6, where the probe had its finding (CI, 19 December 2026), as it did in the
  library of macOS stripped of its local symbols (`strip -x`). Since 0.2.7 the mark is exported on
  Windows and Apple's systems: the probe passes in the library of macOS stripped of its local
  symbols, and CI checks it in the DLL of MSVC again. An ELF library stripped of its symbols (`strip
  --strip-all`) still names no mark: the probe has its finding there (x86-64, 20 December 2026), and
  nothing else. CI checks a stripped copy of the probes on Linux and macOS, all of which pass (since
  0.2.7, x86-64 and AArch64 Linux and macOS checked by hand before).
- **Microcontrollers.** A bare-metal test runs every primitive on every integer type against
  plain Rust under qemu-system on a Cortex-M0, M3, M4 and M33 and on RV32, with both back ends
  (`scripts/qemu-system-test.sh`). On RV32 it also counts the instructions each primitive retires
  under QEMU's `-icount`. The count must be the same for every input, and a leaky twin with a
  branch must show different counts.
- **Branch probe.** The assembly of every primitive on Thumb-1, Thumb-2, A32, RV32 and RV64 is
  read on Rust 1.95 and stable, with both back ends, and must have no conditional branch outside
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
  masking modulo q stay out of line, it follows the calls into them, which an object file names by
  relocations, and places what they write on the stack of the probe (0.2.5, before which it read
  those functions by their names), and it also reads the product and the conversion to Boolean
  shares of two shares, which are inlined, in probes that get their maskings by reference.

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
  finds no instruction that depends on the secret in any of the three models, the largest |t| 4.37
  at 5,000 runs a class over traces of up to 27,998 instructions. At 20,000 runs a class, four times
  CI's, the largest |t| is 4.22 at first order and 4.80 in the test of pairs below, and at 80,000
  runs a class the three largest of the test of pairs, 4.80, 4.61 and 4.56 on the buses, fall to
  3.86, 3.99 and 4.12, each at another instruction: these maxima come from noise, which does not
  grow with the runs, where a real effect doubles with four times the runs. With three shares a
  probe that sees two of them sees nothing, but an instruction that depends on two shares of a
  secret at once gives, with any instruction that depends on the third, an attack of the second
  order. The test of pairs looks for such instructions: it fixes how two shares of an input combine,
  to 0 and to all ones, with the third share random, so that the secret is uniform in both classes,
  and finds what depends on that pair. Its twin, a sum of two shares in a register, gives |t| 25.3,
  32.2 and 58.4:

  | Three shares, pairs of shares | Hamming weight | Hamming distance | Buses | Hamming distance, all in Rust |
  |---|---|---|---|---|
  | product modulo 3329 | 3.08 | 3.21 | 3.29 | 8.23 |
  | to Boolean shares modulo 3329 | 4.43 | 4.43 | 4.43 | 4.29 |
  | from Boolean shares of `u16` modulo 3329 | 4.13 | 4.13 | 3.62 | 283.60 |
  | operations on each share modulo 3329, refresh | 3.26 | 3.26 | 3.26 | 3.42 |
  | AND of `u32` | 1.95 | 1.95 | 2.18 | 398.10 |
  | addition of `u32` | 3.42 | 3.93 | 3.74 | 407.02 |
  | Boolean to arithmetic | 3.90 | 3.98 | 4.20 | 404.25 |
  | arithmetic to Boolean | 3.70 | 3.65 | 3.65 | 3.81 |

  The largest |t| on the Cortex-M0 at 5,000 runs a class, over every pair of shares of every input
  and both constants. All in Rust, five of the gadgets wrote one share of a secret into a register
  that held another, which the model of the transitions finds: the code between the ANDs of the
  addition, which computed `x ^ y` share by share in one register, the 64-bit products of the
  reduction, which the Cortex-M0 computes with `__aeabi_lmul`, which keeps its operand in a slot of
  its stack frame, and the bit of each share that the conversion from Boolean shares takes in turn.
  Those now run in assembly with three shares, as with two, the shares of the addition in memory
  between its blocks, and every gadget keeps the second order in both models. The probe of the
  conversion from Boolean shares had the same flaw, two shares loaded into one register in turn to
  cut them to 16 bits, a leak of the probe and not of the library, which it now avoids. These tests
  take a leak above 6 rather than 4.5: on the Cortex-M0 they compute about 1.6 million values of t,
  of which about eleven would pass 4.5 by chance if they were independent, and almost none 6.
- **On every core, simulated.** The same tests run on the code compiled for the Cortex-M3
  (`thumbv7m-none-eabi`), M4 (`thumbv7em-none-eabihf`) and M33 (`thumbv8m.main-none-eabihf`), and
  for RV32, plain (`riscv32imc-unknown-none-elf`) and for the Hazard3 of the RP2350
  (`riscv32imac-unknown-none-elf` with `-C target-cpu=rp2350-hazard3`: Zba, Zbb, Zbs, Zbkb, Zcb and
  Zcmp, whose pushes and pops start most functions), each on the interpreter of its instruction set.
  Every masked gadget, with two and three shares, and the masked shuffle pass on all six, at 5,000
  runs a class, in the models of the values, of the bits that each write flips and of the buses
  (the largest of the three):

  | Largest \|t\| | Two shares | Three shares | Pairs of three shares | Shuffle |
  |---|---|---|---|---|
  | Cortex-M0 | 3.80 | 4.37 | 4.43 | 3.75 |
  | Cortex-M3, M4, M33 | 3.80 | 4.37 | 4.43 | 3.64 |
  | RV32, plain and for the Hazard3 | 3.80 | 4.37 | 4.43 | 3.45 |

  The twins in the clear reach 401 in the same runs, 575 on the buses. The Thumb-2 cores run the
  Thumb-1 assembly of `mask::arm`, and RV32 the assembly of `mask::riscv`, which computes the same
  values in the same order, so many of the traces of the values are the same everywhere. RV32 has 31
  registers, and most of its compiled gadgets kept their order, but not all, and each change to one
  gadget moved the compiler's registers in another. In Rust, the addition of two Boolean shares
  computed both cross products of an AND into one register in turn (|t| 312 in the model of the
  transitions), the conversion to arithmetic shares took the register of its random word from that
  word to its XOR with both shares (401), the conversion from Boolean shares modulo 3329 leaked at
  73, and with three shares the product modulo 3329 (137) and the reduction of the shares in
  `from_shares` lost the second order. Fixing one moved the leak: the product with two shares leaked
  at 24 and the conversion from Boolean shares with three at 287 once the reduction ran in assembly,
  and then the AND of three shares at 231. So on RV32 the addition of Boolean shares with two and
  three shares, their AND with three and their conversion to arithmetic shares with two, and modulo
  `Q` the reduction, both products and the conversion from Boolean shares, run in assembly
  (`src/mask/riscv.rs`) with RV32I instructions and the multiplications of M, every share in
  registers of its own and every register cleared before it takes a value of another share, as on
  32-bit Arm. With the bit manipulation of the Hazard3, the conversion to Boolean shares modulo 3329
  with three shares loaded two shares into one register in turn (|t| 85 in the test of pairs), so
  each share modulo `Q` is now expanded into Boolean shares in assembly, on 32-bit Arm and RV32,
  read where it is. Built for the Hazard3 itself, whose Zcb and Zcmp move the compiler's registers
  once more, two more leaked: `from_shares` left a share of an input in a register across the
  reduction, dead, and then moved the other share into it (|t| 50 with two shares, and a pair of
  three at 85), and the AND of the select that ends the conversion to Boolean shares put its second
  result into the register of its first, a write whose flipped bits were `(s ^ t) & m` in the clear
  (72). The reduction now clears every caller-saved register that it does not use, and the select
  runs in assembly. And at 20,000 runs a class, four times CI's, the test of pairs found the sums
  and differences modulo `Q` in Rust combining two of three shares on plain RV32, at |t| 7.85, which
  5,000 runs had put at 3.42, below the threshold. They run in assembly too now, and at 20,000 runs
  a class the largest |t| on RV32, plain and for the Hazard3, is 4.24 at first order and 4.80 in the
  test of pairs, in the same assessment as the 4.80 of the Cortex-M0.
- **On a bus, simulated.** The bus model of `leakage` (`Model::Bus`, see the simulation below) keeps
  the last value of two operand buses and of the memory bus, after what ELMO and Rosita measured on
  a Cortex-M0, and two shares of a secret that follow each other on one of them show the secret. In
  version 0.2.0 the masking leaked there on all six builds, at 5,000 runs a class:

  | Bus model, 0.2.0, largest \|t\| | Two shares | Three shares | Pairs of three shares | Shuffle |
  |---|---|---|---|---|
  | Cortex-M0 | 45.1 to 579 | 4.37 | 82.0 to 349 | 89.5 |
  | Cortex-M3, M4, M33 | 47.7 to 579 | 4.37 | 78.9 to 338 | 89.5 |
  | RV32, plain and for the Hazard3 | 45.1 to 579 | 4.37 | 81.9 to 345 | 98.2 |

  In the masked AND on the Cortex-M0 the assembly loaded the two shares of each input one after the
  other (|t| 254 and 253 at the second loads), stored the two shares of the result in a row (190),
  and read a share of an input onto an operand bus right after a partial product of the other share
  (91), and the compiled code of the probe copied the shares in and out in a row (up to 343), as
  compiled code that copies a masking does. With three shares the first order held, and seven of the
  eight gadgets lost the second order, all but the conversion of arithmetic shares to Boolean ones.

  Now the assembly on 32-bit Arm and RV32 loads the shares of two inputs in turn, puts a random or a
  public word on the memory bus between two shares of one value, and reads a register that holds
  zero onto both operand buses after every instruction that reads a share, and every gadget ends
  with a public word on the memory bus, so that gadgets that run one after the other never put two
  shares of a value there in a row. The probes take their inputs and write their outputs in place
  (`from_shares_ref`, `from_shares_mut` and the methods that end in `_into`), and the conversion of
  Boolean shares to arithmetic ones with three shares no longer copies its input. On RV32 the AND,
  the conversion of arithmetic shares to Boolean ones and of shares modulo 3329 to Boolean ones with
  two shares, and the product with a public value, moved from Rust to assembly. With that, nothing
  leaks on the buses at 5,000 runs a class:

  | Bus model, largest \|t\| | Two shares | Three shares | Pairs of three shares | Shuffle |
  |---|---|---|---|---|
  | Cortex-M0 | 3.66 | 4.37 | 4.43 | 3.75 |
  | Cortex-M3, M4, M33 | 3.15 | 4.37 | 4.43 | 3.31 |
  | RV32, plain and for the Hazard3 | 3.18 | 4.37 | 4.43 | 3.39 |

  Three of the gadgets modulo 3329 with two shares and most with three were clean on the buses as
  soon as the probes worked in place: their assembly already read each share where it was and wrote
  each result into its place, and kept public words between the blocks of two shares. The twins move
  the two shares of a secret over the memory bus and over an operand bus without combining them, and
  only the bus model sees them: |t| 254 and 401 there, 0.83 at most in the other two models, on
  every build. The twin of the test of pairs, a sum of two shares in a register, reaches 58.4 on the
  Cortex-M0 and 69.8 on RV32. The cost is in instructions: on the Cortex-M0 the probe of the AND
  with two shares, which works in place, runs 58, and 38 before the buses were kept apart, that of
  the addition 1,362, and 916 before, and a drawing of a shuffle of 16 runs 130,876, and 97,212 in
  version 0.2.0. Code of the caller that copies a masking or computes on its shares one after the
  other in Rust still puts two shares on a bus in a row, and the model follows a Cortex-M0: on the
  other cores it is a guess.
- **On every Cortex-M.** The bare-metal test under qemu-system runs AND, the addition and both
  conversions with two and three shares on 200 pairs against plain arithmetic on the Cortex-M0,
  M3, M4 and M33, the same assembly in Thumb-1 and Thumb-2, and every operation modulo 3329 and
  8380417 with two and three shares on 100 pairs, and the tests run on A32 and Thumb-2 Linux under
  QEMU, `u32` with three shares among them.

Not covered: real hardware. A processor leaks more than these two models, through its pipeline,
its buses and glitches, and only a measurement on a board says how much. RISC-V 64 and the other
architectures run the gadgets in Rust, which no simulation checks.

## Fault countermeasures (`fault`)

- **Every single fault, simulated.** The countermeasures run compiled for the Cortex-M0, M3, M4 and
  M33 and for RV32, plain and for the Hazard3, on the interpreters of `leakage`, and each campaign
  injects every single fault of every model at every instruction of a run: skips of one, two and
  three instructions in a row, a flip of each bit of each register, load and store of the
  instruction, its results reset to zero and set to all ones, its condition taken the other way
  where it has one, which sends a conditional branch the wrong way or runs an instruction of an IT
  block whose condition fails, and a flip of each bit of the instruction as it is fetched, which
  makes it another instruction, or on Thumb-2 and RV32 with C two 16-bit ones. A fault that the
  processor would crash or hang on counts as such, and so does a run that meets an instruction that
  the interpreter does not run, apart: its outcome is not known.
- **`eq_slices`.** On unequal 16-byte strings, differing in the first, the eighth or the last byte
  or in one byte of random strings, on 3 bytes differing in the last, and on 16 bytes against their
  first 15: for each case of 16 bytes 29,116 faults inside the comparison on each Cortex-M, which
  run the same code since 0.2.6, and 38,984 on RV32, plain and for the Hazard3, 52 of them a
  condition taken the other way (0.2.7, below). Since 0.2.5 every register that holds no argument
  starts the comparison with the address or the length of one of the strings, in turn, from another
  register in each case of 16 bytes and from each for 16 bytes against their first 15
  (`Program::set_poison`): what a caller may have left there, which a fault that makes the
  comparison read such a register then finds, where the zeros of a fresh call hid it. Since 0.2.6
  the pass code of another verdict is one of those values, and the 128 words below the stack pointer
  hold them too, which a store that a fault turns into a load reads. With them the comparison of
  0.2.5 passed under one flipped bit on each of the four Cortex-M: its failure path for unequal
  lengths loaded the failure code from its table by `mov r0, r12` and `ldr r0, [r0, #32]`, and the
  bit made the first `mov r0, sp`, so that the load read the word where the prologue had saved r5,
  the pass code there. It returns zero now. No fault of any model, the flips of instruction bits
  included, makes it return the pass code, on any of the six. A few of those flips meet an
  instruction that the interpreter does not run, for a difference in the first byte 2 of 8,560 on
  the Cortex-M0, 3 of 8,560 on Thumb-2 and 281 of 16,544 on RV32, and what they would do is not
  known. The plain constant-time comparison of `ct` passes under faults of every model but the flip
  of a stored bit: 329 of its 7,695 faults on the Cortex-M0 for a difference in the first byte, one
  of its 7 conditions among them.

  Up to 0.2.2 the comparison was compiled code, and one or two flips of instruction bits made it
  pass on Thumb-2. One turned `eor.w r6, r3, r1`, its first instruction, into two 16-bit
  instructions, a load into `r3` and a shift into `r1`, which made both lengths zero before the
  comparison copied them. On the M4 and M33 the other turned the load of a byte of the first loop,
  `ldrb r4, [r0, #1]!`, into a store of the byte it had loaded before, over the byte where the
  strings differed: the bytes around it were equal, so the strings became equal, and both checks
  read them so. Since 0.2.3 the comparison is assembly on 32-bit Arm and RV32 (`src/fault/arm.rs`,
  `src/fault/riscv.rs`). On Arm it moves both pointers and both lengths into r4 to r7 and pushes
  those, the copies for the second check, and since 0.2.6 does so again for the third. Up to 0.2.5
  its first instruction, `push {r0, r1, r2, r3}`, made them at once, and in A32 a flipped bit makes
  that a load of all four arguments from below the stack pointer (the native campaign, below). RV32
  stores them before anything else, into a frame that it zeroes first since 0.2.6. Each register
  that a byte is loaded into holds what no byte is just before, all ones, and on 32-bit Arm since
  0.2.7 two values that differ, written before each pass of the first loop and again at its end (the
  pairs, below), and the checks compare whole registers, so that a load turned into a store leaves
  its check a value that no byte equals. On RV32 a flipped bit makes `lbu` no store but an
  instruction that does not exist. The second and third checks take their copies from memory, so
  that an instruction of the first whose register a flipped bit changes cannot reach them: on random
  strings the compiled code of the Hazard3 build wrote a difference into a pointer of the second
  check that way. And what a failure changes in the part of each check lies at places of the table
  of constants that differ in two bits or more, so that a flipped bit in the offset of a load cannot
  make the change of one check cancel that of another, which the first version of the assembly
  allowed.

  The first hardened comparison, that of 0.1.8 to 0.1.11, withstood the skip of one instruction and
  the flip of a bit of a result, the two models of its campaign then, but 13 of these faults made it
  pass on the Cortex-M0. Both loops reloaded the pointers from the same two slots of the stack, so
  that a flipped bit in a stored pointer, the skip of the two stores, or an instruction turned into
  another that writes another register made both checks read the same string. And the compiler,
  which knew the lengths equal after their test, merged both into one register. Now the test of the
  lengths goes through a barrier, each check has copies of its own of both pointers and both lengths
  through barriers whose inputs differ so that the compiler cannot merge them, and the parts of the
  code of each check wait in memory, written volatile before the next loop, so that no value of one
  check is in a register while another runs. A unit test checks that no XOR of some of the parts,
  with any checks failed, comes within 10 bits of the pass code, against a fault that drops a term.
- **`Verdict::and`.** Two verdicts of comparisons of 16 bytes, one or both failed: 6,429 faults
  inside on each Cortex-M and 8,947 on RV32, plain and for the Hazard3, none a condition since it
  has none, with the pass code in every register that holds no argument since 0.2.5 and in the 128
  words below the stack pointer since 0.2.6. No fault of any model makes it pass. With the pass code
  below the stack pointer the combination of 0.2.5 passed under one flipped bit on RV32: bit 0 made
  the last instruction that writes the code, `xor a0, a0, t0`, the compressed load
  `c.lwsp a0, 12(sp)` of a word of its frame that it had not written. Each word of the frame is zero
  first now, and it stays zero at 12(sp): the third copy of the second code, which the combination
  makes since 0.2.6, lay there in a first version, and the same flipped bit then returned that code,
  a pass (before release). Up to 0.2.2 one flip of an instruction bit did on Thumb-2, when the first
  verdict passed: it turned the store of the second code to the stack into a load from the slot,
  which still held a pass code from the first comparison, into the register of the copy. On 32-bit
  Arm it is assembly since 0.2.3: its first instructions copy both codes to memory, twice since
  0.2.6, each code is compared once from its register and once from each copy, and the code builds
  up in the register of the first verdict from the first part on, so that a skipped instruction
  cannot return that verdict as it came. On RV32 it is assembly since 0.2.5, made the same way, with
  the first code copied three times since 0.2.6, twice before, into one register for its comparison
  from a register and into others for its copies in memory, and a failure left in the register of
  the result right after the copies. A first version copied it once, and a flipped bit made that
  move read the second code, so that all four comparisons saw it, and a flipped bit that turned an
  instruction of the last part into a branch back to the start ran the block again with the second
  code in the register of the first: no register that the start reads is written again before the
  end. All comparisons of the first code read copies, and each register of a copy is zero before the
  copy: on RISC-V 64, PowerPC 64 and s390x, whose combinations are made the same way, a skip of both
  moves left what the caller had in those registers, and with the pass code there 2 or 3 skips made
  a failed first verdict pass. Since 0.2.7 the combination of 32-bit Arm and RISC-V XORs both codes
  with a constant first, each copy by an XOR of its own, subtracts where it XORed, and changes the
  code last, and on 32-bit Arm it calls nothing and saves no register (the pairs, below).
- **`release`.** On a failed verdict, each fault runs with three secrets, two that differ in every
  bit and, since 0.2.5, one whose first 8 bytes are the address of the middle of the guard and whose
  last 8 are zero, and the outputs must be the same, and so must the 512 bytes after the output, a
  guard that is not zero, and whether the run crashes, with the pass code in every register that
  holds no argument: 35,553 faults inside on each of the four Arm builds and 13,022 on RV32, plain
  and for the Hazard3. A pointer that a fault makes of words of the secret writes into the guard
  with the third secret alone, and a branch that a fault makes on whether a byte is zero is taken
  with it alone, where two secrets of bytes that are neither addresses nor zero only crash or run
  alike. No fault of any model makes the output depend on the secret, or what the release writes
  past it, or whether the run crashes. Up to 0.2.2 one flip of an instruction bit made the output
  depend on it on plain RV32: it turned a `lui` into a compressed branch that jumped over all four
  masks into the copy. Since 0.2.3 the masks are made again for each byte, from the copies of the
  code, so that a branch into the copy finds the copies of a failed verdict, whose masks are zero.
  Up to 0.2.3, 55 flips on the Cortex-M0 turned an instruction into a load or a store through the
  register that held a byte of the secret, so that whether the run crashed depended on the byte,
  since the Cortex-M0 faults on a word or a halfword at an address that is no multiple of its size.
  Since 0.2.4 the release on 32-bit Arm is assembly: the four masks of a byte are made before the
  byte is loaded, into a register that then appears in no instruction but as the one written or
  stored, so that a flipped bit makes it the register that a load or a store carries, never its
  address. Two more faults showed in its first versions, a flipped bit of the return address as it
  was pushed or popped, which sent the return into other code with the registers that the release
  left: a probe that read the secret and wrote the output through the pointers still in r0 and r1,
  and, once those were zero, the caller before its call of `eq_slices`, which compared two empty
  strings and passed. The release now leaves 0, 1, 2 and 3 in r0 to r3: no pointer, two lengths that
  differ and no pass code. The compiled release of 0.2.3 also wrote past its output at places that
  depend on the secret, under 31 flipped bits of instructions on each of the M3, M4 and M33, which
  neither the output nor a crash showed and the guard does, and so did that first assembly, under 16
  on each of the four Arm builds: a flipped bit of the destination of the load of a byte,
  `ldrb r3, [r0, r2]`, made it r2, the index, and the next store wrote a zero past the output at a
  place that depends on the byte. Now the pointers move and the loop ends at the end of the secret,
  in r8, so that no register one bit from r3 holds an index or a count. The release of 0.2.4 was a
  block in a compiled function, which took the code in r3, and the compiler moved it there with
  `mov r3, r0`: a flipped bit made that `mov r3, r8`, and with the pass code in r8 all four copies
  of the code were the pass, on each of the four builds. Since 0.2.5 it is a function of its own in
  assembly, which stores the four copies from r0, where the code arrives, before anything else. In
  A32, which the native campaign runs since 0.2.6, bit 26 makes an instruction of data processing a
  load or a store with the same registers: `adds r0, r0, #1` became `ldr r0, [r0], r1`, which made
  the pointer of the secret a word of it, and `adds r3, r1, r3`, the end of the loop,
  `ldr r3, [r1], #3`, a word of the secret too, so that whether the run crashed and what it wrote
  depended on the secret. The pointers step by a register that holds 1 now, and the end is
  `adds r3, r3, r1`, which the bit makes a load from the length, an address that faults whatever the
  secret. On RV32 the release is assembly since 0.2.5, made as on x86-64: four copies of the code in
  registers and four masks made in place from them, each with constants of its own, before the first
  byte, which is in a4 only, whose neighbours by one bit hold masks or a value that the loop does
  not read. A first version that compared four copies on the stack with the pass code in one
  register let the secret out under 15 faults on each build: a flipped bit of the destination of the
  load of a copy loaded it over the pass code, and all four masks opened. Its loop has no compressed
  instructions, since `c.and a4, a0` is one bit from `c.beqz a4`, a branch on whether the byte of
  the secret is zero, which the third secret showed (10 faults), and its pointers move by `add` from
  a register that holds 1, since `addi a1, a1, 1` is one bit from `lb a1, 1(a1)`, which loads a byte
  of the secret into the pointer (15 faults in a first version without compressed instructions). The
  first version, with two masks made by selections, leaked under 69 faults on the Cortex-M0: the
  compiler shared the constants of the two selections between the masks, and an AND of the copy
  turned into another instruction could drop one mask and overwrite the register of the other. A
  version with three masks lost to the skip of its three ANDs in a row, and the four masks come from
  arithmetic, which in the compiled code has a barrier at each step, so that the compiler cannot
  turn it into selections.
- **Two faults, simulated.** The countermeasures are made for one fault in a run.
  `pairs_of_faults_in_the_comparison_and_the_combination_of_verdicts` measures what a second one
  does, and asserts nothing: every pair of the single faults above at two instructions of a run, the
  earlier first, in one run of the comparison of 16 bytes that differ in the eighth, of 16 bytes
  against their first 15, and of the combination with one verdict failed, with the poison of the
  single faults, unrotated (`SIDE_CHANNEL_TOOLKIT_PAIRS=all`, 16 to 24 threads on the EPYC, rustc
  1.100.0, 19 December 2026). Two faults at one instruction, such as two flipped bits of one result,
  are not among them. CI runs a sample of 2,000 pairs of each case. With the two checks of 0.2.5
  about one pair in 10,000 made the comparison pass, on every core, and one in 4,000 to 8,000 the
  combination, and two skips were enough: on the Cortex-M0, for one, the skip of the instruction at
  0x132c2 and then of the one at 0x132d0. The first fault took out one check, or one part of the
  code, and the second the other. So since 0.2.6 the comparison makes a third check, a third loop
  over the strings with copies of its own, and the combination compares each code a third time, from
  a copy of its own with a salt of its own: no pair of faults that each take out one check takes out
  three. The pairs that make the function pass, of all of them, and of the pairs of two skips in the
  comparison, with the two checks of 0.2.5:

  | | `eq_slices`, 16 bytes | two skips | 16 against 15 | `and`, first failed | second failed |
  |---|---|---|---|---|---|
  | Cortex-M0 | 15,851 of 168,343,197 | 120 of 584,820 | 16 of 1,268,811 | 1,177 of 8,433,207 | 1,055 of 8,433,207 |
  | Cortex-M3 | 16,116 of 169,317,593 | 120 of 588,069 | 0 of 1,357,206 | 1,339 of 8,653,466 | 1,088 of 8,653,466 |
  | Cortex-M4 | 16,120 of 169,317,593 | 120 of 588,069 | 0 of 1,357,206 | 1,342 of 8,653,466 | 1,090 of 8,653,466 |
  | Cortex-M33 | 16,127 of 169,317,593 | 120 of 588,069 | 0 of 1,357,206 | 1,342 of 8,653,466 | 1,090 of 8,653,466 |
  | RV32 | 27,691 of 298,093,793 | 183 of 679,194 | 12 of 468,391 | 2,465 of 12,164,598 | 1,644 of 12,164,598 |
  | Hazard3 | 28,180 of 298,093,793 | 183 of 679,194 | 15 of 468,391 | 2,775 of 12,164,598 | 1,860 of 12,164,598 |

  And with the three of 0.2.6, as first made:

  | | `eq_slices`, 16 bytes | two skips | 16 against 15 | `and`, first failed | second failed |
  |---|---|---|---|---|---|
  | Cortex-M0 | 21 of 377,292,851 | 0 of 1,319,499 | 16 of 1,977,596 | 42 of 18,505,964 | 26 of 18,505,964 |
  | Cortex-M3 | 245 of 378,750,607 | 0 of 1,324,377 | 0 of 2,086,820 | 200 of 18,830,845 | 124 of 18,830,845 |
  | Cortex-M4 | 245 of 378,750,607 | 0 of 1,324,377 | 0 of 2,086,820 | 200 of 18,830,845 | 125 of 18,830,845 |
  | Cortex-M33 | 245 of 378,750,607 | 0 of 1,324,377 | 0 of 2,086,820 | 200 of 18,830,845 | 125 of 18,830,845 |
  | RV32 | 144 of 680,764,189 | 0 of 1,542,645 | 26 of 947,587 | 475 of 27,575,561 | 346 of 27,575,561 |
  | Hazard3 | 144 of 680,764,189 | 0 of 1,542,645 | 26 of 947,587 | 277 of 27,575,561 | 90 of 27,575,561 |

  Unequal strings passed then under one pair in about 18 million on the Cortex-M0, 1.5 million on
  Thumb-2 and 4.7 million on RV32, where 0.2.5 passed under about one in 10,000, and the combination
  under one in about 58,000 to 710,000, where 0.2.5 passed under one in 4,000 to 8,000. No pair of
  two skips made the comparison pass. Six changes followed from the pairs that still did:

  - The registers that hold a code or a copy of one are cleared once its comparison is made, on
    RISC-V, AArch64, x86-64, PowerPC 64 and s390x, as 32-bit Arm cleared r1 with the third check: on
    RV32, 24 of the 148 pairs that the log showed in the combination with the first verdict failed
    made the last part drop its constant and the last XOR take the second code, which a1 still held,
    in place of the code built so far.
  - The second and third checks of the comparison load their pointers and length into registers
    other than those of the arguments, on the same architectures, and 32-bit x86 loads each argument
    for each check from the stack: on RV32 all 144 pairs of the comparison faulted a pointer of the
    second or third check, where it was stored or loaded, and flipped a bit of the offset of a
    loop's branch, which sent it back among the stores of the copies, which ran again from the
    registers of the arguments. The Thumb-1 code of 32-bit Arm has no registers to spare for it.
  - The constants of the parts are immediates on RISC-V, where 45 of those 148 pairs flipped a bit
    of the address of their table, which `lui` and `addi` made, so that every part was made of other
    words. On 32-bit Arm they are loads relative to the program counter from a pool of the
    function's own, where the words of the failures lie 3 apart, so that a flipped bit of the offset
    of a load, which moves it by a power of two words, takes no failure for another: 20 of the 42
    pairs of the Cortex-M0 with the first verdict failed flipped bit 11 of the last part's
    `eors r3, r4`, which made it `ldr r0, [pc, #396]`, a load from the pool of the formatting of a
    verdict (`Debug`), which held the pass code: the same load reads one of the traps of the
    comparison now.
  - On 32-bit Arm the comparison and the combination are naked functions, with 128 traps (`udf`)
    before and after the comparison and 8 after the combination: on Thumb-2 a flipped bit of the
    offset of the branch of the first or second loop sent it back into the combination, which the
    linker had placed just before the comparison, and whose last part then built a code from the
    comparison's registers (80 of the 81 pairs that the log showed on the M4), and pairs of two
    skips, 39 and 6 of 36,045, made the combination fall into the comparison after it.
  - On RISC-V the comparison writes the parts of a failure into its frame before it compares the
    lengths, the checks overwrite them with their own, and the end, where unequal lengths branch,
    XORs those words: a flipped bit 25 of that branch had landed it in the making of the code, where
    the parts were still zero (the 26 pairs of unequal lengths on RV32).
  - On RISC-V each XOR into the code of the combination reads the code as its second source. A
    flipped bit 0 makes an `xor` a compressed instruction, `c.lwsp`, a load of the word at 12(sp),
    when its first source is an even register, and `c.swsp`, a store into the frame, when it is an
    odd one: with the code first, a skip of the store that zeroes 12(sp) and the load of what lay
    there before, a pass code, made the combination pass.

  And as 0.2.6 was released:

  | | `eq_slices`, 16 bytes | two skips | 16 against 15 | `and`, first failed | second failed |
  |---|---|---|---|---|---|
  | Cortex-M0 | 21 of 362,784,995 | 0 of 1,285,605 | 16 of 1,281,976 | 38 of 17,675,253 | 18 of 17,675,253 |
  | Cortex-M3 | 5 of 362,784,995 | 0 of 1,285,605 | 0 of 1,281,976 | 38 of 17,675,253 | 18 of 17,675,253 |
  | Cortex-M4 | 5 of 362,784,995 | 0 of 1,285,605 | 0 of 1,281,976 | 38 of 17,675,253 | 18 of 17,675,253 |
  | Cortex-M33 | 5 of 362,784,995 | 0 of 1,285,605 | 0 of 1,281,976 | 38 of 17,675,253 | 18 of 17,675,253 |
  | RV32 | 10 of 751,960,956 | 0 of 1,732,590 | 8 of 5,587,142 | 67 of 35,093,176 | 8 of 35,093,176 |
  | Hazard3 | 10 of 751,960,956 | 0 of 1,732,590 | 8 of 5,587,142 | 67 of 35,093,176 | 8 of 35,093,176 |

  In 0.2.6 unequal strings passed under one pair in about 17 million on the Cortex-M0, 73 million on
  Thumb-2 and 75 million on RV32, and no pair of two skips made them pass. On the Cortex-M0 the
  comparison passed under the same 21 pairs as with the third check alone. 16 flipped bit 3 of the
  return address, where the prologue pushed it or the epilogue popped it, which sent the return 8
  bytes back into the caller, before its call, and the second fault kept the last instruction from
  writing 3 into r3, which held zero then: the caller's moves made again put that zero in both
  lengths, and the call made again compared two empty strings, which pass. The other 5, and the 5 of
  Thumb-2, faulted the first loop at the byte where the strings differ, and made the load of that
  byte of the second string a store of what its register held, all ones when the first load was made
  a store too, or the byte before when a fault kept `mvns r7, r4` from writing all ones: the strings
  became equal in memory, and every check read them so. A store in a later loop changes the string
  too late, after the first loop saw the difference. The 16 pairs of unequal lengths on the
  Cortex-M0 flipped bit 4 of the return address, which sent the return 16 bytes back, into the call
  of the probe before it in memory, and a fault in the failure's `movs r0, #0` or in the epilogue's
  moves into r2 and r3 made both pointers equal or both lengths zero there. On RV32, plain and for
  the Hazard3, the 10 pairs of the comparison kept a store that zeroed a word of the frame, 32(sp),
  from writing it, and flipped bit 15 of a later one, `sw zero, 44(sp)`, which made it
  `c.lwsp a2, 32(sp)`, a load of the second pointer from that word, which held the first pointer, as
  the test fills the words below the stack pointer: all three checks compared the first string with
  itself. The 8 of unequal lengths faulted the end, which XORed the parts of the failure, or the
  branch to it, and 5 of them made the end take what the caller left in a register, directly or
  through a word of the frame, in place of the code built so far.

  In the combination 38 and 18 pairs passed on every Cortex-M, one in about 470,000 and 980,000. Of
  the 38 with the first verdict failed, 17 changed the registers of a push of the prologue, so that
  it saved one word more, and flipped bit 0 of the epilogue's `pop {r4, r5, r7, pc}`, which then
  loaded r0 as well, with the second code, a copy of it, or what the caller left in a register. 15
  made the code built so far zero, by a fault of an instruction that wrote r0 or of the load of the
  last part's constant, which a flipped bit 14 made `lsrs r0, r3, #16`, and made the last XOR take a
  register that held a pass code: r5, which held the copy of the second code that the last part
  compared, or what the caller left in r2, r6, r7, r11 or r12. And 6 skipped the making of a mask
  and flipped bit 6 of the AND with its constant, which made it an XOR, so that the part took the
  difference of the failed code with the pass code XORed with its own change, which cancelled the
  other two failures of that verdict. Of the 18 with the second verdict failed, 7 were of a push and
  a pop, one of them through a load that a flipped bit 13 made `pop {r0, r1, pc}`, and 11 made the
  code zero, or cancelled it with itself, and took what the caller left in a register.

  On RV32, plain and for the Hazard3, 67 and 8 of 35,093,176 pairs passed, one in about 520,000 and
  4.4 million, where the five changes before the last left 87 and 24. Of the 60 that the log showed
  with the first verdict failed, 41 made the last part, or the code built so far, zero, and flipped
  a bit of a source of a later XOR, which then took what the caller left in a register (s0, a3, a4,
  s5, s6 or s10). 18 sent the difference of the failed first code with the pass code, which a part
  of that code computed, into another register, by a flipped bit of the destination of its XOR, and
  read it into a part of the second code, by a flipped bit of a source of a later XOR: that
  difference is what the failures of the first verdict change in the code, and the two cancelled.
  And one pair of two skips passed: it skipped the zeroing of the three registers of the copies of
  the first code and then the moves into them, so that all three comparisons of that code read what
  the caller left there, a pass code. All 8 with the second verdict failed made the last part, or
  the code built so far, zero, and took what the caller left in a register. The counts depend on the
  code around a function too: the combination of 0.2.5 after the comparison of 0.2.6 passed under
  617 and 599 of 8,433,207 pairs on the Cortex-M0, where 0.2.5 itself had 1,177 and 1,055.

  Seven changes followed in 0.2.7, on 32-bit Arm and RISC-V:

  - In the combination no register and no word of the stack holds a code as it came. Each code is
    XORed with a constant first, and each of its three copies is made by an XOR of its own from the
    register that the code came in, that register last, so that a pass code that the caller left in
    a register or a word is no copy that a comparison passes, and a fault on one XOR reaches one
    comparison. XORed in place and copied from there, as in a first version, one flipped bit of that
    XOR gave all three comparisons of a code another value, a single fault: of its source register
    on RV32, and on A32, where Thumb's `eors r0, r2` is `eors r0, r0, r2`, of its first source (the
    native campaign, below).
  - Each comparison of the combination subtracts the pass code, salted and XORed with that constant,
    from its salted copy, where it XORed them, so that the difference of a failed code is not the
    XOR of what its failures change in the parts, for any code that a comparison fails with and any
    salt, and a difference that faults move into a part of the other code, or into its own through
    an AND made an XOR, cancels no failure.
  - Both functions change the code last by an instruction that reads no other register, and part 0
    holds what undoes it: on RISC-V an XOR with a constant, `xori`, and on 32-bit Arm a complement
    in the comparison, `mvns r0, r0`, and a reverse of the bytes in the combination, `rev r0, r0`.
    So a pass code that two faults put into the code by an XOR, after making what was built zero or
    all ones, comes out changed. Two first versions of 0.2.7 ended otherwise on 32-bit Arm. One
    XORed with a constant from a register: all 10 pairs that still made the combination pass on each
    Cortex-M zeroed the code and flipped a bit of that XOR, which then read what the caller left in
    r6 or r10, a pass code, and on each one pair of the comparison flipped bit 11 of the XOR before
    it, which made it a load of a spare word of the pool, the complement of the pass code then, and
    set the constant to all ones. The other complemented in the combination too: on the M0, M3 and
    M4, 4 and 1 pairs set the code to all ones and made a later XOR read a pass code that the caller
    left in r6, r7 or r10, or set a constant to all ones, which complemented a copy of the second
    code, and flipped bit 3 of the complement, which then read that copy, and the complement made
    each a pass. A function that saves no register reads registers one flipped bit from those of the
    caller, r4 to r7 by bit 5, and the high ones by bit 10, which makes an XOR an `add`. A reverse
    makes neither a pass code nor its complement the pass code, and as a permutation of the bits it
    keeps a failure as far from the pass code. The comparison keeps the complement, since its later
    XORs read its own registers by then. The spare words of its pool hold zero now.
  - On 32-bit Arm the combination uses r0 to r3 alone and calls nothing, so that it saves no
    register and pops nothing (24 of the 56 pairs of 0.2.6 were of a push and a pop). The comparison
    needs r4 to r7 and keeps one `pop {r4, r5, r6, r7, pc}`, so that a pop that a flipped bit makes
    load r0 as well loads pc from past the words it saved: a first version split the pops, so that
    the return address could be checked between them, and two flipped bits, one that made a push
    save the caller's r7 as well and one that made a pop load r0 as well, gave r0 what the caller
    left in r7. Its prologue copies the return address into r12, and its epilogue compares the
    stored one with that copy before the pop and traps on a difference (8 of the 21 pairs of the
    Cortex-M0, which flipped bit 3 of it where the prologue stores it).
  - The first loop of the comparison on 32-bit Arm loads the bytes of the two strings into registers
    that hold two different values that no byte is, the complement of the OR of the differences and
    the OR less 2, written before each pass and again at its end, so that two loads that faults turn
    into stores write two different bytes, and a skip of one write leaves no byte of the pass before
    (the other 5 pairs of the Cortex-M0 and the 5 of Thumb-2). With the writes before each pass
    alone, one pair still passed on each Cortex-M: it skipped the write for the second string and
    made its load a store of the byte before, which was the first string's byte where they differ.
  - On RV32 the comparison zeroes the words 0 and 32 of its frame twice, three stores apart (its 10
    pairs).
  - The comparison on 32-bit Arm leaves in r1 to r3, before its `pop`, 0xd6, 0xb5 and 0xec, values
    that are no length or address that a caller would pass, far from each other and from zero, and
    checks that each lies above a bound of about half of it, which traps when it fails: the other 8
    pairs of the Cortex-M0 flipped bit 3 or 4 of the return address where the `pop` loads it, after
    any check, which sent the return back into the caller before its call, and a fault in the moves
    into r1 to r3 or in the `movs r0, #0` of unequal lengths made the call again compare two empty
    strings or a string with itself, and so did 8 of unequal lengths. No branch of the end is taken
    when nothing failed, and each check branches to the traps after the `pop` when it fails, the
    check of the return address last. Two first versions of 0.2.7 left pairs. Checks of equality,
    `cmp r3, #0xd6` and a branch over a trap: one flipped bit 12 made it `subs r3, #0xd6`, which
    zeroed r3 and passed the check, with the return address flipped where the `pop` loads it (one
    pair of unequal lengths on the Cortex-M0, in a sample). And with checks of the bounds that
    branched over a trap of their own when they held, a taken branch was one flipped bit 7 of its
    offset, its sign, from a jump 256 bytes back into the loops of the comparison, which, with a
    fault that changed the last part, made the comparison pass (22 pairs on the Cortex-M33, at the
    branch of the check of the return address). The bound makes the check's one-bit neighbours
    harmless: as `movs` it writes the bound, as `subs` the value less the bound, both far from zero,
    and as a shift or a load it writes the register that the bound's low three bits name, one of r4
    to r7, which the `pop` restores.

  With them (`SIDE_CHANNEL_TOOLKIT_PAIRS=all`, 8 threads on the EPYC, rustc 1.100.0, 20 December
  2026, RV32 and the Hazard3 in an earlier build whose RISC-V code is the same):

  | | `eq_slices`, 16 bytes | two skips | 16 against 15 | `and`, first failed | second failed |
  |---|---|---|---|---|---|
  | Cortex-M0 | 0 of 422,990,482 | 0 of 1,511,190 | 0 of 1,813,163 | 0 of 20,442,247 | 0 of 20,442,247 |
  | Cortex-M3 | 0 of 422,990,482 | 0 of 1,511,190 | 0 of 1,813,163 | 0 of 20,442,247 | 0 of 20,442,247 |
  | Cortex-M4 | 0 of 422,990,482 | 0 of 1,511,190 | 0 of 1,813,163 | 0 of 20,442,247 | 0 of 20,442,247 |
  | Cortex-M33 | 0 of 422,990,482 | 0 of 1,511,190 | 0 of 1,813,163 | 0 of 20,442,247 | 0 of 20,442,247 |
  | RV32 | 0 of 758,607,618 | 0 of 1,749,384 | 0 of 6,173,735 | 0 of 39,727,052 | 0 of 39,727,052 |
  | Hazard3 | 0 of 758,607,618 | 0 of 1,749,384 | 0 of 6,173,735 | 0 of 39,727,052 | 0 of 39,727,052 |

  No pair of faults at two instructions makes the comparison or the combination pass on any of the
  six now, where 0.2.6 left 21 and 5 of 362,784,995 in the comparison on the Cortex-M0 and on
  Thumb-2 and 10 of 751,960,956 on RV32, 16 and 8 of unequal lengths on the Cortex-M0 and on RV32,
  and 38 and 18 of 17,675,253 and 67 and 8 of 35,093,176 in the combination. That is of the pairs
  measured: two faults at one instruction, three faults, and pairs on the other architectures, whose
  countermeasures follow these by analogy and whose campaigns are native and of single faults, are
  not measured.

  The numbers are of the simulation's models, not of a glitch on a chip, where two faults in one run
  take two glitches placed in time, and only a board can say how often those land. Delays of random
  length between the checks would make the second fault harder to place, which a board can measure
  as well.

- **Natively, on seven architectures.** `tests/fault_native.rs` runs the three countermeasures on
  the processor, on Linux, in a child that the test traces with `ptrace`: on x86-64, AArch64 and
  32-bit x86 natively, and on RISC-V 64, PowerPC 64, s390x and 32-bit Arm in a virtual machine under
  QEMU, whose user mode has no `ptrace` (`scripts/fault-native-vm.sh`, which boots Debian's kernel
  with busybox and the test as its init, several machines side by side, each with a share of the
  faults, and runs AArch64 that way too). 32-bit Arm runs since 0.2.6 as the A32 code of its Linux,
  in a 32-bit process on the AArch64 kernel, whose `ptrace` steps it, since a kernel of 32-bit Arm
  has no `PTRACE_SINGLESTEP`, and the runners of GitHub run no A32 code. It injects every single
  fault of the models of the simulation at every instruction of a run, and flips of the flags: skips
  of one to three instructions, a flip of each bit of the instruction, of each register that it
  writes and of each value that it loads or stores, those registers reset to zero and set to all
  ones, conditional branches taken the other way, and a flip of each flag before each instruction
  (x86's CF, PF, AF, ZF, SF and OF, the NZCV of AArch64 and 32-bit Arm, the 32 bits of PowerPC's CR
  and XER's CA, OV and SO, and s390x's condition code, and RISC-V has no flags). The memory that an
  instruction loads or stores and the registers that it writes come from its decoded operands. The
  cases are those of the simulation, the release with its guard and its three secrets. Each run
  starts the function with the registers that hold no argument set as in the simulation, the
  addresses and lengths of both strings and the pass code for the comparison and the pass code for
  the combination and the release, and since 0.2.6 the 512 bytes below the stack pointer hold the
  same values. For the release the floating-point and vector registers hold the secret of the run,
  as a copy with vector instructions leaves it, those of VMX and VSX on PowerPC and of the vector
  facility on s390x since 0.2.6. The strings of the comparison lie in one buffer, with a copy of the
  other string at each place one bit, from bit 4 to bit 12, from either. A run that ends on a signal
  or does not end within five seconds (60 in a virtual machine) is a crash, and the child runs in
  the strict mode of seccomp, so that a fault that sends it back into the code of the test cannot
  act as the test. CI runs x86-64, AArch64 and x86 on each push, on GitHub's ubuntu-latest and
  ubuntu-24.04-arm runners, and RISC-V 64, PowerPC 64, s390x and 32-bit Arm in 16 shards in the
  fault-vm workflow, on each change of the countermeasures and each Monday. The faults of each case,
  none of which makes the comparison or the combination pass, or the output of the release, what it
  writes past it or whether a run crashes depend on the secret (rustc 1.100.1, QEMU 10.0.13, the
  code of 0.2.7, 20 December 2026: AArch64 in a virtual machine as well, RISC-V 64 in an earlier
  build of the same code, x86-64 and 32-bit x86 in a container on the EPYC):

  | | `eq_slices`, 16 bytes | 3 bytes | 16 against 15 | `Verdict::and` | `release` |
  |---|---|---|---|---|---|
  | x86-64 | 54,772 | 19,412 | 4,064 | 8,471 | 16,609 |
  | AArch64 | 52,182 | 19,812 | 4,071 | 9,126 | 18,596 |
  | x86 | 33,578 | 12,050 | 1,869 | 4,647 | 12,252 |
  | RISC-V 64 | 56,534 | 20,927 | 4,711 | 13,425 | 18,906 |
  | PowerPC 64 | 71,762 | 28,511 | 6,579 | 16,662 | 28,234 |
  | s390x | 53,942 | 20,714 | 5,405 | 10,466 | 19,929 |
  | 32-bit Arm (A32) | 40,724 | 15,192 | 2,604 | 8,409 | 48,525 |

  The combination runs more instructions than in 0.2.6, and so takes more faults, by its XORs with
  ENTRY and its subtractions, on every architecture, and the comparison more too, by its XOR with
  EXIT, and on 32-bit Arm, from 37,675 to 40,724, by the check of the return address, the second
  writes of its loop's two values and the checks of r1 to r3 before its return (the pairs of
  faults, above).

  In an earlier run of 0.2.6 one of the four machines of PowerPC 64 stopped with its kernel (`OS
  terminated`) partway through the comparison, for a cause not found, after its release and
  combination had passed: its share of the faults ran clean when run again, and the run of the final
  code, in eight machines, stopped nowhere.

  The compiled code, which the portable build measures, did not withstand the campaign. On x86-64
  the release let the secret out under 286 of 76,485 faults, made a crash depend on it under 30 and
  a write past the output under 6, the combination passed under 3, 6 and 2 of 5,943 in its three
  cases and the comparison under 1 or 2 in three of its cases. The compiler had made the release's
  four masks as four comparisons but inverted all four with one constant in one register, so that a
  flipped bit of it, or the register reset to zero, opened all four. On x86 the release let the
  secret out under 2 of 51,691, made a crash depend on it under 24, the combination passed under 13,
  12 and 1 of 4,226 and the comparison under 38 to 47 of 29,695 in each case of 16 bytes: it loaded
  each pointer once for both checks. On AArch64 the release let the secret out under 16 of 71,410
  faults, one for each byte: a flipped bit 26 made its store of the byte a store of a vector
  register, as in the assembly of 0.2.4, and the combination passed under 11 and 12 of 7,241 in two
  runs, on GitHub's runner and in a virtual machine, when the first verdict passed and the second
  failed, while the comparison withstood the campaign, and is assembly since 0.2.6 all the same,
  since the campaign measured one compiler's code alone. On RISC-V 64 the
  release let the secret out under 68 of 93,332 and the combination passed under 1, 1 and 0 of
  8,582, on PowerPC 64 under 109 of 239,096 and 7, 8 and 2 of 16,660, and on s390x the combination
  passed under 2, 3 and 1 of 8,836 to 9,298, while the release withstood all 119,301. On A32, run
  first in 0.2.6, the release let the secret out under 1 of 50,373, the combination passed under 1
  and 2 of 5,163 in two of its cases and the comparison under 1 in three of its cases, five of
  these seven faults a flipped bit 20, which turns a store into a load there.

  What the campaigns found on the way. The combination puts a failure in its result register before
  anything else on x86-64: an instruction that a flipped bit turned into a jump past the parts, `xor
  edx, [rcx + 4]` into `jae`, returned what the caller had left in eax, the pass code of the verdict
  it made last. Every register that receives a copy of a code or an argument is zero before: a
  flipped bit of the opcode turns `mov r8d, edi` around on x86-64, into `mov edi, r8d`, which wrote
  what the caller left in r8 over the first code and made no copy (one fault each for both codes in
  0.2.4, with the pass code in r8 and r9), and on 32-bit x86, whose arguments are on the stack and
  read by both checks, a flipped bit turns a load of an argument into a store of its register over
  it, which made the comparison compare the first string with itself when the caller had left its
  pointer in edi. On PowerPC every store of an argument to the stack, `std 3, 32(1)` among them, is
  one bit from `lmw`, which loads its register and every one after it from memory: the first copy of
  the comparison turned into it loaded what the stack held into all four arguments, the stores after
  it copied that into the other places, and both checks compared the same, which passed under one
  fault of each case in the first run of the fault-vm workflow, where the stack made two equal
  lengths, and under none on the server, where it did not. The places of the copies hold odd numbers
  first now, from which the lengths differ and the pointers fault. A skip of the two moves that copy
  the first code of the combination left what the caller had in both registers on RISC-V 64, PowerPC
  64 and s390x (2 or 3 skips). The compiled comparison of x86-64 turned its copies around the same
  way (3 faults in 0.2.4, with the pointers in the caller's registers), and it is assembly since
  0.2.5, which pushes the four arguments, the copies of its second check, before anything else. Its
  first version cleared all the registers of the arguments at its end, and a flipped bit of the
  return address, as `ret` loads it, sent control back before the caller's call, which compared two
  empty strings and passed: it leaves two lengths that differ there. The release keeps each byte in
  a register none of whose neighbours by one bit holds an index or a count, and loads it with an
  instruction that no flipped bit turns into a load of a segment register or into a branch on the
  byte: on x86-64 an index in r8 and the length in rdx made 32 faults write past the output at
  places that depend on the byte, and `movzx`, which 0.2.4 used, is one bit from `lfs` and `lss`,
  which load a segment register from the secret (4 faults that made a crash depend on it, with the
  third secret), and on RISC-V `c.and` is one bit from `c.beqz`. Its pointers move by an addition of
  a register that holds 1, since `la` on s390x and `addi` on PowerPC and RISC-V are one bit from a
  load into the pointer (15 faults on s390x). A store of a byte that a flipped bit turns into a
  store of a vector or floating-point register writes what the caller left there: bit 26 of `strb`
  on AArch64 makes it `str b0`, which let the secret out in 0.2.4 with the secret in v0, and `stb`
  on PowerPC is one bit from `stfd` (16 faults, one for each byte, before f8 was zero), so the
  release zeroes v0 and f8 first. The child of each run starts with the registers that a call
  preserves set to zero before the poison: they carried the state of the parent into the run, and a
  run with the same secret twice found 19 crashes that differed.

  In 0.2.6, with the pass code in the registers of the comparison and the words below the stack
  pointer set, and on 32-bit Arm for the first time, the campaigns found single faults in the
  assembly of 0.2.5. On A32 a flipped bit 20 made the comparison's first instruction,
  `push {r0-r3}`, the `ldmdb` that loads all four arguments from below the stack pointer, where
  zeros, two empty strings, passed, in each case: the copies are moves into r4 to r7 now, which it
  then stores. A flipped bit 26 makes an instruction of data processing a load or a store with the
  same registers in A32: in the release `adds r0, r0, #1` became `ldr r0, [r0], r1` and
  `adds r3, r1, r3` became `ldr r3, [r1], #3`, so that whether a run crashed, and what it wrote,
  depended on the secret, one fault each, found one after the other. And a flipped bit 4 of the
  return address that the prologue of the combination saved sent its caller 16 bytes back, before
  its call, which it made again with what r1 still held, the second code, a pass when the second
  verdict had passed: the combination clears r1 now, as it did on the other architectures. That run
  shows a limit of the harness as well: the caller went on with the registers that it keeps as the
  poison had set them, a pass code where it kept the first verdict, since the harness puts them back
  when the function returns where it should, and a fault can make such a run look worse than the
  code is. On x86-64 and x86 the failure path of the comparison wrote its result with `mov eax`,
  which a flipped bit made a `cmp` that took in bytes of the failure code, the rest of which decoded
  as `xchg eax, ebx`, the pass code where the caller left it in ebx. It zeroes the registers that
  hold the caller's values and then eax now: its first version of that cleared r8 after eax on
  x86-64, and `xor r8d, r8d` is one bit from `xor eax, r8d`. On s390x a flipped bit 6 made the
  release's `lhi %r8, 0` a gather of elements through a vector register (`vgeg`), with the secret in
  the vector registers, and whether the run crashed then depended on it: the release is a function
  of its own now, none of whose instructions starts one bit from a vector instruction. The
  comparison in assembly on AArch64 kept the parts of its code in a table in its first version, and
  a flipped bit 28 made the load of one part an `ldp` that loaded another, so that the changes of
  two failures cancelled out: the parts are immediates.
- **Virtual machines of one processor.** Each machine of `scripts/fault-native-vm.sh` has one
  processor, so that the test runs one worker there, as CI does, and several small machines use the
  host better than one large one. Runs with two processors on 18 December 2026 (QEMU 10.0.13 and
  the 6.12 kernel of Debian trixie, on an AMD EPYC): on RISC-V 64 the comparison lost a worker to
  SIGKILL in 5 of 8 shards in the morning, with the harness of that hour, and ran through in 16 of
  16 shards later that day, 8 with the sandbox of seccomp and 8 without it, so the sandbox is not
  what changed, and what killed those workers was not found. PowerPC 64 ran its three campaigns
  through in 8 of 8 shards. On s390x a child dies of a segmentation fault right after its fork,
  before it stops for the test, in each of 4 shards, and with two workers a worker does too: with
  two processors and one worker (`WORKERS=1`), with one processor and two workers, and with two
  processors under QEMU's single thread of translated code (`TCG=single`), so that it is no race
  of QEMU's threads. One processor with one worker runs through. Natively the same harness runs
  four workers on x86-64, AArch64 and x86, which points to the emulation of s390x or its kernel,
  and the cause was not found. The script takes `WORKERS`, `TCG` and `LOGLEVEL` for such runs, and
  the test `FAULT_NATIVE_WORKERS`.
- **The code.** Unit tests check that the parts of the verdict give the pass code, that every set
  of failed checks changes it by at least 12 bits, and the verdicts of equal and unequal strings: at
  every length up to 40 and at 255, equal strings pass, and a flipped bit of any byte on either
  side, or a length one shorter on either side, fails.
  In assembly where there is some, they check the combination of every pair of the pass code, its
  complement, zero, all ones, every code one bit from the pass code and every code of the parts,
  and the release for each of those codes at every length up to 40 and at 255.
- **Constant time.** Memcheck reports nothing when the comparison, the combination and the release
  run on secret bytes, and the assembly checker finds no branch or address that depends on them, in
  the code of x86-64 and AArch64, the assembly of the combination and the release included. In the
  simulation, on all six builds, each of the three runs the same instructions, takes the same
  conditions and loads and stores at the same addresses for equal and unequal strings, random ones,
  passed and failed verdicts and two secrets.

Not covered: architectures other than the eight of `src/fault`, where the countermeasures are
compiled code that nothing checks, other compilers, whose code for the comparison on AArch64 may let
a flipped bit through where this one does not, which the campaigns in CI would show, values in
registers that the campaigns do not set, the vector registers of PowerPC's VMX and VSX and of
s390x's vector facility, floating-point instructions that a flipped bit makes in the simulation,
whose interpreters do not run them, and the A32 code of 32-bit Arm on Linux, whose encodings no
campaign flips. Faults on the operands before the countermeasures take them, in the caller's moves
of the arguments, two faults in one run, the branch of the caller on the verdict, which a fault can
skip, and real fault injection, by clock or voltage glitches or a laser, which may do things these
models do not, and only a board says which.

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
  97,212 instructions on the Cortex-M0, the same in every run, and gives the permutation of its
  choices.

  On Thumb-2, the Cortex-M3, M4 and M33, the drawing leaked again at |t| 71, before the steps:
  the compiler computed the two shares of the last choice, the top bits of two random words, into
  one register in turn, so the bits that flipped were those of the choice. Each share of a choice
  is now stored by a block that clears its register. On RV32 the steps leaked at 39 in Rust, and
  after they moved to assembly (`src/shuffle/riscv.rs`), the shares of a choice at 27: the
  product of `pick` left a partial product of one share in a register that the next share
  overwrote. There `pick` runs in assembly too, which clears every register it used, the halves
  of the random word included. The masked drawing now passes on all six builds, at |t| 3.64 on
  the Cortex-M and 3.45 on RV32.
- **On a bus, simulated.** In version 0.2.0 the masked drawing of 4 leaked in the bus model, |t|
  89.5 on the Cortex-M0, M3, M4 and M33 and 98.2 on RV32 at 5,000 runs a class: its zero test moved
  the two shares of each partial result into the registers of the next step one after the other and
  stored the two in a row (|t| up to 34 at those instructions on the Cortex-M0), and
  `Permutation::random` returned the permutation by a copy whose loads and stores carried the two
  shares of each index in a row (7.8). Its blocks now put zero on the operand buses after every
  instruction that reads a share and a public word, the constants of the visit, on the memory bus
  between two shares of a value, and the probe draws in place with `Permutation::random_into`: the
  largest |t| on the buses is 3.75 on the Cortex-M0, 3.31 on the M3, M4 and M33 and 3.39 on RV32,
  and the plain drawing reaches 131 to 160.
- **On every board.** The bare-metal test draws 50 permutations of 16 under QEMU on the four
  Cortex-M boards and on RV32, in assembly, and checks each against the shuffle in the clear on
  its choices.
- **Memcheck and the assembly checker** find no branch or address that depends on the random
  words in the drawing, and the checker flags a shuffle that swaps directly at the random index.

Not covered: real hardware, as for masking. The indices that a permutation gives are in the
clear, and the shuffled operations follow them, by design: their memory accesses leak the order
to a cache, and the code that uses an index leaks it as it leaks any value, through its Hamming
weight among others. Shuffling is meant for processors without a cache, together with masking.

## The simulation (`leakage`)

- **What it runs.** An interpreter of the Thumb of the M profile, ARMv6-M to ARMv8-M Mainline
  with IT blocks, the DSP extension, the exclusive loads and stores and the load-acquire and
  store-release instructions, and one of RV32 with M or Zmmul, A, C, Zcb, Zcmp, Zba, Zbb, Zbc,
  Zbs, Zbkb, Zbkc, Zbkx and Zicond. Each program runs with the instruction set that its build
  attributes name, so that an instruction its processor does not have stops the run, as a fault
  on the processor would: on ARMv6-M every 32-bit instruction but `bl`, the barriers, `msr` and
  `mrs`, and every unaligned access.
- **The bus model.** `Model::Bus` counts the bits that each instruction flips on two operand buses
  and on the memory bus, each of which keeps its last value however many instructions ago. Every
  register that an instruction reads drives an operand bus (`Event::Read`): Rn or rs1 and the base
  of an address the first, Rm or rs2, the data of a store and any further register the second, in
  turn, so that `str rt, [rn, rm]` drives the second with Rm and then Rt. Immediates, PC and
  RISC-V's zero register drive none, which keeps a transition that a real core may break, the safe
  side. A load drives the memory bus with the aligned word that holds it, all four bytes, and a
  store with the bytes it stores in their places, the others zero, and the bits that differ between
  neighbouring bytes of the word on the bus count too. That follows Rosita (Shelton and others, NDSS
  2021), which found on a Cortex-M0 a storage element of the memory bus that keeps the last word
  loaded or stored, moves the whole word for a byte and lets the bytes of a word interact, and
  transitions of the operand buses, which ELMO (McCann, Oswald and Whitnall, USENIX Security 2017)
  had found between consecutive instructions there. Rosita found no leakage across different
  registers, so the model has no bus of results. It is one convention for every core: the Cortex-M0
  measurements are its basis, and on the M3, M4, M33 and the RV32 cores it is a guess that only a
  measurement can confirm.
- **Against the host.** `embedded/leakage/src/isa.rs` holds 20 functions on integers that the
  compiler turns into much of an instruction set: immediates of every shape, shifts and
  rotations, products and divisions of 32 and 64 bits, bit counts and reversals, bit fields,
  jump tables, loops, copies, a sort, a CRC and the halfword products of the DSP extension. The
  test runs each compiled for the target on 300 inputs, fixed patterns, extremes and random words,
  and the result must be the one the same function gives on the host. It passes on nine builds:
  the Cortex-M0, M3, M4 and M33, the M33 with the DSP extension, and RV32 with C, with A and C,
  with C, Zcb, the bit manipulation extensions and Zicond, and for the Hazard3 of the RP2350, whose
  Zcmp pushes and pops the registers of most functions, 2.7 million instructions on the Cortex-M0
  alone.
- **Against QEMU, Thumb-2.** On 32-bit Arm Linux in Thumb state, as CI's cross job runs it under
  QEMU, a test runs about 160 instructions on random registers and flags, natively and in the
  interpreter from the same state, 300 times each, and the registers and the flags must agree after
  each: the 36 parallel additions and subtractions, SEL, the saturations, every multiplication of
  the DSP extension, and data processing that sets the flags with every pattern of modified
  immediate and every shift. The encodings are those that LLVM assembled, read back from the code. A
  planted error in the GE flags of the unsigned parallel additions fails it.
- **Against QEMU, RV32.** `embedded/rv32-isa` runs every instruction of the RV32 interpreter,
  255 cases of RV32I, M, A, C, Zba, Zbb, Zbc, Zbs, Zbkb, Zbkc, Zbkx, Zicond, Zcb and Zcmp with
  immediates at their edges, 64 rounds each on random registers and memory, one in four words
  from the edges where carries and overflows happen. Under qemu-system-riscv32 with those
  extensions it prints what goes into every round and what comes out, and the test runs the same
  function of the same file in the interpreter from the same seed (`scripts/leakage-qemu.sh`, CI's
  job leakage-qemu). Every round must agree: 16,320 rounds, 3.09 million instructions in the
  interpreter, against QEMU 10.0.13. A planted error in `sh2add`, one bit when the sign bit is set,
  and an arithmetic shift of `c.srai` made logical, each fail it. The 32-bit instructions are
  assembled with `.option norvc`, so that they keep their encodings whatever registers they get,
  and the compressed ones are named as such. The accesses are aligned: the interpreter traps on
  the others, as microcontrollers do, where QEMU emulates them.
- **Unit tests** check what differs between the architectures: ARMv6-M has no Thumb-2 and faults on
  unaligned words, flash is read-only, a branch without the Thumb bit faults, a 16-bit move in an IT
  block keeps the flags, the modified immediates, and on RV32 the architecture strings, the offsets
  of compressed branches, the carry-less products, the permutations of Zbkx and the pushes, pops and
  moves of Zcmp, with encodings that LLVM assembled. They check which registers 26 Thumb and 15 RV32
  instructions read, in order, and onto which operand bus of the bus model, with encodings that LLVM
  assembled, and how the bus model counts the bits that each bus flips. On both, a fault on a
  condition sends a conditional branch, `cbz` or `c.beqz` the other way, keeps an instruction of an
  IT block from running, and makes `czero.eqz` keep its value, and the tests fail when it does
  nothing.

Not covered: exceptions and interrupts, the system registers but the flags, floating point and
vector instructions, which stop a run as unsupported, and the timing of a real pipeline: the
interpreters run what the architecture specifies, one instruction at a time.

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
  2026 on GitHub's arm64 runner, rust-lang/rust#166163, still open on 18 December). The standard
  library rebuilt for it (`-Zbuild-std`) instruments the helpers of `compiler_builtins` that atomic
  operations call on AArch64 Linux, and the runtime of MemorySanitizer calls one of them in
  `__msan_init`, before its shadow memory exists: under gdb the crash is in `__aarch64_swp1_acq`,
  called from `ReportFile::SetReportPath`. x86-64 has no such helpers. So the script links libgcc
  whole on arm64, and the program runs on libgcc's helpers, which are not instrumented. That would
  hide only a secret that passes through an atomic operation, and none in the self-test does.

## Speculation barriers (`spec`)

The tests run `spec::barrier` and `spec::index` on an Apple M4, which has FEAT_SB, and on an AMD
EPYC. The assembly checker finds no branch or secret address in them. Their effect against
Spectre cannot be shown by a test.

## RISC-V's Zkt (`zkt`)

The primitives of `ct` on riscv64gc and riscv32imc compile to instructions on Zkt's list only,
apart from loads and stores at public addresses and branches on public lengths, with either back
end, on Rust 1.95 and stable (`scripts/probe-branches.sh`). The detection is tested under QEMU
with Zkt and without it.

Not tested: a real RISC-V processor with Zkt. None was at hand.

## Timing tests (`timing`)

The self-test (`examples/timing_selftest.rs`) runs on x86-64 Linux, arm64 Linux, macOS and x86-64
Windows with both back ends of `ct`. Clean primitives must show no leak, functions with a planted
leak must show one, and a control that gives both classes the same input must show none. See
[timing.md](timing.md) for the measurements and the false alarms seen so far.

Not tested: timing on a microcontroller. That needs the cycle counter of a Cortex-M's DWT, and
QEMU models neither the DWT nor the register that turns it on.

## Wiping (`wipe`)

- Every length from 0 to 39 at every start from 0 to 8, and buffers of 64 KB to 200 KB at starts
  that are not aligned, must be zero after a wipe, and nothing around them may change.
- **The compiler keeps the writes.** Since 0.2.3 a wipe is a `memset` followed by an empty block of
  inline assembly that takes its address, which the compiler must take as reading the bytes, and a
  compiler fence. A test holds a key in an array that it passes to a function of its own, which
  keeps no pointer to it, and wipes the array before it returns, where nothing reads it again. A
  twin does the same with plain writes. CI runs the test on stable in release with fat LTO, which
  inlines the writes of `wipe` into that function: the key must be gone from the stack, and the twin
  must leave it there, which shows that the build drops such writes. With neither the block nor the
  fence after the writes, the test fails, with fat LTO and without it (a `fill_raw` that small is
  inlined across crates), on an Apple M4 (rustc 1.100.1) and on an AMD EPYC Milan under Linux
  (1.100.0), and with fat LTO on x86-64 under Rosetta (17 December 2026). Either of the two alone
  keeps the writes there, on the M4. Only the block does so by a rule of the language: a fence
  orders the accesses that other threads and signal handlers can make, and that the compiler keeps
  the writes before it is a property of today's compiler. Rust 1.85 keeps even the plain writes of
  the twin, so the test runs on stable only. The other tests pass without the block and the fence,
  since the allocator below reads each block it frees and the arrays of the stack tests escape
  through `black_box`. The disassembly that 0.2.3 cited, where an array on the stack disappeared
  with its `memset` without the block, showed no secret left behind: the compiler had removed the
  writes of the secret to that array too.
- An allocator that inspects each freed block checks that `Secret`, `Scratch` and `SecretVec`
  hand their memory back as zeros with the feature `zeroize`, and untouched without it. It also
  checks that a plain `Vec` that grows leaves its old values behind, which is why `SecretVec`
  exists.
- A secret that a function left on the stack must be found there, must still be there after a
  wipe too shallow, and must be gone after one deep enough. This runs on macOS, Linux and Windows,
  on x86, x86-64, 32-bit Arm, AArch64, RISC-V and s390x, and on the five microcontrollers.
- **Nothing of the wipe's own below the stack it overwrites.** The function that writes the area
  of `wipe_stack` writes it with stores of its own and makes no call: one `rep stosb` on x86 and
  x86-64, pairs of words on AArch64 and volatile writes elsewhere. A unit test paints 64 KiB of
  stack below a frame, calls that function from the frame, and checks that every byte of its area
  holds the fill and that no painted byte below the area changed, for 10 lengths from 1 to 24,576
  bytes, in optimized builds, which CI runs on Linux, macOS and Windows. It fails for a fill that
  misses one byte, on AArch64 and x86-64. In 0.2.3 and 0.2.4 the function called the fill out of
  line, and the fill, which calls `memset`, saved x19, x20, a frame pointer and its return address
  below the area: the test counts 32 bytes that way on an Apple M4, and 16 on x86-64 under Rosetta
  with `memset` called from the function itself. Eight of those 32 bytes fell inside the window
  that voleith's check of its stack wants clean after a proof, which failed on macOS with 0.2.3 and
  0.2.4 (134 cases) and passes with the fix, on an Apple M4 (rustc 1.100.1, 18 December 2026).
  `scripts/stack-wipe-calls.sh` compiles a crate of its own that calls `wipe_stack`, as a
  dependent does, and checks that the code that writes the area holds no call. CI runs it on 16
  targets with Rust 1.95 and stable: x86, x86-64 under Linux, macOS and Windows, 32-bit Arm,
  Cortex-M0, M3, M4 and M33, AArch64 under Linux and macOS, RV32, RISC-V 64, s390x and PowerPC 64.
  It fails when the function calls `memset` again. Windows probes the stack with `__chkstk` before
  the frame exists, which the script allows. A wipe of 24 KiB takes 0.33 µs on an Apple M4 and
  0.31 µs on an AMD EPYC Milan, where 0.2.4's `memset` took 0.31 and 0.27 µs, and volatile writes
  of eight bytes 0.78 µs on the M4.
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

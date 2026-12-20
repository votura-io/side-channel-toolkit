# Threat model

This page says, for each module, which attacker it has in mind, what it protects, what it assumes
of the compiler, the hardware and the operating system, what it leaves out, and what evidence
backs it. The module documentation, [testing.md](testing.md) and [timing.md](timing.md) give the
details. [SECURITY.md](../SECURITY.md) says how to report a gap between what the documentation
promises and what the code does.

Each section has five parts. **Attacker** is the one the module defends against, or for a check,
the one whose leaks it looks for. **Protects** is what the module does about it. **Assumes** is
what must hold for that. **Does not protect** is out of scope. **Evidence** is what backs the
claims, and where it is described.

## What holds for every module

- **No proof.** Every check here gives evidence about the builds, the inputs and the machines it
  ran on, not a proof about others.
- **The compiler decides much of what runs.** Another version of rustc or LLVM, other flags or
  other code around a call can change the instructions, and with them a leak or the outcome of a
  fault. CI runs Rust 1.95 and stable, and [testing.md](testing.md) names the builds behind each
  result.
- **No real microcontroller or RISC-V processor has run the code yet** (README). The results on
  power and faults come from a simulation, and the timing results from an Apple M4, an AMD EPYC
  virtual machine and GitHub's runners.
- **The channels are the ones the modules name:** time through branches, memory addresses and
  instructions whose time depends on their operands, the power and electromagnetic field of a
  processor, injected faults, secrets left in memory, and speculation. Other channels are out of
  scope.
- **The crate has not been audited** (README, Status).

## `ct`

No feature: always built. `subtle` and `ctutils` add conversions to and from their `Choice`
types.

- **Attacker.** One who measures how long the code takes, or which memory it touched through a
  cache it shares, and learns from that which branch the code took or which address it read.
- **Protects.** Selection, comparison, swaps and table lookups on a secret condition or index,
  without a branch or a memory address that depends on the secret. A `Mask` holds the condition
  as a word the compiler cannot see into. On x86-64, AArch64, 32-bit Arm and RISC-V each primitive
  ends in inline assembly, and elsewhere it is mask arithmetic behind a barrier. `lookup` and
  `lookup_into` read every entry.
- **Assumes.** Lengths are public. The processor runs the instructions that the primitives use in
  a time that does not depend on their operands, which the architecture promises only in some
  cases: on AArch64 with DIT set ([`dit`](#dit)), on RISC-V with Zkt ([`zkt`](#zkt)). The barrier
  of the portable back end keeps the optimizer out on a best-effort basis only: an empty assembly
  block where stable Rust has inline assembly for the target, `core::hint::black_box` elsewhere and
  under Miri. A condition given to `Mask::from_bool` is public or checked otherwise.
- **Does not protect.** The time of the functions on slices, which grows with the lengths and may
  return early or panic on them. A `bool` that comes out of `declassify` or goes into
  `from_bool`. Code around the primitives, which the compiler may still turn into branches.
  Instructions whose time depends on their operands where the processor promises nothing. The
  power and electromagnetic leakage of the values, which is what [`mask`](#mask) is for.
- **Evidence.** Memcheck on every primitive and integer type with leaky twins that it must report,
  the assembly checker on Linux, macOS and the embedded targets, bare-metal runs under QEMU with
  instruction counts on RV32, a scan of the assembly for branches, and the timing self-test
  ([testing.md](testing.md#constant-time-primitives-ct), [timing.md](timing.md)).

## `dit`

No feature for the guard. Detection at run time needs `std`, and `pool` and `pool_builder` need
`rayon`.

- **Attacker.** The timing attacker of [`ct`](#ct), on an AArch64 processor whose instructions may
  take a time that depends on their operands.
- **Protects.** A `DitGuard` sets `PSTATE.DIT` on its thread where the processor has FEAT_DIT,
  follows it with a speculation barrier, and restores the previous value when it is dropped, also
  when a panic unwinds. `WithDit` does the same around each poll of a future, and `pool` gives
  rayon threads that keep DIT set.
- **Assumes.** The processor keeps Arm's promise: with DIT set, the instructions on the
  architecture's list take a time that does not depend on their data (Arm's description of the
  register `DIT`, DDI 0601, version 2026-09). The build can detect DIT: with `std` on Linux,
  Android and Apple platforms, or where the target guarantees it at compile time. That the
  operating system keeps DIT in the state of the thread across context switches is assumed here
  and not stated or tested in the crate.
- **Does not protect.** Branches and addresses that depend on secrets: DIT changes the time of
  instructions, not the path or the addresses. Instructions off the list, among them division, a
  load from a literal, `CAS` and `SWP`. Processors without FEAT_DIT and every other architecture,
  where a guard does nothing, as `is_supported` says. Work handed to other threads or tasks. What
  researchers measured on Apple's M3 with DIT set, a prefetcher and a load value predictor turned
  off, is an observation, not a guarantee from Apple.
- **Evidence.** The guard, the future wrapper and the pool set DIT and restore it on an Apple M4
  and on GitHub's macOS and arm64 Linux runners, and set nothing where the processor lacks it
  ([testing.md](testing.md#data-independent-timing-dit)). The timing self-test runs with DIT set
  on the M4 ([timing.md](timing.md)). Whether the time stops depending on the data is up to the
  processor.

## `spec`

No feature. On AArch64, `std` lets the barrier choose between `sb` and `dsb nsh` with `isb` at run
time.

- **Attacker.** One who reads, through a cache or other shared state, what the processor did on a
  wrong guess past a branch (Spectre variant 1).
- **Protects.** `barrier` keeps the instructions after it from running, even on a guess, before
  those in front of it are done: `lfence` on x86 and x86-64, `sb` or `dsb nsh` and `isb` on
  AArch64. `index` clamps an index into bounds without a branch, in the manner of Linux's
  `array_index_nospec`.
- **Assumes.** The barrier instructions do what the architectures define. On AMD processors
  `lfence` serializes dispatch only where the operating system sets the bit for it, as Linux does.
- **Does not protect.** On 32-bit x86 without SSE2, on RISC-V and on every other architecture,
  `barrier` is a compiler fence only, as `HAS_BARRIER` tells. What speculation left behind before
  the barrier, other accesses with the same index, and speculation across a return or an indirect
  branch (Spectre variant 2).
- **Evidence.** The tests run both on an Apple M4, which has FEAT_SB, and on an AMD EPYC, and the
  assembly checker finds no branch or secret address in them. That they stop speculation cannot be
  shown by a test ([testing.md](testing.md#speculation-barriers-spec)).

## `zkt`

No feature.

- **Attacker.** The timing attacker of [`ct`](#ct), on RISC-V.
- **Protects.** Nothing by itself. `is_supported` tells whether the processor has Zkt, its promise
  that a list of instructions takes a time that does not depend on their data: at compile time
  where the target enables `zkt`, otherwise at run time on Linux through `riscv_hwprobe`.
- **Assumes.** A processor that has Zkt keeps its promise.
- **Does not protect.** Loads, stores, branches, division, floating point and accesses to control
  registers, which are not on Zkt's list. A kernel too old to know the bit reports no Zkt where
  the processor has it. Zkt is not a mode, so nothing can turn it on.
- **Evidence.** The primitives of `ct` on riscv64gc and riscv32imc compile to instructions on the
  list only, apart from loads and stores at public addresses and branches on public lengths, with
  either back end, on Rust 1.95 and stable. The detection runs under QEMU with Zkt and without it.
  No real processor with Zkt was at hand ([testing.md](testing.md#risc-vs-zkt-zkt)).

## `wipe`

The module is always built. `alloc` adds `Scratch`, `SecretVec` and `wipe_vec`. `zeroize`, on by
default, makes the drops and `wipe_stack_after` wipe by themselves (`ENABLED`). `lock` adds
`Locked` on Unix and Windows.

- **Attacker.** One who gets to read memory that held a secret after the program is done with it:
  in the process itself, in a core dump or an error report, in swap, or in a forked child.
- **Protects.** `wipe` overwrites bytes with zeros so that the compiler neither removes the writes
  nor moves them after a later access: since 0.2.3 by `memset` followed by an empty block of inline
  assembly that takes the address, where the crate has inline assembly, and by volatile writes
  elsewhere and in builds for Miri or MemorySanitizer. `SecretVec` also wipes the allocation it
  leaves when it grows and the values it drops when it shrinks. `wipe_stack` overwrites the stack
  below its caller to a depth that `stack_depth` measures, by stores in a frame of its own with no
  call, so that no frame of its own stays below the bytes it overwrote, and `find_on_stack` lets a
  test look for a secret left there. `Locked` keeps its pages out of swap, on Linux out of
  core dumps and, if asked, out of forked children, and on Windows out of the reports of Windows
  Error Reporting, and fails rather than hand out memory that is not locked or left out.
- **Assumes.** The operating system honors the calls: `mlock`, `MADV_DONTDUMP`, `MADV_WIPEONFORK`
  (Linux 4.14 and later), `VirtualLock` and `WerRegisterExcludedMemoryBlock` (Windows 10 version
  1703 and later). A test measures the depth of the stack on the inputs that go deepest and leaves
  room to spare, since other inputs, an interrupt or a signal handler may write deeper.
- **Does not protect.** Copies that the compiler makes in registers and stack slots that no wiped
  object owns. The old allocation of a plain `Vec` that grows, and of a `Secret<Vec<T>>`. A copy
  that a move of a `Secret` leaves in a frame. Hibernation, which writes locked pages to disk.
  Dumps that other software writes on Windows, a debugger or `MiniDumpWriteDump`, and dumps before
  Windows 10 version 1703. A forked child, unless `wipe_on_fork` asked Linux for zeros. Without
  the feature `zeroize`, nothing wipes by itself. Wiping is best effort.
- **Evidence.** An allocator that inspects each freed block, a secret left on the stack that must
  be found and then gone after a wipe deep enough, on several architectures and the five
  microcontrollers, `/proc/self/smaps` on Linux, a refused lock under `ulimit -l 0`, a forked child
  that must read zeros, and the table of Windows Error Reporting
  ([testing.md](testing.md#wiping-wipe)). CI runs these tests in release builds as well as debug
  ones. That the compiler keeps the writes rests on the semantics of inline assembly, and a test
  that CI runs on stable with fat LTO fails if neither the assembly block nor the compiler fence
  follows them (rustc 1.100). That a dump on Windows really lacks the bytes is not tested.

## `mask`

No feature. The shares are wiped when a masking is dropped, with `zeroize`.

- **Attacker.** One who measures the power or the electromagnetic field of a processor while it
  computes on a secret, modeled as one who sees up to `N - 1` intermediate values of a masking
  with `N` shares (the probing model).
- **Protects.** Boolean, arithmetic and modular masking of any order, whose gadgets take fresh
  randomness. On 32-bit Arm and RV32, the gadgets that the README and the module docs list run in
  assembly that keeps two shares of a secret out of one register and, used in place
  (`from_shares_ref`, `from_shares_mut` and the methods that end in `_into`), apart on the buses
  of the simulation.
- **Assumes.** The random words come from a source that the attacker cannot predict, which the
  caller supplies. The processor leaks roughly as the models of [`leakage`](#leakage) say. A
  gadget that takes the same masking twice, or two maskings computed from each other, gets a
  refresh first where the composition results require it. Beyond the orders that the probing check
  covers, security rests on the composition of AND and refresh, not on a check.
- **Does not protect.** Code of the caller that copies a masking or works on its shares one after
  the other, which can put two shares in one register or on a bus in a row. Glitches and other
  effects of real hardware. Other architectures, where the gadgets are Rust and no simulation checks
  them. An attacker who combines `N` values of a masking with `N` shares.
- **Evidence.** A probing check on every value of the randomness, or a sample, at orders 1 and 2
  (and 3 for AND), with planted flaws that it must find, results against plain arithmetic,
  Memcheck and the assembly checker, and the simulation of the compiled gadgets on the Cortex-M0,
  M3, M4 and M33 and on RV32, plain and for the Hazard3
  ([testing.md](testing.md#masking-mask)). Nothing has been measured on real hardware.

## `shuffle`

No feature.

- **Attacker.** The power or electromagnetic attacker of [`mask`](#mask), who would learn from a
  trace which operation handles which secret at a given time.
- **Protects.** A uniformly random order of `N` independent operations, drawn by the shuffle of
  Fisher and Yates, with the drawing masked in two shares (order 1) so that its own power does
  not give the order away. On 32-bit Arm and RV32 the steps of the drawing run in assembly.
- **Assumes.** Random words from the caller that the attacker cannot predict. A processor without
  a data cache, as most microcontrollers are. Masking alongside, since shuffling adds noise rather
  than removing a leak.
- **Does not protect.** The indices that `get` and `iter` give, which are in the clear: on a
  processor with a cache an attacker who measures it may learn the order, and the code that uses
  an index leaks it as it leaks any value. A move of a `Permutation`, such as the return of
  `random`, copies its shares. An attacker who combines two values of the drawing, such as the two
  shares of a choice.
- **Evidence.** Uniformity checked exactly for every sequence of choices up to 7 and by sampling,
  a probing check at order 1 with two flawed drawings that it must catch, the simulation of the
  compiled drawing on the six builds of the simulation, on the buses too when drawn in place,
  bare-metal runs under QEMU, Memcheck and the assembly checker
  ([testing.md](testing.md#shuffling-shuffle)).

## `fault`

No feature.

- **Attacker.** One who injects a single fault into a run of a check on a chip, by a glitch of the
  clock or the supply or with a laser, to turn a failed check into a pass or to get a secret out.
- **Protects.** `eq_slices` compares two byte strings in three separate loops, each with copies of
  its own, and returns a 32-bit code with 16 bits set only when all three comparisons pass, the
  third since 0.2.6. `Verdict::and` combines two verdicts so that a failed one stays failed,
  comparing each three times since 0.2.6. `release` copies a secret only for a verdict that passed,
  through four masks made again for every byte. All three are assembly on 32-bit Arm, RV32, 32-bit
  x86, RISC-V 64, PowerPC 64 and s390x, on x86-64 since 0.2.5 and on AArch64 since 0.2.6. No single
  fault of the models below makes `eq_slices` or `Verdict::and` pass, or makes the output of
  `release`, what it writes past the output, or whether a run of it crashes, depend on the secret,
  in the simulation of the Cortex-M0, M3, M4 and M33 and of RV32, plain and for the Hazard3, or on
  the processor on the seven Linux architectures that `tests/fault_native.rs` runs on, 32-bit Arm's
  A32 among them since 0.2.6: a skip of one to three instructions, a flipped bit of a result, a
  result reset to zero or set to all ones, a flipped bit of a load or a store, a condition taken the
  other way, a flipped bit of an instruction as it is fetched, and on the processor a flipped flag.
  Both campaigns start each function with what a caller could leave in the registers that hold no
  argument and, since 0.2.6, in the words below the stack pointer: the pass code of another verdict,
  or the pointers and lengths of both strings, and for the release the secret in the floating-point
  and vector registers on the processor, those of PowerPC's VMX and VSX and of s390x's vector
  facility included.
- **Assumes.** One fault in a run. Operands that are right when the countermeasures take them:
  faults in the caller's moves of the arguments, which can make both lengths zero or both pointers
  equal, are outside. A caller that checks the verdict again on the path that acts on a pass, acts
  on the code itself, or lets `release` act on it. Lengths are public.
- **Does not protect.** Two faults in one run, in full: with the changes of 0.2.7 no pair of faults
  at two instructions makes the comparison or the combination pass in the simulation, on any of the
  six cores that it runs, where the two checks of 0.2.5 left about one pair in 10,000 and two skips
  were enough, and 0.2.6 21 of 362,784,995 in the comparison on the Cortex-M0, but two faults at one
  instruction and three faults are not measured
  ([testing.md](testing.md#fault-countermeasures-fault)). Pairs on the architectures that the
  simulation does not run, which nothing measures: x86-64, AArch64, 32-bit x86, PowerPC 64 and s390x
  have the changes of 0.2.7 to the comparison and the combination by analogy, and RISC-V 64 those of
  RV32, but their native campaigns inject single faults alone. The caller's branch on the verdict,
  which one fault can skip. Faults in the code that computed the operands or the verdict.
  Floating-point instructions that a flipped bit makes in the simulation, whose interpreters do not
  run them and count them apart. Other architectures, where the countermeasures are compiled code
  that nothing checks. Real fault injection, which may do things that these models do not, and only
  a board can say which.

- **Evidence.** Every single fault of every model at every instruction of a run of each function,
  on unequal strings of 16 and 3 bytes and on 16 bytes against their first 15 for `eq_slices`, on
  combinations with one or both verdicts failed for `Verdict::and`, and with three secrets for
  `release`, two that differ in every bit and one whose first 8 bytes are an address in a guard of
  512 bytes after the output and whose last 8 are zero, in CI's leakage job, natively on x86-64,
  AArch64 and x86 in its fault-native job, and on RISC-V 64, PowerPC 64, s390x and 32-bit Arm in
  virtual machines in the fault-vm workflow, which assert that none is bad. Every pair of faults at
  two instructions of the comparison and the combination in the simulation, measured on the
  server, and a sample of them in CI. A test of the simulation that
  the three run the same instructions and use the same addresses whatever the bytes, verdicts and
  secrets, and unit tests of the codes, which run the assembly where there is some
  ([testing.md](testing.md#fault-countermeasures-fault)). Memcheck and the assembly checker find no
  branch or address that depends on the bytes in the code of x86-64 and AArch64, the assembly of
  the combination and the release included.

## `ctgrind`

The module is always built. With `ctgrind`, the hooks are Valgrind's client requests on x86-64,
AArch64, x86, RISC-V 64, s390x, PowerPC 64 and 32-bit Arm Linux. With `--cfg
side_channel_toolkit_msan` on a nightly compiler they drive MemorySanitizer. In every other build
they compile to nothing.

- **Attacker.** The timing attacker of [`ct`](#ct). The check looks for what that attacker uses.
- **Protects.** Nothing at run time. It marks secrets so that Memcheck reports every branch, memory
  address and argument of a system call that depends on them in a run under Valgrind, and
  MemorySanitizer every branch, address and divisor.
- **Assumes.** A check program built in release mode with the feature, that marks the right bytes
  (a `Plain` value, through a mutable reference), declassifies only what it reveals on purpose,
  and asserts `running_on_valgrind`, so that a build without the requests fails instead of passing.
- **Does not protect.** Code that the run does not reach and inputs that it does not run. Under
  Memcheck, instructions whose time depends on their operands, such as division on most
  processors. Effects of the microarchitecture such as prefetchers. Under MemorySanitizer, the
  assembly back ends of `ct`, which it would report at the entry of any inline assembly, so that
  build uses the portable one. On s390x, Valgrind under QEMU reports 77 of the 1661 clean cases,
  and only real hardware can tell why.
- **Evidence.** A self-test with planted leaks under Memcheck on x86-64 and arm64 Linux and on
  32-bit x86, under QEMU on PowerPC 64, RISC-V 64 and 32-bit Arm, and under MemorySanitizer on
  x86-64 and arm64 Linux ([testing.md](testing.md#valgrind-and-memorysanitizer-hooks-ctgrind)).

## `asmcheck` and `ct-asmcheck`

Feature `asmcheck`, which needs `std`, for the module and the binary.

- **Attacker.** The timing attacker of [`ct`](#ct), as compiled code shows it: a branch on a
  secret, a load or a store at an address that depends on one, and a division of a secret.
- **Protects.** Nothing at run time. It reads every path of chosen functions of a release build,
  x86-64 and AArch64 code in ELF, Mach-O and the PE and COFF files of Windows, and 32-bit Arm and
  RISC-V code in ELF, and reports
  those findings, as well as indirect jumps, calls it cannot follow and bytes that do not decode.
  `ct-asmcheck` exits with 1 unless every function with a `--clean` prefix has no finding and every
  function with a `--leaky` prefix has one.
- **Assumes.** A checked function takes public pointers and reads its secrets through them:
  everything it loads is secret but what it loads from its own stack and constant data addressed
  from the program counter. No function writes a stack object out of its bounds, so saved
  registers and the return address keep their values. The decoders read the instructions right:
  iced-x86 for x86-64, yaxpeax-arm for AArch64 and 32-bit Arm, and a decoder of its own for
  RISC-V. In 0.2.2 yaxpeax-arm 0.5 was found to decode the 16-bit `stm` of Thumb wrong, and the
  checker now reads it right (CHANGELOG): the fix of yaxpeax-arm, its pull request 35, was still
  open on 18 December 2026, and 0.5.0 still its latest release.
- **Does not protect.** Declassification outside a build with `--cfg side_channel_toolkit_asmcheck`,
  where `ctgrind::declassify` leaves no mark, in an ELF file stripped of its symbols, which names no
  mark (on Windows and Apple's systems the mark is exported since 0.2.7), and of bytes away from the
  stack: a branch on a value revealed on purpose is a finding there. A stripped file of 32-bit Arm,
  whose calls into its own functions are not followed. Instructions whose time depends on their
  operands other than division, and the microarchitecture. Calls through a procedure linkage table
  into the file's own functions, and calls deeper than 16. The elements of a vector register of
  RISC-V apart: a secret element makes its register secret. An index of unknown value into the stack
  makes the whole stack secret, which gives false findings in loops that it cannot bound. A loop in
  a loop of more passes than it keeps apart (4,096 states at a head by default, more with
  `--states`) joins the passes of one of the two, by a choice that keeps the probes clean, the
  drawing of a shuffled order of 128 among them, but may lose what another loop needed, a cause of
  false findings too. Of the calls into other files of a library or an executable it knows `memcpy`,
  `memmove`, `memset`, `bzero` and the probe of the stack of Windows only. A function without
  findings is evidence about that build, not a proof about others.
- **Evidence.** Its tests on machine code that LLVM assembled for each case (`tests/asmcheck.rs`),
  the probes of `ct` and `mask` in CI with both back ends: as libraries on x86-64 and arm64 Linux,
  macOS and Windows and on 32-bit Arm and RISC-V 64 Linux, and as objects on eight embedded and
  Linux targets, on RISC-V 64 with the vector extension and on Windows for x86-64 and AArch64, on
  Rust 1.95 and stable, each set with leaky twins that must be found,
  and a decoding of RISC-V that matched llvm-objdump on 143 instructions
  ([testing.md](testing.md#constant-time-primitives-ct)). [testing.md](testing.md#masking-mask)
  and the changelog record where the checker itself missed leaks, from 0.1.3 on, and how that was
  fixed.

## `timing`

Feature `timing`, which needs `std`.

- **Attacker.** One who measures how long an operation takes.
- **Protects.** Nothing at run time. A test in the manner of dudect times an operation on a fixed
  secret against random ones in a random order, with cropping and a second-order test, and reports
  the measurements, the difference with its 95 % interval and the smallest difference that the run
  would have found. Since 0.2.3 each measurement starts at a random point of a step of the clock,
  and a report gives the step of the clock and how many readings saw each value of it.
- **Assumes.** Both classes run the same code on inputs that the same code made. The fixed secret
  is one that a variable-time implementation would treat differently from random ones, such as
  zero or an input equal to the secret it is compared with. The machine is otherwise quiet. A
  measurement lasts long enough for the clock: by default about 50 of its steps, or about 600 of a
  clock whose readings repeat, such as Apple's 24 MHz counter.
- **Does not protect.** "No leak found" covers the two classes, that machine and that resolution,
  up to the detectable difference of the report. A smaller leak, one that only other inputs
  trigger, or one in another resource, such as power or the cache state another program sees, can
  remain. "Leak found" is not proof either: on a shared AMD EPYC virtual machine and on GitHub's
  runners, code without a leak and controls flagged, so read a flag as a leak only if it keeps
  flagging in new processes while its control passes ([timing.md](timing.md#false-alarms)).
  Microcontrollers are not covered: `timing` needs `std`, and QEMU models no cycle counter.
- **Evidence.** The self-test of eight primitives, four planted leaks and a control for each of
  the twelve, in CI on x86-64 and arm64 Linux, macOS and x86-64 Windows with both back ends, and
  the runs on an Apple M4 and an AMD EPYC that [timing.md](timing.md) records.

## `leakage`

Feature `leakage`, which needs `std`.

- **Attacker.** Modeled, not measured. The power that compiled code leaks, as the Hamming weight of
  every value, the bits that each write flips, or the bits that each instruction flips on two
  operand buses and the memory bus, compared between a fixed secret and random ones with Welch's
  t-test at every instruction. And faults: skipped instructions, flipped or set results, flipped
  bits of a load, a store or an instruction as it is fetched, and conditions taken the other way.
- **Protects.** Nothing at run time. It runs functions of a linked ELF program for ARMv6-M to
  ARMv8-M Mainline or for RV32 on an interpreter, records what every instruction reads and writes,
  and shows which instructions handle a secret in a way these models see, and whether a fault of
  these models turns a check into a pass.
- **Assumes.** The interpreters run what the architecture specifies, one instruction at a time.
  The Hamming weight and the Hamming distance are the two common first approximations of the power
  of a small processor, and the bus model follows measurements of a Cortex-M0 (ELMO, Rosita). On
  the other cores the bus model is a guess.
- **Does not protect.** A real processor leaks more than these models, through its pipeline,
  buses and latches that they lack, and glitches, and real faults can do more than these models.
  Exceptions and interrupts, the system registers but the flags, floating point and vector
  instructions, which stop a run as unsupported, and the timing of a pipeline are not modeled. A
  fault that leads to an instruction that the interpreter does not run is counted apart, with an
  outcome that is not known.
- **Evidence.** 20 functions compiled for nine builds give the results of the host on 300 inputs
  each, the Thumb-2 interpreter agrees with QEMU on the DSP extension and on data processing that
  sets the flags, the RV32 interpreter agrees with QEMU on 255 cases of every instruction it runs,
  and unit tests cover what differs between the architectures and the bus model
  ([testing.md](testing.md#the-simulation-leakage)).

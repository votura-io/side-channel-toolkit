# Changelog

All notable changes to this crate are listed here. The crate follows [semantic
versioning](https://semver.org). Before 1.0, a minor version may break the API. Dates are those
of the maintainer's local time zone.

## [0.2.7] - 2026-12-21

The comparison and the combination of 32-bit Arm and RISC-V close what pairs of faults still found
in the simulation of 0.2.6, and those of the other architectures follow them by analogy: the
combination holds no code as it came, compares by subtraction and changes the code last by a step
that reads no other register, on 32-bit Arm it saves no register and stores no return address, and
the comparison of 32-bit Arm checks what it leaves for its caller before it returns. No pair of
faults at two instructions makes either pass on the Cortex-M or RV32 now, where 0.2.6 left 21 of
362,784,995 in the comparison and 38 and 18 of 17,675,253 in the combination on the Cortex-M0, and
10 of 751,960,956 and 67 and 8 of 35,093,176 on RV32. `asmcheck` reads the declassification of
`ctgrind` in a library of MSVC and in libraries stripped of their symbols, follows the calls of a
stripped ELF or Mach-O file into its own functions, and reads A32's `udf`.

### Changed

- `Verdict::and` XORs both codes with a constant first, on every architecture with assembly, so that
  no register and no word of the stack holds a code as it came and no comparison takes a pass code
  that a caller left for a pass, and makes each difference by subtraction, so that the difference of
  a failed code is no XOR of what failures change in the parts. It changes the code last by an
  instruction that reads no other register, so that a pass code that comes into a code made zero or
  all ones by an XOR comes out changed: on RISC-V it XORs it with a constant, by `xori`, on x86-64
  and 32-bit x86 by `xor eax, imm32`, on AArch64 by `eor w0, w0, #imm`, on PowerPC 64 by `xori` and
  `xoris` and on s390x by `xilf`, and on 32-bit Arm, where an XOR with a constant needs a register,
  which a flipped bit makes one that the caller left, it reverses its bytes, by `rev r0, r0`. Part 0
  holds the constant or the reverse. So on 32-bit Arm the code of a failure is now the pass code
  XORed with what its failures change with its bytes reversed, as many bits from the pass code as
  before, where the other architectures return the pass code XORed with what they change. Each
  comparison of a code takes a copy made by an XOR of its own from the register that the code came
  in, so that a fault on one reaches one comparison (32-bit x86, which compares each code from its
  argument slot three times, XORs the slots in place), and on 32-bit Arm it uses r0 to r3 alone and
  calls nothing, so that it saves no register of the caller and pops nothing. The simulation runs
  32-bit Arm and RISC-V alone, so the other architectures follow by analogy, with the native
  campaign's single faults as their check. What the pairs of faults found in 0.2.6, on the Cortex-M
  and RV32: what was built made zero and a register of a later XOR turned into one that held a pass
  code (26 of the 56 pairs on the Cortex-M, most on RV32), a `push` that saved a register more and a
  `pop` that loaded it into r0 (24 on the Cortex-M), a skipped mask with its AND turned into an XOR,
  and on RV32 the difference of a failed code moved into a part of the other, both of which
  cancelled the failures of a verdict, and two skips that left the caller's pass code in the copies
  of the first code.
- `eq_slices` on 32-bit Arm leaves in r1 to r3, before its return, three values that are no length
  or address that a caller would pass, each checked against a bound, keeps the return address in r12
  as well and compares it with the one that its prologue stored, and traps on a failed check, with
  no branch of its end taken when nothing failed: a flipped bit of the return address, where the
  prologue stored it or where the `pop` loads it, sent the return back into the caller, before its
  call, and a second fault in its moves into r1 to r3, or in the `movs r0, #0` of unequal lengths,
  made that call again with two empty strings or with one string twice (16 of the 21 pairs that
  passed it on the Cortex-M0). Before release a check of equality was one flipped bit from a
  subtraction that zeroed its register and passed it, and a branch over a trap, taken when a check
  held, one flipped bit from a jump back into the loops. Its loops load the bytes of the two strings
  into registers that hold two different values that no byte is, so that two loads that faults turn
  into stores write two different bytes, and its first loop writes them again at the end of each
  pass, so that a skip leaves no byte of the pass before there. On 32-bit Arm its code is
  complemented last, by `mvns r0, r0`, which reads r0 alone and suffices here, since its later XORs
  read its own registers and not those that the caller left, and on the other architectures it is
  XORed with a constant, as the combination's. The spare words of its pool hold zero, where they
  held the complement of the pass code, which the complement would make the pass code after an XOR
  that a flipped bit makes a load. On RV32 it zeroes the words of its frame that a flipped bit 15
  makes a compressed store of zero load into the pointer of `b` twice. The pairs that pass it fell
  from 21 of 362,784,995 on the Cortex-M0, 5 on the M3, M4 and M33 and 10 of 751,960,956 on RV32 to
  none of 422,990,482 and of 758,607,618, and those of unequal lengths from 16 on the Cortex-M0 and
  8 on RV32 to none.
- `ctgrind::asmcheck_mark`, which the hooks call in a build with
  `--cfg side_channel_toolkit_asmcheck`, is exported on Windows and Apple's systems, as
  `side_channel_toolkit_asmcheck_mark_` and the major and minor version, and `asmcheck` knows it by
  that name: a library of MSVC, which names only its exports, and one stripped of its local symbols
  name it too, where up to 0.2.6 a declassified value stayed secret. An ELF library would call an
  exported function through its global offset table, so there the mark keeps the crate's own symbol,
  which a strip removes. The checker reads the mark's flag, a `bool`, in the low byte of its
  register, as both calling conventions of x86-64 pass it: on Windows LLVM wrote `mov r8b, 1` over
  the third argument, and the mark, which looked at the whole register, made the declassified bytes
  secret (found in a library of MinGW, before release). CI checks the declassification on Windows
  again.
- `asmcheck` finds the functions of a Mach-O file in its load command `LC_FUNCTION_STARTS` and those
  of an ELF file in its descriptions of frames (`.eh_frame`), which a strip of the symbols keeps,
  and follows a call into code that nothing names, such as a naked function of a stripped ELF file,
  to the next function that something does, as in a Windows image. Up to 0.2.6 the checker did not
  follow the calls of a stripped file into its own functions, and missed what those leaked. Not on
  32-bit Arm, whose stripped files keep no mark of A32 or Thumb. CI checks a stripped copy of the
  probes on Linux and macOS.
- `asmcheck` ends a path at a `udf` of 32-bit Arm, which traps, and decodes it in A32, where
  yaxpeax-arm does not: a reachable `udf` was bytes that do not decode in A32, such as the trap that
  each check of the epilogue of `fault::arm::eq_slices` skips, or LLVM's own trap, `0xe7ffdefe`
  (found by CI's check of the probes library of A32, run before the push), and in Thumb the path
  went on past it.

## [0.2.6] - 2026-12-20

`asmcheck` reads the PE and COFF files of Windows, the vector extension of RISC-V, the calls of the
C library through the procedure linkage table of 32-bit Arm and RISC-V, and the floating-point and
vector registers of 32-bit Arm apart. It reads `ctgrind::declassify` in a build with
`--cfg side_channel_toolkit_asmcheck`, ends a path at a call of a panic, and takes the number of
states that it keeps apart as an option. `fault`'s campaign on the processor runs on 32-bit Arm's
A32 too, in a virtual machine on AArch64, and both campaigns now start each function with what a
caller could leave below the stack pointer as well. They found single faults in the assembly of
0.2.5 that make a check pass, or make whether the release crashes or what it writes depend on the
secret, on 32-bit Arm, RV32, x86-64, 32-bit x86 and s390x, all fixed here (below). The comparison is
assembly on AArch64 too. Two faults in one run are measured in the simulation, every pair at two
instructions of the comparison and the combination: with the two checks of 0.2.5 about one pair in
10,000 made the comparison pass, and two skips were enough. So the comparison makes a third check
now, the combination compares each code a third time, and six changes followed from the pairs that
still passed: on the Cortex-M0 21 of 362,784,995 pairs make the comparison pass, one in 17 million,
and no two skips do.

### Added

- `asmcheck` reads the PE files of Windows and their COFF objects, x86-64 and AArch64: the functions
  of an image are those that it exports and those of its table of exceptions (`.pdata`), named by
  their addresses where nothing else names them, which is all an image of MSVC gives, and its calls
  of `memcpy`, `memmove`, `memset` and `bzero` go through the import address table, directly or
  through a thunk. A call of the probe of the stack (`__chkstk`, `___chkstk_ms`) keeps every
  register but r10 and r11 (x16 and x17 on AArch64), so that the frame stays exact: the checker
  knows it by name, or in an image without names by the code that calls it, and follows the
  subtraction of the size in a register from the stack pointer. The checker takes x86-64 code in a
  PE or COFF file to follow the calling convention of Windows. The probes passed as DLLs of
  MinGW-w64, with their symbols and stripped of them, and as COFF objects for
  `x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc`, and CI checks them as a DLL of MSVC on its
  Windows runner.
- `asmcheck` reads the vector extension of RISC-V (V): `vsetvli` and its kin, the loads and stores
  of every addressing (unit stride, strided, indexed, segments, first faulting, whole registers),
  and the arithmetic. A vector load or store whose base, stride, indices, mask or number of elements
  (vl) is secret is a finding, and so is a vector division of a secret. Each vector register is
  secret or not as a whole, and an operation writes the group that `vsetvli` set. The probes passed
  when built for the SpacemiT X60 (`-C target-cpu=spacemit-x60`), where LLVM uses vector
  instructions, and 0.2.5 failed 3 of them.
- `asmcheck` reads the procedure linkage tables of 32-bit Arm and RISC-V, the A32 entries that GNU
  ld and LLD write and the Thumb stubs before them, so that a library's calls of `memcpy`,
  `memmove`, `memset` and `bzero` are known there too: the copies and fills through the C library in
  the probe libraries of 32-bit Arm and RISC-V 64 Linux, which 0.2.5 reported, pass now.
- Declassification for `asmcheck`: in a build with `--cfg side_channel_toolkit_asmcheck`,
  `ctgrind::secret`, `ctgrind::public` and `ctgrind::declassify` call `ctgrind::asmcheck_mark`,
  which does nothing at run time, and the checker makes the bytes that it names public or secret
  where they lie on the stack. A branch on a verdict that `ctgrind::declassify` revealed is no
  finding then. The checker knows the mark by its name, so it needs a file that names it: in a
  library of MSVC, which names only its exports, or a stripped one, a declassified value stays
  secret, and CI checks the declassification on Linux and macOS.
- `asmcheck::Options` and `asmcheck::check_object_with`, and `--states N` of `ct-asmcheck`: the most
  states that the analysis keeps apart at the head of a block (4,096 by default) and 16 times that
  in a function. 16,384 let the drawing of a shuffled order of 128 stay clean in the probe libraries
  of 32-bit Arm Linux.
- `tests/fault_native.rs` runs on 32-bit Arm, as the A32 code of its Linux in a 32-bit process on
  AArch64, whose kernel steps it, in a virtual machine (`scripts/fault-native-vm.sh
  armv7-unknown-linux-gnueabihf`), and the fault-vm workflow runs it in 16 shards.
- Both campaigns start each function with what an earlier call could leave below the stack pointer,
  where a store that a fault turns into a load reads: the 512 bytes below it on the processor, the
  128 words in the simulation, hold the same values as the registers. The registers of the
  comparison may hold the pass code too.
- On the processor the release runs with the secret in the vector registers of VMX and VSX on
  PowerPC 64 and of the vector facility on s390x as well.
- `pairs_of_faults_in_the_comparison_and_the_combination_of_verdicts` in `tests/leakage.rs` measures
  two faults in one run: every pair of single faults at two instructions of `fault::eq_slices` and
  `Verdict::and` with `SIDE_CHANNEL_TOOLKIT_PAIRS=all`, in as many threads as
  `SIDE_CHANNEL_TOOLKIT_THREADS` says, and a sample of 2,000 pairs a case in CI, and prints up to 40
  of the pairs that pass for each pair of models. It asserts nothing: the countermeasures are made
  for one fault in a run.
- `scripts/asmcheck-library.sh` builds the probes of `examples/asmcheck_probes.rs` into a library of
  32-bit Arm or RISC-V 64 Linux and checks it with both back ends, in CI's cross job. CI checks the
  probes on Windows, as COFF objects of Windows and of RISC-V 64 with the vector extension, and with
  `--cfg side_channel_toolkit_asmcheck`.

### Changed

- `eq_slices` compares in three loops, each with copies of its own of both pointers and both
  lengths, and its code is made of six parts, and `Verdict::and` compares each code three times,
  from its register and from two copies, each time with a salt of its own, in the assembly of every
  architecture and in the compiled code. With two checks, one fault in each made unequal strings
  pass under about one pair in 10,000 of every pair of faults at two instructions in the simulation,
  and the combination under one in 4,000 to 8,000. With the third check and the six changes below,
  21 of 362,784,995 pairs make the comparison pass on the Cortex-M0, 5 on the M3, M4 and M33 and 10
  of 751,960,956 on RV32, and 38 and 18 of 17,675,253 the combination on every Cortex-M
  (docs/testing.md). What is left on the Cortex-M sends the return back into the caller, makes a
  load of the first loop a store over a string, saves one word more in a push of the prologue and
  loads it into the code with the pop of the epilogue, or makes the code zero and the last XOR take
  a register that holds a pass code. The parts and what a failure changes in them are new constants,
  every set of failed checks 14 bits or more from the pass code: the codes of failures differ from
  those of 0.2.5, and the pass code is the same. The comparison takes about half as long again. On
  32-bit Arm and RISC-V the combination makes each mask in the register of its difference, and on
  32-bit Arm clears r1 once the comparison of the second code from it is made: a skip left the
  difference of a failed code with the pass code in a part, which cancelled the failures of the
  first verdict, since the combination's parts are those of the comparison (165 of 18,184,148 pairs
  on the Cortex-M0 before). On RV32 and RISC-V 64 it keeps the word at 12(sp) zero, which a flipped
  bit 0 of an `xor` from an even register loads (`c.lwsp`): a first version put the third copy of
  the second code there and passed under one fault (before release).
- Six changes after the pairs of faults that still made the comparison or the combination pass with
  the third check. The registers that hold a code or a copy of one are cleared once its comparison
  is made, and the second and third checks of the comparison load their pointers and length into
  registers other than those of the arguments, on RISC-V, AArch64, x86-64, PowerPC 64 and s390x:
  32-bit x86 loads each argument for each check from the stack, and the Thumb-1 code of 32-bit Arm
  has no registers to spare. The constants of the parts are immediates on RISC-V, and on 32-bit Arm
  loads relative to the program counter from a pool of the function's own, where the words of the
  failures lie 3 words apart, so that a flipped bit of the offset of a load takes no failure for
  another. On 32-bit Arm the comparison and the combination are naked functions, with traps (`udf`)
  around them. On RISC-V the comparison writes the parts of a failure into its frame before it
  compares the lengths, and the end, where unequal lengths branch, XORs those words, and each XOR
  into the code of the combination reads the code as its second source, so that a flipped bit 0
  makes it a store into the frame (`c.swsp`), not a load (`c.lwsp`). The pairs that make the
  comparison pass fell from 245 of 378,750,607 to 5 of 362,784,995 on the M3, M4 and M33 and from
  144 of 680,764,189 to 10 of 751,960,956 on RV32, those of the combination from 200 and 124 of
  18,830,845 to 38 and 18 of 17,675,253 on the M3, M4 and M33 and from 475 and 346 of 27,575,561 to
  67 and 8 of 35,093,176 on RV32, and no pair of two skips makes the combination pass on Thumb-2,
  where 39 and 6 of 36,045 did.
- `eq_slices` is assembly on AArch64 (`src/fault/aarch64.rs`). The compiled comparison withstood the
  campaigns, but only as one compiler made it. Its first version kept the parts of the code in a
  table, and a flipped bit 28 made a load of one part a load of a pair that took another one, so
  that the changes of two failures cancelled out (its campaign in a virtual machine, before
  release): the parts are immediates.
- On 32-bit Arm the comparison and the combination make the copies of their arguments by moves into
  other registers and store those, so that a store that a fault turns into a load writes the copies
  alone, and so does the comparison on AArch64, into registers whose numbers differ from those of
  the arguments in two bits or more.
- On s390x the release is a function of its own in assembly, none of whose instructions starts with
  a byte one bit from the first byte of a vector instruction, and its clears are `xr` and `xgr`.
- On RV32 and RISC-V 64 the comparison and the combination write zero to each word of their frames
  before anything else there, and so does the comparison on s390x.
- On x86-64 and 32-bit x86 the failure path of the comparison writes its result with `xor eax, eax`,
  after zeroing the registers that hold what the caller left, rather than with `mov eax` and the
  failure code.
- `asmcheck` keeps the floating-point and vector registers of 32-bit Arm apart, by halves of 4
  bytes, with the flags of the unit: up to 0.2.5 the unit was one register, and the first secret in
  it made every value that went through it secret.
- `asmcheck` ends a path at a call of a function that does not return, the panics, aborts and
  failures of indexing, `unwrap`, `expect`, allocation and capacity of the standard library: the
  `swap_slices` of `u128` on 32-bit Arm, whose callee's failure path the checker followed into the
  code of the panic, passes now. Words of the stack that hold no address stay so after the stack
  escapes to a callee.
- `ct_leaky_mask_branch_on_share` in `examples/asmcheck_probes.rs` stores only for one value of the
  share: the selection of one of two values that it made up to 0.2.5 became `moveq` and `movne` on
  32-bit Arm, no branch to report. `ct_probe_declassified_branch` is a probe of the
  declassification.
- `object` is built with its PE and COFF readers.

### Fixed

- On the Cortex-M0, M3, M4 and M33, `eq_slices` passed under one flipped bit when the caller had
  left the pass code in r5: the failure path for unequal lengths loaded the failure code by
  `mov r0, r12`, one bit from `mov r0, sp`, and the load after it then read the word where the
  prologue saved r5. It returns zero there now.
- On RV32 and the Hazard3, `Verdict::and` passed under one flipped bit when an earlier call had left
  the pass code on the stack below the stack pointer: the last instruction that writes the code,
  `xor a0, a0, t0`, is one bit from `c.lwsp a0, 12(sp)`, a load of a word of its frame.
- On 32-bit Arm Linux (A32), `eq_slices` passed under one flipped bit: bit 20 makes its first
  instruction, `push {r0-r3}`, a `stmdb`, the `ldmdb` that loads all four arguments from below the
  stack pointer, where two empty strings, or the pointers of another comparison, compare equal. And
  whether `release` crashed, and what it wrote, depended on the secret under one flipped bit 26,
  which makes an addition a load (`adds r0, r0, #1` into `ldr r0, [r0], r1`, and `adds r3, r1, r3`
  into `ldr r3, [r1], #3`), so that a pointer or the end of the loop came from the secret. The
  pointers step by a register now, and the end is `adds r3, r3, r1`, which a flipped bit 26 makes a
  load from the length. And `Verdict::and` passed under a flipped bit 4 of the return address that
  its prologue saved, which sent the caller back before its call, made again with the second code, a
  pass, that r1 still held: it clears r1 now, as it did on the other architectures.
- On x86-64 and 32-bit x86, `eq_slices` passed under one flipped bit when the caller had left the
  pass code in ebx: the failure path's `mov eax`, with the failure code, was one bit from a `cmp`
  after which the code's bytes decoded as `xchg eax, ebx`.
- On s390x, whether `release` crashed depended on the secret under one flipped bit with the secret
  in the vector registers: bit 6 makes `lhi %r8, 0` the vector gather `vgeg`, through a vector
  register.

## [0.2.5] - 2026-12-18

`fault`'s campaigns now test what a caller leaves in its registers: both the simulation and the
campaign on the processor, which runs on six Linux architectures, four of them in virtual machines
under QEMU, start each function with the pass code of another verdict, or the pointers and lengths
of both strings, in the registers that hold no argument, and the release with the secret in the
vector registers. They found single faults that let the secret out or make a check pass in the
assembly of 0.2.4 on 32-bit Arm, x86-64 and AArch64, all fixed here (below), and in the compiled
comparison of x86-64, which is assembly now. All three countermeasures are assembly on RISC-V 64,
PowerPC 64, s390x and 32-bit x86 too, and the combination and the release on RV32. `wipe::Bytes`
gives a `Secret` of a byte array the fast wipe, and `wipe` is inlined. `wipe_stack` makes no call
while it writes the stack, so that no frame of its own stays below the bytes that it overwrote: in
0.2.3 and 0.2.4 it left 32 bytes of saved registers there on AArch64, which failed voleith's check
of its stack on macOS. `asmcheck` follows the calls of an object file and places what a callee
writes on its caller's stack, which removes false findings after calls, keeps loops in loops exact
enough for the drawing of a shuffled order of 128, and knows the fills and copies of the C library
in a library or an executable. It had two gaps where it missed branches on secrets, both fixed
here: on RISC-V behind a comparison of an address on the stack that it did not know exactly, and
on x86-64 behind a fill over a word whose value it knew. The minimum supported Rust version is
1.95.

### Added

- `wipe::Bytes<N>`, a byte array whose `Zeroize` is `wipe`, so that a `Secret<Bytes<N>>` is wiped
  with `memset` and the block that keeps the writes, where `zeroize` writes a `[u8; N]` one byte at
  a time.
- `leakage::Program::set_poison`: the registers that hold no argument of a function get the given
  values when a call reaches it, and the ones that a call preserves come back at its return, so
  that a campaign of faults sees what a fault does with what a caller left there.
- `tests/fault_native.rs` flips a flag before any instruction, which reaches the conditions of
  `cmov`, `setcc`, `csel`, `cset`, `isel`, `adc` and `sbb`, and a bit of a value that an
  instruction loads or stores, from its decoded memory operands. The registers that an instruction
  writes come from its operands too, as a failed release stores zeros over zeros. The campaign
  runs on 32-bit x86, natively, and on RISC-V 64, PowerPC 64, s390x and AArch64 in virtual machines
  under QEMU (`scripts/fault-native-vm.sh`), whose user mode has no `ptrace`: Debian's kernel and
  busybox in an initramfs, several machines side by side, each with a share of the faults
  (`FAULT_NATIVE_SHARD`). A workflow, `fault-vm.yml`, runs RISC-V 64, PowerPC 64 and s390x in 16
  shards on each change of the countermeasures and each Monday.
- Both campaigns start each countermeasure with what a caller could leave in the registers that
  hold no argument: the pass code for the combination and the release, and the addresses and
  lengths of both strings for the comparison, rotated over the cases so that each register holds
  each. On the processor the floating-point and vector registers hold the secret of the run for
  the release. Up to 0.2.4 those registers were zero or what the code of the test left there, and
  zero, a code that fails and a pointer that faults, hides what a fault makes of them.
- The release runs with a third secret, whose first 8 bytes are an address in the guard after the
  output and whose last 8 are zero: a pointer that a fault makes of the secret writes into the
  guard with it alone, and a branch on whether a byte is zero is taken with it alone.
- The strings of the comparison on the processor lie in one buffer, with a copy of the other string
  at each place one bit, from bit 4 to bit 12, from either, so that a fault that flips a bit of a
  pointer makes it read the other string. Up to 0.2.4 they were two statics wherever the linker put
  them, and the 4 faults in each case that made the compiled comparison of 32-bit x86 pass showed
  in one build and not in the next.
- The child of each run on the processor closes its file descriptors and runs in the strict mode of
  seccomp, and its end is a breakpoint, so that a fault that sends it back into the code of the
  test cannot fork, signal or write as the test would. A fault whose three runs of the release do
  not all crash or all end runs again once, so that a busy machine that keeps a run past its alarm
  makes no crash that depends on the secret.
- The campaign runs each fault to its instruction at full speed, through a breakpoint there, and
  runs its faults in processes rather than threads: the forks of the threads of one process waited
  for each other on its memory map, which held a campaign to two or three processors. On a 64-core
  EPYC the combination, the release and the comparison now take 1, 3 and 13 seconds, where they
  took 24, 88 and 463.
- `tests/fault_native.rs` takes `FAULT_NATIVE_WORKERS` for its number of workers, and
  `scripts/fault-native-vm.sh` takes `WORKERS`, `TCG` (QEMU's threading of its translated code)
  and `LOGLEVEL` (the kernel's on the console), for runs of machines with more than one processor.
  Such runs found that on s390x a forked child dies of a segmentation fault before it runs
  whenever the machine runs more than one process at a time, with two processors and one worker,
  with one processor and two workers, and with QEMU's single thread too, which keeps CI's machines
  at one processor (`docs/testing.md`). RISC-V 64 and PowerPC 64 ran through with two.
- `asmcheck` knows `memcpy`, `memmove`, `memset` and `bzero` of the C library in a library or an
  executable, called through a stub of Mach-O, an entry of the procedure linkage table of x86-64 or
  AArch64 ELF, or a slot of the global offset table: it reads their names from the imports, and
  reports a fill or a copy of a secret length or at a secret address as in an object file. Up to
  0.2.4 such a call was one that it does not follow, a finding. The probes copy and fill through
  the C library with a public length, and twins of a secret length must be found
  (`examples/asmcheck_probes.rs`), on macOS and on x86-64 Linux, where the compiler jumps to
  `memcpy` through the global offset table.
- `scripts/timing-ci-logs.py` reads the statistics of the timing self-test from CI's logs through
  GitHub's API. Of 7,077 clean tests and controls in 54 runs from 3 December on, 7 flagged, all
  before 14 December, and the control of `lt_slices` on arm64 Linux, a false alarm of unknown
  cause in 0.1.6, flagged in none of its 92 runs since 0.1.7, which most likely removed it
  (`docs/timing.md`).

### Changed

- The minimum supported Rust version is 1.95, the first with stable inline assembly on PowerPC.
  The countermeasures of `fault` on x86 and x86-64 and the release on 32-bit Arm are naked
  functions, which need 1.88.
- `eq_slices`, `Verdict::and` and `release` are assembly on 32-bit x86 (`src/fault/x86.rs`):
  functions of their own that take their arguments on the stack and load each of them once for
  each check, from offsets that differ in two bits or more, into a register that is zero before.
  Their compiled code lost to the native campaign: a flipped bit of the offset of the load of the
  first code of the combination made it load the second (3 faults), and the comparison loaded each
  pointer once for both checks, so that a flipped bit of it made both read the other string (4
  faults in each case, in a build where the linker had put the second string one bit from the
  first, and 38 to 47 with the strings and registers of 0.2.5). A first version of the assembly
  loaded the arguments into registers that held what the caller left there, and a flipped bit that
  turned the load of the pointer of the second string into a store of its register, with the
  pointer of the first string left in it, made both checks compare the first with itself.
- `eq_slices`, `Verdict::and` and `release` are assembly on RISC-V 64, PowerPC 64 and s390x
  (`src/fault/riscv64.rs`, `src/fault/powerpc64.rs`, `src/fault/s390x.rs`), made as on RV32 and
  x86-64. The pointers of their releases move by an addition of a register that holds 1, since `la`
  on s390x and `addi` on PowerPC and RISC-V are one bit from a load into the pointer (15 faults on
  s390x), and PowerPC's loads zero into f8, since `stb` is one bit from `stfd`, which stored what
  the caller left there (16 faults, one for each byte, with the secret in it). The compiled
  combinations passed under 1 and 1 faults on RISC-V 64, 7, 8 and 2 on PowerPC 64, and 2, 3 and 1 on
  s390x, and the compiled releases let the secret out under 68 faults on RISC-V 64 and 109 on
  PowerPC 64. The comparison on PowerPC 64 fills the places of its copies with odd numbers first:
  each `std` of an argument is one bit from `lmw`, which loaded what the stack held into that
  register and every one after it, the stores after it copied that into the other places, and both
  checks compared the same, which passed when the stack made two equal lengths (one fault in each
  case, in the first run of the workflow).
- `Verdict::and` and `release` are assembly on RV32 (`src/fault/riscv.rs`), as on 32-bit Arm:
  their compiled code passed the simulation, which another compiler could change. The loop of the
  release has no compressed instructions, since `c.and` is one bit from `c.beqz`, a branch on
  whether a byte of the secret is zero (10 faults), and the combination clears the registers of its
  copies first.
- `eq_slices` is assembly on x86-64 (`src/fault/x86_64.rs`), a naked function that pushes the four
  arguments, the copies of its second check, before anything else, and leaves two lengths that
  differ in the registers of the arguments.
- `asmcheck` keeps loops in loops more exact (`src/asmcheck/blocks.rs`). With more states at a head
  of a block than it keeps apart (4,096), the states there no longer stay apart by the registers
  and words that take the most values, dropped one by one, those that the head kept before last,
  where up to 0.2.4 they stayed apart by their addresses alone and then joined into one. A loop
  whose passes joined ends where its comparison says: an address on the stack of several compared
  with an exact one narrows to those that let the branch go each way, on x86-64, AArch64 and 32-bit
  Arm as on RISC-V, and so does a counter of several values compared with a bound of one, in
  either order. It keeps up to 128 values of a register or a word and ranges of up to 256
  addresses, where it kept 64 of each. A fill or a copy of the runtime of a length that it knows,
  up to 4 KiB, writes exactly its bytes and carries the secrets and addresses that it copies, where
  it wrote from its start up. With these the drawing of a shuffled order of 128 has no finding on
  x86-64, AArch64, Cortex-M0, Cortex-M4, RV32 and RV64, where 0.2.4 found some for the orders of
  64 and 128 on all but RISC-V, and for 32 on x86-64. The probes have the orders of 64 and 128
  (`examples/asmcheck_probes.rs`). Which registers and words a head drops is a choice that keeps
  the probes clean, not a rule: a head with too many states may still lose what its loop needed.
  The analysis keeps the blocks that ran through an instruction by their heads, not by each of
  their states, which brought the memory of the checker of the probes of 32-bit Arm from about
  120 MB to 55 MB. On an Apple M4 the drawings of the orders of 16 to 128 take 1 s on x86-64 and
  AArch64 (4 minutes on x86-64 with 0.2.4), 16 s on Cortex-M0, 20 s on Cortex-M4 and 31 s on RV32,
  with up to 690 MB, most of it for the order of 128.
- `wipe` is inlined into its caller, so that a wipe of a length that the caller knows, such as of a
  key in an array, becomes a few stores: 2.3 ns for 32 bytes on an Apple M4, where the call took
  2.75 ns. The test that the compiler keeps the writes of `wipe` now runs on such a wipe without
  LTO too, and still fails if neither the block nor the fence follows the writes.

### Fixed

- `wipe::wipe_stack` left a frame of its own below the stack that it overwrote, in 0.2.3 and
  0.2.4: the function that writes the area called the fill out of line, and the fill, which calls
  `memset`, saved x19, x20, a frame pointer and its return address in the 32 bytes below the area
  on AArch64, the first two holding what the code that called `wipe_stack` kept in them. voleith's
  check of its stack, which wants the bytes below the frames of a proof clean after its wipe, found
  8 of them inside its window and failed on macOS (134 cases on an Apple M4). The function writes
  the area with a block of assembly of its own now and makes no call: one `rep stosb` on x86 and
  x86-64, pairs of words on AArch64, and on 32-bit Arm, RISC-V and s390x single bytes up to an
  aligned address, words, then single bytes, and volatile writes elsewhere, of a word that its
  callers pass as a constant, since a word made from the byte is a multiplication, which Cortex-M0
  makes a call of `__aeabi_lmul`. With `memset` called from the function itself, x86-64 left 16
  bytes (macOS under Rosetta). On x86 and x86-64 the area is a whole number of 16 bytes: the
  compiler made the frame of a smaller area with a push of a register, which left bytes of the
  caller's `rax` beside an area of up to 7 bytes on Windows and of `eax` beside one of up to 3 on
  x86. A unit test checks that every byte of the area holds the fill and that nothing below it
  changed, for 10 lengths from 1 to 24,576 bytes, `scripts/stack-wipe-calls.sh` checks the code for
  calls on 16 targets in CI's job `probes`, and voleith's check passes with this on the M4. A wipe
  of 24 KiB of stack takes 0.33 µs on an Apple M4 and 0.31 µs on an AMD EPYC Milan, where 0.2.4's
  took 0.31 and 0.27 µs with `memset`. `stack_depth` paints with the same function.
- `asmcheck` reported false findings after a call that got an address on the stack: it took the
  stack from that address up as written by the callee with a secret, and after one such call every
  later call as one that writes anywhere, so that an address spilled across the calls loaded back
  as secret and every access through it was a finding. It now follows the callee with the exact
  addresses on the stack that the caller passes moved to a region of their own, which holds what
  the caller knows of its stack, and places again what the callee wrote there, the bytes, secret or
  not, and the addresses that it left. A call that it does not follow, one that gets an address
  not known exactly, and one whose callee writes above its frame at a place not known exactly keep
  the old rule. In an object file it reported every call into a function of the same file as one
  that it does not follow, which kept the probes of the masking modulo q, whose functions stay out
  of line there, off 32-bit Arm: it follows the call that the relocation names, and the probes run
  on 32-bit Arm. Both sets of probes have a callee that writes a secret into an array on the
  caller's stack, a twin that loads at an index from that word, which must be reported, and a
  probe that loads at an index from another word of the array, which 0.2.4 reported and which must
  not be.
- On 32-bit Arm `asmcheck` lost the stack pointer in a function whose frame is larger than Thumb-1's
  `sub sp` can make, which adds a word of a literal pool to `sp`: it read only that the word was
  constant data, not its value, so that every place on the stack became unknown and a store of a
  secret made the whole stack secret. It reads the value of a word of a literal pool in the
  function's code that no relocation names. With that, and with 4 times the states that it keeps
  apart (4,096 at a head of a block and 65,536 in a function), the drawing of a shuffled order of
  64 has no finding on any of the object targets, a probe now, where up to 0.2.4 it had none for
  32. The checker of the probes of the Cortex-M0 takes 2.8 s on an Apple M4.
- On RISC-V `asmcheck` dropped both edges of a `beq` or `bne` that compared an address on the
  stack that it knew from below only, or not at all, with an exact one, from 0.1.11 on: what
  followed on either edge went unchecked, so that branches on secrets there had no finding. Such
  an address stays as it is on each edge now, and a test has a branch on a secret on both
  (`tests/asmcheck.rs`).
- On x86-64 `asmcheck` kept what it knew of the values of the words on the stack that a call of
  `memset` or `memcpy` overwrote, from 0.1.11 on, so that a branch on such a word could go one way
  only in its eyes, and the code on the other edge went unchecked. A fill or a copy forgets the
  values of the words that it writes, as on the other architectures, and a unit test has a branch
  on a secret behind such a word.
- On AArch64 `asmcheck` took a register into which `mov` copied an address on the stack as one
  that may point anywhere: yaxpeax-arm gives `mov x19, x0` as `orr x19, xzr, x0, lsl #0`, a shifted
  register, which its rule for moves did not read. A secret stored through it made the whole stack
  secret, which gave false findings, in the drawing of a shuffled order of 128 out of line among
  them. A test has such a move (`tests/asmcheck.rs`).
- On 32-bit Arm, `release` let the secret out under one flipped bit when the caller left the pass
  code of another verdict in r8: the compiler moved the code into the register of the block with
  `mov r3, r0`, which the bit made `mov r3, r8`, and all four masks opened, in the simulation of
  each of the four Arm builds. It is a function of its own in assembly now, which makes the copies
  of the code from r0, where it arrives.
- On AArch64, `release` let the secret out under a flipped bit of its store of each byte when the
  caller left bytes of the secret in v0, as a copy with vector instructions does: bit 26 of `strb
  w0` selects a vector register, and `str b0` stored the byte of v0 in place of the masked byte.
  The release zeroes v0 first.
- On x86-64, `Verdict::and` passed with a failed first verdict, and with a failed second one, under
  one flipped bit each when the caller left the pass code in r8 or r9: a flipped bit of the opcode
  turned the copy `mov r8d, edi` around, into `mov edi, r8d`, which wrote it over the code and made
  no copy. The registers of the copies are zero first.
- On x86-64, the compiled `eq_slices` passed under 3 flipped bits when the caller left the pointer
  of one string in a register: they turned a copy of a pointer around, or redirected it, so that
  both checks compared a string with itself. It is assembly now.
- On x86-64, whether a run of `release` crashed depended on the secret under 4 flipped bits: its
  load of a byte, `movzx eax, byte ptr [rsi]`, is one bit from `lfs` and `lss`, which load a segment
  register from the secret. It loads the bytes with `lodsb`.
- `tests/fault_native.rs` checks that `fork` succeeded and never signals a pid of zero or below,
  and each traced child has a process group of its own. A fault that sent a child back into the
  code of the test after the fork, where its pid is zero, could kill the whole process group of
  the test, and a failed fork every process that the user may signal: a campaign on 32-bit x86 was
  killed partway twice, and completes with these checks. The run without a fault has no alarm,
  and the others wait `FAULT_NATIVE_ALARM` seconds, 5 by default, so that a slow machine does not
  end a run that a fault made bad as a hang.

## [0.2.4] - 2026-12-18

`fault` has a campaign of every single fault on x86-64 and AArch64, run on the processor itself,
and its combination and release are assembly there: the compiled combination did not withstand it
on either, nor the compiled release on x86-64.
The release also keeps what it writes past its output independent of the secret, which a guard in
both campaigns now checks and which the compiled release of 0.2.3 did not on the M3, M4 and M33.
`wipe` has a test in CI that fails if the compiler drops its writes, and the docs of `Secret`
give what its wipe through `zeroize` costs and how a type of one's own gets the fast one. The
batch of a coarse clock stays at about 600 steps: on GitHub's macOS runners a batch of 50 steps
still flagged a constant-time target with the random start of 0.2.3, and controls flagged too,
for a cause not found. Two statements of 0.2.3 are corrected.

### Added

- `tests/fault_native.rs`, a campaign of every single fault on x86-64 and AArch64 Linux, on the
  processor itself. A child that the test traces with `ptrace` runs `eq_slices`, `Verdict::and` or
  `release`, and the test steps it to each instruction in turn and skips one to three
  instructions, flips a bit of the instruction or of a register that it writes, resets that
  register to zero or sets it to all ones, or takes a conditional branch the other way, the models
  of the simulation but the flipped bits of loads and stores. The release runs with two secrets
  that differ in every bit, and neither its output, nor 512 bytes after it, nor whether the run
  crashes may differ between the two. A job of CI runs it on GitHub's ubuntu-latest and
  ubuntu-24.04-arm runners, and measures the compiled combination and release for comparison.
- The same guard after the output in the release's campaign of the simulation.
- Unit tests, in assembly where there is some, of the combination of every pair of the pass code,
  its complement, zero, all ones, every code one bit from the pass code and every code of the
  parts, and of the release of each of those codes at every length up to 40 and at 255.
- A test that the compiler keeps the writes of `wipe` where it drops plain ones. A function holds
  a key in an array that it passes to another function, which keeps no pointer to it, and wipes
  the array before it returns, where nothing reads it again. The key must be gone from the stack,
  and a twin that wipes with plain writes must leave it there, which shows that the build drops
  such writes. CI runs the test on stable in release with fat LTO, which inlines the writes of
  `wipe` into that function. It fails if neither the assembly block nor the compiler fence follows
  the writes, on an Apple M4, on an AMD EPYC Milan under Linux and on x86-64 under Rosetta (rustc
  1.100). Rust 1.85 keeps even the plain writes there, so the test cannot show anything on it.
- The ignored test `wipe_speed` also prints the volatile writes of one element at a time with
  which `zeroize` wipes arrays and vectors.

### Changed

- `Verdict::and` and `fault::release` are assembly on x86-64 and AArch64, after that of 32-bit Arm,
  and `release` is not inlined there. The compiled ones, measured in the portable build that CI runs
  for comparison (rustc 1.100), did not all withstand the native campaign. On x86-64 the combination
  passed under 9 of 13,389 faults, and the release let the secret out under 286 of 58,259, made a
  crash depend on it under 1 and a write past the output under 16: it inverted its four masks with
  one constant in one register, whose flipped bit or reset opened all four. On AArch64 the
  combination passed under 9 of 19,059, by a skip or a flipped bit of its last write into w0, where
  the first code waits on entry, and the release withstood the campaign, 60,114 faults, and is
  assembly all the same. No fault of the campaign makes the assembly pass, or makes the output, a
  crash or a write past the output depend on the secret, on either: 3,305 to 3,701 faults of the
  combination in three cases and 12,015 of the release on x86-64, 4,557 to 4,821 and 13,357 on
  AArch64. The compiled comparison passes its campaigns on both, 33,983 and 33,146 faults for a
  difference in the first byte.
- The docs of `Secret` say that its wipe is the value's own. `zeroize` writes the elements of an
  array or a vector one at a time, which took 42 µs for 164 KB on an Apple M4, where `wipe` took
  1.1 to 1.2 µs (`wipe_speed`, two runs). So a large buffer of plain values is better kept in a
  `SecretVec` or a `Scratch`, and the docs show a type of one's own whose `Zeroize` calls `wipe`,
  which wipes as fast in a `Secret`.
- `docs/timing.md` says which runners of CI the batch of 600 steps of a coarse clock concerns,
  only macOS in the run of 0.2.3, and whether it can shrink to 50 steps now that each
  measurement starts at a random point of a step. On an Apple M4 the self-test passed at 50
  steps with the random start and without it, so the M4 cannot tell. On four of GitHub's macOS
  runners, Apple M1 virtual machines, a million measurements of `Mask::lt` on `u64` flagged at 50
  steps without the random start (|t| up to 34.15) and with it too (up to 7.60, and a control at
  4.98). So the random start weakens the effect there and does not remove it, and the batch stays
  at about 600 steps.
- `docs/timing.md` follows those flags up. In the self-test at 50 steps, controls of `Mask::lt` on
  `u64` flagged as well as clean tests, on cropped statistics only, in 10 of 16 runs at the
  largest batches, so they are false alarms of the procedure on those runners and not a leak. A
  copy of the loop of measurements that changed one part of it at a time did not reproduce them,
  nor did `Test::run` on demand, and their cause was not found. At the batch of about 600 steps,
  which stays, none of 10 runs of the same tests flagged on five runners.

### Fixed

- `fault::release` on x86-64: the compiled release of 0.2.3, the same code in every build, let the
  secret out under 286 of 58,259 single faults of the native campaign. It is assembly now (above).
- `fault::release` on the M3, M4 and M33 wrote past its output at places that depend on the
  secret under 31 flipped bits of instructions each, which neither the output nor a crash showed.
  The assembly keeps each byte in r3, and no register one bit from r3 holds an index or a count:
  the pointers move, and the loop ends at the end of the secret, in r8. In the simulation no single
  fault of any model makes the release write past its output by the secret on any of the six
  builds, and the test asserts it.
- `fault::release` on the Cortex-M0: 55 flips of a bit of an instruction turned an instruction
  into a load or a store through the register that held a byte of the secret, so that whether the
  run crashed depended on the byte, since the Cortex-M0 faults on a word or a halfword at an address
  that is no multiple of its size. On 32-bit Arm the release is now assembly: the four masks of a
  byte are made before the byte is loaded, into a register that then appears in no instruction but
  as the one written or stored, and the release leaves 0, 1, 2 and 3 in r0 to r3, so that a flipped
  bit of its return address, which sends the return into other code, finds no pointer to the secret
  or the output and no equal lengths to compare. In the simulation no single fault of any model
  makes whether a run of it crashes depend on the secret, on any of the six builds, and the test
  asserts it.
- The account of the assembly block of `wipe` in 0.2.3. Its CHANGELOG said that without the block
  the compiler removes the `memset` of an array on the stack that is not read again. In that
  disassembly the compiler had removed the writes of the secret to the array as well, so no
  secret was left behind. In the new test, where an array does hold a secret, the compiler fence
  that follows the writes keeps them on its own too (an Apple M4, rustc 1.100.1), which the
  language does not promise, and the block keeps them by the semantics of inline assembly.
  `docs/testing.md` and `docs/threat-model.md` say so.
- The speedup that 0.2.3 gave for a wipe of 4 KB to 164 KB, two to five times. In its six runs
  of `wipe_speed` it was 2.0 to 2.3 times on the EPYC and 3.8 to 5.7 times on the M4.

## [0.2.3] - 2026-12-17

`wipe` writes with `memset`, followed by a block of inline assembly that the compiler must take as
reading the bytes, and a wipe of 4 KB to 164 KB is two to five times faster (issue #1). `timing`
starts each measurement at a random point of a step of the clock, and CI runs its self-test on
Windows too. The hardened comparison of `fault` is assembly on 32-bit Arm and RV32, and the
combination of verdicts on 32-bit Arm, so that no single fault of the simulation, flips of the bits
of instructions included, makes them pass or `release` leak on the six builds.
`docs/threat-model.md` says, for each module, which attacker it assumes and what it protects and
leaves out.

### Added

- `docs/threat-model.md`: for each module, the attacker it assumes, what it protects, what it
  assumes of the compiler, the hardware and the operating system, what it leaves out, and the
  evidence behind it.
- `timing::Report::step`, `readings_per_step` and `steps`: the step of the clock, how many readings
  saw each value of it, and the steps that a measurement of the warm-up lasted, the median. Each
  line of a report gives them, so that a log shows whether the clock counted as coarse, as CI's
  logs of the self-test now do on every runner.

### Changed

- `timing` starts each measurement at a random point of a step of the clock: it waits for the
  clock to step, then spins for a random part of a step, drawn the same way for both classes. A
  clock rounds a measurement to whole steps, and a measurement that starts at a point of a step
  that depends on its class, as after a preparation that takes longer for one class, gets
  rounded differently for each class. A new unit test simulates that on a machine whose times
  repeat, with a batch of 4,097 calls on a clock of 42 units: its control reports |t| 4,135
  without the random start and passes with it. The effects of one step at the start of a
  measurement that GitHub's runners showed (docs/timing.md) came right after such a preparation,
  but whether this was their cause is not known, so the batch of about 600 steps of a coarse clock
  stays. The cost is up to two steps of the clock a measurement, outside the timed window.
- CI runs the timing self-test on Windows too, and on macOS with 25,000 measurements a test, where
  100,000 took 28 minutes because Apple's coarse counter makes a measurement last about 600 steps.
  Every planted leak still lies far beyond the threshold there (|t| 339 at least at 100,000). A
  comment in the workflow that said noise cannot make a constant-time primitive fail, which the
  docs withdrew in 0.1.9, is gone.
- `wipe` writes with `memset` and then hands the address of the bytes to an empty block of inline
  assembly, which the compiler must take as reading them, where it made volatile writes of eight
  bytes, so that a wipe of 4 KB to 164 KB is two to five times faster (issue #1). Everything that
  wipes goes through it: `wipe_vec`, the drops of `Scratch`, `SecretVec` and `Locked`, what a
  `SecretVec` leaves behind, `wipe_stack` and the paint of `stack_depth`. A wipe of 164 KB, about
  the buffer that a MAYO_5 signature keeps in a `SecretVec`, took 4.7 to 6.1 µs on an Apple M4 and
  3.7 to 3.8 µs on an AMD EPYC Milan, and takes 0.9 to 1.4 µs and 1.8 to 1.9 µs: the medians of 30
  rounds of the new ignored test `wipe_speed`, in four runs on the M4 and two on the EPYC, a
  shared virtual machine under load. Without the block, the compiler removes the `memset` of an
  array on the stack that is not read again, in the disassembly of release builds for AArch64 and
  x86-64 alike, and with it every store stays. No test catches a compiler that drops the wipe:
  the tests pass without the block too. Targets where the crate has no inline assembly, and builds
  for Miri or MemorySanitizer, keep the volatile writes.

### Fixed

- `fault::eq_slices` passed on unequal strings under one or two flips of a bit of an instruction on
  Thumb-2 (Cortex-M3, M4 and M33), and under two on random strings for the Hazard3 build of RV32, in
  the simulation of `leakage`. Compiled code cannot rule out an instruction that a flipped bit
  turns into two that zero both lengths before any copy of them exists, a load turned into a store
  over the byte where the strings differ, or a write of a difference into a pointer of the other
  check. On 32-bit Arm and RV32 the comparison is now assembly: its first instruction on Arm copies
  both pointers and both lengths for the second check at once, and RV32 stores them before anything
  else, each register that a byte is loaded into holds all ones just before, the second check
  takes its copies from memory, and the constants lie where a flipped bit of the offset of a load
  cannot make the failure of one check cancel that of the other. No single fault of any model of
  the simulation makes it pass now, on any of the six builds, and the campaign asserts it, with
  three more cases: random strings, 3 bytes, and 16 bytes against their first 15.
- `fault::Verdict::and` of a passed and a failed verdict passed under one flip of a bit of an
  instruction on Thumb-2: a store of the second code to the stack turned into a load from the slot,
  which still held the pass code of the first. On 32-bit Arm it is now assembly, whose first
  instruction copies both codes to memory and whose code replaces the first verdict in its
  register from the first part on. No single fault of any model makes it pass on the six builds.
- `fault::release` on a failed verdict let the secret into the output under one flip of a bit of an
  instruction on plain RV32, which turned a `lui` into a compressed branch over all four masks. The
  masks are now made again for each byte, from the copies of the verdict, so that no fault of any
  model makes the output depend on the secret on the six builds. Whether a run crashes can still
  depend on a byte of the secret, under a flipped bit that turns an instruction into a load through
  its register: 55 such faults on the Cortex-M0, where 0.2.2 had 25, and none on the other five.
- A new test of the simulation checks that the comparison, the combination and the release run the
  same instructions, take the same conditions and use the same addresses for any bytes, verdicts
  and secrets, on the six builds, which covers their assembly, where the assembly checker reads only
  compiled code of x86-64 and AArch64.

## [0.2.2] - 2026-12-16

`asmcheck` reads the 16-bit `stm` of Thumb right, which it read one word off since 0.1.10, follows
a function that aligns its stack pointer and the copies of a loop counter on every architecture
that it reads, and checks a library of voleith's probes that took it 155 s in 17 s. The probes of
this crate, on the eight targets of CI and in its libraries for x86-64 and AArch64, give the
reports of 0.2.1.

### Fixed

- `asmcheck` put each word that the 16-bit `stm` of Thumb stores 4 bytes above where the
  instruction puts it, since 0.1.10: yaxpeax-arm 0.5 decodes that `stm` as one that adds before it
  stores. A secret stored by it could then load back as public, which could hide a finding, and a
  public word as secret. A version of the conversion to arithmetic shares with three shares whose
  two buffers trade places had 109 findings on the Cortex-M0 with Rust 1.85 for this alone, and
  has none.
- `asmcheck` reported false findings on AArch64, 32-bit Arm and RISC-V in functions that align
  their stack pointer, as rustc 1.100 compiles one with a local aligned to 64 bytes: `and sp, x9,
  #-64` on AArch64, `bfc sp, #0, #6` on A32, `bfc` on a copy of the stack pointer on Thumb-2 and a
  shift right and back left on Thumb-1, `andi sp, sp, -64` on RISC-V. The checker lost the stack
  pointer there, and every load from the stack after it counted as secret: two false findings on
  each of the six targets in a function that spills a public pointer next to a secret. They now
  get what x86-64 got in 0.2.0. The offsets count from the aligned stack pointer, and what the
  checker knew of the stack before may lie up to the alignment higher.
- On RISC-V a return through a return address that seemed secret was a finding, as on no other
  architecture, and after a function aligns its stack pointer the checker knows where the saved
  return address lies only to within the alignment. The model takes the word where a function
  saved it as restored untouched, so that a return is no branch on a secret on any architecture.
- A branch that narrows a loop counter now also narrows the copies of it that `mov` makes on
  x86-64 and 32-bit Arm and `mv` on RISC-V, and the register that a copy was made from, as on
  AArch64 since 0.2.0. Without it, a counter that a loop moves back from its increment grows past
  its array on the stack, as the new test of each architecture shows. The conditional moves `cmov`
  of x86-64 and `czero.eqz` and `czero.nez` of Zicond give the values that they choose between, as
  `csel` does on AArch64, where they gave none.
- Once an address on the stack had gone where `asmcheck` does not follow it, a word that the
  checker kept no address for could hold one that points anywhere, as a load from the word said.
  A store of another address that may miss the word, through an index or in an `IT` block, and a
  join with a path where the word held an address took it as holding none and kept only the other
  address. A secret stored through the address loaded from the word then marked only the bytes
  from that address up, which could hide a finding below it. New tests show it on AArch64 and
  Thumb.
- `asmcheck` took long on loops that it runs pass by pass without a known bound. One of voleith's
  probes for x86-64 macOS built with the default flags, `prg_stream_192`, took 122 s and 653 MB on
  an Apple M4, and the whole file 155 s and 641 MB. Once an address had escaped, a loop that
  spilled one to a new word on each pass grew the map of those words pass by pass, though such a
  word says nothing that a load from any word does not say then. The checker now drops them, finds
  the state of a key at the head of a block without a pass over all of them, and copies the
  findings of a callee only where it reports, not on each pass to the fixed point.
  `prg_stream_192` takes 0.96 s and 105 MB, the whole file 17 s and 252 MB, with the same findings
  in each of its 47 functions.

## [0.2.1] - 2026-12-15

A model of the buses of a processor for the simulation of `leakage`, and a check of its RV32
interpreter against QEMU. The new model found the masking and the shuffle of 0.2.0 leaking on such
buses, and their assembly now keeps the shares apart there, used in place through new methods.

### Added

- `leakage::Model::Bus`: the bits that an instruction flips on the buses it drives, each of which
  keeps the last value it carried, however many instructions ago. Two operand buses, which every
  register that an instruction reads drives in turn (`Event::Read`, new: Rn or rs1 and the base of
  an address on one, Rm or rs2, the data of a store and any further register on the other), and the
  memory bus, which a load drives with the whole aligned word that holds it (`Event::Load` has a
  field `word`) and a store with the bytes it stores, plus the bits that differ between neighbouring
  bytes of each word on it. It follows what ELMO (McCann, Oswald and Whitnall, USENIX Security 2017)
  and Rosita (Shelton and others, NDSS 2021) measured on a Cortex-M0, and on the other cores it is a
  guess. `Model::Value` and `Model::Transition` give the numbers they gave, and ignore the new
  events.
- In `mask`, `from_shares_ref` and `from_shares_mut` on `Boolean`, `Arithmetic` and `Modular`, which
  take shares where they are, and methods that write their result where the caller says:
  `Boolean::and_into`, `add_into`, `to_arithmetic_into` and `to_modular_into`,
  `Arithmetic::to_boolean_into`, and `Modular::add_into`, `sub_into`, `neg_into`, `add_public_into`,
  `mul_public_into`, `mul_into`, `refresh_into` and `to_boolean_into`. The three types are
  `#[repr(transparent)]`. `Modular::from_shares_ref` takes the shares as they are, which must be in
  `0..Q`. In `shuffle`, `Permutation::random_into`. A copy of a masking moves its shares one after
  the other, which a bus that keeps its last value shows, and these keep the shares where they are.
- A check of the RV32 interpreter against QEMU (`embedded/rv32-isa`, `tests/leakage_qemu.rs`,
  `scripts/leakage-qemu.sh`, CI's job leakage-qemu): 255 cases of every instruction that it runs, 64
  rounds each on random registers and memory, under qemu-system-riscv32 and in the interpreter, must
  agree, and they do, 16,320 rounds. Planted errors in `sh2add` and `c.srai` fail it.
- Two twins of the bus model in embedded/leakage, which move the two shares of a secret over the
  memory bus and over an operand bus in a row without combining them: the bus model must find them,
  at |t| 254 and 401, and the other two models must not.
- On RV32, assembly for the AND, the conversion of arithmetic shares to Boolean ones and of shares
  modulo `Q` to Boolean ones with two shares, and the product of a share modulo `Q` with a public
  value, which ran in Rust there.

### Fixed

- The masking and the shuffle leaked on buses that keep their last value. In the bus model, on all
  six builds of the simulation at 5,000 runs a class, every gadget with two shares leaked at first
  order, |t| 45 to 579, the masked drawing of `shuffle` 89 to 98, and seven of the eight gadgets
  with three shares lost the second order, up to 349: their assembly loaded and stored the two
  shares of a value one after the other and moved them over one operand bus, and the code around it
  copied maskings. The assembly on 32-bit Arm and RV32 now loads the shares of two inputs in turn,
  puts a random or a public word on the memory bus between two shares of one value, reads a register
  that holds zero onto both operand buses after every instruction that reads a share, and ends every
  gadget with a public word on the memory bus. Used in place, no gadget and not the drawing leaks on
  the buses at 5,000 runs a class: the largest |t| is 3.75 with two shares and in the drawing, and
  with three shares 4.37 at first order and 4.43 in the test of pairs, and CI asserts it in the
  three models. It costs instructions: on the Cortex-M0 the probe of the AND with two shares, which
  works in place, runs 58, and 38 before the buses were kept apart, that of the addition 1,362, and
  916 before, and a drawing of 16 takes 130,876, and 97,212 in 0.2.0.
- The conversion of Boolean shares to arithmetic ones with three or more shares copied its input,
  whose shares then followed each other on the memory bus: its first sum now reads the input where
  it is, and each sum goes into a buffer of its own.
- `ct-asmcheck` follows the value that `movw` and `movt` give a register on 32-bit Arm. Rust 1.85
  keeps the bound of a loop that fills an array in such a register, and the checker took the loop
  for one without end: a secret word seemed to land anywhere on the stack, and every word loaded
  from the stack after it seemed secret, so that the conversion to arithmetic shares with three
  shares failed the checker on A32. Two new tests fail without it.

## [0.2.0] - 2026-12-14

The review of the API before 1.0 that the roadmap planned: the types that a later version may
extend are non-exhaustive now, a breaking change made once. With it, the simulation of `leakage`
runs the Cortex-M3, M4 and M33 and RV32, injects more kinds of fault, and checks two new
countermeasures to faults, and the masking gains the assembly that RV32 needed.

### Changed

- **Breaking.** In `leakage`, `Arg`, `Step`, `Run`, `Fault`, `Model`, `Assessment` and `Event` are
  `#[non_exhaustive]`, and so are the variants of `Event`: a match on them needs a wildcard arm,
  and a pattern of a variant of `Event` needs `..`. `Fault::Skip` has a `count` of instructions in
  a row, `Fault::Flip` counts its bit over every register that the instruction writes (bits 32 to
  63 reach the second, and so on), and `Step` has a field `size`, the length of the instruction.
  `leakage::Error` says whether a run met an instruction that the interpreter does not run
  (`Error::unsupported`), as opposed to a crash.
- **Breaking.** In `asmcheck`, `Finding` and `Function` are `#[non_exhaustive]`, and in `timing`,
  `Order`. `timing::Class` stays exhaustive: a test has two classes by design.
- A run in `leakage` now fails where the processor faults: a store to the code or the constants,
  which live in flash, and on ARMv6-M an unaligned access.
- `timing` chooses a batch that makes a measurement last about 600 steps of a clock that two
  readings in a row see unchanged, as Apple's 24 MHz counter, instead of 50. With 50, an effect of
  about one step a measurement made voleith's screens of a 1.5 ns PMULL product flag on GitHub's
  macOS runners in 4 of 4 runs, three controls and once the clean test, also in a new process. With
  about 590 steps none of 8 tests did (docs/timing.md). A clock that every reading sees move, as
  rdtsc, keeps 50: a batch of 16,384 calls made a control flag on an x86-64 runner. A test on such
  a clock takes up to 12 times as long.
- The modules that the dependents use, `ct`, `ctgrind`, `dit` and `wipe`, do not change: moving
  to 0.2 is a change of the requirement, and of a match on `timing::Order` if there is one.

### Added

- `leakage` runs programs for ARMv7-M (Cortex-M3), ARMv7E-M (Cortex-M4 and M7) and ARMv8-M Mainline
  (Cortex-M33), with IT blocks, the DSP extension, the exclusive loads and stores and the
  load-acquire and store-release instructions, and for RV32 with M or Zmmul, A, C, Zcb, Zcmp, Zba,
  Zbb, Zbc, Zbs, Zbkb, Zbkc, Zbkx and Zicond. `Program::load` reads the instruction set from the
  build attributes of the file (`Program::isa`, `leakage::Isa`), and an instruction that the
  processor does not have stops a run. The interpreters run 20 functions compiled for eight targets
  to the results that the host computes (`embedded/leakage/src/isa.rs`), and on 32-bit Arm Linux in
  Thumb state the Thumb-2 one agrees with the processor, QEMU in CI, on about 160 instructions of
  the DSP extension and of data processing that sets the flags.
- `leakage` injects more kinds of fault: skips of several instructions in a row, results set to a
  value, flipped bits in the data of loads and stores, flipped bits of an instruction as it is
  fetched, and conditions taken the other way (`Fault::Condition`), which send a conditional branch
  the wrong way, at the instructions that `Step::condition` marks, several in one run with
  `Program::call_with_faults`. `Program::set_step_limit` bounds a run, so that a campaign spends
  little on the hangs that its faults make. `tvla` no longer keeps every run in memory, which made
  the suite of leakage tests take up to 3.8 GB: a test of two shares on the Cortex-M0 now takes 34
  MB and half a second.
- `fault::Verdict::and` combines two verdicts so that no single fault in it turns a failed one into
  a pass, and `fault::release` copies a secret only for a verdict that passed, such as a signature
  after its verification, and zeros otherwise, through four masks so that no single fault in it
  lets the secret out. Their campaigns in the simulation find no fault on data that does, on any
  core (docs/testing.md).
- On RV32 the gadgets whose compiled Rust leaked in the simulation run in assembly (`mask::riscv`):
  the addition of Boolean shares with two and three shares, their AND with three and their
  conversion to arithmetic shares with two, and modulo `Q` the reduction, the sums and differences,
  both products, the conversion from Boolean shares and the select that ends the conversion to
  Boolean shares. So do the steps of the shuffle and its choices. On 32-bit Arm and RV32 each share
  modulo `Q` expands into Boolean shares in assembly, which the conversion to Boolean shares with
  three shares needed on RV32 with the extensions of bit manipulation. The build for the Hazard3
  found the select and the registers that the reduction now clears, and the test of pairs at 20,000
  runs a class, four times CI's, found the sums and differences, whose Rust combined two of three
  shares at |t| 7.85, 3.42 at 5,000.
- CI runs the leakage and fault tests of `leakage` on six builds: the Cortex-M0, M3, M4 and M33, and
  RV32 plain and built for the Hazard3 of the RP2350 with `-C target-cpu=rp2350-hazard3`, whose Zcmp
  starts most functions with a push. Every masked gadget and the shuffle pass on all six at first
  order, and with three shares at second order.
- The Valgrind self-test runs `Verdict::and` and `fault::release` on secret bytes.

### Fixed

- `fault::eq_slices` against the faults that the new models inject. Both loops reloaded the
  pointers from the same two slots of the stack, and the compiler merged both lengths into one
  register, so that a single fault could make both checks read the same string: a flipped bit of
  a stored pointer, the skip of two stores, or an instruction turned into another one, 13 faults
  of the new models on the Cortex-M0, none of the two models that 0.1.8 to 0.1.11 checked. Each
  check now has copies of its own of both pointers and both lengths, and the parts of the first
  check wait in memory while the second runs. No single fault on data makes it pass on any of
  the six builds. A flipped bit of an instruction can still turn it into a branch or a store that
  rewrites an input, which compiled code cannot rule out: on Thumb-2 one or two of 28,055 do.
- The masked shuffle leaked its last choice on the Cortex-M3, M4 and M33 (|t| 71 in the model of
  the transitions): the compiler computed the two shares of the choice into one register in turn.
  Each share is now stored by a block that clears its register.
- `asmcheck` reported false findings on AArch64 since 0.1.11 in loops whose counter starts at
  `mov xd, xzr` or moves back from its increment (`add x12, x16, #1`, `cmp x12, #0x10`, then
  `mov x16, x12` before `b.ne`), as rustc 1.100 compiles voleith's AES for arm64 Linux. The zero
  register shifted by nothing, which is how yaxpeax-arm gives the source of that `mov`, had no
  known value, and a branch narrowed the increment but not the counter copied from it. The
  counter then grew past its array on the stack, and the store of a secret at an index of unknown
  value made the whole frame secret, including the saved pointer to the output. The zero register
  now holds 0 in every operand, and a branch also narrows the registers that `mov` copied from the
  one it compares, or into it, while neither changes, at the width of the copy.
- `asmcheck` reported false findings on x86-64 in functions that align their stack pointer, as
  LLVM compiles one that spills 32-byte vectors: `and rsp, -32` after the pushes of the prologue,
  72 and 73 findings in two of voleith's probes for macOS with AVX2. The checker lost the stack
  pointer there, and every load from the stack after it counted as secret, including that of the
  pointer to the output that the function had spilled. The offsets now count from the aligned
  stack pointer, and what the checker knew of the stack before may lie up to 31 bytes higher.
- `asmcheck` kept a finding once for each state of the analysis that reached its instruction, and
  the findings of a callee once for each call and each state there, so that they multiplied up the
  calls: one of voleith's probes built with the run-time detection of x86-64 features had
  1,107,218 findings with 0.1.10, and with 0.1.11, whose loops run pass by pass, the check of
  another grew past 1.5 GB of memory within a second. A function now has one finding of a kind at
  an address, with the first path of calls that leads to it, and the whole file takes 0.7 GB, with
  the verdicts of 0.1.10. A call also marks what the callee may write in one pass over the
  addresses spilled to the stack, not in one for each of them.

## [0.1.11] - 2026-12-13

### Added

- `mask::Modular<Q, N>`: masking modulo a constant `Q` from 2 up to 2^30, as lattice schemes
  compute, such as ML-KEM's 3329, ML-DSA's 8380417 and Falcon's 12289. Sums, differences,
  negation, sums and products with public values, the product of two maskings by the
  multiplication of Ishai, Sahai and Wagner, a refresh, `Modular::to_boolean` to Boolean shares of
  `u32`, and `Boolean::to_modular` from Boolean shares of any word type, bit by bit. The reduction
  is Barrett's, without a division, and a random value modulo `Q` is at most `Q / 2^66` from
  uniform. The probing check covers the gadgets with moduli from 2 to 13 at orders 1 and 2, with
  five planted flaws it must find, the Valgrind self-test runs them on secret shares and must
  report two leaky twins, a reduction that branches on a share and a load at an address made from
  one, and the assembly checker reads them on x86-64, AArch64, 32-bit Arm and RISC-V.
- On 32-bit Arm, the product and both conversions modulo `Q` with two shares, and for any number
  of shares the operations on each share, the refresh and the reduction of the shares in
  `Modular::from_shares`, run in assembly with every register chosen by hand. The simulation of
  `leakage` on the Cortex-M0 finds neither value nor transition leaks in them, and finds the
  unmasked product (CI job leakage). The bare-metal test runs every operation modulo 3329 and
  8380417 on the Cortex-M0, M3, M4 and M33 and on RV32.
- On 32-bit Arm, the Boolean AND and addition of three shares, and modulo `Q` the product and the
  conversion from Boolean shares with three shares, run in assembly with every register chosen by
  hand, and the conversion to arithmetic shares with three shares calls it for its additions. The
  simulation of the Cortex-M0 runs the masking with three shares, modulo 3329 and
  Boolean: no instruction depends on the secret in either model, and a new test of pairs of
  shares, which fixes how two shares of a secret combine with the third random, finds no
  instruction that depends on two shares of an input in any gadget, in either model (|t| at most
  4.43 at 5,000 runs a class). In Rust those five gadgets wrote one share of a secret into a
  register that held another (|t| up to 407 in the model of the bits that each instruction flips),
  which gave first-order security only (docs/testing.md).
- The assembly checker reads the Boolean and arithmetic masking and the masking modulo q on 32-bit
  Arm and RISC-V, their assembly on the Cortex-M0 too, from new probes in `embedded/probes`, with a
  leaky twin. On 32-bit Arm it reads the functions that build a masking modulo q by their names.

### Fixed

- **`asmcheck` and `ct-asmcheck` missed leaks from 0.1.3 to 0.1.10, on every architecture.** The
  model of the stack recorded a store only through the stack or the frame pointer: a secret stored
  through another register that held an address on the stack, as `add r1, sp, #8` or `lea rsi,
  [rsp + 8]` or an address spilled and loaded back makes, and loaded back through the stack
  pointer, counted as public, and a branch or an address that depended on it was no finding. On
  RISC-V the frame pointer also kept its place after a move into it, and the stack pointer after a
  move. The checker now follows every register and spilled word that holds an address on the stack,
  with its exact place, the few places that an index of known values gives, or the part of the
  stack that it may reach, and takes a store at an unknown place as one that may put a secret
  anywhere on the stack. Eight new tests, from code that LLVM assembled for x86-64, AArch64, Thumb
  and RV64, fail with 0.1.10 and pass now.
- `asmcheck` and `ct-asmcheck` took the target of the 16-bit Thumb `b` without a condition
  (encoding T2) 2 bytes short in 0.1.10, from yaxpeax-arm's offset of that one encoding, so the
  analysis went on from the wrong place: it could run an instruction that the branch skips, or the
  second half of one, and miss a finding after the branch, as a new test shows, or report one that
  is not there. The targets of A32 `blx` to Thumb code and of Thumb `blx` at an address 2 past a
  word were wrong too, which at worst left a call unfollowed, itself a finding. The tests now check
  every branch and call encoding of A32, Thumb and RISC-V against llvm-objdump.

### Changed

- The assembly checker follows small sets of the values of registers and of words spilled to the
  stack, the counters and indices of loops with constant bounds among them, narrowed at the
  conditional branches that test them, also after the register compared changes, so that an
  address on the stack plus or minus such an index takes a few exact places. On every architecture
  it keeps the passes of a loop apart, with its states at the heads of blocks only, up to 1,024 at
  a head and 16,384 in a function, and two exact addresses on the stack compare as their offsets do,
  so that a loop that steps a pointer to the end of its array stops there. In an object file it
  knows the helpers of the runtime that a call names (products, shifts, divisions, fills, copies)
  rather than reporting every call to them, reads the `bl` that ARMv6-M uses for a far branch
  within a function as a branch, an address on the stack ORed with a constant below 8 on 32-bit Arm
  as the sum that the compiler makes of it, the size of NEON structure loads and stores and the
  register that moves their base after the access, and on x86-64 the value of an immediate stored
  to the stack. The masked drawing of `shuffle`, which runs nested loops over arrays on the stack,
  passes it in the libraries of probes and, from `embedded/probes`, on every target.
- The assembly of the Boolean masking on 32-bit Arm (AND, the addition and both conversions) is
  always inlined. rustc kept the addition out of line where a function used it twice, and an
  object file leaves such a call to the linker, which the assembly checker reports.
- The Valgrind self-test counts Memcheck's reports around each leaky twin of the masking, as it
  does for the primitives, so that the report of one cannot stand in for another.

## [0.1.10] - 2026-12-12

### Added

- `asmcheck` and `ct-asmcheck` read 32-bit Arm (A32 and Thumb, from ARMv6-M to ARMv8-M and
  ARMv7-A) and RISC-V (RV32 and RV64) code in ELF files, `Arch::Arm`, `Arch::Thumb`,
  `Arch::Riscv32` and `Arch::Riscv64`. On 32-bit Arm they follow Thumb's `IT` blocks and A32's
  conditions, and a memory access, a branch or a return that runs or not on secret flags is a
  finding. They read Thumb functions from the address that ELF marks with its lowest bit, the A32
  media instructions that yaxpeax-arm 0.5 does not decode, and the instructions of the
  floating-point and vector unit, whose registers count as one. RISC-V has a decoder of its own,
  for the base instructions, C, M, A, F, D, Zba, Zbb, Zbc, Zbs, Zbkb, Zbkx and Zicond, which
  matched llvm-objdump on 143 instructions. CI runs it on the probes of `embedded/probes` and five
  new leaky twins for Thumb-1, Thumb-2 with and without NEON, A32, RV32 and RV64, with both back
  ends (`scripts/asmcheck-probes.sh`).
- `wipe::SecretVec::spare_capacity_mut` and `wipe::SecretVec::set_len`, as on `Vec`: values
  written into the spare capacity and taken in with `set_len`, to fill a vector without writing it
  twice, as mayo of quadric does for the tables of `O` and `V`. A shorter length wipes the places
  of the values past it, as `truncate` does. Asked for by quadric.
- CI runs the self-test of `ctgrind` under MemorySanitizer on arm64 Linux too. There
  `scripts/msan-selftest.sh` links libgcc whole, since with `-Zbuild-std` the toolchain
  instruments the atomic helpers of `compiler_builtins` and every instrumented program crashes in
  `__msan_init` otherwise (rust-lang/rust#166163).

### Changed

- `wipe::Scratch::zeroed` and `wipe::Scratch::from_vec` are `#[inline]`. Without it a caller in
  another crate called `zeroed` in a frame of its own, under which the allocator ran: in mayo's
  signing on the M4 that made the deepest point of the stack 128 to 176 bytes deeper than a
  `Vec` made in place. Found by quadric with `wipe::stack_depth`.
- `docs/timing.md` records a second run of the self-test on the AMD EPYC, on idle cores at a high
  load from other programs: no control flagged in 600. A placement of inputs at random places,
  meant to remove the one thing that a control's classes did differently, did no better there and
  lost sensitivity to inputs of 64 bytes, so it was not adopted.

## [0.1.9] - 2026-12-11

### Added

- `wipe::Locked::wipe_on_fork`: asks Linux to give every process forked from this one zeros in
  place of the buffer (`MADV_WIPEONFORK`, from Linux 4.14), for a secret that no child uses. A
  child reads the zeros as if they were the secret, so it is a choice and not the default. It
  fails with `Unsupported` on other Unix systems and has nothing to do on Windows.
- `--seed N` for the timing self-test: every test draws its classes and inputs with that seed
  instead of one derived from its name.
- `.github/workflows/release.yml`: a tag `vX.Y.Z` publishes that version to crates.io through
  crates.io's trusted publishing, with no token stored in the repository, once it has checked
  that the version in `Cargo.toml`, an entry of this changelog and a passing run of CI on a
  commit of `main` agree with the tag.

### Changed

- `docs/testing.md` says why the self-test of `ctgrind` under MemorySanitizer does not run on
  arm64 Linux yet: with `-Zbuild-std` the toolchain instruments the helpers of `compiler_builtins`
  that atomic operations call there, MemorySanitizer's runtime calls one of them before its shadow
  memory exists, and so every instrumented program crashes before `main`, an empty one too.
- `wipe::Locked` on Windows leaves its bytes out of the reports of Windows Error Reporting
  (`WerRegisterExcludedMemoryBlock`, from Windows 10 version 1703, looked up when first needed,
  so that a program still starts on an older Windows). Windows leaves out at most 512 blocks in a
  process, so beyond 512 buffers alive at once `Locked::zeroed` now fails there, as it does
  wherever Windows refuses.
- The timing self-test repeats a test with an unexpected verdict in a new process of itself,
  not in the same one. On an AMD EPYC virtual machine under load, flags without a leak in the
  code held within a process and changed from one process to the next. Found and measured by
  voleith.
- The docs of `timing` no longer say that noise cannot make a constant-time operation fail, or
  that a statistic far beyond the threshold is a leak. On that machine a load or a store of 64
  bytes flagged at |t| up to 36.8, and controls at up to 9.21. They advise a repeat in new
  processes, and `docs/timing.md` gives the runs. Among them, the self-test of this version on
  that machine, every test in a process of its own: 3 of 600 controls flagged, at up to 7.89, and
  each passed in a new process, while none of 400 tests of the primitives flagged and all 40 runs
  of the leaky twins did.

## [0.1.8] - 2026-12-07

### Added

- `mask`: Boolean and arithmetic masking of any order, `mask::Boolean<T, N>` and
  `mask::Arithmetic<T, N>` for `u8` to `u128` and `usize` in `N` shares. Linear operations act
  on each share, AND is the multiplication of Ishai, Sahai and Wagner, refresh the strongly
  non-interfering one, and the addition of Boolean maskings and the conversions both ways are
  built from these in the manner of Coron, Großschädl and Vadnala. Every operation passes its
  result through an optimization barrier, and the shares are wiped on drop with the feature
  `zeroize`.
- A probing check of the gadgets in the tests: the same code runs on a word that records every
  value it takes, on every secret and every value of the randomness, and every set of up to
  `N - 1` values must have the same distribution whatever the secrets. It covers AND at orders 1
  to 3, refresh and addition at order 2, and the conversions at order 1 exactly and at order 2 by
  sampling, and it must find each of four gadgets with a planted flaw. CI runs the orders 2 and 3
  in a release build.
- The Valgrind self-test and the assembly checker cover the masking gadgets too, on shares and
  random words taken as secret, each with a branch on a share that it must report.
- `leakage` (feature `leakage`): a simulation of the power that compiled ARMv6-M code leaks. It
  runs a function of a linked program for the Cortex-M0 on an interpreter of the instruction set,
  records what every instruction writes, turns a run into a trace by the Hamming weight of the
  values or the Hamming distance of the transitions, and compares a fixed secret against random
  ones with Welch's t-test at every instruction. On the masking gadgets in Rust compiled for the
  Cortex-M0, it found a transition leak in the addition of Boolean maskings and the conversions:
  the register allocator loaded one share of the carries into the register that held the other.
- `mask` on 32-bit Arm: AND, the addition and both conversions of `u32` with two shares in
  assembly with every register chosen by hand, the conversion to arithmetic by the method of
  Goubin, which the Rust gadget for two shares follows too. In the simulation on the Cortex-M0
  they leak neither values nor transitions at 50,000 runs a class (|t| at most 3.24), while the
  unmasked twin reaches 1,271.
- `fault::eq_slices`: a comparison of byte strings that a single fault cannot turn into a pass.
  It returns a `fault::Verdict`, a 32-bit code that is the pass code only if two separate
  comparisons and two counts all agree. The simulation injects every single fault, a skip of each
  instruction or a flip of each bit of each result, into a comparison of unequal strings compiled
  for the Cortex-M0: none in the comparison makes it pass, while the plain comparison passes
  under about 100 per run. `leakage::Program::call_with_fault` injects the faults.
- `shuffle::Permutation`: a uniformly random order of `0..N` for running independent operations
  shuffled, drawn by the shuffle of Fisher and Yates in two Boolean shares, so that the power of
  the drawing does not give the order away. Each choice is the sum of two shares that are uniform
  on their own, a masked zero test finds the chosen entry, and a masked AND swaps it, and the
  order stays masked until an index is read. The probing check covers the drawing at order 1 and
  must find two flawed drawings, and on 32-bit Arm its steps run in assembly: in the simulation
  on the Cortex-M0, the drawing of 4 leaks neither values nor transitions at 50,000 runs a class
  (|t| at most 3.58), while a drawing with the choices in the clear reaches 550. Tests check that
  the `N!` sequences of choices map one to one onto the permutations for `N` up to 7, that the
  masked drawing gives the permutation of its choices, and that the drawn permutations of 5 pass
  a chi-square test of uniformity, which the classic naive shuffle fails. Memcheck and the
  assembly checker find nothing in the drawing, and the checker flags a shuffle that swaps at the
  random index. The masking costs about 21 random words for each entry of each step: a drawing of
  16 takes 2,896 random words and 97,080 instructions on the Cortex-M0.

### Changed

- `asmcheck` follows a call through the global offset table of a shared library, where x86-64
  Linux calls a function of another crate, by the target that the file's dynamic relocations
  give the slot. It reported such a call as one it could not follow.
- `asmcheck` on AArch64 keeps the registers of a pair load or store apart on the stack: a public
  word that `stp` stores next to a secret one stays public when loaded back. The masked drawing
  of `shuffle` keeps the end of a loop next to a share, and the checker reported the loop's
  branch as a branch on a secret. The status register of an exclusive store no longer counts as
  stored.
- `asmcheck` on x86-64 knows when the low byte or word of a register that holds a secret was
  overwritten with a public value, as rustc leaves a loop flag in `cl`, and no longer reports a
  test of that byte alone as a branch on a secret.
- The timing self-test reports a division twin without a leak, after its repeat, as a processor
  that divides in constant time, rather than failing: twice a GitHub x86-64 runner divided in
  constant time and the twin found nothing (|t| 1.5 to 2.2, where other runners give 12,000 to
  18,000). The three other leaky twins still must leak everywhere. CI prints the processor of
  each timing run.

## [0.1.7] - 2026-12-06

### Added

- `wipe::SecretVec` (feature `alloc`): a vector of plain values that wipes the allocation it
  moves out of when it grows, the values it drops when it shrinks, and its allocation when it is
  dropped. It derefs to a slice, so no method of `Vec` can move it unwiped.
- `wipe::stack_depth`: how deep a computation writes below its caller's frame, measured by
  painting the stack, so that a test can hold `wipe::wipe_stack` to a measured depth.
  `wipe::find_on_stack`: where a secret that a computation left lies on the stack. Both read
  the stack by inline assembly, on x86, x86-64, 32-bit Arm, AArch64, RISC-V and s390x.
- `wipe::Locked` (feature `lock`): a byte buffer in pages of its own, locked out of swap
  (`mlock`, `VirtualLock`) and on Linux and Android out of core dumps (`MADV_DONTDUMP`), wiped
  before it is unlocked. It reports a refused lock instead of handing out memory that is not
  locked.

### Changed

- `wipe::wipe_stack` fills its area through the function whose area `wipe::stack_depth` paints,
  and it and `wipe::wipe_stack_after` are inlined into their caller, so that the area sits right
  below the caller's frame.
- libc is a dependency on every Unix, with the feature `lock` or `timing`, instead of on Linux
  only.
- The README is shorter: what the crate offers, how to start and how to check code. The details
  moved to the module docs and to `docs/testing.md` (what CI checks and what it does not) and
  `docs/timing.md` (the timing measurements).

### Fixed

- `timing::Test::run` prepared each input by swapping the input of its class to the front of a
  pair, which for the random class swapped an input with itself. On an Apple M4 with DIT set
  that difference reached the measurements of a target of about 1 ns, whose batch holds more than
  2048 calls: the control of such a target flagged in most runs (|t| 4 to 8, the fixed class
  faster), and a clean test could report a leak that was not there. The input is now read from
  its place, by the same code for both classes. Found and measured by voleith.

## [0.1.6] - 2026-12-05

### Added

- `ct`: inline-assembly back ends on 32-bit Arm, for A32, Thumb-2 and the Thumb-1 of the
  Cortex-M0 (`ct::BACKEND` is `"arm"`), and on RISC-V 32 and 64 (`"riscv"`). They were the
  portable back end before.
- `ctgrind`: Valgrind's client requests on 32-bit Arm Linux.
- `embedded/`, a bare-metal test that runs every primitive of `ct` and `spec::index` against plain
  Rust on a Cortex-M0, M3, M4 and M33 and on RV32 under qemu-system
  (`scripts/qemu-system-test.sh`), and on RV32 checks that each primitive retires the same number
  of instructions on every input, under QEMU's `-icount`. `embedded/probes` and
  `scripts/probe-branches.sh` read the assembly of every primitive for conditional branches on
  Thumb-1, Thumb-2, A32, RV32 and RV64, and on RISC-V for instructions off Zkt's list. Neither is
  part of the package.
- CI runs the bare-metal test with both back ends, the probes with both back ends on Rust 1.85 and
  stable, the tests on 32-bit Arm Linux in A32 and Thumb-2 under QEMU, and the Valgrind self-test
  with the Valgrind of 32-bit Arm under QEMU.

## [0.1.5] - 2026-12-04

### Added

- `spec`: `spec::barrier`, a speculation barrier (`lfence` on x86, `sb` on AArch64, or `dsb nsh`
  and `isb` without FEAT_SB), and `spec::index`, an index clamped into bounds without a branch
  (Linux's `array_index_nospec`, with `csdb` on AArch64). `spec::HAS_BARRIER` tells whether the
  barrier is an instruction on the target.
- `zkt`: `zkt::is_supported`, whether a RISC-V processor has Zkt, at compile time or on Linux
  through the system call `riscv_hwprobe`. The primitives of `ct` on riscv64gc and riscv32imc
  compile to instructions on Zkt's list only, apart from memory accesses at public addresses and
  branches on public lengths.
- `ctgrind`: Valgrind's client requests on x86, RISC-V 64, s390x and PowerPC 64, PowerPC from
  Rust 1.95. MemorySanitizer as a second back end of the hooks, with `--cfg
  side_channel_toolkit_msan` on nightly, and `ctgrind::MSAN`. In that build `ct` uses its portable
  back end with `black_box`, since MemorySanitizer reports a secret that enters inline assembly.
- `scripts/msan-selftest.sh`, the self-test under MemorySanitizer, `scripts/cross-test.sh`, the
  tests under QEMU, and `scripts/valgrind-emulated.sh`, the Valgrind self-test with the Valgrind of
  another architecture under QEMU. CI runs the tests on x86, RISC-V 64 (with and without Zkt),
  PowerPC 64 and s390x, the Valgrind self-test on x86 natively and on PowerPC 64 and RISC-V 64
  under QEMU, and the self-test under MemorySanitizer.

### Changed

- `dit::DitGuard` uses `spec::barrier` after setting DIT, the same barrier as before.
- The portable back end of `ct` keeps its values in registers on s390x too.
- The README tells what the raw measurements of the control that flags now and then on GitHub's
  arm64 runner show: the fixed class one step of its counter slower at the first position of a
  block, in some runs and not others, for a cause not found yet.

## [0.1.4] - 2026-12-03

### Added

- `timing` (feature `timing`): timing tests in the manner of dudect. `timing::Test` times an
  operation on inputs of a fixed class and a random one in a random order, after a warm-up, in
  batches of calls with an input of its own for each call. Each class draws its inputs from a
  generator of its own, and every input asks both generators, so that the classes differ only in
  their data. Welch's t-test runs on the measurements and on their squared distances from the
  mean of their class (the second order), uncropped and cropped at 20 percentiles of the warm-up,
  with dudect's threshold of 4.5. `timing::Report` gives the measurements, the means per call,
  their difference with its 95 % interval and the smallest difference that the run would have
  found. The clocks are `Instant`, the processor's counter (`rdtsc` on x86-64, `cntvct_el0` on
  AArch64) and, on Linux, the cycles of the thread in user space through `perf_event_open`.
  `timing::analyze` takes measurements made another way.
- The example `timing_selftest`: every primitive of `ct` that it times must show no leak, a
  comparison that stops early, a load at a secret index, a branch and a chain of divisions by a
  secret must show one, and every target must show none when both classes get the fixed input.
  Secrets that fit in a register enter in two random shares. A test whose verdict is not the
  expected one runs once more with another seed and fails only if the repeat agrees.
- The example `timing_repeated_values`, which shows a property of the Apple M4: a loaded value
  that the program computes with takes a time that depends on whether it repeats.
- Dependency of the feature `timing`: libc, on Linux only.

### Changed

- The portable back end of `ct` keeps its intermediate values in registers, behind an empty
  assembly block, where stable Rust has inline assembly for the target (x86, x86-64, Arm, AArch64,
  RISC-V and LoongArch), and uses `core::hint::black_box` only elsewhere and under Miri.
  `black_box` stores a value and reads it back, and on the Apple M4 the portable `Mask::eq` then
  took longer for a fixed secret than for random ones, even with DIT set (|t| 138 to 184 in
  `timing_selftest`), which it no longer does. In the scalar primitives compiled for riscv32imc,
  the accesses to the stack fell from 238 to 2.

## [0.1.3] - 2026-12-02

### Added

- `asmcheck` (feature `asmcheck`): a static check of the machine code of chosen functions, x86-64
  and AArch64 in ELF and Mach-O files. It follows secrets through registers, flags and the stack on
  every path to a fixed point, and follows direct calls and tail calls into other functions of a
  linked file with the argument registers that hold a secret. It reports conditional branches on
  secrets, memory accesses at secret addresses, divisions with secret operands, indirect jumps and
  the calls that it cannot follow. A checked function takes public pointers and reads its secrets
  through them. `asmcheck::check_object` checks the functions of a file whose symbol or demangled
  name a predicate accepts, `asmcheck::check_code` the bytes of one function.
- The binary `ct-asmcheck` (feature `asmcheck`): every function with a `--clean` prefix must have
  no finding, every one with a `--leaky` prefix at least one.
- The example `asmcheck_probes`, a `cdylib` of every primitive of `ct` on every integer type and of
  functions with a planted leak: a branch, a loop and an early exit on a secret, a table indexed by
  one, a division, a conditional move of an address followed by a load, and a branch in a callee.
  CI checks it on x86-64 and arm64 Linux and on macOS, with both back ends of `ct`.
- Dependencies of the feature `asmcheck`: object, iced-x86, yaxpeax-arm, yaxpeax-arch and
  rustc-demangle. The minimum supported Rust version stays 1.85.

## [0.1.2] - 2026-12-01

### Added

- `ct`: constant-time selection, comparison and table lookup. `ct::Mask` is a secret condition,
  all ones or all zeros where the compiler cannot see which. It comes from comparisons
  (`Mask::eq`, `ne`, `lt`, `le`, `gt`, `ge`), from slices in Rust's order (`Mask::eq_slices`,
  `lt_slices`, `le_slices`, `gt_slices`, `ge_slices`), from a raw condition by a named rule
  (`Mask::nonzero`, `Mask::lsb`) or from a public `bool` (`Mask::from_bool`). It selects
  (`select`), assigns and swaps (`assign`, `swap`, `assign_slice`, `swap_slices`), combines with
  `&`, `|`, `^` and `!`, and becomes a `bool` only through `declassify`, which marks it as public
  for `ctgrind` too. `ct::lookup` and `ct::lookup_into` read every entry of a table to fetch the
  one at a secret index. The primitives take `u8` to `u128`, `i8` to `i128`, `usize` and `isize`
  (the sealed trait `ct::Word`).
- Inline assembly for `ct` on x86-64 (`neg`, `cmp`, `sbb`, `test`, `cmovnz`) and AArch64 (`cmp`,
  `sbcs`, `csetm`, `tst`, `csel`) with the operands in registers, and a portable back end of mask
  arithmetic behind `core::hint::black_box` elsewhere and under Miri. `--cfg
  side_channel_toolkit_portable` selects the portable one on x86-64 and AArch64, and `ct::BACKEND`
  names the back end of a build.
- The features `subtle` and `ctutils`: conversions both ways between `ct::Mask` and their
  `Choice`, where any value but 0 reads as true. ctutils needs Rust 1.87. The minimum supported
  Rust version of the crate stays 1.85.
- `ctgrind::error_count`: the number of errors that Valgrind's tool has recorded so far, so that a
  check can tie each report to the code that caused it.
- The self-test runs every primitive of `ct`, on every integer type, on secrets under Memcheck,
  where it must report nothing, and a leaky twin of each, which it must report. CI runs it on
  x86-64 and arm64 Linux with both back ends, runs the tests in release builds and on the portable
  back end, and checks with cargo-semver-checks that the API of the last release still holds.

## [0.1.1] - 2026-11-30

### Added

- `wipe`: wiping secrets from memory. `wipe::wipe` overwrites bytes with zeros by volatile writes
  of eight bytes where aligned, then a compiler fence. `wipe::wipe_vec` does the same to a
  vector's whole allocation, spare capacity included, and `wipe::Scratch` is a byte buffer wiped
  that way on drop (both with the feature `alloc`). `wipe::Secret` wipes any `zeroize::Zeroize`
  value on drop. `wipe::wipe_stack` and `wipe::wipe_stack_after` overwrite the stack below the
  caller's frame.
- The features `zeroize` (on by default), for what wipes by itself (`wipe::ENABLED`), and
  `alloc` (implied by `std`).
- `zeroize` 1.9 as a dependency. The minimum supported Rust version stays 1.85.

## [0.1.0] - 2026-11-29

First release.

### Added

- `dit::DitGuard`: sets Arm's data-independent timing (`PSTATE.DIT`) where the processor has
  it, follows it with a speculation barrier (`SB`, or `DSB NSH` and `ISB`), and restores the
  previous value on drop, also when a panic unwinds. Guards nest and cannot leave their thread.
- `dit::WithDit`: a future that sets DIT around each of its polls, `Send` when the wrapped
  future is.
- `dit::pool` and `dit::pool_builder` (feature `rayon`): rayon thread pools whose threads run
  with DIT set.
- `dit::is_supported`, `dit::is_enabled` and `dit::with_dit`.
- `ctgrind::secret`, `ctgrind::public` and `ctgrind::declassify`: Valgrind's Memcheck client
  requests that mark memory as undefined or defined, on x86-64 and AArch64 with the feature
  `ctgrind`, and nothing in other builds. They take a mutable reference, so that the compiler
  reads the marked bytes again instead of a copy made before the request, and only
  `ctgrind::Plain` types, so that a vector or a reference, whose bytes are a pointer, cannot be
  marked by mistake.
- `ctgrind::running_on_valgrind` and `ctgrind::ENABLED`, so that a check can fail when it does
  not run under Valgrind with the requests.
- The example `ctgrind_selftest` and `scripts/ctgrind-selftest.sh`, which CI runs under
  Valgrind on x86-64 and arm64 Linux: Memcheck must report a branch and an address that depend
  on a secret, and a branch on a value marked after it was computed in a register, and nothing
  for code that does not depend on a secret or decides on a declassified value.

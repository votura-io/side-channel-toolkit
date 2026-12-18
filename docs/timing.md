# Timing measurements

`timing::Test` runs dudect's test: it times an operation on a fixed input against random ones,
in a random order, and compares the two classes with Welch's t-test. A result beyond |t| 4.5
counts as a leak. This page records what the tests found on real machines, including the false
alarms, so that you can judge how far to trust a result.

## The self-test

The example `timing_selftest` times eight primitives of `ct`, four functions with a planted leak,
and a control for each of the twelve, which gives both classes the fixed input and so must never
flag.

```text
cargo run --release --features timing --example timing_selftest
```

CI runs it on every push on x86-64 Linux, arm64 Linux, macOS and x86-64 Windows, with both back
ends of `ct`: 100,000 measurements a test, and 25,000 on macOS, where the coarse clock makes a
measurement last twelve times as long (False alarms, below).

## Results on an Apple M4 and an AMD EPYC

Measured on 2 and 3 December 2026 with rustc 1.100, a release build, a million measurements per
test and the default clock:

- **Apple M4**, DIT set, in desktop use (load average about 4). The counter counts nanoseconds in
  steps of about 42.
- **AMD EPYC 7003 (Zen 3)**, a virtual machine on a shared host under heavy load (load average
  122 to 220 on 128 vCPUs), pinned to one core. The counter is the time stamp counter.

The table gives the largest |t| of each test and, for the primitives, the smallest difference per
call that the run would have found.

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

Every test behaved as expected on both machines. It did so too with the portable back end, with
the cycle counter on the EPYC (as root, 100,000 measurements) and without DIT on the M4 (100,000).
These runs used the input preparation of 0.1.6, which 0.1.7 changed (below). With 0.1.7, the
self-test passed again on the M4 on 5 December, twice with the assembly back end and once with
the portable one, at the default 100,000 measurements.

## False alarms

A statistic lands beyond 4.5 now and then without a leak in the code. Of 261 controls in the runs
of 2 and 3 December, one did, at 4.85. Some machines do it far more often and far beyond the
threshold, in a way that holds within a process and changes from one process to the next (the AMD
EPYC below). So the self-test repeats a test whose verdict is unexpected in a new process of
itself, with another seed, and fails only if the repeat agrees: a leak in the code shows in every
process. In your own tests, likewise repeat a test that flags in new processes, and read it as a
leak only if it keeps flagging there while its control passes.

Seen on GitHub's runners so far:

- **arm64 Linux.** The control of `lt_slices` flagged in 5 of 30 runs from 3 to 4 December (|t| 8
  to 14), with either back end, and once the control of `eq_slices`. In the runs that flag, the
  fixed class is slower by one step of the runner's counter (8 ns of a 1.2 µs batch) at the first
  position of a block. The cause is not known.
- **x86-64 Linux.** On 5 and 6 December the division twin found no leak (|t| 1.5 to 2.2) where
  other runs of the same runner type give 12,000 to 18,000: GitHub gives this runner type more
  than one processor, and some divide a 64-bit number in constant time, at least for these
  operands. A rerun on another machine found the leak. Since 0.1.8 the self-test reports a
  missing division leak as such a processor instead of failing, and CI prints the processor of
  each run.
- **macOS.** On 5 December, right after the change of 0.1.7 below, the clean test of `Mask::lt`
  on `u64` with the portable back end flagged twice in a row (|t| 4.79, then 9.07) and failed
  the job. A rerun passed at 4.04, with its control at 3.62. In the five runs before the change,
  that test stayed at or below 2.88. On the M4 the change did not raise it: over 15 runs each, at
  most 2.93 with the change and 4.31 without. Whether the change or the runner caused it is not
  known yet.
- **macOS, 13 December.** voleith's screens of a PMULL product of about 1.5 ns, at a million
  measurements, ran the batch that 0.1.11 chose (about 1,400 calls, 52 steps of the 24 MHz
  counter) and 16,384 calls (about 590 steps) in turn on the same runner. The first flagged in 4
  of 4 runs: three controls on Apple M1 virtual machines (|t| up to 20.71) and, on an M2 Pro, the
  clean test, 5.83 and then 8.06 in a new process. The second flagged in none of 8 tests. The
  batch removes an effect of about one step a measurement, and its cause is not known. Since
  0.2.0 the batch makes a measurement last about 600 steps of a clock whose readings repeat, as
  this one. A clock that every reading sees move keeps 50: on an x86-64 runner with an Intel Xeon
  6975P-C, 16,384 calls made a control flag (|t| 10.13) where the shorter batch passed.
- **A start that depends on the class, a possible cause.** Both effects of one step above, on
  arm64 Linux at the first position of a block and on macOS with batches of more than 4,096
  calls, where every block times one measurement, come right after the inputs of a block are
  prepared. Preparing an input reads it from a place in a pair that depends on its class, so the
  preparation may take a little longer for one class and move the point of a step at which the
  measurement starts. A clock rounds each measurement to whole steps, and on a machine whose
  times repeat that point does not wander by itself, so the two classes get rounded differently.
  A simulation of that in the unit tests (a clock of 42 units, a batch of 4,097 calls, a
  preparation 3 units an input longer for the fixed class) gives a control |t| 4,135. Since 0.2.3
  each measurement waits for the clock to step and then spins a random part of a step, drawn the
  same way for both classes, and the simulated control passes. On GitHub's macOS runners it
  explains a part of the effect and not all of it (below), so the batch of about 600 steps for
  clocks whose readings repeat stays. Each line of a report now gives the steps that a measurement lasted, the median, and
  how many readings saw each value of the clock, so that CI's logs show how each runner's clock
  was classed.
- **Which runners the batch of 600 steps concerns.** In CI's run of 0.2.3 (16 December), only the
  macOS runner's clock counted as one whose readings repeat (2.5 to 3.5 readings a step, a
  measurement of 150 to 1,137 steps). The clocks of the Linux runners, x86-64 and arm64, and of
  the Windows runner moved at every reading (1.0 readings a step), and their batches aimed at 50
  steps (the medians of their measurements ranged from 2.5 to 185 steps).
- **50 steps on an Apple M4, 17 December.** With the batch for clocks whose readings repeat set to
  50 steps, the self-test passed three runs of 100,000 measurements a test with the random start
  and three without it: the largest |t| of the clean tests and controls was 3.45 and 3.44, and
  every planted leak showed at 188 or more. With 150 steps (three runs) and 600 (one run) the
  largest was 4.01 and 3.32. A run took about 55 s with 50 steps and 12 minutes with 600. So the
  M4 does not show the effect of one step that GitHub's macOS runners showed, with the random
  start or without it, and cannot tell whether the random start removed it: that takes runs with
  a shorter batch on those runners.
- **50 steps on GitHub's macOS runners, 17 December.** A temporary job of CI ran the self-test
  with that batch at 50 steps on four Apple M1 virtual machines, two with the random start and two
  without it. At 100,000 measurements a test, 1 of the 40 clean tests and controls flagged without
  the random start (the clean test of `Mask::lt` on `u64`, |t| 5.07) and none with it (at most
  3.23). At a million measurements of the three fastest targets, 3 of 12 flagged without the
  random start, all on `Mask::lt` on `u64` (|t| 34.15 for the clean test, 15.90 and 12.35 for
  controls), and 2 of 12 with it, the same target in one job (7.60 for the clean test, 4.98 for a
  control). Every planted leak showed, at 38.4 or more. So on these runners the random start
  weakens the effect at 50 steps and does not remove it, and the batch of about 600 steps for
  clocks whose readings repeat stays.
- **The flags at 50 steps, followed up, 17 December.** Four more runs of CI tried the self-test and
  a diagnostic at 50 steps on GitHub's macOS runners, a million measurements a test. In the
  self-test, `Mask::lt` on `u64` flagged in 10 of its 16 runs at batches of 2,560 to 2,768 calls
  (|t| 5.16 to 39.12) and in none of 7 at 840 to 2,227 calls. Controls flagged as well as clean
  tests (up to 14.49), every flag was on a cropped statistic, at 29.3 % to 82.3 %, and the mean
  times of the two classes differed by at most 0.0011 ticks a call. So these are false alarms of the
  procedure on these machines, not a leak of `Mask::lt`. The diagnostic, a copy of the loop of
  measurements, flagged one of its 33 runs of that target with the analysis of `timing`, a clean one
  at 2,768 calls (|t| 5.10, cropped at 64.6 %), none of the others at 820 to 2,768 calls, four of
  them with the call not inlined, and one of its 2 runs of `Mask::eq` on bytes (|t| 23.33, cropped
  at 29.3 %). Before that, with four statistics of its own, it had changed one part of the loop at a
  time, the random start, the opening batch and the place of the kept input, in 21 runs of that
  target at 592 to 1,988 calls, the largest |t| 4.51 in a control. In the fourth run three runners
  ran `Test::run` with the self-test's closures twelve times, alternating with the copy at the batch
  that it chose (820 to 2,577 calls), and neither flagged (|t| at most 4.33), and in the copy's runs
  the shares of the two classes at each of the fewest steps that a measurement lasted differed by at
  most 0.14 percentage points. The flags came at the largest batches, but how often they came also
  changed from one run of CI to the next, from 6 of 6 clean tests in the first to none of 12 tests
  in the fourth, which these runs cannot tell apart. What makes a control flag here, where the class
  of each measurement is drawn at random, was not found. In a fifth run, at the batch of about 600
  steps that the self-test keeps, five runners ran it the same way, the clean test and the control
  of `Mask::lt` on `u64` at a million measurements each, and none of the 10 flagged (|t| at most
  2.63, at 10,240 to 33,666 calls, 169 to 620 steps). Since the flags at 50 steps had stayed away in
  the fourth run as well, this shows that they did not come at 600 steps, not that 600 steps keep
  them away. The batch stays at about 600 steps.
- **What CI's logs show, 3 to 18 December.** The logs of CI keep every statistic of the self-test,
  and `scripts/timing-ci-logs.py` reads them through GitHub's API. In 54 runs, 7,077 clean tests
  and controls on the four runners flagged 7 times, all before 14 December. The control of
  `lt_slices` on arm64 Linux flagged in 2 of its 18 runs before 6 December (|t| 13.71 and 10.05,
  first order, cropped at 99.8 %) and in none of the 92 since (|t| at most 3.65), with batches of
  the same 14 to 32 calls. 0.1.7, out on 6 December, read the input of each class from its place
  instead of swapping it into a pair, which made the preparation of the two classes differ right
  before each block, where the step of that flag showed. So the fix found on the Apple M4 most
  likely removed this one too: the time of the change and the place of the step in a block point
  to it, and no run on that runner tested it. The control of `Mask::lt` on `u64` with the portable
  back end on arm64 Linux flagged after 0.1.7, on 6 and 12 December (|t| 9.98 and 7.00, second
  order), and gave the largest |t| of the runs since 0.2.0, 4.46 in 20 runs: a false alarm of its
  own, near the threshold, whose cause was not found. On macOS the clean test and the control of
  `Mask::lt` on `u64` with the portable back end flagged on 11 and 13 December (|t| 4.57 to 5.33),
  before 0.2.0 made a measurement last about 600 steps there. Since 0.2.0, 3,040 clean tests and
  controls in 20 runs flagged none.

Seen on the AMD EPYC (Zen 3) virtual machine of the measurements above, shared with other
programs: on 10 and 11 December voleith ran a copy of this module's loop of measurements there,
with a million measurements a test, pinned to cores away from other work, at a load average of 56
to 120.

- A store of 64 bytes to the same place in every call flagged in 8 of 52 runs, and a load of 64
  bytes XORed into one word in 4 of 24 (|t| 4.5 to 36.8). Neither has a branch or an address that
  depends on the data. Every flag came from a cropped test, the means apart by a fraction of a
  percent, and either class was the faster.
- The same test with the same seed, and so the same classes and inputs, flagged at 36.75 in one
  process, passed four times in a second and flagged at 7.69 with the other sign in a third.
  Repeats within a process agreed.
- Controls flagged too, in voleith's own tests: one at 9.21 and again at 6.06 in a new process,
  another at 5.39 and 6.10 within a process. On a GitHub runner with an Intel Xeon Platinum 8573C,
  a control flagged at 7.17 and 6.60 within a process.
- One flagged run kept its raw measurements: the transposition of 128 rows, 0x6d in every byte
  against random bytes, |t| 5.43 at the crop of 91.2 %. There the difference sat at particular
  positions of a block of measurements, which is to say at particular places in memory, with
  both signs (|t| 6.9 at one position and 5.6 at another, the 64 positions together a sum of
  squares of 198 where about 64 is expected), and not in how many measurements of each class a
  block held. Two runs of the same test that passed showed no such positions.

The cause is not known. A flag that follows where the inputs lie, and so changes when a new
process places its memory anew, fits all of it but the controls, whose classes get the same
inputs. voleith's `docs/side-channels.md` records the runs.

The self-test of 0.1.9 ran on the same machine on 11 December, at a load average of 55 to 64,
with rustc 1.100 and the time stamp counter. Each control and each test of a primitive ran with
50 seeds and each leaky twin with 10, a million measurements each, every test in a process of its
own, as the self-test runs a repeat, with the seed set by `--seed`. Four cores ran them, 71, 87,
103 and 119, one test at a time each.

- 3 of the 600 controls flagged, all three the control of `Mask::lt` and `select` on `u64`, at
  7.89, 6.44 and 4.74. Each passed when repeated in a new process with another seed, at 2.26,
  1.56 and 1.87. Under the normal approximation, 600 controls would give fewer than 0.2 flags in
  all, so these are the effect above and not chance.
- None of the 400 tests of the primitives flagged (largest |t| 3.42), and all 40 runs of the leaky
  twins did (smallest |t| 4,547).
- Each target always ran on the same core, `lt` and `select` on core 71, so the run does not tell
  whether the target or the core made the difference. The other targets on that core passed.

So none of the 1,000 tests without a leak failed the self-test, which fails a test only when its
repeat in a new process flags too.

The same afternoon the load average was 117 to 162, from programs on other cores, and the run was
repeated on six cores that were otherwise idle, every job of it at random on one of them. The 600
controls gave no flag, and of 200 tests of the primitives (25 seeds) one flagged, `swap_slices`
at 5.10 at the crop of 99.9 %. Rebuilt copies of voleith's two probes, a store and a load of 64
bytes, flagged in none of 40 runs each. A version of the harness that put the two inputs of each
preparation and the inputs of each block at random places did no better there, with no flag at
all, and was less sensitive to inputs of 64 bytes, by up to 3.3 times for the load: a block placed
at any byte offset splits cache lines in some blocks and not in others. It was not adopted.

## Inputs must be made the same way

Both classes must run the same code on inputs in the same buffer, and their inputs must be made
by the same code. On the M4, inputs equal in every byte but made by two different code paths
differed in time by about 4 %.

The work must be the same too. Up to 0.1.6, `Test::run` drew a fixed and a random input and
swapped the one of its class to the front. For the random class that swapped an input with
itself. On the M4 with DIT set, that difference reached the measurements of a target of about
1 ns: voleith's control of its product in GF(2^128) flagged in most runs, with the fixed class
faster. Since 0.1.7 the input is read from its place. In 12 runs each on the M4, the old way
reached |t| 4.75 and the new one at most 2.43.

## Values that repeat

On the M4, a value that a program loads and then computes with takes a time that depends on
whether it repeats from one call to the next. A fixed class makes its secret repeat, which turns
this into a difference between the classes. The example `timing_repeated_values` shows it.

```text
cargo run --release --features timing --example timing_repeated_values -- [--no-dit]
```

| Setting | Result |
|---|---|
| without DIT, condition loaded as it is | \|t\| 15 to 44 at 300,000 measurements |
| without DIT, through `black_box` | \|t\| 37 to 38 |
| with DIT | nothing at 300,000, and at a million only through memory (\|t\| 6.3) |
| condition in two random shares, recombined in a register | nothing |
| AMD EPYC | nothing |

A load value predictor is a likely cause, not checked here. So the self-test gives every secret
that fits in a register as two random shares, and the portable back end of `ct` keeps its values
in registers. Through `black_box`, its `Mask::eq` had taken longer for a fixed secret on the M4
(|t| 138 to 184).

## Microcontrollers

`timing` needs `std`, and a timing test on a microcontroller waits for a board with a cycle
counter, such as a Cortex-M's DWT. QEMU cannot stand in: its Cortex-M machines model neither the
DWT nor DEMCR, the register that turns it on, and QEMU does not model cycles at all. The
instruction counts on RV32 under QEMU ([testing.md](testing.md)) show that the instructions do not
depend on a secret, not that their timing does not.

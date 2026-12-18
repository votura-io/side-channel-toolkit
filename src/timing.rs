//! Timing tests in the manner of dudect (Reparaz, Balasch and Verbauwhede, "Dude, is my code
//! constant time?", DATE 2017).
//!
//! A [`Test`] runs an operation on inputs of two classes, a fixed secret ([`Class::Fixed`]) and a
//! secret drawn at random for every measurement ([`Class::Random`]), in a random order. Then it
//! compares the two distributions of the running time with Welch's t-test, in four ways:
//!
//! * on every measurement (the first-order test),
//! * on the measurements at or below each of 20 percentiles of a warm-up run, which cuts the long
//!   tail that interrupts and other programs add (dudect's cropping),
//! * and the same two again on the squared distance of each measurement from the mean of its
//!   class (the second-order test), which sees a secret that changes the spread of the time
//!   but not its mean.
//!
//! A statistic beyond [`THRESHOLD`] (4.5) in absolute value counts as a leak. Every [`Report`]
//! gives the measurements taken, the difference of the means with its 95 % interval, and the
//! smallest difference that the run would have found ([`Analysis::detectable`]), so that "no leak
//! found" always says how hard the test looked.
//!
//! ```no_run
//! use side_channel_toolkit::{ct::Mask, timing::Test};
//!
//! let secret = [0x5au8; 32];
//! let report = Test::new("eq_slices, 32 bytes")
//!     .run(
//!         // the fixed input: equal to the secret, which a comparison that stops early treats
//!         // differently from random ones
//!         |_| secret,
//!         // a random input, drawn outside the timed window
//!         |rng| {
//!             let mut guess = [0u8; 32];
//!             rng.fill(&mut guess);
//!             guess
//!         },
//!         // timed: the operation on one input
//!         |guess| {
//!             let _ = core::hint::black_box(Mask::eq_slices(&secret, guess));
//!         },
//!     )
//!     .expect("a clock");
//! println!("{report}");
//! assert!(!report.leak());
//! ```
//!
//! # How the measurements are taken
//!
//! * **One code path for both classes.** The class decides only which input a measurement gets.
//!   Both classes run the same compiled code from the same place, on inputs in the same buffer.
//!   A timing test that times each class through code of its own can report a leak when both
//!   classes get the same input.
//! * **Inputs made the same way.** Every input of either class is made by the same code: both a
//!   fixed and a random one are drawn, and the same code keeps one of them. On an Apple M4,
//!   inputs equal in every byte but made by two different paths of the code that prepared them
//!   differed in time by about 4 % (|t| above 80), so a test that lets each class make its inputs
//!   its own way can report a leak where there is none. The same code must also do the same work
//!   for both classes: up to 0.1.6 it swapped the kept input to the front of the pair, which for
//!   one class swapped an input with itself, and on the M4 with DIT set a control of a target of
//!   about 1 ns flagged in most runs (|t| 4 to 8, the fixed class faster), where a batch holds
//!   more than 2048 calls and a block one measurement. The input is now read from its place.
//! * **Inputs prepared ahead.** The inputs of a block of measurements (at most 64, and at most
//!   4096 inputs unless one batch is larger) are prepared before the first of them is timed, and
//!   each block opens with an untimed batch, so that a timed call follows a call of the same
//!   operation and never the preparation of its own input.
//! * **Random order.** The class of each measurement is drawn at random, so that a change of the
//!   machine during the test (another program, the clock frequency, the temperature) falls on both
//!   classes alike.
//! * **Warm-up.** A first run of a tenth of the measurements, at least 1000, sets the percentiles
//!   at which the cropped tests cut and is not tested.
//! * **Batches.** Each measurement times a batch of calls, each on its own input of the
//!   measurement's class, so that a leak through the cache (a table read at a secret index) shows
//!   in every call and not only in the first. The batch is chosen by default so that a
//!   measurement lasts about 50 steps of the clock, since a fast operation would otherwise vanish
//!   in the resolution of the clock, and about 600 steps of a clock that is coarser than a reading
//!   of it, such as the 24 MHz counter of Apple silicon (about 42 ns a step). Such a clock rounds
//!   a measurement to whole steps, and with 50 of them an effect of one step at the start of a
//!   measurement made controls flag, and a constant-time operation fail, on GitHub's macOS
//!   runners (docs/timing.md). The report gives the time per call, the steps of the clock that a
//!   measurement of the warm-up lasted (the median) and how many readings saw each value of the
//!   clock.
//! * **A random start.** Before each measurement the test waits for the clock to step and then
//!   spins for a random part of a step, drawn the same way for both classes, so that nothing that
//!   came before decides where in a step the measurement starts. A clock rounds a measurement to
//!   whole steps, and how depends on that point: measurements that start at a point that depends
//!   on their class, as after a preparation that takes longer for one class, get rounded
//!   differently for each class. On a machine whose times repeat, so that the point does not
//!   wander by itself, a control then flags: in a simulation of a clock of 42 units, a batch of
//!   4,097 calls and a preparation 3 units an input longer for the fixed class, at |t| 4,135
//!   without the random start and not at all with it (the unit test
//!   `a_class_that_takes_longer_to_prepare_is_no_leak`). With a random start, a measurement also
//!   counts the steps it lasts on average, not rounded one way. On GitHub's macOS runners, with 50
//!   steps, it weakened that effect of one step and did not remove it, at a million measurements
//!   (docs/timing.md), so the batch of 600 steps stays.
//! * **Clocks.** [`Clock::best`] picks the cycles that the thread spends in user space where Linux
//!   lets the program count them, and otherwise the counter that the processor offers to user
//!   space. [`Clock::Instant`] works everywhere.
//!
//! # What a report does not say
//!
//! "No leak found" is evidence, not proof. It covers the inputs of the two classes, on this
//! machine, at this resolution, up to the detectable difference of the report. A leak smaller than
//! that, one that only other inputs trigger, or one in a resource other than time (power, the
//! cache state another program sees) can remain. Choose the fixed secret so that a variable-time
//! implementation would treat it differently from random ones, such as zero, an input equal to
//! the secret it is compared with, or the index 0 of a table. Run the test on a machine that is
//! otherwise quiet and plugged in, pinned to one core where the system allows it (`taskset` on
//! Linux). Noise that does not depend on the class makes a leak harder to see but cannot make
//! one, since the random order spreads it over both classes.
//!
//! "Leak found" is not proof either. It says that the time differed between the classes on this
//! machine, in this process, and not why. On an AMD EPYC (Zen 3) virtual machine under load, a
//! load or a store of 64 bytes, with no branch and no address that depends on the data, flagged in
//! 12 of 76 runs of a million measurements (|t| up to 36.8, in the cropped tests), with either
//! class the faster, and the same test with the same seed flagged in one process and passed in
//! another (voleith's runs, 10 and 11 December 2026). Within a process such a flag held, so a
//! repeat in the same process does not tell it from a leak.
//!
//! The statistics take the measurements as independent. At [`THRESHOLD`], one statistic of an
//! operation without a leak exceeds it with a probability of about 7 in a million under the normal
//! approximation, and the 42 statistics of a report together with less than 3 in 10,000.
//! Measurements of real machines are not independent (caches, predictors, frequency), which is
//! what the random order and the controls are for: a test with the fixed input in both classes
//! must not report a leak either (`examples/timing_selftest.rs`). Of 261 such controls on an
//! Apple M4 and an AMD EPYC on 2 and 3 December 2026, at 100,000 and a million measurements, one
//! went beyond the threshold, at 4.85. On the same EPYC later, at a load average of 55 to 120 from
//! other programs, controls went beyond it at up to 9.21, once in two processes in a row. In the
//! self-test there, each test in a process of its own, 3 of 600 controls did, at up to 7.89, and
//! each passed in the next process (11 December 2026). On a GitHub runner with an Intel Xeon a
//! control went beyond it at 7.17. So repeat a test that flags in new processes, and read it as a
//! leak only if it keeps flagging there while its control passes. Whether the code branches or
//! indexes on a secret, `ctgrind` and `asmcheck` show more directly.
//!
//! On the Apple M4, a value that a program loads and then computes with takes a time that depends
//! on whether it repeats from one call to the next: strongly without DIT, much less with it, and
//! most when the value goes to memory and back (see the README and
//! `examples/timing_repeated_values.rs`). A fixed class makes its secret repeat, so a test that
//! loads the secret as it is measures how the program keeps it as much as the operation. Give a
//! secret that fits in a register in two fresh random shares that the operation recombines, as
//! `examples/timing_selftest.rs` does.

use std::{fmt, hint::black_box, string::String, time::Instant, vec::Vec};

/// The absolute value of a t statistic beyond which a [`Report`] counts as a leak, dudect's.
pub const THRESHOLD: f64 = 4.5;

/// The number of cropped tests of each order.
const CROPS: usize = 20;

/// Inputs are prepared in blocks of at most this many measurements before any of them is timed.
const BLOCK: usize = 64;

/// A block holds at most this many inputs, or one measurement if its batch is larger.
const BLOCK_INPUTS: usize = 4096;

/// The fewest measurements per class with which a first-order statistic counts.
const MIN_FIRST: usize = 100;

/// The fewest measurements per class with which a second-order statistic counts. Squared
/// distances have heavy tails, so their t statistic needs more measurements to be normal.
const MIN_SECOND: usize = 1000;

/// The quantile of the standard normal distribution at 95 %, one-sided.
const Z_POWER: f64 = 1.645;

/// The quantile of the standard normal distribution at 97.5 %, for a two-sided 95 % interval.
const Z_INTERVAL: f64 = 1.960;

/// A measurement lasts about this many steps of the clock when the batch is chosen by default.
const STEPS_PER_MEASUREMENT: f64 = 50.0;

/// A measurement lasts about this many steps of a coarse clock, one whose readings repeat, when
/// the batch is chosen by default. With 50 steps of Apple's 24 MHz counter, an effect of one
/// step at the start of a measurement made controls and constant-time code flag on GitHub's
/// macOS runners, and with about 590 it did not. With the random start, 50 steps still made them
/// flag there (module docs).
const STEPS_PER_MEASUREMENT_COARSE: f64 = 600.0;

/// The largest batch chosen by default.
const MAX_BATCH: usize = 1 << 16;

/// The class of the input of one measurement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Class {
    /// The fixed secret, the same in every measurement of this class.
    Fixed,
    /// A secret drawn at random for every measurement.
    Random,
}

impl Class {
    fn index(self) -> usize {
        match self {
            Class::Fixed => 0,
            Class::Random => 1,
        }
    }
}

/// The random numbers of a test: the order of the classes and the random inputs (xoshiro256**,
/// seeded through SplitMix64). Not for keys: it is fast and reproducible, not secure.
#[derive(Clone, Debug)]
pub struct Rng {
    state: [u64; 4],
}

impl Rng {
    /// The generator of a seed.
    pub fn new(seed: u64) -> Self {
        let mut x = seed;
        let mut next = || {
            x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = x;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        Self {
            state: [next(), next(), next(), next()],
        }
    }

    /// The next 64 random bits.
    pub fn next_u64(&mut self) -> u64 {
        let s = &mut self.state;
        let result = s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = s[1] << 17;
        s[2] ^= s[0];
        s[3] ^= s[1];
        s[1] ^= s[2];
        s[0] ^= s[3];
        s[2] ^= t;
        s[3] = s[3].rotate_left(45);
        result
    }

    /// Fills `bytes` with random bytes.
    pub fn fill(&mut self, bytes: &mut [u8]) {
        for chunk in bytes.chunks_mut(8) {
            let random = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&random[..chunk.len()]);
        }
    }

    /// A random number below `bound`, uniform (Lemire's method). Panics if `bound` is 0.
    pub fn below(&mut self, bound: u64) -> u64 {
        assert!(bound != 0, "Rng::below: the bound is 0");
        let threshold = bound.wrapping_neg() % bound;
        loop {
            let product = u128::from(self.next_u64()) * u128::from(bound);
            if product as u64 >= threshold {
                return (product >> 64) as u64;
            }
        }
    }

    fn class(&mut self) -> Class {
        if self.next_u64() >> 63 == 0 {
            Class::Fixed
        } else {
            Class::Random
        }
    }
}

/// What measures the time of a batch of calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Clock {
    /// `std::time::Instant`, in nanoseconds. Its resolution is that of the system's clock, about
    /// 42 ns on Apple silicon (24 MHz).
    Instant,
    /// The counter that the processor offers to user space, in its ticks: the time stamp counter
    /// on x86-64 (`rdtsc` between two `lfence`s), the virtual counter on AArch64 (`cntvct_el0`
    /// after an `isb`). Both tick at a constant rate, not with the clock of the core. On the Apple
    /// M4 the counter reports 1 GHz but moves in steps of about 42 ticks.
    Counter,
    /// The cycles that the thread spends in user space, from the processor's performance counter
    /// through `perf_event_open` (Linux only). The count does not run while the thread waits and
    /// does not follow the clock frequency, so that a leak in cycles can be told from a change of
    /// frequency or the load of a shared machine. Opening it needs the right to count:
    /// `kernel.perf_event_paranoid` at most 2, `CAP_PERFMON` or root, and a virtual machine that
    /// passes the counter through.
    Cycles,
}

impl Clock {
    /// [`Clock::Cycles`] where it can be opened, otherwise [`Clock::Counter`] on x86-64 and
    /// AArch64, otherwise [`Clock::Instant`].
    pub fn best() -> Self {
        if Clock::Cycles.is_available() {
            Clock::Cycles
        } else if Clock::Counter.is_available() {
            Clock::Counter
        } else {
            Clock::Instant
        }
    }

    /// Whether this clock works here.
    pub fn is_available(self) -> bool {
        match self {
            Clock::Instant => true,
            Clock::Counter => cfg!(any(target_arch = "x86_64", target_arch = "aarch64")),
            Clock::Cycles => perf::Cycles::open().is_ok(),
        }
    }

    /// The unit of its readings: `ns`, `ticks` or `cycles`.
    pub fn unit(self) -> &'static str {
        match self {
            Clock::Instant => "ns",
            Clock::Counter => "ticks",
            Clock::Cycles => "cycles",
        }
    }
}

impl fmt::Display for Clock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Clock::Instant => "Instant",
            Clock::Counter => {
                if cfg!(target_arch = "x86_64") {
                    "counter (rdtsc)"
                } else {
                    "counter (cntvct_el0)"
                }
            }
            Clock::Cycles => "cycles (perf_event_open)",
        })
    }
}

/// A clock that cannot be used here, with the reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error(String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

/// One reading of a clock.
trait Timer {
    fn now(&mut self) -> u64;

    /// Waits `rounds` rounds of a loop that does nothing else, outside the timed windows.
    fn spin(&mut self, rounds: u64) {
        for round in 0..rounds {
            black_box(round);
        }
    }
}

struct InstantTimer(Instant);

impl Timer for InstantTimer {
    #[inline(always)]
    fn now(&mut self) -> u64 {
        self.0.elapsed().as_nanos() as u64
    }
}

struct CounterTimer;

impl Timer for CounterTimer {
    #[inline(always)]
    fn now(&mut self) -> u64 {
        counter()
    }
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn counter() -> u64 {
    let (low, high): (u32, u32);
    // SAFETY: every x86-64 processor has `lfence` (SSE2) and `rdtsc`, and Linux, the Apple
    // platforms and Windows let user space run `rdtsc`. The fences keep the read from moving past
    // the instructions around it. Neither instruction writes memory or the flags. The block is not
    // `nomem`, so that the compiler does not move memory accesses across it either.
    unsafe {
        core::arch::asm!(
            "lfence",
            "rdtsc",
            "lfence",
            out("eax") low,
            out("edx") high,
            options(nostack, preserves_flags),
        );
    }
    (u64::from(high) << 32) | u64::from(low)
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
fn counter() -> u64 {
    let ticks: u64;
    // SAFETY: Linux, Android, the Apple platforms and Windows let user space read the virtual
    // counter (`CNTKCTL_EL1.EL0VCTEN`), which their own clocks read. The `isb` makes the read wait
    // for the instructions before it. Neither instruction writes memory or the flags. The block is
    // not `nomem`, so that the compiler does not move memory accesses across it either.
    unsafe {
        core::arch::asm!(
            "isb",
            "mrs {ticks}, cntvct_el0",
            ticks = out(reg) ticks,
            options(nostack, preserves_flags),
        );
    }
    ticks
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn counter() -> u64 {
    unreachable!("Clock::Counter is not available on this target")
}

#[cfg(target_os = "linux")]
mod perf {
    use std::{fs::File, io::Read, os::fd::FromRawFd};

    use super::{Error, Timer};

    /// The counter of the cycles that the calling thread spends in user space.
    pub(super) struct Cycles(File);

    /// `struct perf_event_attr` up to `config1` (`PERF_ATTR_SIZE_VER0`, 64 bytes).
    #[repr(C)]
    struct Attr {
        kind: u32,
        size: u32,
        config: u64,
        sample_period: u64,
        sample_type: u64,
        read_format: u64,
        flags: u64,
        wakeup_events: u32,
        bp_type: u32,
        config1: u64,
    }

    const _: () = assert!(core::mem::size_of::<Attr>() == 64);

    impl Cycles {
        pub(super) fn open() -> Result<Self, Error> {
            let attr = Attr {
                kind: 0, // PERF_TYPE_HARDWARE
                size: 64,
                config: 0, // PERF_COUNT_HW_CPU_CYCLES
                sample_period: 0,
                sample_type: 0,
                read_format: 0,
                flags: (1 << 5) | (1 << 6), // exclude_kernel, exclude_hv, enabled from the start
                wakeup_events: 0,
                bp_type: 0,
                config1: 0,
            };
            // SAFETY: `attr` is a valid `perf_event_attr` of the size it states and lives across
            // the call. The call counts the calling thread (pid 0) on any CPU (-1), in no group
            // (-1), without flags, and returns a new descriptor or -1.
            let fd = unsafe {
                libc::syscall(
                    libc::SYS_perf_event_open,
                    &attr as *const Attr,
                    0 as libc::pid_t,
                    -1 as libc::c_int,
                    -1 as libc::c_int,
                    0 as libc::c_ulong,
                )
            };
            if fd < 0 {
                return Err(Error(std::format!(
                    "perf_event_open failed: {} (it needs kernel.perf_event_paranoid at most 2, \
                     CAP_PERFMON or root, and a processor counter that the system passes through)",
                    std::io::Error::last_os_error()
                )));
            }
            // SAFETY: the descriptor was just opened and nothing else owns it.
            let mut cycles = Cycles(unsafe { File::from_raw_fd(fd as i32) });
            // a counter that opens but does not count (some virtual machines) is no clock
            let first = cycles.now();
            let mut spin = 0u64;
            for i in 0..10_000u64 {
                spin = std::hint::black_box(spin.wrapping_add(i));
            }
            if cycles.now() == first {
                return Err(Error(
                    "perf_event_open: the cycle counter does not count".into(),
                ));
            }
            Ok(cycles)
        }
    }

    impl Timer for Cycles {
        fn now(&mut self) -> u64 {
            let mut count = [0u8; 8];
            self.0
                .read_exact(&mut count)
                .expect("reading the cycle counter");
            u64::from_ne_bytes(count)
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod perf {
    use super::{Error, Timer};

    pub(super) enum Cycles {}

    impl Cycles {
        pub(super) fn open() -> Result<Self, Error> {
            Err(Error("Clock::Cycles needs Linux (perf_event_open)".into()))
        }
    }

    impl Timer for Cycles {
        fn now(&mut self) -> u64 {
            match *self {}
        }
    }
}

/// A timing test of one operation. See [the module](self).
#[derive(Clone, Debug)]
pub struct Test {
    name: String,
    measurements: usize,
    batch: Option<usize>,
    clock: Option<Clock>,
    seed: u64,
}

impl Test {
    /// A test with 100,000 measurements, the batch chosen from the speed of the operation, the
    /// clock of [`Clock::best`] and a seed derived from the name.
    pub fn new(name: impl Into<String>) -> Self {
        let name = name.into();
        // FNV-1a
        let seed = name.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
            (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
        });
        Self {
            name,
            measurements: 100_000,
            batch: None,
            clock: None,
            seed,
        }
    }

    /// The number of measurements after the warm-up, both classes together, at least 1000.
    pub fn measurements(mut self, measurements: usize) -> Self {
        self.measurements = measurements.max(1000);
        self
    }

    /// The number of calls that one measurement times, at least 1.
    pub fn batch(mut self, calls: usize) -> Self {
        self.batch = Some(calls.max(1));
        self
    }

    /// The clock.
    pub fn clock(mut self, clock: Clock) -> Self {
        self.clock = Some(clock);
        self
    }

    /// The seed of the [`Rng`] that orders the classes and that `fixed` and `random` receive.
    pub fn seed(mut self, seed: u64) -> Self {
        self.seed = seed;
        self
    }

    /// Runs the test: `fixed` draws the inputs of [`Class::Fixed`], `random` those of
    /// [`Class::Random`], and `op` is timed on each, a batch of calls per measurement. Fails only
    /// if the clock cannot be used.
    ///
    /// The secret of `fixed` must be the same every time. The rest of its input may be fresh:
    /// public data drawn at random, or the secret itself in random shares that `op` recombines,
    /// which keeps a processor that times loaded values by whether they repeat (the Apple M4, see
    /// [the module](self)) out of the test.
    ///
    /// Every input is made the same way, whatever its class: both `fixed` and `random` draw one,
    /// and the same code keeps one of the two. So the classes differ in their data and in nothing
    /// else, which matters: inputs that the two classes make with different code can differ in
    /// their timing even when their bytes are equal. All of it happens outside the timed window.
    pub fn run<I>(
        &self,
        mut fixed: impl FnMut(&mut Rng) -> I,
        mut random: impl FnMut(&mut Rng) -> I,
        mut op: impl FnMut(&mut I),
    ) -> Result<Report, Error> {
        let mut prepare = |class: Class, rng: &mut Rng| {
            let mut pair = core::mem::ManuallyDrop::new([random(rng), fixed(rng)]);
            // The input of the class is read from its place and the other dropped, by the same
            // code either way. Not a swap of the kept input to the front: that moved an input onto
            // itself for one class only, and on an Apple M4 with DIT set the difference reached the
            // measurements of a short target (module docs).
            let keep = usize::from(class == Class::Fixed);
            let base = pair.as_mut_ptr();
            // SAFETY: `keep` is 0 or 1, so both places are in the array. The kept input is read
            // once and the other dropped once, and `ManuallyDrop` keeps the array from dropping
            // either again, also when that drop panics.
            unsafe {
                let chosen = core::ptr::read(base.add(keep));
                core::ptr::drop_in_place(base.add(1 - keep));
                chosen
            }
        };
        let clock = self.clock.unwrap_or_else(Clock::best);
        match clock {
            Clock::Instant => Ok(self.run_with(
                clock,
                &mut InstantTimer(Instant::now()),
                &mut prepare,
                &mut op,
            )),
            Clock::Counter => {
                if !clock.is_available() {
                    return Err(Error("Clock::Counter needs x86-64 or AArch64".into()));
                }
                Ok(self.run_with(clock, &mut CounterTimer, &mut prepare, &mut op))
            }
            Clock::Cycles => {
                let mut timer = perf::Cycles::open()?;
                Ok(self.run_with(clock, &mut timer, &mut prepare, &mut op))
            }
        }
    }

    fn run_with<I>(
        &self,
        clock: Clock,
        timer: &mut impl Timer,
        prepare: &mut impl FnMut(Class, &mut Rng) -> I,
        op: &mut impl FnMut(&mut I),
    ) -> Report {
        let mut rng = Rng::new(self.seed);
        let resolution = Resolution::of(timer);
        let spins = spins_per_step(timer, resolution.step);
        let batch = self
            .batch
            .unwrap_or_else(|| choose_batch(timer, &mut rng, prepare, op, resolution));
        let warmups = (self.measurements / 10).max(1000);
        let mut warmup = Vec::with_capacity(warmups);
        let mut run = Run {
            timer,
            rng: &mut rng,
            batch,
            spins,
        };
        run.measure(warmups, prepare, op, &mut warmup);
        let mut measured = Vec::with_capacity(self.measurements);
        run.measure(self.measurements, prepare, op, &mut measured);
        let warmup: Vec<f64> = warmup.into_iter().map(|(_, x)| x).collect();
        let mut sorted = warmup.clone();
        sorted.sort_by(f64::total_cmp);
        let median = sorted.get(sorted.len() / 2).copied().unwrap_or(0.0);
        Report {
            name: self.name.clone(),
            clock,
            batch,
            step: resolution.step,
            readings_per_step: resolution.readings,
            steps: median * batch as f64 / resolution.step,
            analysis: analyze(&warmup, &measured),
        }
    }
}

/// How a clock steps.
#[derive(Clone, Copy, Debug)]
struct Resolution {
    /// The median of the nonzero differences of consecutive readings, in the unit of the clock.
    step: f64,
    /// The readings per change of the reading, on average: about 1 for a clock that every
    /// reading sees move, such as rdtsc, and 4 to 5 for Apple's 24 MHz counter on an M4.
    readings: f64,
}

impl Resolution {
    fn of(timer: &mut impl Timer) -> Self {
        let mut steps = Vec::with_capacity(256);
        let mut reads = 0usize;
        let mut last = timer.now();
        for _ in 0..100_000 {
            let now = timer.now();
            reads += 1;
            if now != last {
                steps.push(now.wrapping_sub(last));
                last = now;
                if steps.len() == steps.capacity() {
                    break;
                }
            }
        }
        let changes = steps.len().max(1);
        steps.sort_unstable();
        Self {
            step: steps.get(steps.len() / 2).copied().unwrap_or(1).max(1) as f64,
            readings: reads as f64 / changes as f64,
        }
    }

    /// Whether two readings in a row see the clock unchanged, on average: a clock that rounds
    /// every measurement to its steps.
    fn coarse(self) -> bool {
        self.readings >= 2.0
    }
}

/// The rounds of [`Timer::spin`] that last about one step of the clock, at least 1, from the
/// fastest of several tries.
fn spins_per_step(timer: &mut impl Timer, step: f64) -> u64 {
    let mut least = |rounds: u64| {
        (0..5)
            .map(|_| {
                let start = timer.now();
                timer.spin(rounds);
                timer.now().wrapping_sub(start) as f64
            })
            .fold(f64::INFINITY, f64::min)
    };
    least(1 << 10);
    let mut rounds = 1u64 << 6;
    loop {
        let elapsed = least(rounds);
        if elapsed >= 100.0 * step || rounds >= 1 << 40 {
            let per_step = rounds as f64 * step / elapsed.max(f64::MIN_POSITIVE);
            return (per_step.round() as u64).max(1);
        }
        rounds *= 2;
    }
}

/// A batch that makes a measurement last about [`STEPS_PER_MEASUREMENT`] steps of the clock, or
/// [`STEPS_PER_MEASUREMENT_COARSE`] steps of a clock that is coarser than a reading of it.
fn choose_batch<I>(
    timer: &mut impl Timer,
    rng: &mut Rng,
    prepare: &mut impl FnMut(Class, &mut Rng) -> I,
    op: &mut impl FnMut(&mut I),
    resolution: Resolution,
) -> usize {
    let step = resolution.step;
    // A clock that two readings in a row see unchanged, on average, rounds every measurement to
    // its steps (Apple's 24 MHz counter): a longer measurement makes one step a smaller part of
    // it. A clock that every reading sees move (rdtsc) keeps the shorter measurement, which a
    // larger batch made flag on an x86-64 runner.
    let steps_per_measurement = if resolution.coarse() {
        STEPS_PER_MEASUREMENT_COARSE
    } else {
        STEPS_PER_MEASUREMENT
    };
    // the time of one call on inputs of both classes, after a warm-up that takes the first
    // touches of memory (page faults) out, the least of several tries
    let mut inputs: Vec<I> = (0..64)
        .map(|i| {
            let class = if i % 2 == 0 {
                Class::Fixed
            } else {
                Class::Random
            };
            prepare(class, rng)
        })
        .collect();
    let mut run = |calls: usize| {
        let start = timer.now();
        for i in 0..calls {
            op(black_box(&mut inputs[i % 64]));
        }
        timer.now().wrapping_sub(start) as f64
    };
    run(1024);
    let mut calls = 1usize;
    loop {
        let elapsed = run(calls);
        if elapsed >= 100.0 * step || calls >= MAX_BATCH * 16 {
            let least = (0..4).map(|_| run(calls)).fold(elapsed, f64::min);
            let per_call = (least / calls as f64).max(f64::MIN_POSITIVE);
            let batch = (steps_per_measurement * step / per_call).ceil();
            return (batch as usize).clamp(1, MAX_BATCH);
        }
        calls *= 2;
    }
}

/// What the measurements of a test share: the clock, the random numbers, the batch and the rounds
/// of a spin that last a step of the clock.
struct Run<'a, T> {
    timer: &'a mut T,
    rng: &'a mut Rng,
    batch: usize,
    spins: u64,
}

impl<T: Timer> Run<'_, T> {
    /// Takes `count` measurements in blocks, each `(class, time per call)`. Each call of a
    /// measurement gets its own input of the measurement's class.
    fn measure<I>(
        &mut self,
        count: usize,
        prepare: &mut impl FnMut(Class, &mut Rng) -> I,
        op: &mut impl FnMut(&mut I),
        out: &mut Vec<(Class, f64)>,
    ) {
        let batch = self.batch;
        let per_block = (BLOCK_INPUTS / batch).clamp(1, BLOCK);
        let mut classes = Vec::with_capacity(per_block + 1);
        let mut inputs: Vec<I> = Vec::with_capacity((per_block + 1) * batch);
        let mut done = 0;
        while done < count {
            let k = per_block.min(count - done);
            // the first batch of the block opens it, untimed
            classes.clear();
            classes.extend((0..=k).map(|_| self.rng.class()));
            // the inputs of the opening batch are prepared last, so that what their preparation
            // leaves behind (caches, predictors) belongs to a class that is not measured
            inputs.clear();
            for &class in classes[1..].iter().chain(&classes[..1]) {
                for _ in 0..batch {
                    inputs.push(prepare(class, self.rng));
                }
            }
            let (timed, opening) = inputs.split_at_mut(k * batch);
            for input in opening {
                op(black_box(input));
            }
            for (&class, chunk) in classes[1..].iter().zip(timed.chunks_exact_mut(batch)) {
                self.random_phase();
                let start = self.timer.now();
                for input in chunk {
                    op(black_box(input));
                }
                let end = self.timer.now();
                out.push((class, end.wrapping_sub(start) as f64 / batch as f64));
            }
            done += k;
        }
        black_box(&mut inputs);
    }

    /// Waits for the clock to step, then a random part of a step, so that a measurement starts at
    /// a point of a step that nothing before it decides, its class included: a clock rounds a
    /// measurement to whole steps, and one that starts at a point that depends on the class gets
    /// rounded differently for each class (module docs).
    fn random_phase(&mut self) {
        let edge = self.timer.now();
        for _ in 0..1_000_000 {
            if self.timer.now() != edge {
                break;
            }
        }
        let rounds = self.rng.below(self.spins);
        self.timer.spin(rounds);
    }
}

/// The order of a statistic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Order {
    /// Welch's t-test on the measurements: a difference of the means.
    First,
    /// Welch's t-test on the squared distance of each measurement from the mean of its class: a
    /// difference of the spreads.
    Second,
}

/// One t statistic of an [`Analysis`].
#[derive(Clone, Copy, Debug, PartialEq)]
#[non_exhaustive]
pub struct Statistic {
    /// First or second order.
    pub order: Order,
    /// `None` for every measurement, `Some(p)` for those at or below the `p` quantile of the
    /// warm-up run.
    pub crop: Option<f64>,
    /// Welch's t, positive when the fixed class has the larger mean (first order) or spread
    /// (second order).
    pub t: f64,
    /// The measurements of each class that it covers, `[fixed, random]`.
    pub samples: [usize; 2],
}

impl Statistic {
    /// Its order and crop, as in "second order, cropped at 99.9 %".
    fn place(&self) -> String {
        let order = match self.order {
            Order::First => "first order",
            Order::Second => "second order",
        };
        match self.crop {
            None => std::format!("{order}, uncropped"),
            Some(p) => std::format!("{order}, cropped at {:.1} %", 100.0 * p),
        }
    }
}

impl fmt::Display for Statistic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: t {:+.2}", self.place(), self.t)
    }
}

/// The statistics of a set of measurements. See [`analyze`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Analysis {
    /// The measurements of each class, `[fixed, random]`.
    pub samples: [usize; 2],
    /// The mean of each class, `[fixed, random]`.
    pub mean: [f64; 2],
    /// The mean of the fixed class minus that of the random class.
    pub difference: f64,
    /// The 95 % confidence interval of [`difference`](Self::difference), normal approximation.
    pub interval: (f64, f64),
    /// The difference of the means that the uncropped first-order test would find (|t| beyond
    /// [`THRESHOLD`]) with a probability of about 95 %, given the variances and the numbers of
    /// measurements of this run (normal approximation). A larger leak in the mean would most
    /// likely have been reported. The cropped and second-order tests see other differences, so
    /// this is a bound on what the run could miss in the mean, not on every leak.
    pub detectable: f64,
    /// The uncropped first-order statistic.
    pub uncropped: Statistic,
    /// The statistic of the largest absolute value, the one that decides [`leak`](Self::leak).
    pub largest: Statistic,
    /// Every statistic that had enough measurements, first order before second, uncropped
    /// before cropped.
    pub statistics: Vec<Statistic>,
}

impl Analysis {
    /// Whether a statistic lies beyond [`THRESHOLD`].
    pub fn leak(&self) -> bool {
        self.largest.t.abs() > THRESHOLD
    }
}

/// Analyzes measurements of the two classes, `(class, value)` in the order they were taken. The
/// cropped tests cut at percentiles of `warmup`, measurements of the same operation taken before
/// and not tested, and are left out when `warmup` is empty. [`Test::run`] calls this on its own
/// measurements. Call it directly for measurements taken another way, such as by a cycle counter
/// on a microcontroller. A first-order statistic counts with at least 100 measurements of each
/// class, a second-order one with at least 1000. When none counts, the uncropped statistic
/// decides.
pub fn analyze(warmup: &[f64], measured: &[(Class, f64)]) -> Analysis {
    let mut warm: Vec<f64> = warmup.iter().copied().filter(|x| x.is_finite()).collect();
    warm.sort_by(f64::total_cmp);
    let mut crops: Vec<(Option<f64>, f64)> = std::vec![(None, f64::INFINITY)];
    if !warm.is_empty() {
        for k in 1..=CROPS {
            // dudect's percentiles, denser towards the tail
            let p = 1.0 - 0.5f64.powf(10.0 * k as f64 / CROPS as f64);
            let threshold = warm[((warm.len() - 1) as f64 * p) as usize];
            crops.push((Some(p), threshold));
        }
    }
    let mut first = Vec::with_capacity(crops.len());
    let mut second = Vec::with_capacity(crops.len());
    for &(crop, threshold) in &crops {
        let kept = || measured.iter().filter(move |(_, x)| *x <= threshold);
        let mut moments = [Welford::default(); 2];
        for &(class, x) in kept() {
            moments[class.index()].push(x);
        }
        first.push((crop, moments));
        let mut spreads = [Welford::default(); 2];
        for &(class, x) in kept() {
            let d = x - moments[class.index()].mean;
            spreads[class.index()].push(d * d);
        }
        second.push((crop, spreads));
    }
    let statistic = |order, crop, m: &[Welford; 2]| Statistic {
        order,
        crop,
        t: welch_t(&m[0], &m[1]),
        samples: [m[0].n as usize, m[1].n as usize],
    };
    let raw = first[0].1;
    let uncropped = statistic(Order::First, None, &raw);
    let mut statistics = Vec::with_capacity(2 * crops.len());
    for (crop, m) in &first {
        if m[0].n as usize >= MIN_FIRST && m[1].n as usize >= MIN_FIRST {
            statistics.push(statistic(Order::First, *crop, m));
        }
    }
    for (crop, m) in &second {
        if m[0].n as usize >= MIN_SECOND && m[1].n as usize >= MIN_SECOND {
            statistics.push(statistic(Order::Second, *crop, m));
        }
    }
    let largest = statistics
        .iter()
        .copied()
        .filter(|s| !s.t.is_nan())
        .max_by(|a, b| a.t.abs().total_cmp(&b.t.abs()))
        .unwrap_or(uncropped);
    let se = standard_error(&raw[0], &raw[1]);
    let difference = raw[0].mean - raw[1].mean;
    Analysis {
        samples: [raw[0].n as usize, raw[1].n as usize],
        mean: [raw[0].mean, raw[1].mean],
        difference,
        interval: (difference - Z_INTERVAL * se, difference + Z_INTERVAL * se),
        detectable: (THRESHOLD + Z_POWER) * se,
        uncropped,
        largest,
        statistics,
    }
}

/// Running mean and variance (Welford).
#[derive(Clone, Copy, Default)]
struct Welford {
    n: f64,
    mean: f64,
    m2: f64,
}

impl Welford {
    fn push(&mut self, x: f64) {
        self.n += 1.0;
        let d = x - self.mean;
        self.mean += d / self.n;
        self.m2 += d * (x - self.mean);
    }

    fn variance(&self) -> f64 {
        if self.n > 1.0 {
            self.m2 / (self.n - 1.0)
        } else {
            0.0
        }
    }
}

fn standard_error(a: &Welford, b: &Welford) -> f64 {
    if a.n == 0.0 || b.n == 0.0 {
        return f64::NAN;
    }
    (a.variance() / a.n + b.variance() / b.n).sqrt()
}

fn welch_t(a: &Welford, b: &Welford) -> f64 {
    let se = standard_error(a, b);
    let d = a.mean - b.mean;
    if se.is_nan() {
        f64::NAN
    } else if se == 0.0 {
        // no spread at all: equal means are no evidence, unequal ones are certain
        if d == 0.0 {
            0.0
        } else {
            d.signum() * f64::INFINITY
        }
    } else {
        d / se
    }
}

/// The result of a [`Test`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Report {
    /// The name of the test.
    pub name: String,
    /// The clock of the measurements.
    pub clock: Clock,
    /// The calls per measurement.
    pub batch: usize,
    /// The step of the clock, in its unit: the median of the nonzero differences of consecutive
    /// readings, such as 1 for rdtsc and about 42 for Apple's counter.
    pub step: f64,
    /// How many readings saw each value of the clock, on average. From 2 on, the clock counts as
    /// coarse, and a measurement chosen by default lasts about 600 of its steps, not 50.
    pub readings_per_step: f64,
    /// The steps of the clock that a measurement of the warm-up lasted, the median.
    pub steps: f64,
    /// The statistics, in the unit of the clock per call.
    pub analysis: Analysis,
}

impl Report {
    /// Whether a statistic lies beyond [`THRESHOLD`].
    pub fn leak(&self) -> bool {
        self.analysis.leak()
    }
}

impl fmt::Display for Report {
    /// One line: the verdict and the statistic that decides it, the measurements and the steps of
    /// the clock that one lasted, the means per call, their difference with its 95 % interval, and
    /// the detectable difference.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let a = &self.analysis;
        let unit = self.clock.unit();
        write!(
            f,
            "{}: {}, largest |t| {:.2} ({}), {} + {} measurements of {} call{} (a median of {} \
             steps of {} {unit}, {} readings a step), fixed {} and random {} {unit} per call, \
             difference {} (95 %: {} to {}), detectable {} {unit}",
            self.name,
            if self.leak() { "LEAK" } else { "no leak found" },
            a.largest.t.abs(),
            a.largest.place(),
            a.samples[0],
            a.samples[1],
            self.batch,
            if self.batch == 1 { "" } else { "s" },
            Value(self.steps),
            Value(self.step),
            Value(self.readings_per_step),
            Value(a.mean[0]),
            Value(a.mean[1]),
            Value(a.difference),
            Value(a.interval.0),
            Value(a.interval.1),
            Value(a.detectable),
        )
    }
}

/// A number with four significant digits or so.
struct Value(f64);

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let x = self.0;
        let magnitude = x.abs();
        if !x.is_finite() || magnitude >= 1000.0 {
            write!(f, "{x:.0}")
        } else if magnitude >= 100.0 {
            write!(f, "{x:.1}")
        } else if magnitude >= 10.0 {
            write!(f, "{x:.2}")
        } else if magnitude >= 1.0 {
            write!(f, "{x:.3}")
        } else {
            write!(f, "{x:.4}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    /// A clock whose reading takes `read` units of time and shows the time rounded down to a
    /// multiple of `step`.
    struct Fake<'a> {
        time: &'a Cell<u64>,
        read: u64,
        step: u64,
    }

    impl Timer for Fake<'_> {
        fn now(&mut self) -> u64 {
            self.time.set(self.time.get() + self.read);
            self.time.get() / self.step * self.step
        }

        fn spin(&mut self, rounds: u64) {
            self.time.set(self.time.get() + rounds);
        }
    }

    /// The steps of the clock that a measurement of the chosen batch lasts, for a call of 2 units.
    fn steps(read: u64, step: u64) -> f64 {
        let time = Cell::new(0);
        let mut timer = Fake {
            time: &time,
            read,
            step,
        };
        let resolution = Resolution::of(&mut timer);
        let batch = choose_batch(
            &mut timer,
            &mut Rng::new(1),
            &mut |_, _| (),
            &mut |_: &mut ()| time.set(time.get() + 2),
            resolution,
        );
        (batch * 2) as f64 / read.max(step) as f64
    }

    #[test]
    fn a_coarse_clock_gets_longer_measurements() {
        // A clock that every reading sees move, as rdtsc: its step is the time of a reading.
        let fine = steps(25, 1);
        assert!((45.0..=55.0).contains(&fine), "{fine}");
        // A clock that moves once in about eight readings, as Apple's 24 MHz counter.
        let coarse = steps(5, 42);
        assert!((550.0..=650.0).contains(&coarse), "{coarse}");
    }

    /// A control on a clock of steps of 42 units, on a machine whose times repeat exactly and
    /// which resumes at a step of the clock before each block, so that what comes before a
    /// measurement decides where in a step it starts, as on a quiet virtual machine whose start
    /// phase does not wander. A batch of more than 4096 calls makes every block time one
    /// measurement, right after the preparation of its inputs, which takes 3 units an input longer
    /// for the fixed class, as a read at a place that depends on the class may. The timed calls
    /// take the same time in both classes, so no leak. Without the random start of each
    /// measurement, the clock rounds the measurements of the two classes differently, and the test
    /// reports a leak.
    #[test]
    fn a_class_that_takes_longer_to_prepare_is_no_leak() {
        const BATCH: u64 = 4097;
        let time = Cell::new(0);
        let prepared = Cell::new(0u64);
        let mut timer = Fake {
            time: &time,
            read: 1,
            step: 42,
        };
        let report = Test::new("control")
            .measurements(4000)
            .batch(BATCH as usize)
            .run_with(
                Clock::Counter,
                &mut timer,
                &mut |class, _| {
                    // a block prepares two batches: the timed one and the opening one
                    if prepared.get().is_multiple_of(2 * BATCH) {
                        time.set((time.get() / 42 + 1) * 42);
                    }
                    prepared.set(prepared.get() + 1);
                    time.set(time.get() + if class == Class::Fixed { 4 } else { 1 });
                },
                &mut |_: &mut ()| time.set(time.get() + 3),
            );
        assert!(!report.leak(), "{report}");
        // The measurements still take the time of the calls.
        assert!((report.analysis.mean[0] - 3.0).abs() < 0.01, "{report}");
    }
}

//! The self-test of `timing`: every primitive of `ct` that it times must show no leak, every
//! function with a planted leak must show one, and every target must show none when both classes
//! get the fixed input (the control, which a timing test that treats its classes differently
//! fails).
//!
//! ```text
//! cargo run --release --features timing --example timing_selftest -- \
//!     [--clock instant|counter|cycles] [--measurements N] [--seed N] [--no-dit] [FILTER]
//! ```
//!
//! `--seed` gives every test that seed instead of one derived from its name, to draw other classes
//! and inputs. The repeat of a test in a new process keeps a seed of its own.
//!
//! Each line gives the report of one target (`timing::Report`), and the exit status is 0 when
//! every target behaves as expected. A test whose verdict is not the expected one runs once more,
//! with another seed, in a new process of this program, and fails only if the repeat agrees. A
//! statistic lands beyond the threshold now and then without a leak (one control in 261 on an
//! Apple M4 and an AMD EPYC, and the control of `lt_slices` in 5 runs of 30 on GitHub's arm64
//! runner, for a cause not found yet), and on an AMD EPYC under load such a flag held within a
//! process and passed in the next, so that a repeat in the same process would not tell it from a
//! leak (3 controls in 600 flagged there, each in a process of its own, and each passed in the
//! next, docs/timing.md). A leak, and a leaky twin that works, shows in every process. On AArch64
//! the targets run with DIT set where the processor has it, unless `--no-dit`, since the
//! primitives of `ct` rely on it there.
//!
//! A secret that fits in a register enters as two random shares, `s ^ r` and `r` with a fresh `r`
//! for every input, which the operation recombines in a register. What the operation loads is then
//! random in both classes, and only the recombined secret differs. On the Apple M4, a value that a
//! program loads and then computes with takes a time that depends on whether it repeats from one
//! call to the next, even with DIT set, and the fixed class makes the secret repeat: shares keep
//! that property of how a program stores its secrets out of a test of the primitives
//! (`timing_repeated_values` shows it). A primitive that moved the recombined secret to memory and
//! back would still show, since that value repeats. The slices stay as they are, since recombining
//! them would itself go through memory. The operations do not pass loaded values through
//! `black_box`, which stores a value and reads it back: the input is hidden from the compiler
//! already.

#![allow(missing_docs)]

use std::{hint::black_box, process::ExitCode};

use side_channel_toolkit::{
    ct::{self, Mask},
    dit,
    timing::{Clock, Report, Rng, Test},
};

/// The secret that the comparisons compare with.
static SECRET: [u8; 64] = {
    let mut s = [0u8; 64];
    let mut i = 0;
    while i < 64 {
        s[i] = (i as u8).wrapping_mul(37).wrapping_add(11);
        i += 1;
    }
    s
};

/// A table of 256 entries for `ct::lookup`.
static SMALL: [u64; 256] = table();

/// A table of 65,536 entries (512 KiB), larger than the first-level cache of any processor here,
/// for a lookup at a secret index.
static LARGE: [u64; 1 << 16] = table();

const fn table<const N: usize>() -> [u64; N] {
    let mut t = [0u64; N];
    let mut i = 0;
    while i < N {
        t[i] = (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        i += 1;
    }
    t
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Clean,
    Leaky,
    /// Leaky where the processor's divider takes a time that depends on its operands, which not
    /// every processor's does: some of GitHub's x86-64 runners divide in constant time. A leak is
    /// expected, and its absence, after the repeat, is reported rather than failed.
    LeakyIfTheDividerIs,
}

struct Target {
    name: &'static str,
    kind: Kind,
    /// Runs the test, with the fixed input in both classes when the flag is set.
    run: fn(Test, bool) -> Report,
}

/// The random inputs of a target, or the fixed ones again in the control.
fn draw<I>(
    control: bool,
    mut fixed: impl FnMut(&mut Rng) -> I,
    mut random: impl FnMut(&mut Rng) -> I,
) -> impl FnMut(&mut Rng) -> I {
    move |rng| if control { fixed(rng) } else { random(rng) }
}

/// Two shares of a secret: `s ^ r` and a fresh random `r`.
fn share<T: Copy + core::ops::BitXor<Output = T>>(secret: T, r: T) -> (T, T) {
    (secret ^ r, r)
}

/// A random value of the type, from the generator.
trait Draw: Sized {
    fn draw(rng: &mut Rng) -> Self;
}

impl Draw for u8 {
    fn draw(rng: &mut Rng) -> Self {
        rng.next_u64() as u8
    }
}

impl Draw for u64 {
    fn draw(rng: &mut Rng) -> Self {
        rng.next_u64()
    }
}

impl Draw for usize {
    fn draw(rng: &mut Rng) -> Self {
        rng.next_u64() as usize
    }
}

impl Draw for u128 {
    fn draw(rng: &mut Rng) -> Self {
        u128::from(rng.next_u64()) << 64 | u128::from(rng.next_u64())
    }
}

/// A secret in two fresh shares.
fn shares<T: Copy + Draw + core::ops::BitXor<Output = T>>(secret: T, rng: &mut Rng) -> (T, T) {
    share(secret, T::draw(rng))
}

/// The secret that two shares make.
fn join<T: core::ops::BitXor<Output = T> + Copy>((a, b): (T, T)) -> T {
    a ^ b
}

fn bytes(rng: &mut Rng) -> [u8; 64] {
    let mut x = [0u8; 64];
    rng.fill(&mut x);
    x
}

/// A comparison that stops at the first byte that differs.
#[inline(never)]
fn early_exit_eq(a: &[u8; 64], b: &[u8; 64]) -> bool {
    for i in 0..64 {
        if black_box(a[i]) != b[i] {
            return false;
        }
    }
    true
}

/// Eight divisions by a secret in a chain, each waiting for the one before. The dividend keeps its
/// top bit, so that a divisor of 1 gives a quotient of 64 bits and a random divisor one of a few
/// bits: a divider whose time depends on its operands adds the difference eight times.
#[inline(never)]
fn divide(d: u64) -> u64 {
    let d = black_box(d | 1);
    let mut x = black_box(u64::MAX);
    for _ in 0..8 {
        x = (x | 1 << 63) / d;
    }
    x
}

/// Cheap work for an even secret, more work for an odd one.
#[inline(never)]
fn branch(secret: u64) -> u64 {
    if black_box(secret) & 1 == 0 {
        black_box(3)
    } else {
        let mut acc = black_box(5u64);
        for _ in 0..8 {
            acc = black_box(acc.wrapping_mul(acc));
        }
        acc
    }
}

fn expect(result: Result<Report, side_channel_toolkit::timing::Error>) -> Report {
    result.unwrap_or_else(|e| {
        eprintln!("timing_selftest: {e}");
        std::process::exit(2)
    })
}

const TARGETS: &[Target] = &[
    Target {
        name: "ct::Mask::eq_slices, 64 bytes, equal against random",
        kind: Kind::Clean,
        run: |test, control| {
            let fixed = |_: &mut Rng| SECRET;
            expect(test.run(fixed, draw(control, fixed, bytes), |x| {
                let _ = black_box(Mask::eq_slices(black_box(&SECRET), x));
            }))
        },
    },
    Target {
        name: "ct::Mask::lt_slices, 64 bytes, equal against random",
        kind: Kind::Clean,
        run: |test, control| {
            let fixed = |_: &mut Rng| SECRET;
            expect(test.run(fixed, draw(control, fixed, bytes), |x| {
                let _ = black_box(Mask::lt_slices(black_box(&SECRET), x));
            }))
        },
    },
    Target {
        name: "ct::Mask::eq and select, u8, equal against random",
        kind: Kind::Clean,
        run: |test, control| {
            let fixed = |rng: &mut Rng| (shares(0x5au8, rng), shares(0x5au8, rng));
            let random = |rng: &mut Rng| {
                let (a, b) = (u8::draw(rng), u8::draw(rng));
                (shares(a, rng), shares(b, rng))
            };
            expect(test.run(fixed, draw(control, fixed, random), |(a, b)| {
                black_box(Mask::eq(join(*a), join(*b)).select(1u8, 2u8));
            }))
        },
    },
    Target {
        name: "ct::Mask::lt and select, u64, equal against random",
        kind: Kind::Clean,
        run: |test, control| {
            let fixed = |rng: &mut Rng| (shares(0u64, rng), shares(0u64, rng));
            let random = |rng: &mut Rng| {
                let (a, b) = (u64::draw(rng), u64::draw(rng));
                (shares(a, rng), shares(b, rng))
            };
            expect(test.run(fixed, draw(control, fixed, random), |(a, b)| {
                black_box(Mask::lt(join(*a), join(*b)).select(1u64, 2u64));
            }))
        },
    },
    Target {
        name: "ct::Mask::nonzero and select, u128, zero against random",
        kind: Kind::Clean,
        run: |test, control| {
            let fixed = |rng: &mut Rng| shares(0u128, rng);
            let random = |rng: &mut Rng| {
                let x = u128::draw(rng);
                shares(x, rng)
            };
            expect(test.run(fixed, draw(control, fixed, random), |x| {
                black_box(Mask::nonzero(join(*x)).select(3u128, 5u128));
            }))
        },
    },
    Target {
        name: "ct::Mask::swap_slices, 64 bytes, false against random",
        kind: Kind::Clean,
        run: |test, control| {
            let fixed = |rng: &mut Rng| (shares(0u8, rng), bytes(rng), bytes(rng));
            let random = |rng: &mut Rng| {
                let condition = u8::draw(rng);
                (shares(condition, rng), bytes(rng), bytes(rng))
            };
            expect(
                test.run(fixed, draw(control, fixed, random), |(condition, a, b)| {
                    Mask::nonzero(join(*condition)).swap_slices(a, b);
                    black_box((a, b));
                }),
            )
        },
    },
    Target {
        name: "ct::lookup, 256 entries of u64, index 0 against random",
        kind: Kind::Clean,
        run: |test, control| {
            let fixed = |rng: &mut Rng| shares(0usize, rng);
            let random = |rng: &mut Rng| {
                let i = rng.below(256) as usize;
                shares(i, rng)
            };
            expect(test.run(fixed, draw(control, fixed, random), |i| {
                black_box(ct::lookup(black_box(&SMALL[..]), join(*i)));
            }))
        },
    },
    Target {
        name: "ct::lookup_into, 64 rows of 4 u64, row 0 against random",
        kind: Kind::Clean,
        run: |test, control| {
            let fixed = |rng: &mut Rng| shares(0usize, rng);
            let random = |rng: &mut Rng| {
                let i = rng.below(64) as usize;
                shares(i, rng)
            };
            expect(test.run(fixed, draw(control, fixed, random), |i| {
                let mut row = [0u64; 4];
                ct::lookup_into(black_box(&SMALL[..]), join(*i), &mut row);
                black_box(row);
            }))
        },
    },
    Target {
        name: "leaky: a comparison that stops early, 64 bytes, equal against random",
        kind: Kind::Leaky,
        run: |test, control| {
            let fixed = |_: &mut Rng| SECRET;
            expect(test.run(fixed, draw(control, fixed, bytes), |x| {
                black_box(early_exit_eq(black_box(&SECRET), x));
            }))
        },
    },
    Target {
        name: "leaky: a load at a secret index, 512 KiB, index 0 against random",
        kind: Kind::Leaky,
        run: |test, control| {
            let fixed = |rng: &mut Rng| shares(0usize, rng);
            let random = |rng: &mut Rng| {
                let i = rng.below(LARGE.len() as u64) as usize;
                shares(i, rng)
            };
            expect(test.run(fixed, draw(control, fixed, random), |i| {
                black_box(black_box(&LARGE)[join(*i)]);
            }))
        },
    },
    Target {
        name: "leaky: a branch on a secret, even against random",
        kind: Kind::Leaky,
        run: |test, control| {
            let fixed = |rng: &mut Rng| shares(0u64, rng);
            let random = |rng: &mut Rng| {
                let x = u64::draw(rng);
                shares(x, rng)
            };
            expect(test.run(fixed, draw(control, fixed, random), |x| {
                black_box(branch(join(*x)));
            }))
        },
    },
    Target {
        name: "leaky: a division by a secret, u64, divisor 1 against random",
        kind: Kind::LeakyIfTheDividerIs,
        run: |test, control| {
            let fixed = |rng: &mut Rng| shares(1u64, rng);
            let random = |rng: &mut Rng| {
                let d = u64::draw(rng);
                shares(d, rng)
            };
            expect(test.run(fixed, draw(control, fixed, random), |d| {
                black_box(divide(join(*d)));
            }))
        },
    },
];

fn usage() -> ExitCode {
    eprintln!(
        "usage: timing_selftest [--clock instant|counter|cycles] [--measurements N] [--seed N] \
         [--no-dit] [FILTER]"
    );
    ExitCode::from(2)
}

/// The exit statuses of a repeat in a new process: the verdict expected, not expected, or no leak
/// in the division twin on a processor that divides in constant time.
const REPEAT_OK: u8 = 0;
const REPEAT_FAIL: u8 = 1;
const REPEAT_CONSTANT_DIVIDER: u8 = 3;

/// How the tests of a run are set up.
#[derive(Clone, Copy)]
struct Setup {
    clock: Clock,
    measurements: Option<usize>,
    seed: Option<u64>,
}

/// Runs one test of `target` under the seed of `setup`, or else the one derived from `name`.
fn run(target: &Target, control: bool, name: &str, setup: Setup) -> Report {
    let mut test = Test::new(name).clock(setup.clock);
    if let Some(n) = setup.measurements {
        test = test.measurements(n);
    }
    if let Some(seed) = setup.seed {
        test = test.seed(seed);
    }
    (target.run)(test, control)
}

fn label(target: &Target, control: bool) -> &'static str {
    match (control, target.kind) {
        (true, _) => "control",
        (false, Kind::Clean) => "clean",
        (false, _) => "leaky",
    }
}

/// The repeat of a test whose verdict was not the expected one, with another seed: prints its line
/// and returns the exit status of the process that runs it.
fn repeat(target: &Target, control: bool, setup: Setup) -> u8 {
    let expected = !control && target.kind != Kind::Clean;
    let name = format!("{} (repeat)", target.name);
    let report = run(target, control, &name, setup);
    let label = label(target, control);
    if report.leak() == expected {
        println!("{:<5} {label:<8} {report}", "ok");
        REPEAT_OK
    } else if target.kind == Kind::LeakyIfTheDividerIs && !control {
        println!("{:<5} {label:<8} {report}", "none");
        println!(
            "      this processor divides in constant time, at least for these operands: no leak \
             to find"
        );
        REPEAT_CONSTANT_DIVIDER
    } else {
        println!("{:<5} {label:<8} {report}", "FAIL");
        REPEAT_FAIL
    }
}

/// Runs the repeat of target `index` in a new process of this program, which places its memory
/// anew: on an AMD EPYC, a test without a leak in its code flagged again and again within one
/// process and passed in the next (docs/timing.md), so a repeat in the same process cannot tell
/// such a flag from a leak.
fn repeat_in_new_process(index: usize, control: bool, passed_on: &[String]) -> Result<u8, String> {
    let program = std::env::current_exe().map_err(|e| format!("the path of this program: {e}"))?;
    let status = std::process::Command::new(program)
        .args(passed_on)
        .arg("--repeat")
        .arg(index.to_string())
        .arg(if control { "control" } else { "test" })
        .status()
        .map_err(|e| format!("a new process: {e}"))?;
    match status.code() {
        Some(code)
            if [REPEAT_OK, REPEAT_FAIL, REPEAT_CONSTANT_DIVIDER]
                .iter()
                .any(|&c| i32::from(c) == code) =>
        {
            Ok(code as u8)
        }
        _ => Err(format!("the repeat ended with {status}")),
    }
}

fn main() -> ExitCode {
    let mut clock = None;
    let mut measurements: Option<usize> = None;
    let mut seed = None;
    let mut use_dit = true;
    let mut filter = String::new();
    // `--repeat INDEX control|test`: the repeat of one test, in the new process that
    // `repeat_in_new_process` starts
    let mut repeat_of = None;
    // the options that a repeat in a new process gets too
    let mut passed_on = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--clock" => {
                let name = args.next();
                clock = match name.as_deref() {
                    Some("instant") => Some(Clock::Instant),
                    Some("counter") => Some(Clock::Counter),
                    Some("cycles") => Some(Clock::Cycles),
                    _ => return usage(),
                };
                passed_on.extend([arg, name.unwrap_or_default()]);
            }
            "--measurements" => match args.next().and_then(|n| n.parse().ok()) {
                Some(n) => {
                    measurements = Some(n);
                    passed_on.extend([arg, n.to_string()]);
                }
                None => return usage(),
            },
            // not passed on: a repeat keeps a seed of its own
            "--seed" => match args.next().and_then(|n| n.parse::<u64>().ok()) {
                Some(n) => seed = Some(n),
                None => return usage(),
            },
            "--no-dit" => {
                use_dit = false;
                passed_on.push(arg);
            }
            "--repeat" => {
                let index = args.next().and_then(|i| i.parse::<usize>().ok());
                repeat_of = match (index, args.next().as_deref()) {
                    (Some(i), Some("control")) if i < TARGETS.len() => Some((i, true)),
                    (Some(i), Some("test")) if i < TARGETS.len() => Some((i, false)),
                    _ => return usage(),
                };
            }
            _ if arg.starts_with('-') => return usage(),
            _ => filter = arg,
        }
    }
    let clock = clock.unwrap_or_else(Clock::best);
    let setup = Setup {
        clock,
        measurements,
        seed,
    };
    let _dit = use_dit.then(dit::DitGuard::new);
    if let Some((index, control)) = repeat_of {
        return ExitCode::from(repeat(&TARGETS[index], control, setup));
    }
    println!(
        "timing_selftest: clock {clock}, DIT {}, back end of ct {}",
        if dit::is_enabled() {
            "set"
        } else if dit::is_supported() {
            "supported, not set"
        } else {
            "not available"
        },
        ct::BACKEND,
    );
    let (mut checked, mut failed) = (0, 0);
    let mut repeated = 0;
    let mut constant_divider = false;
    for (index, target) in TARGETS
        .iter()
        .enumerate()
        .filter(|(_, t)| t.name.contains(&filter))
    {
        for control in [false, true] {
            let expected = !control && target.kind != Kind::Clean;
            let label = label(target, control);
            let report = run(target, control, target.name, setup);
            let ok = if report.leak() == expected {
                println!("{:<5} {label:<8} {report}", "ok");
                true
            } else {
                // a verdict that is not the expected one is tested again, with another seed, in a
                // new process
                println!("{:<5} {label:<8} {report}", "again");
                repeated += 1;
                match repeat_in_new_process(index, control, &passed_on) {
                    Ok(REPEAT_OK) => true,
                    Ok(REPEAT_CONSTANT_DIVIDER) => {
                        constant_divider = true;
                        true
                    }
                    Ok(_) => false,
                    Err(e) => {
                        println!("FAIL  {label:<8} {}: {e}", target.name);
                        false
                    }
                }
            };
            checked += 1;
            if !ok {
                failed += 1;
            }
        }
    }
    if checked == 0 {
        eprintln!("timing_selftest: no target matches {filter:?}");
        return ExitCode::from(2);
    }
    let mut note = match repeated {
        0 => String::new(),
        n => format!(" ({n} repeated in a new process)"),
    };
    if constant_divider {
        note.push_str(", the division without a leak on this processor");
    }
    if failed == 0 {
        println!("timing_selftest: {checked} tests, all as expected{note}");
        ExitCode::SUCCESS
    } else {
        println!("timing_selftest: {failed} of {checked} tests not as expected{note}");
        ExitCode::FAILURE
    }
}

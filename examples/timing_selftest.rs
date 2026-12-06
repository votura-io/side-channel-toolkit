//! The self-test of `timing`: every primitive of `ct` that it times must show no leak, every
//! function with a planted leak must show one, and every target must show none when both classes
//! get the fixed input (the control, which a timing test that treats its classes differently
//! fails).
//!
//! ```text
//! cargo run --release --features timing --example timing_selftest -- \
//!     [--clock instant|counter|cycles] [--measurements N] [--no-dit] [FILTER]
//! ```
//!
//! Each line gives the report of one target (`timing::Report`), and the exit status is 0 when
//! every target behaves as expected. A test whose verdict is not the expected one runs once more
//! with another seed, and fails only if the repeat agrees: a statistic lands beyond the threshold
//! now and then without a leak (one control in 261 on an Apple M4 and an AMD EPYC, and the control
//! of `lt_slices` in 5 runs of 30 on GitHub's arm64 runner, for a cause not found yet), while a
//! leak, and a leaky twin that works, shows every time. On AArch64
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
        "usage: timing_selftest [--clock instant|counter|cycles] [--measurements N] [--no-dit] \
         [FILTER]"
    );
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let mut clock = None;
    let mut measurements = None;
    let mut use_dit = true;
    let mut filter = String::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--clock" => {
                clock = match args.next().as_deref() {
                    Some("instant") => Some(Clock::Instant),
                    Some("counter") => Some(Clock::Counter),
                    Some("cycles") => Some(Clock::Cycles),
                    _ => return usage(),
                }
            }
            "--measurements" => match args.next().and_then(|n| n.parse().ok()) {
                Some(n) => measurements = Some(n),
                None => return usage(),
            },
            "--no-dit" => use_dit = false,
            _ if arg.starts_with('-') => return usage(),
            _ => filter = arg,
        }
    }
    let clock = clock.unwrap_or_else(Clock::best);
    let _dit = use_dit.then(dit::DitGuard::new);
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
    for target in TARGETS.iter().filter(|t| t.name.contains(&filter)) {
        for control in [false, true] {
            let expected = !control && target.kind != Kind::Clean;
            let label = match (control, target.kind) {
                (true, _) => "control",
                (false, Kind::Clean) => "clean",
                (false, _) => "leaky",
            };
            // a verdict that is not the expected one is tested again, with another seed
            let mut name = target.name.to_string();
            let ok = loop {
                let mut test = Test::new(name.as_str()).clock(clock);
                if let Some(n) = measurements {
                    test = test.measurements(n);
                }
                let report = (target.run)(test, control);
                let ok = report.leak() == expected;
                if !ok
                    && name != target.name
                    && target.kind == Kind::LeakyIfTheDividerIs
                    && !control
                {
                    println!("{:<5} {label:<8} {report}", "none");
                    println!(
                        "      this processor divides in constant time, at least for these \
                         operands: no leak to find"
                    );
                    constant_divider = true;
                    break true;
                }
                if ok || name != target.name {
                    println!("{:<5} {label:<8} {report}", if ok { "ok" } else { "FAIL" });
                    break ok;
                }
                println!("{:<5} {label:<8} {report}", "again");
                name.push_str(" (repeat)");
                repeated += 1;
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
        n => format!(" ({n} repeated)"),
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

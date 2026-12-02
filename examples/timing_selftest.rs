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
//! every target behaves as expected. On AArch64 the targets run with DIT set where the processor
//! has it, unless `--no-dit`, since the primitives of `ct` rely on it there.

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
}

struct Target {
    name: &'static str,
    kind: Kind,
    /// Runs the test, with the fixed input in both classes when the flag is set.
    run: fn(Test, bool) -> Report,
}

/// The random inputs of a target, or the fixed input again in the control.
fn draw<I: Clone>(
    control: bool,
    fixed: I,
    mut random: impl FnMut(&mut Rng) -> I,
) -> impl FnMut(&mut Rng) -> I {
    move |rng| if control { fixed.clone() } else { random(rng) }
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

/// A division, whose time depends on its operands on some processors.
#[inline(never)]
fn divide(n: u64, d: u64) -> u64 {
    black_box(n) / black_box(d | 1)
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
            expect(test.run(SECRET, draw(control, SECRET, bytes), |x| {
                let _ = black_box(Mask::eq_slices(black_box(&SECRET), x));
            }))
        },
    },
    Target {
        name: "ct::Mask::lt_slices, 64 bytes, equal against random",
        kind: Kind::Clean,
        run: |test, control| {
            expect(test.run(SECRET, draw(control, SECRET, bytes), |x| {
                let _ = black_box(Mask::lt_slices(black_box(&SECRET), x));
            }))
        },
    },
    Target {
        name: "ct::Mask::eq and select, u8, equal against random",
        kind: Kind::Clean,
        run: |test, control| {
            let fixed = (0x5au8, 0x5au8);
            let random = |rng: &mut Rng| (rng.next_u64() as u8, rng.next_u64() as u8);
            expect(test.run(fixed, draw(control, fixed, random), |(a, b)| {
                black_box(Mask::eq(black_box(*a), *b).select(1u8, 2u8));
            }))
        },
    },
    Target {
        name: "ct::Mask::lt and select, u64, equal against random",
        kind: Kind::Clean,
        run: |test, control| {
            let fixed = (0u64, 0u64);
            let random = |rng: &mut Rng| (rng.next_u64(), rng.next_u64());
            expect(test.run(fixed, draw(control, fixed, random), |(a, b)| {
                black_box(Mask::lt(black_box(*a), *b).select(1u64, 2u64));
            }))
        },
    },
    Target {
        name: "ct::Mask::nonzero and select, u128, zero against random",
        kind: Kind::Clean,
        run: |test, control| {
            let random =
                |rng: &mut Rng| u128::from(rng.next_u64()) << 64 | u128::from(rng.next_u64());
            expect(test.run(0u128, draw(control, 0u128, random), |x| {
                black_box(Mask::nonzero(black_box(*x)).select(3u128, 5u128));
            }))
        },
    },
    Target {
        name: "ct::Mask::swap_slices, 64 bytes, false against random",
        kind: Kind::Clean,
        run: |test, control| {
            let fixed = (0u8, [1u8; 64], [2u8; 64]);
            let random = |rng: &mut Rng| (rng.next_u64() as u8, bytes(rng), bytes(rng));
            expect(
                test.run(fixed, draw(control, fixed, random), |(condition, a, b)| {
                    Mask::nonzero(black_box(*condition)).swap_slices(a, b);
                    black_box((a, b));
                }),
            )
        },
    },
    Target {
        name: "ct::lookup, 256 entries of u64, index 0 against random",
        kind: Kind::Clean,
        run: |test, control| {
            let random = |rng: &mut Rng| rng.below(256) as usize;
            expect(test.run(0usize, draw(control, 0, random), |i| {
                black_box(ct::lookup(black_box(&SMALL[..]), *i));
            }))
        },
    },
    Target {
        name: "ct::lookup_into, 64 rows of 4 u64, row 0 against random",
        kind: Kind::Clean,
        run: |test, control| {
            let random = |rng: &mut Rng| rng.below(64) as usize;
            expect(test.run(0usize, draw(control, 0, random), |i| {
                let mut row = [0u64; 4];
                ct::lookup_into(black_box(&SMALL[..]), *i, &mut row);
                black_box(row);
            }))
        },
    },
    Target {
        name: "leaky: a comparison that stops early, 64 bytes, equal against random",
        kind: Kind::Leaky,
        run: |test, control| {
            expect(test.run(SECRET, draw(control, SECRET, bytes), |x| {
                black_box(early_exit_eq(black_box(&SECRET), x));
            }))
        },
    },
    Target {
        name: "leaky: a load at a secret index, 512 KiB, index 0 against random",
        kind: Kind::Leaky,
        run: |test, control| {
            let random = |rng: &mut Rng| rng.below(LARGE.len() as u64) as usize;
            expect(test.run(0usize, draw(control, 0, random), |i| {
                black_box(black_box(&LARGE)[*i]);
            }))
        },
    },
    Target {
        name: "leaky: a branch on a secret, even against random",
        kind: Kind::Leaky,
        run: |test, control| {
            let random = |rng: &mut Rng| rng.next_u64();
            expect(test.run(0u64, draw(control, 0, random), |x| {
                black_box(branch(*x));
            }))
        },
    },
    Target {
        name: "leaky: a division by a secret, u64, divisor 1 against random",
        kind: Kind::Leaky,
        run: |test, control| {
            let random = |rng: &mut Rng| rng.next_u64();
            expect(test.run(1u64, draw(control, 1, random), |d| {
                black_box(divide(u64::MAX, *d));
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
    for target in TARGETS.iter().filter(|t| t.name.contains(&filter)) {
        for control in [false, true] {
            let mut test = Test::new(target.name).clock(clock);
            if let Some(n) = measurements {
                test = test.measurements(n);
            }
            let report = (target.run)(test, control);
            let expected = !control && target.kind == Kind::Leaky;
            let ok = report.leak() == expected;
            let label = match (control, target.kind) {
                (true, _) => "control",
                (false, Kind::Clean) => "clean",
                (false, Kind::Leaky) => "leaky",
            };
            println!("{:<5} {label:<8} {report}", if ok { "ok" } else { "FAIL" });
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
    if failed == 0 {
        println!("timing_selftest: {checked} tests, all as expected");
        ExitCode::SUCCESS
    } else {
        println!("timing_selftest: {failed} of {checked} tests not as expected");
        ExitCode::FAILURE
    }
}

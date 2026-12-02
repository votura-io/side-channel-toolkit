//! A property of the processor that `timing_selftest` keeps out of its tests: on the Apple M4, a
//! value that a program loads and then computes with takes a time that depends on whether it
//! repeats from one call to the next.
//!
//! ```text
//! cargo run --release --features timing --example timing_repeated_values -- \
//!     [--no-dit] [--measurements N]
//! ```
//!
//! Every test swaps two 64-byte arrays with `ct::Mask::swap_slices` on a condition that is 1 in
//! the fixed class and 1 or 3 at random in the other, so that the mask is all ones in both and
//! the code runs the same instructions on the same data. Only whether the loaded condition repeats
//! differs. The condition is loaded as it is, passed through memory and back by `black_box`, or
//! given in two fresh random shares that the operation recombines in a register. The last test is
//! a control with the same input in both classes. The program prints the reports and always exits
//! with 0: what it shows depends on the processor, not on this crate.

#![allow(missing_docs)]

use std::hint::black_box;

use side_channel_toolkit::{
    ct::Mask,
    dit,
    timing::{Clock, Rng, Test},
};

#[derive(Clone, Copy)]
struct Input {
    /// The condition, or its first share.
    c: u8,
    /// The second share, 0 when the condition is given as it is.
    r: u8,
    a: [u8; 64],
    b: [u8; 64],
}

fn arrays(rng: &mut Rng) -> ([u8; 64], [u8; 64]) {
    let (mut a, mut b) = ([0u8; 64], [0u8; 64]);
    rng.fill(&mut a);
    rng.fill(&mut b);
    (a, b)
}

/// The condition `c` as it is.
fn plain(c: u8, rng: &mut Rng) -> Input {
    let (a, b) = arrays(rng);
    Input { c, r: 0, a, b }
}

/// The condition `c` in two shares, `c ^ r` and a fresh `r`.
fn shared(c: u8, rng: &mut Rng) -> Input {
    let r = rng.next_u64() as u8;
    let (a, b) = arrays(rng);
    Input { c: c ^ r, r, a, b }
}

/// 1 or 3, at random.
fn one_or_three(rng: &mut Rng) -> u8 {
    1 | (rng.next_u64() as u8 & 2)
}

fn usage() {
    eprintln!("usage: timing_repeated_values [--no-dit] [--measurements N]");
}

fn main() {
    let mut measurements = 300_000;
    let mut use_dit = true;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--no-dit" => use_dit = false,
            "--measurements" => match args.next().and_then(|n| n.parse().ok()) {
                Some(n) => measurements = n,
                None => return usage(),
            },
            _ => return usage(),
        }
    }
    let _dit = use_dit.then(dit::DitGuard::new);
    println!(
        "timing_repeated_values: clock {}, DIT {}",
        Clock::best(),
        if dit::is_enabled() { "set" } else { "not set" }
    );
    let test = |name: &str| Test::new(name).measurements(measurements);
    let reports = [
        test("condition loaded as it is, 1 against 1 or 3").run(
            |rng| plain(1, rng),
            |rng| {
                let c = one_or_three(rng);
                plain(c, rng)
            },
            |x| {
                Mask::nonzero(x.c).swap_slices(&mut x.a, &mut x.b);
                black_box(x);
            },
        ),
        test("condition through black_box, 1 against 1 or 3").run(
            |rng| plain(1, rng),
            |rng| {
                let c = one_or_three(rng);
                plain(c, rng)
            },
            |x| {
                Mask::nonzero(black_box(x.c)).swap_slices(&mut x.a, &mut x.b);
                black_box(x);
            },
        ),
        test("condition in two shares, 1 against 1 or 3").run(
            |rng| shared(1, rng),
            |rng| {
                let c = one_or_three(rng);
                shared(c, rng)
            },
            |x| {
                Mask::nonzero(x.c ^ x.r).swap_slices(&mut x.a, &mut x.b);
                black_box(x);
            },
        ),
        test("control, 1 against 1").run(
            |rng| plain(1, rng),
            |rng| plain(1, rng),
            |x| {
                Mask::nonzero(x.c).swap_slices(&mut x.a, &mut x.b);
                black_box(x);
            },
        ),
    ];
    for report in reports {
        match report {
            Ok(report) => println!("{report}"),
            Err(e) => eprintln!("timing_repeated_values: {e}"),
        }
    }
}

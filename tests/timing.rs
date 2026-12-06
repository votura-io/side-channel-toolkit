//! Tests of `timing`: the statistics on synthetic measurements whose answer is known, the random
//! numbers, and a test on a clock that must find a large leak.

#![cfg(feature = "timing")]

use std::hint::black_box;

use side_channel_toolkit::timing::{Class, Clock, Order, Rng, THRESHOLD, Test, analyze};

/// A uniform number in [0, 1).
fn uniform(rng: &mut Rng) -> f64 {
    (rng.next_u64() >> 11) as f64 / (1u64 << 53) as f64
}

/// A standard normal number (Box and Muller).
fn normal(rng: &mut Rng) -> f64 {
    let u = 1.0 - uniform(rng);
    let v = uniform(rng);
    (-2.0 * u.ln()).sqrt() * (2.0 * std::f64::consts::PI * v).cos()
}

/// `n` measurements in a random order of the classes, each drawn by `draw`.
fn measurements(
    seed: u64,
    n: usize,
    mut draw: impl FnMut(Class, &mut Rng) -> f64,
) -> Vec<(Class, f64)> {
    let mut rng = Rng::new(seed);
    (0..n)
        .map(|_| {
            let class = if rng.next_u64() >> 63 == 0 {
                Class::Fixed
            } else {
                Class::Random
            };
            (class, draw(class, &mut rng))
        })
        .collect()
}

/// A warm-up run drawn like the random class.
fn warmup(seed: u64, n: usize, mut draw: impl FnMut(Class, &mut Rng) -> f64) -> Vec<f64> {
    let mut rng = Rng::new(seed);
    (0..n).map(|_| draw(Class::Random, &mut rng)).collect()
}

#[test]
fn the_same_distribution_shows_no_leak() {
    let draw = |_: Class, rng: &mut Rng| 100.0 + 5.0 * normal(rng);
    let a = analyze(&warmup(1, 20_000, draw), &measurements(2, 200_000, draw));
    assert!(!a.leak(), "{:?}", a.largest);
    assert!(a.largest.t.abs() < THRESHOLD);
    assert_eq!(a.samples[0] + a.samples[1], 200_000);
    assert!(a.interval.0 < 0.0 && 0.0 < a.interval.1, "{:?}", a.interval);
    // the uncropped test and 20 crops, of both orders
    assert_eq!(a.statistics.len(), 42);
}

#[test]
fn a_shift_of_the_mean_is_found_and_estimated() {
    let draw = |class: Class, rng: &mut Rng| {
        let shift = if class == Class::Fixed { 0.2 } else { 0.0 };
        100.0 + shift + 5.0 * normal(rng)
    };
    let a = analyze(&warmup(3, 20_000, draw), &measurements(4, 200_000, draw));
    assert!(a.leak());
    assert_eq!(a.largest.order, Order::First);
    assert!(a.uncropped.t > THRESHOLD, "{:?}", a.uncropped);
    assert!(a.interval.0 < 0.2 && 0.2 < a.interval.1, "{:?}", a.interval);
    // the shift is about 9 standard errors, more than the detectable difference
    assert!(a.detectable < 0.2, "{}", a.detectable);
}

#[test]
fn the_detectable_difference_follows_from_the_standard_error() {
    let draw = |_: Class, rng: &mut Rng| 50.0 + 3.0 * normal(rng);
    let m = measurements(5, 50_000, draw);
    let a = analyze(&[], &m);
    let mut stats = [(0.0f64, 0.0f64, 0.0f64); 2];
    for &(class, x) in &m {
        let s = &mut stats[usize::from(class == Class::Random)];
        s.0 += 1.0;
        s.1 += x;
        s.2 += x * x;
    }
    let variance = |(n, sum, squares): (f64, f64, f64)| (squares - sum * sum / n) / (n - 1.0);
    let se = (variance(stats[0]) / stats[0].0 + variance(stats[1]) / stats[1].0).sqrt();
    let expected = (THRESHOLD + 1.645) * se;
    assert!(
        (a.detectable - expected).abs() < 1e-9 * expected,
        "{} {expected}",
        a.detectable
    );
    let half = (a.interval.1 - a.interval.0) / 2.0;
    assert!((half - 1.96 * se).abs() < 1e-9 * se, "{half}");
}

#[test]
fn a_difference_of_spread_needs_the_second_order() {
    let draw = |class: Class, rng: &mut Rng| {
        let sd = if class == Class::Fixed { 5.5 } else { 5.0 };
        100.0 + sd * normal(rng)
    };
    let a = analyze(&warmup(6, 20_000, draw), &measurements(7, 200_000, draw));
    assert!(a.uncropped.t.abs() < THRESHOLD, "{:?}", a.uncropped);
    assert!(a.leak());
    assert_eq!(a.largest.order, Order::Second);
    assert!(a.largest.t > 0.0, "the fixed class has the larger spread");
}

#[test]
fn cropping_finds_a_shift_under_a_heavy_tail() {
    // one measurement in a hundred is interrupted for up to 100,000 units, in both classes
    let draw = |class: Class, rng: &mut Rng| {
        let shift = if class == Class::Fixed { 0.1 } else { 0.0 };
        let interrupt = if uniform(rng) < 0.01 {
            100_000.0 * uniform(rng)
        } else {
            0.0
        };
        100.0 + shift + normal(rng) + interrupt
    };
    let a = analyze(&warmup(8, 20_000, draw), &measurements(9, 200_000, draw));
    assert!(a.uncropped.t.abs() < THRESHOLD, "{:?}", a.uncropped);
    assert!(a.leak());
    assert!(a.largest.crop.is_some(), "{:?}", a.largest);
}

#[test]
fn without_a_warmup_there_are_no_crops() {
    let draw = |_: Class, rng: &mut Rng| normal(rng);
    let a = analyze(&[], &measurements(10, 10_000, draw));
    assert_eq!(a.statistics.len(), 2);
    assert!(a.statistics.iter().all(|s| s.crop.is_none()));
}

#[test]
fn constant_measurements() {
    let equal = analyze(&[], &measurements(11, 5_000, |_, _| 7.0));
    assert_eq!(equal.largest.t, 0.0);
    assert!(!equal.leak());
    let unequal = analyze(
        &[],
        &measurements(
            12,
            5_000,
            |class, _| if class == Class::Fixed { 8.0 } else { 7.0 },
        ),
    );
    assert_eq!(unequal.largest.t, f64::INFINITY);
    assert!(unequal.leak());
}

#[test]
fn too_few_measurements_count_for_nothing() {
    let m = measurements(
        13,
        150,
        |class, _| if class == Class::Fixed { 8.0 } else { 7.0 },
    );
    let a = analyze(&[], &m);
    // under 100 a class in each test: no statistic counts, and the uncropped one decides
    assert!(a.statistics.is_empty());
    assert_eq!(a.largest, a.uncropped);
}

#[test]
fn the_random_numbers() {
    let (mut a, mut b) = (Rng::new(1), Rng::new(1));
    let first: Vec<u64> = (0..8).map(|_| a.next_u64()).collect();
    assert_eq!(first, (0..8).map(|_| b.next_u64()).collect::<Vec<_>>());
    assert_ne!(
        first,
        (0..8).map(|_| Rng::new(2).next_u64()).collect::<Vec<_>>()
    );
    let mut bytes = [0u8; 13];
    Rng::new(3).fill(&mut bytes);
    assert!(
        bytes[8..].iter().any(|&x| x != 0),
        "the last partial word is filled"
    );
    let mut rng = Rng::new(4);
    assert!((0..10_000).all(|_| rng.below(7) < 7));
    assert_eq!(rng.below(1), 0);
    let mut counts = [0usize; 3];
    for _ in 0..30_000 {
        counts[rng.below(3) as usize] += 1;
    }
    assert!(
        counts.iter().all(|&c| (9_000..11_000).contains(&c)),
        "{counts:?}"
    );
}

#[test]
#[should_panic(expected = "Rng::below: the bound is 0")]
fn a_bound_of_zero_panics() {
    Rng::new(5).below(0);
}

/// Work that grows with `n`.
#[inline(never)]
fn spin(n: u32) -> u64 {
    let mut acc = 0u64;
    for i in 0..black_box(n) {
        acc = black_box(acc.wrapping_add(u64::from(i)));
    }
    acc
}

#[test]
fn a_large_leak_is_found_with_every_clock() {
    for clock in [Clock::Instant, Clock::Counter, Clock::Cycles] {
        if !clock.is_available() {
            continue;
        }
        let report = Test::new("spin")
            .clock(clock)
            .measurements(4_000)
            .run(
                |_| 0u32,
                |rng| 200 + rng.below(200) as u32,
                |n| {
                    black_box(spin(*n));
                },
            )
            .expect("an available clock");
        assert!(report.leak(), "{report}");
        assert_eq!(report.clock, clock);
        assert!(
            report.analysis.mean[0] < report.analysis.mean[1],
            "{report}"
        );
        assert!(report.to_string().contains("LEAK"), "{report}");
    }
}

#[test]
fn the_batch_and_the_measurements_are_kept() {
    let report = Test::new("fixed batch")
        .clock(Clock::Instant)
        .batch(3)
        .measurements(2_000)
        .run(
            |_| 1u64,
            |rng| rng.next_u64(),
            |x| {
                black_box(*x);
            },
        )
        .expect("Instant works everywhere");
    assert_eq!(report.batch, 3);
    assert_eq!(
        report.analysis.samples[0] + report.analysis.samples[1],
        2_000
    );
    assert_eq!(report.name, "fixed batch");
}

#[test]
fn every_input_is_made_by_both_generators() {
    use std::cell::Cell;
    let (fixed, random) = (Cell::new(0usize), Cell::new(0usize));
    let report = Test::new("both generators")
        .clock(Clock::Instant)
        .batch(2)
        .measurements(2_000)
        .run(
            |_| {
                fixed.set(fixed.get() + 1);
                0u8
            },
            |rng| {
                random.set(random.get() + 1);
                rng.next_u64() as u8
            },
            |x| {
                black_box(*x);
            },
        )
        .expect("Instant works everywhere");
    // whatever the classes, each input asks both generators once
    assert_eq!(fixed.get(), random.get());
    assert!(fixed.get() >= 2 * (2_000 + 1_000), "{}", fixed.get());
    assert!(report.analysis.samples.iter().all(|&n| n > 0));
}

/// An input that counts the inputs alive.
struct Counted<'a>(&'a std::cell::Cell<isize>);

impl<'a> Counted<'a> {
    fn new(alive: &'a std::cell::Cell<isize>) -> Self {
        alive.set(alive.get() + 1);
        Self(alive)
    }
}

impl Drop for Counted<'_> {
    fn drop(&mut self) {
        self.0.set(self.0.get() - 1);
    }
}

#[test]
fn every_input_is_dropped_once() {
    let alive = std::cell::Cell::new(0isize);
    for batch in [1, 3, 3000] {
        Test::new("drops")
            .clock(Clock::Instant)
            .batch(batch)
            .measurements(1_000)
            .run(
                |_| Counted::new(&alive),
                |_| Counted::new(&alive),
                |x| {
                    black_box(x.0.get());
                },
            )
            .expect("Instant works everywhere");
        // the input kept and the one dropped in its place, none twice and none forgotten
        assert_eq!(alive.get(), 0, "batch {batch}");
    }
}

#[test]
fn the_best_clock_is_available() {
    assert!(Clock::best().is_available());
    assert!(Clock::Instant.is_available());
    assert_eq!(
        Clock::Counter.is_available(),
        cfg!(any(target_arch = "x86_64", target_arch = "aarch64"))
    );
}

#[cfg(not(target_os = "linux"))]
#[test]
fn cycles_need_linux() {
    let err = Test::new("cycles")
        .clock(Clock::Cycles)
        .run(|_| 0u8, |_| 0, |_| {})
        .unwrap_err();
    assert!(err.to_string().contains("Linux"), "{err}");
}

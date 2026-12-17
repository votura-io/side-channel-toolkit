//! A temporary diagnostic for 0.2.4, not part of a release: where the tests of
//! `Mask::lt and select` on `u64` flag on GitHub's macOS runners when a measurement lasts about 50
//! steps of the coarse clock, controls included.
//!
//! It takes the measurements the way `timing` does (blocks of at most 64 measurements and 4096
//! inputs, inputs prepared ahead from a pair, an untimed opening batch, a random class for each
//! measurement, a random start, the counter of the processor, the operation inlined into the timed
//! loop), a warm-up run first, and analyzes them with `timing::analyze`, as `Test::run` does.
//! Switches change one part at a time:
//!
//! ```text
//! cargo run --release --features timing --example timing_diag -- \
//!     [--target lt|eq] [--clean] [--call] [--keep zero] [--no-phase] [--no-opening] \
//!     [--steps N] [--measurements N]
//! ```
//!
//! Both classes get the fixed input, as in the control of the self-test, unless `--clean`, which
//! gives the random class random inputs. `--call` calls the operation out of line instead.

#![allow(missing_docs)]

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
mod diag {
    use std::hint::black_box;
    use std::time::Instant;

    use side_channel_toolkit::ct::Mask;
    use side_channel_toolkit::timing::{self, Class, Rng};

    const BLOCK: usize = 64;
    const BLOCK_INPUTS: usize = 4096;

    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    fn counter() -> u64 {
        let (low, high): (u32, u32);
        // SAFETY: as in `timing`: `lfence` and `rdtsc` exist on every x86-64 processor, and
        // neither writes memory or the flags.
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
        // SAFETY: as in `timing`: user space may read the virtual counter, and neither instruction
        // writes memory or the flags.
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

    fn class(rng: &mut Rng) -> Class {
        if rng.next_u64() >> 63 == 0 {
            Class::Fixed
        } else {
            Class::Random
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Target {
        Lt,
        Eq,
    }

    type Input = ((u64, u64), (u64, u64));

    fn shares(secret: u64, rng: &mut Rng) -> (u64, u64) {
        let r = rng.next_u64();
        (secret ^ r, r)
    }

    fn join((a, b): (u64, u64)) -> u64 {
        a ^ b
    }

    fn fixed(target: Target, rng: &mut Rng) -> Input {
        match target {
            Target::Lt => (shares(0, rng), shares(0, rng)),
            Target::Eq => (shares(0x5a, rng), shares(0x5a, rng)),
        }
    }

    fn random(target: Target, rng: &mut Rng) -> Input {
        let (a, b) = (rng.next_u64(), rng.next_u64());
        match target {
            Target::Lt => (shares(a, rng), shares(b, rng)),
            Target::Eq => (shares(a & 0xff, rng), shares(b & 0xff, rng)),
        }
    }

    #[inline(never)]
    fn call_lt(x: &mut Input) {
        black_box(Mask::lt(join(x.0), join(x.1)).select(1u64, 2u64));
    }

    #[inline(never)]
    fn call_eq(x: &mut Input) {
        let (a, b) = (join(x.0) as u8, join(x.1) as u8);
        black_box(Mask::eq(a, b).select(1u8, 2u8));
    }

    struct Setup {
        target: Target,
        clean: bool,
        call: bool,
        steps: f64,
        measurements: usize,
        phase: bool,
        keep_by_class: bool,
        opening: bool,
        /// A batch to use instead of the one that `choose_batch` finds.
        batch: Option<usize>,
    }

    /// The step of the clock (the median change) and the readings per step.
    fn resolution() -> (f64, f64) {
        let mut steps = Vec::with_capacity(256);
        let mut reads = 0u64;
        let mut last = counter();
        while steps.len() < 256 {
            let now = counter();
            reads += 1;
            if now != last {
                steps.push(now.wrapping_sub(last));
                last = now;
            }
        }
        steps.sort_unstable();
        (
            steps[steps.len() / 2].max(1) as f64,
            reads as f64 / steps.len() as f64,
        )
    }

    fn spin(rounds: u64) {
        for round in 0..rounds {
            black_box(round);
        }
    }

    fn spins_per_step(step: f64) -> u64 {
        let least = |rounds: u64| {
            (0..5)
                .map(|_| {
                    let start = counter();
                    spin(rounds);
                    counter().wrapping_sub(start) as f64
                })
                .fold(f64::INFINITY, f64::min)
        };
        least(1 << 10);
        let mut rounds = 1u64 << 6;
        loop {
            let elapsed = least(rounds);
            if elapsed >= 100.0 * step || rounds >= 1 << 40 {
                return ((rounds as f64 * step / elapsed.max(f64::MIN_POSITIVE)).round() as u64)
                    .max(1);
            }
            rounds *= 2;
        }
    }

    /// The batch that makes a measurement last about `steps` steps, from the fastest of several
    /// runs over 64 inputs.
    fn choose_batch(
        setup: &Setup,
        rng: &mut Rng,
        op: &mut impl FnMut(&mut Input),
        step: f64,
    ) -> usize {
        let mut inputs: Vec<Input> = (0..64).map(|_| fixed(setup.target, rng)).collect();
        let mut time = |calls: usize| {
            let start = counter();
            for i in 0..calls {
                op(black_box(&mut inputs[i % 64]));
            }
            counter().wrapping_sub(start) as f64
        };
        time(1024);
        let mut calls = 1usize;
        let per_call = loop {
            let elapsed = (0..5).map(|_| time(calls)).fold(f64::INFINITY, f64::min);
            if elapsed >= 100.0 * step || calls >= 1 << 24 {
                break elapsed / calls as f64;
            }
            calls *= 2;
        };
        ((setup.steps * step / per_call).round() as usize).clamp(1, 1 << 16)
    }

    /// Takes `count` measurements the way `timing` does, `(class, ticks per call)`.
    fn measure(
        setup: &Setup,
        rng: &mut Rng,
        (batch, spins): (usize, u64),
        count: usize,
        op: &mut impl FnMut(&mut Input),
        out: &mut Vec<(Class, f64)>,
    ) {
        let per_block = (BLOCK_INPUTS / batch).clamp(1, BLOCK);
        let mut classes = Vec::with_capacity(per_block + 1);
        let mut inputs: Vec<Input> = Vec::with_capacity((per_block + 1) * batch);
        let mut done = 0;
        while done < count {
            let k = per_block.min(count - done);
            classes.clear();
            classes.extend((0..=k).map(|_| class(rng)));
            inputs.clear();
            for &c in classes[1..].iter().chain(&classes[..1]) {
                for _ in 0..batch {
                    let other = if setup.clean {
                        random(setup.target, rng)
                    } else {
                        fixed(setup.target, rng)
                    };
                    let mut pair = core::mem::ManuallyDrop::new([other, fixed(setup.target, rng)]);
                    let keep = if setup.keep_by_class {
                        usize::from(c == Class::Fixed)
                    } else {
                        0
                    };
                    let base = pair.as_mut_ptr();
                    // SAFETY: `keep` is 0 or 1, and the input has no drop.
                    inputs.push(unsafe { core::ptr::read(base.add(keep)) });
                }
            }
            let (timed, opening) = inputs.split_at_mut(k * batch);
            if setup.opening {
                for input in opening {
                    op(black_box(input));
                }
            }
            for (&c, chunk) in classes[1..].iter().zip(timed.chunks_exact_mut(batch)) {
                if setup.phase {
                    let edge = counter();
                    for _ in 0..1_000_000 {
                        if counter() != edge {
                            break;
                        }
                    }
                    spin(rng.below(spins));
                }
                let start = counter();
                for input in chunk.iter_mut() {
                    op(black_box(input));
                }
                let end = counter();
                out.push((c, end.wrapping_sub(start) as f64 / batch as f64));
            }
            done += k;
        }
        black_box(&mut inputs);
    }

    /// `rounds` rounds in this process, each `Test::run` of the target, with the closures of the
    /// self-test, then the loop of the diagnostic on the batch that `Test::run` chose: what differs
    /// between the two, on one runner, lies in `Test::run`.
    fn both(setup: &Setup, rounds: usize) {
        let control = !setup.clean;
        let (step, _) = resolution();
        let spins = spins_per_step(step);
        for round in 0..rounds {
            let fixed = |rng: &mut Rng| (shares(0, rng), shares(0, rng));
            let random = |rng: &mut Rng| {
                let (a, b) = (rng.next_u64(), rng.next_u64());
                (shares(a, rng), shares(b, rng))
            };
            let mut draw = move |rng: &mut Rng| {
                if control { fixed(rng) } else { random(rng) }
            };
            let report = timing::Test::new("ct::Mask::lt and select, u64, equal against random")
                .measurements(setup.measurements)
                .clock(timing::Clock::Counter)
                .run(fixed, &mut draw, |(a, b): &mut Input| {
                    black_box(Mask::lt(join(*a), join(*b)).select(1u64, 2u64));
                })
                .expect("the counter");
            println!(
                "round {round} Test::run: batch {}, {:.1} steps, largest {}",
                report.batch, report.steps, report.analysis.largest
            );
            let mut rng = Rng::new(0x5eed_0024 + round as u64);
            let mut op = |x: &mut Input| {
                black_box(Mask::lt(join(x.0), join(x.1)).select(1u64, 2u64));
            };
            let mut warm = Vec::new();
            let warm_count = (setup.measurements / 10).max(1000);
            measure(
                setup,
                &mut rng,
                (report.batch, spins),
                warm_count,
                &mut op,
                &mut warm,
            );
            let warmup: Vec<f64> = warm.iter().map(|&(_, x)| x).collect();
            let mut measured = Vec::with_capacity(setup.measurements);
            measure(
                setup,
                &mut rng,
                (report.batch, spins),
                setup.measurements,
                &mut op,
                &mut measured,
            );
            let analysis = timing::analyze(&warmup, &measured);
            println!(
                "round {round} diagnostic: batch {}, largest {}",
                report.batch, analysis.largest
            );
        }
    }

    fn run(setup: &Setup, op: &mut impl FnMut(&mut Input)) {
        let mut rng = Rng::new(0x5eed_0024);
        let (step, readings) = resolution();
        let spins = spins_per_step(step);
        let batch = setup
            .batch
            .unwrap_or_else(|| choose_batch(setup, &mut rng, op, step));
        let started = Instant::now();
        let mut warm = Vec::new();
        let warm_count = (setup.measurements / 10).max(1000);
        measure(setup, &mut rng, (batch, spins), warm_count, op, &mut warm);
        let warmup: Vec<f64> = warm.iter().map(|&(_, x)| x).collect();
        let mut measured = Vec::with_capacity(setup.measurements);
        measure(
            setup,
            &mut rng,
            (batch, spins),
            setup.measurements,
            op,
            &mut measured,
        );
        let seconds = started.elapsed().as_secs_f64();
        let analysis = timing::analyze(&warmup, &measured);
        let mut steps: Vec<f64> = measured
            .iter()
            .map(|&(_, x)| x * batch as f64 / step)
            .collect();
        steps.sort_by(f64::total_cmp);
        println!(
            "diag {} {} {} phase={} keep={} opening={} steps={}: batch {batch} calls, median \
             {:.1} steps of {step} ticks, {readings:.2} readings a step, {} measurements in \
             {seconds:.1} s",
            match setup.target {
                Target::Lt => "lt-u64",
                Target::Eq => "eq-u8",
            },
            if setup.clean { "clean" } else { "control" },
            if setup.call { "call" } else { "inline" },
            if setup.phase { "on" } else { "off" },
            if setup.keep_by_class { "class" } else { "zero" },
            if setup.opening { "on" } else { "off" },
            setup.steps,
            steps[steps.len() / 2],
            measured.len(),
        );
        println!("  largest:   {}", analysis.largest);
        println!("  uncropped: {}", analysis.uncropped);
        // the share of each class at each of the fewest steps of the clock that a measurement
        // lasted
        let ticks = |class: Class| -> Vec<u64> {
            let mut t: Vec<u64> = measured
                .iter()
                .filter(|&&(c, _)| c == class)
                .map(|&(_, x)| (x * batch as f64 / step).round() as u64)
                .collect();
            t.sort_unstable();
            t
        };
        let (fixed_ticks, random_ticks) = (ticks(Class::Fixed), ticks(Class::Random));
        let lowest = fixed_ticks[0].min(random_ticks[0]);
        let share = |t: &[u64], v: u64| {
            100.0 * t.iter().filter(|&&x| x == v).count() as f64 / t.len() as f64
        };
        let line: Vec<String> = (lowest..lowest + 6)
            .map(|v| {
                format!(
                    "{v}: {:.3}/{:.3}%",
                    share(&fixed_ticks, v),
                    share(&random_ticks, v)
                )
            })
            .collect();
        println!("  fewest:    {} (fixed/random)", line.join(" "));
        let mut all = analysis.statistics.clone();
        all.sort_by(|a, b| b.t.abs().total_cmp(&a.t.abs()));
        for statistic in all.iter().take(4) {
            println!("  top:       {statistic}");
        }
    }

    pub(super) fn main() {
        let mut setup = Setup {
            target: Target::Lt,
            clean: false,
            call: false,
            steps: 50.0,
            measurements: 1_000_000,
            phase: true,
            keep_by_class: true,
            opening: true,
            batch: None,
        };
        let mut rounds = 0usize;
        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--both" => rounds = args.next().and_then(|n| n.parse().ok()).unwrap_or(3),
                "--batch" => setup.batch = args.next().and_then(|n| n.parse().ok()),
                "--target" => {
                    setup.target = match args.next().as_deref() {
                        Some("eq") => Target::Eq,
                        _ => Target::Lt,
                    }
                }
                "--clean" => setup.clean = true,
                "--call" => setup.call = true,
                "--steps" => {
                    setup.steps = args.next().and_then(|n| n.parse().ok()).unwrap_or(50.0);
                }
                "--measurements" => {
                    setup.measurements = args
                        .next()
                        .and_then(|n| n.parse().ok())
                        .unwrap_or(1_000_000);
                }
                "--no-phase" => setup.phase = false,
                "--keep" => {
                    setup.keep_by_class = args.next().as_deref() != Some("zero");
                }
                "--no-opening" => setup.opening = false,
                _ => {
                    eprintln!(
                        "usage: timing_diag [--both ROUNDS] [--batch N] [--target lt|eq] [--clean] \
                         [--call] [--keep zero] [--no-phase] [--no-opening] [--steps N] \
                         [--measurements N]"
                    );
                    std::process::exit(2);
                }
            }
        }
        // DIT where the processor has it, as the self-test sets it
        let _dit = side_channel_toolkit::dit::DitGuard::new();
        if rounds > 0 {
            both(&setup, rounds);
            return;
        }
        match (setup.target, setup.call) {
            (Target::Lt, false) => run(&setup, &mut |x: &mut Input| {
                black_box(Mask::lt(join(x.0), join(x.1)).select(1u64, 2u64));
            }),
            (Target::Eq, false) => run(&setup, &mut |x: &mut Input| {
                let (a, b) = (join(x.0) as u8, join(x.1) as u8);
                black_box(Mask::eq(a, b).select(1u8, 2u8));
            }),
            (Target::Lt, true) => run(&setup, &mut call_lt),
            (Target::Eq, true) => run(&setup, &mut call_eq),
        }
    }
}

fn main() {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    diag::main();
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    eprintln!("timing_diag: needs the counter of x86-64 or AArch64");
}

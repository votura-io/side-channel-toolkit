//! A temporary diagnostic for 0.2.4, not part of a release: where the control of
//! `Mask::lt and select` on `u64` flags on GitHub's macOS runners when a measurement lasts about 50
//! steps of the coarse clock, with and without the random start.
//!
//! It takes the measurements the way `timing` does (blocks of at most 64 measurements and 4096
//! inputs, inputs prepared ahead from a pair, an untimed opening batch, a random class for each
//! measurement, the counter of the processor) and keeps each one, so that it can split the
//! difference of the classes by the position in the block, by the class of the measurement before
//! and by the class of the opening batch. Switches take out one part of the procedure at a time:
//!
//! ```text
//! cargo run --release --features timing --example timing_diag -- \
//!     [--target lt|eq] [--steps N] [--measurements N] [--no-phase] [--keep zero] [--no-opening]
//! ```
//!
//! Both classes get the fixed input, as in the control of the self-test, unless `--clean`, which
//! gives the random class random inputs. The targets other than `lt` change one thing each: what
//! the random class draws, the fixed input, or what becomes of the result.

#![allow(missing_docs)]

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
mod diag {
    use std::hint::black_box;
    use std::time::Instant;

    use side_channel_toolkit::ct::Mask;
    use side_channel_toolkit::timing::Rng;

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

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Class {
        Fixed,
        Random,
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
        /// `Mask::lt(a, b).select(1, 2)` on `u64`, the result stored by `black_box`: the target
        /// of the self-test.
        Lt,
        /// The same, with the random class drawing `b = 0`, so that its result is always 2, as
        /// that of the fixed class is.
        LtA0,
        /// The same, with the fixed class comparing 0 with 1, so that its result is always 1.
        Lt01,
        /// The same inputs as `Lt`, the results added up in a register and stored once a batch.
        LtAcc,
        /// The same inputs as `Lt`, the mask stored by `black_box` instead of the selection.
        LtMask,
        /// `Mask::eq(a, b).select(1, 2)` on `u8`, whose result is almost always the same in both
        /// classes.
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

    /// The fixed input of the target, which the control gives both classes.
    fn fixed(target: Target, rng: &mut Rng) -> Input {
        match target {
            Target::Lt | Target::LtA0 | Target::LtAcc | Target::LtMask => {
                (shares(0, rng), shares(0, rng))
            }
            Target::Lt01 => (shares(0, rng), shares(1, rng)),
            Target::Eq => (shares(0x5a, rng), shares(0x5a, rng)),
        }
    }

    /// The random input of the target.
    fn random(target: Target, rng: &mut Rng) -> Input {
        let (a, b) = (rng.next_u64(), rng.next_u64());
        match target {
            Target::LtA0 => (shares(a, rng), shares(0, rng)),
            Target::Eq => (shares(a & 0xff, rng), shares(b & 0xff, rng)),
            _ => (shares(a, rng), shares(b, rng)),
        }
    }

    #[inline(never)]
    fn op_lt(x: &mut Input) {
        black_box(Mask::lt(join(x.0), join(x.1)).select(1u64, 2u64));
    }

    #[inline(never)]
    fn op_lt_mask(x: &mut Input) {
        let _ = black_box(Mask::lt(join(x.0), join(x.1)));
    }

    #[inline(never)]
    fn op_lt_value(x: &mut Input) -> u64 {
        Mask::lt(join(x.0), join(x.1)).select(1u64, 2u64)
    }

    #[inline(never)]
    fn op_eq(x: &mut Input) {
        let (a, b) = (join(x.0) as u8, join(x.1) as u8);
        black_box(Mask::eq(a, b).select(1u8, 2u8));
    }

    struct Setup {
        target: Target,
        clean: bool,
        steps: f64,
        measurements: usize,
        phase: bool,
        keep_by_class: bool,
        opening: bool,
    }

    /// One measurement: its class, its place in the block, the class before it in the block (or
    /// none), the class of the opening batch, and its ticks.
    struct Record {
        class: Class,
        position: usize,
        previous: Option<Class>,
        opening: Class,
        ticks: u64,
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

    fn run(setup: &Setup) {
        let op: fn(&mut Input) = match setup.target {
            Target::Lt | Target::LtA0 | Target::Lt01 => op_lt,
            Target::LtMask => op_lt_mask,
            Target::LtAcc => |x| {
                black_box(op_lt_value(x));
            },
            Target::Eq => op_eq,
        };
        let mut rng = Rng::new(0x5eed_0024);
        let (step, readings) = resolution();
        let spins = spins_per_step(step);
        // the batch that makes a measurement last about `steps` steps, from the fastest of
        // several runs of 64 inputs
        let mut inputs: Vec<Input> = (0..64).map(|_| fixed(setup.target, &mut rng)).collect();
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
        let batch = ((setup.steps * step / per_call).round() as usize).clamp(1, 1 << 16);

        let started = Instant::now();
        let mut records = Vec::with_capacity(setup.measurements);
        let per_block = (BLOCK_INPUTS / batch).clamp(1, BLOCK);
        let mut classes = Vec::with_capacity(per_block + 1);
        let mut inputs: Vec<Input> = Vec::with_capacity((per_block + 1) * batch);
        while records.len() < setup.measurements {
            let k = per_block.min(setup.measurements - records.len());
            classes.clear();
            classes.extend((0..=k).map(|_| class(&mut rng)));
            inputs.clear();
            for &c in classes[1..].iter().chain(&classes[..1]) {
                for _ in 0..batch {
                    let other = if setup.clean {
                        random(setup.target, &mut rng)
                    } else {
                        fixed(setup.target, &mut rng)
                    };
                    let mut pair =
                        core::mem::ManuallyDrop::new([other, fixed(setup.target, &mut rng)]);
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
            for (i, (&c, chunk)) in classes[1..]
                .iter()
                .zip(timed.chunks_exact_mut(batch))
                .enumerate()
            {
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
                if setup.target == Target::LtAcc {
                    let mut sum = 0u64;
                    for input in chunk.iter_mut() {
                        sum = sum.wrapping_add(op_lt_value(black_box(input)));
                    }
                    black_box(sum);
                } else {
                    for input in chunk.iter_mut() {
                        op(black_box(input));
                    }
                }
                let end = counter();
                records.push(Record {
                    class: c,
                    position: i,
                    previous: if i == 0 { None } else { Some(classes[i]) },
                    opening: classes[0],
                    ticks: end.wrapping_sub(start),
                });
            }
        }
        black_box(&mut inputs);
        let seconds = started.elapsed().as_secs_f64();

        println!(
            "diag {} {} phase={} keep={} opening={} steps={}: batch {batch} calls, step {step} \
             ticks, {readings:.2} readings a step, {} measurements in {seconds:.1} s",
            match setup.target {
                Target::Lt => "lt-u64",
                Target::LtA0 => "lt-u64-a0",
                Target::Lt01 => "lt-u64-01",
                Target::LtAcc => "lt-u64-acc",
                Target::LtMask => "lt-u64-mask",
                Target::Eq => "eq-u8",
            },
            if setup.clean { "clean" } else { "control" },
            if setup.phase { "on" } else { "off" },
            if setup.keep_by_class { "class" } else { "zero" },
            if setup.opening { "on" } else { "off" },
            setup.steps,
            records.len(),
        );
        report(&records, step);
    }

    /// Welch's t of the fixed class against the random one, with the counts and the difference of
    /// the means in steps.
    fn welch(records: &[&Record], step: f64) -> String {
        let mut sum = [0f64; 2];
        let mut squares = [0f64; 2];
        let mut n = [0f64; 2];
        for r in records {
            let i = usize::from(r.class == Class::Random);
            let x = r.ticks as f64 / step;
            sum[i] += x;
            squares[i] += x * x;
            n[i] += 1.0;
        }
        if n[0] < 2.0 || n[1] < 2.0 {
            return "too few".into();
        }
        let mean = [sum[0] / n[0], sum[1] / n[1]];
        let var = [
            (squares[0] - n[0] * mean[0] * mean[0]) / (n[0] - 1.0),
            (squares[1] - n[1] * mean[1] * mean[1]) / (n[1] - 1.0),
        ];
        let t = (mean[0] - mean[1]) / (var[0] / n[0] + var[1] / n[1]).sqrt();
        format!(
            "t {t:+.2} (fixed {:.3} random {:.3} steps, n {}+{})",
            mean[0], mean[1], n[0], n[1]
        )
    }

    /// Welch's t on the squared distance of each measurement from the mean of its class: a
    /// difference of the spreads.
    fn spread(records: &[&Record], step: f64) -> String {
        let mut sum = [0f64; 2];
        let mut n = [0f64; 2];
        for r in records {
            let i = usize::from(r.class == Class::Random);
            sum[i] += r.ticks as f64 / step;
            n[i] += 1.0;
        }
        if n[0] < 2.0 || n[1] < 2.0 {
            return "too few".into();
        }
        let mean = [sum[0] / n[0], sum[1] / n[1]];
        let distances: Vec<Record> = records
            .iter()
            .map(|r| {
                let i = usize::from(r.class == Class::Random);
                let d = r.ticks as f64 / step - mean[i];
                Record {
                    class: r.class,
                    position: r.position,
                    previous: r.previous,
                    opening: r.opening,
                    ticks: (d * d * 1e6) as u64,
                }
            })
            .collect();
        let refs: Vec<&Record> = distances.iter().collect();
        welch(&refs, 1e6)
    }

    fn report(records: &[Record], step: f64) {
        let all: Vec<&Record> = records.iter().collect();
        let mut sorted: Vec<u64> = records.iter().map(|r| r.ticks).collect();
        sorted.sort_unstable();
        let below = |q: f64| {
            let cut = sorted[((sorted.len() as f64 * q) as usize).min(sorted.len() - 1)];
            records
                .iter()
                .filter(|r| r.ticks <= cut)
                .collect::<Vec<&Record>>()
        };
        println!("  all:            {}", welch(&all, step));
        println!("  second order:   {}", spread(&all, step));
        println!("  at most p50:    {}", welch(&below(0.5), step));
        println!("  at most p10:    {}", welch(&below(0.1), step));
        let at = |lo: usize, hi: usize| {
            records
                .iter()
                .filter(|r| r.position >= lo && r.position <= hi)
                .collect::<Vec<&Record>>()
        };
        println!("  position 0:     {}", welch(&at(0, 0), step));
        println!("  position 1:     {}", welch(&at(1, 1), step));
        println!("  positions 2-63: {}", welch(&at(2, 63), step));
        for (label, previous) in [("fixed", Class::Fixed), ("random", Class::Random)] {
            let subset: Vec<&Record> = records
                .iter()
                .filter(|r| r.previous == Some(previous))
                .collect();
            println!("  after {label:<6}:   {}", welch(&subset, step));
        }
        for (label, opening) in [("fixed", Class::Fixed), ("random", Class::Random)] {
            let subset: Vec<&Record> = records.iter().filter(|r| r.opening == opening).collect();
            println!("  opening {label:<6}: {}", welch(&subset, step));
        }
        for (label, class) in [("fixed", Class::Fixed), ("random", Class::Random)] {
            let mut counts = std::collections::BTreeMap::new();
            let mut n = 0usize;
            for r in records.iter().filter(|r| r.class == class) {
                *counts.entry(r.ticks).or_insert(0usize) += 1;
                n += 1;
            }
            let mut top: Vec<(u64, usize)> = counts.into_iter().collect();
            top.sort_by_key(|&(_, count)| std::cmp::Reverse(count));
            let line: Vec<String> = top
                .iter()
                .take(8)
                .map(|(ticks, count)| format!("{ticks}:{:.2}%", 100.0 * *count as f64 / n as f64))
                .collect();
            println!("  ticks {label:<6}:   {}", line.join(" "));
        }
    }

    pub(super) fn main() {
        let mut setup = Setup {
            target: Target::Lt,
            clean: false,
            steps: 50.0,
            measurements: 1_000_000,
            phase: true,
            keep_by_class: true,
            opening: true,
        };
        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--target" => {
                    setup.target = match args.next().as_deref() {
                        Some("eq") => Target::Eq,
                        Some("lt-a0") => Target::LtA0,
                        Some("lt01") => Target::Lt01,
                        Some("lt-acc") => Target::LtAcc,
                        Some("lt-mask") => Target::LtMask,
                        _ => Target::Lt,
                    }
                }
                "--clean" => setup.clean = true,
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
                        "usage: timing_diag [--target lt|lt-a0|lt01|lt-acc|lt-mask|eq] [--clean] \
                         [--steps N] [--measurements N] [--no-phase] [--keep zero] [--no-opening]"
                    );
                    std::process::exit(2);
                }
            }
        }
        // DIT where the processor has it, as the self-test sets it
        let _dit = side_channel_toolkit::dit::DitGuard::new();
        println!("dit enabled: {}", side_channel_toolkit::dit::is_enabled());
        run(&setup);
    }
}

fn main() {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    diag::main();
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    eprintln!("timing_diag: needs the counter of x86-64 or AArch64");
}

//! The leakage simulation on the masking gadgets, the masked shuffle and the hardened comparison
//! compiled for the Cortex-M0, from the program that embedded/leakage builds. Its path is in
//! SIDE_CHANNEL_TOOLKIT_LEAKAGE_PROBES:
//!
//! ```text
//! (cd embedded/leakage && RUSTFLAGS="-C link-arg=-Tlink.x -C link-arg=--no-gc-sections" \
//!     cargo build --release --target thumbv6m-none-eabi)
//! SIDE_CHANNEL_TOOLKIT_LEAKAGE_PROBES=embedded/leakage/target/thumbv6m-none-eabi/release/leakage-probes \
//!     cargo test --release --features leakage --test leakage -- --ignored
//! ```

#![cfg(feature = "leakage")]

use side_channel_toolkit::fault::Verdict;
use side_channel_toolkit::leakage::{Arg, Error, Event, Fault, Isa, Model, Program, Run, tvla};

fn program() -> Program {
    let path = std::env::var("SIDE_CHANNEL_TOOLKIT_LEAKAGE_PROBES")
        .expect("SIDE_CHANNEL_TOOLKIT_LEAKAGE_PROBES: the path of the program of embedded/leakage");
    Program::load(&std::fs::read(path).expect("the program"))
        .expect("a program that the interpreter runs")
}

fn generator(seed: u64) -> impl FnMut() -> u32 {
    let mut state = seed;
    move || {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) as u32
    }
}

/// The random 32-bit words that the masking probes of embedded/leakage take, `WORDS` there.
const WORDS: usize = 160;

/// The modulus of the probes modulo q.
const Q: u32 = 3329;

/// Two shares modulo `Q` of `x`.
fn modular_shares(x: u32, rng: &mut (impl FnMut() -> u32 + ?Sized)) -> [u32; 2] {
    let r = rng() % Q;
    [(x % Q + Q - r) % Q, r]
}

fn words(xs: &[u32]) -> Arg {
    Arg::Bytes(xs.iter().flat_map(|x| x.to_le_bytes()).collect())
}

/// The low halves of `xs`, as the shares of a masking of `u16` take them.
fn halves(xs: &[u32]) -> Arg {
    Arg::Bytes(xs.iter().flat_map(|&x| (x as u16).to_le_bytes()).collect())
}

fn u32s(bytes: &[u8]) -> Vec<u32> {
    bytes
        .chunks(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .collect()
}

/// Two Boolean shares of `x`.
fn shares(x: u32, rng: &mut impl FnMut() -> u32) -> [u32; 2] {
    let r = rng();
    [x ^ r, r]
}

#[path = "../embedded/leakage/src/isa.rs"]
mod isa;

/// The interpreter runs the functions of embedded/leakage/src/isa.rs, compiled for the target, to
/// the results that the same functions give on the host: on words of fixed patterns, the extremes
/// among them, and on random words, some of them small.
#[test]
#[ignore = "needs the program of embedded/leakage, see the top of this file"]
fn the_interpreter_computes_what_the_host_computes() {
    let p = program();
    let mut rng = generator(19);
    let patterns = [
        0,
        u32::MAX,
        0x8000_0000,
        0x7fff_ffff,
        1,
        0xaaaa_aaaa,
        0x5555_5555,
        0x0000_ffff,
    ];
    let mut steps = 0usize;
    for (name, check) in isa::CHECKS {
        for round in 0..300 {
            let x: [u32; 8] = core::array::from_fn(|i| match round {
                0..8 => patterns[(round + i) % 8],
                8..100 => rng() >> (rng() % 32),
                _ => rng(),
            });
            let run = p
                .call(name, &[words(&x), words(&[0; 8])])
                .unwrap_or_else(|e| panic!("{name} on {x:08x?}: {e}"));
            assert_eq!(u32s(&run.buffers[1]), check(&x), "{name} on {x:08x?}");
            steps += run.steps.len();
        }
    }
    eprintln!(
        "{:?}: {} checks, {steps} instructions",
        p.isa(),
        isa::CHECKS.len()
    );
}

#[test]
#[ignore = "needs the program of embedded/leakage, see the top of this file"]
fn the_compiled_gadgets_compute_the_right_values() {
    let p = program();
    let mut rng = generator(1);
    for _ in 0..200 {
        let (a, b) = (rng(), rng());
        let r: Vec<u32> = (0..WORDS).map(|_| rng()).collect();
        let args = [
            words(&shares(a, &mut rng)),
            words(&shares(b, &mut rng)),
            words(&r),
            words(&[0, 0]),
        ];
        let run = p.call("leak_mask_and_u32_2", &args).unwrap();
        let out = u32s(&run.buffers[3]);
        assert_eq!(out[0] ^ out[1], a & b);
        let run = p.call("leak_mask_add_u32_2", &args).unwrap();
        let out = u32s(&run.buffers[3]);
        assert_eq!(out[0] ^ out[1], a.wrapping_add(b));
        let args = [words(&shares(a, &mut rng)), words(&r), words(&[0, 0])];
        let run = p.call("leak_mask_to_arithmetic_u32_2", &args).unwrap();
        let out = u32s(&run.buffers[2]);
        assert_eq!(out[0].wrapping_add(out[1]), a);
        let shared = rng();
        let args = [
            words(&[a.wrapping_sub(shared), shared]),
            words(&r),
            words(&[0, 0]),
        ];
        let run = p.call("leak_mask_to_boolean_u32_2", &args).unwrap();
        let out = u32s(&run.buffers[2]);
        assert_eq!(out[0] ^ out[1], a);
        let run = p
            .call(
                "leak_plain_and_u32",
                &[words(&[a]), words(&[b]), words(&[0])],
            )
            .unwrap();
        assert_eq!(u32s(&run.buffers[2])[0], a & b);
    }
}

#[test]
#[ignore = "needs the program of embedded/leakage, see the top of this file"]
fn the_compiled_gadgets_modulo_q_compute_the_right_values() {
    let p = program();
    let mut rng = generator(2);
    for round in 0..100 {
        let (a, b) = match round {
            0 => (0, 0),
            1 => (Q - 1, Q - 1),
            _ => (rng() % Q, rng() % Q),
        };
        let r: Vec<u32> = (0..WORDS).map(|_| rng()).collect();
        let run = p
            .call(
                "leak_mask_mod_mul_public_3329_2",
                &[
                    words(&modular_shares(a, &mut rng)),
                    words(&[b]),
                    words(&[0, 0]),
                ],
            )
            .unwrap();
        let out = u32s(&run.buffers[2]);
        assert!(out.iter().all(|&s| s < Q));
        assert_eq!((out[0] + out[1]) % Q, a * b % Q);
        let run = p
            .call(
                "leak_mask_mod_linear_3329_2",
                &[
                    words(&modular_shares(a, &mut rng)),
                    words(&modular_shares(b, &mut rng)),
                    words(&r),
                    words(&[0, 0]),
                ],
            )
            .unwrap();
        let out = u32s(&run.buffers[3]);
        assert!(out.iter().all(|&s| s < Q));
        assert_eq!((out[0] + out[1]) % Q, (2 * Q - a + 5) % Q);
        let args = [
            words(&modular_shares(a, &mut rng)),
            words(&modular_shares(b, &mut rng)),
            words(&r),
            words(&[0, 0]),
        ];
        let run = p.call("leak_mask_mod_mul_3329_2", &args).unwrap();
        let out = u32s(&run.buffers[3]);
        assert!(out.iter().all(|&s| s < Q));
        assert_eq!((out[0] + out[1]) % Q, a * b % Q);
        let args = [
            words(&modular_shares(a, &mut rng)),
            words(&r),
            words(&[0, 0]),
        ];
        let run = p.call("leak_mask_mod_to_boolean_3329_2", &args).unwrap();
        let out = u32s(&run.buffers[2]);
        assert_eq!(out[0] ^ out[1], a);
        let x = rng() & 0xffff;
        let args = [halves(&shares(x, &mut rng)), words(&r), words(&[0, 0])];
        let run = p.call("leak_mask_mod_from_boolean_3329_2", &args).unwrap();
        let out = u32s(&run.buffers[2]);
        assert!(out.iter().all(|&s| s < Q));
        assert_eq!((out[0] + out[1]) % Q, (x & 0xffff) % Q);
        let run = p
            .call(
                "leak_plain_mod_mul_3329",
                &[words(&[a]), words(&[b]), words(&[0])],
            )
            .unwrap();
        assert_eq!(u32s(&run.buffers[2])[0], a * b);
    }
}

/// The arguments of a probe for the secrets `a` and `b`, in fresh shares, with fresh random words.
/// The probes modulo q take the secrets modulo `Q`, and the conversion from Boolean shares their
/// low 16 bits.
fn arguments(function: &str, a: u32, b: u32, rng: &mut dyn FnMut() -> u32) -> Vec<Arg> {
    let r: Vec<u32> = (0..WORDS).map(|_| rng()).collect();
    let (ra, rb) = (rng(), rng());
    match function {
        "leak_plain_and_u32" => vec![words(&[a]), words(&[b]), words(&[0])],
        "leak_plain_mod_mul_3329" => vec![words(&[a % Q]), words(&[b % Q]), words(&[0])],
        "leak_mask_mod_mul_3329_2" => vec![
            words(&modular_shares(a, &mut *rng)),
            words(&modular_shares(b, &mut *rng)),
            words(&r),
            words(&[0, 0]),
        ],
        "leak_mask_mod_to_boolean_3329_2" => {
            vec![
                words(&modular_shares(a, &mut *rng)),
                words(&r),
                words(&[0, 0]),
            ]
        }
        // The public value is the same in both classes: only secrets differ.
        "leak_mask_mod_mul_public_3329_2" => vec![
            words(&modular_shares(a, &mut *rng)),
            words(&[1234]),
            words(&[0, 0]),
        ],
        "leak_mask_mod_from_boolean_3329_2" => {
            let (a, ra) = (a & 0xffff, ra & 0xffff);
            vec![halves(&[a ^ ra, ra]), words(&r), words(&[0, 0])]
        }
        "leak_mask_to_arithmetic_u32_2" => vec![words(&[a ^ ra, ra]), words(&r), words(&[0, 0])],
        "leak_bus_memory_u32_2" => vec![words(&[a ^ ra, ra])],
        "leak_bus_operand_u32_2" => vec![words(&[a ^ ra, ra]), words(&[rb])],
        "leak_mask_to_boolean_u32_2" => {
            vec![words(&[a.wrapping_sub(ra), ra]), words(&r), words(&[0, 0])]
        }
        _ => vec![
            words(&[a ^ ra, ra]),
            words(&[b ^ rb, rb]),
            words(&r),
            words(&[0, 0]),
        ],
    }
}

/// Assesses `function`, the secrets fixed at zero against random ones, in the model, with `runs`
/// runs a class, or as many as SIDE_CHANNEL_TOOLKIT_LEAKAGE_RUNS says, for a longer assessment.
fn assess(p: &Program, function: &str, model: Model, runs: usize) -> (f64, u32, usize) {
    let runs = std::env::var("SIDE_CHANNEL_TOOLKIT_LEAKAGE_RUNS")
        .ok()
        .and_then(|r| r.parse().ok())
        .unwrap_or(runs);
    let rng = std::cell::RefCell::new(generator(7));
    let assessment = tvla(
        p,
        function,
        || arguments(function, 0, 0, &mut *rng.borrow_mut()),
        || {
            let mut g = rng.borrow_mut();
            let (a, b) = (g(), g());
            arguments(function, a, b, &mut *g)
        },
        runs,
        model,
    )
    .unwrap();
    let (t, address) = assessment.largest();
    eprintln!(
        "{function} {model:?}: {} instructions, {runs} runs a class, largest |t| {t:.2} at {address:#x}",
        assessment.t.len()
    );
    (t, address, assessment.t.len())
}

#[test]
#[ignore = "needs the program of embedded/leakage, see the top of this file"]
fn the_masked_gadgets_leak_no_hamming_weight_and_the_twin_does() {
    let p = program();
    for function in [
        "leak_mask_and_u32_2",
        "leak_mask_add_u32_2",
        "leak_mask_to_arithmetic_u32_2",
        "leak_mask_to_boolean_u32_2",
    ] {
        let (t, address, _) = assess(&p, function, Model::Value, 5000);
        assert!(
            t < 4.5,
            "{function} leaks Hamming weight at {address:#x}: |t| {t:.2}"
        );
    }
    let (t, _, _) = assess(&p, "leak_plain_and_u32", Model::Value, 5000);
    assert!(t > 100.0, "the unmasked twin must leak: |t| {t:.2}");
}

/// The twins of the bus model move the two shares of a secret over one bus in a row and never
/// combine them: two loads in a row on the memory bus, two moves on an operand bus with a random
/// word loaded between the shares. No register and no word of memory holds both shares, so the
/// models of values and of the bits that writes flip see nothing, and the bus model sees the
/// secret.
#[test]
#[ignore = "needs the program of embedded/leakage, see the top of this file"]
fn the_bus_model_sees_two_shares_in_a_row_on_a_bus() {
    let p = program();
    for function in ["leak_bus_memory_u32_2", "leak_bus_operand_u32_2"] {
        for model in [Model::Value, Model::Transition] {
            let (t, address, _) = assess(&p, function, model, 5000);
            assert!(
                t < 4.5,
                "{function} leaks in {model:?} at {address:#x}: |t| {t:.2}"
            );
        }
        let (t, _, _) = assess(&p, function, Model::Bus, 5000);
        assert!(t > 50.0, "{function} must leak on a bus: |t| {t:.2}");
    }
}

/// The masking modulo q compiled for the Cortex-M0, against its twin, the product in the clear:
/// in the model of the values each instruction writes, in that of the bits it flips, and in that
/// of the buses, each probe reading its inputs and writing its output in place. The
/// product, both conversions, the product with a public value, the operations on each share and
/// the reduction of the shares in `from_shares` run in assembly there (`mask::arm`): in Rust, the
/// compiler moved both shares of a masking through one register, and `__aeabi_lmul` kept two
/// shares in one slot of its stack frame (docs/testing.md). The secrets of the conversion from
/// Boolean shares take all 16 bits: its leak in Rust showed only in the top one.
#[test]
#[ignore = "needs the program of embedded/leakage, see the top of this file"]
fn the_gadgets_modulo_q_leak_in_no_model_and_the_twin_does() {
    let p = program();
    for model in [Model::Value, Model::Transition, Model::Bus] {
        for function in [
            "leak_mask_mod_mul_3329_2",
            "leak_mask_mod_to_boolean_3329_2",
            "leak_mask_mod_from_boolean_3329_2",
            "leak_mask_mod_mul_public_3329_2",
            "leak_mask_mod_linear_3329_2",
        ] {
            let (t, address, _) = assess(&p, function, model, 5000);
            assert!(
                t < 4.5,
                "{function} leaks in {model:?} at {address:#x}: |t| {t:.2}"
            );
        }
        let (t, _, _) = assess(&p, "leak_plain_mod_mul_3329", model, 5000);
        assert!(
            t > 50.0,
            "the unmasked twin must leak in {model:?}: |t| {t:.2}"
        );
    }
}

/// The masked gadgets on the bits that each write flips. On the Cortex-M0 they run in assembly
/// with registers chosen by hand (`mask::arm`). In Rust, rustc's register allocator loaded one
/// share of the carries of the addition into the register that held the other, a leak of `a & b`
/// at |t| 231, and the conversion to arithmetic copied its input shares through one register, at
/// |t| 400 (docs/testing.md).
#[test]
#[ignore = "needs the program of embedded/leakage, see the top of this file"]
fn the_masked_gadgets_flip_no_bits_that_depend_on_the_secret() {
    let p = program();
    for function in [
        "leak_mask_and_u32_2",
        "leak_mask_add_u32_2",
        "leak_mask_to_arithmetic_u32_2",
        "leak_mask_to_boolean_u32_2",
    ] {
        let (t, address, _) = assess(&p, function, Model::Transition, 5000);
        assert!(
            t < 4.5,
            "{function} leaks a transition at {address:#x}: |t| {t:.2}"
        );
    }
}

/// The masked gadgets on the buses of the bus model, each probe reading its inputs and writing its
/// output in place (`from_shares_ref`, `from_shares_mut` and the methods that end in `_into`). In
/// their assembly of 0.2.0 the shares of an input followed each other on the memory bus as they
/// were loaded, and those of the result as they were stored, |t| up to 579, and the code of the
/// probes copied them in and out in a row (docs/testing.md).
#[test]
#[ignore = "needs the program of embedded/leakage, see the top of this file"]
fn the_masked_gadgets_leak_nothing_on_a_bus() {
    let p = program();
    for function in [
        "leak_mask_and_u32_2",
        "leak_mask_add_u32_2",
        "leak_mask_to_arithmetic_u32_2",
        "leak_mask_to_boolean_u32_2",
    ] {
        let (t, address, _) = assess(&p, function, Model::Bus, 5000);
        assert!(
            t < 4.5,
            "{function} leaks on a bus at {address:#x}: |t| {t:.2}"
        );
    }
    let (t, _, _) = assess(&p, "leak_plain_and_u32", Model::Bus, 5000);
    assert!(
        t > 100.0,
        "the unmasked twin must leak on a bus: |t| {t:.2}"
    );
}

/// The 32-bit words that a drawing of a shuffle of `n` in leakage-probes reads, `total` 64-bit
/// words in two halves each: the two shares of each choice first, from the last step down, then
/// the masks. With `fixed`, the choices are those: the first share of each comes from a uniform
/// word, as in the drawing, and the word of the second is uniform among those that give the rest
/// of the choice modulo `i + 1`. The words then have the same distribution in both classes, and
/// only the choices differ.
fn shuffle_words(
    n: u32,
    total: usize,
    fixed: Option<&[u32]>,
    rng: &mut dyn FnMut() -> u32,
) -> Vec<u32> {
    let mut word = || u64::from(rng()) | (u64::from(rng()) << 32);
    let mut words: Vec<u64> = Vec::new();
    for (step, i) in (1..n).rev().enumerate() {
        let n = u128::from(i + 1);
        let (first, second) = (word(), word());
        let second = match fixed {
            None => second,
            Some(choices) => {
                let j0 = ((u128::from(first) * n) >> 64) as u32;
                let j1 = (choices[step] + i + 1 - j0) % (i + 1);
                // The words that give `v` are those from the ceiling of v 2^64 / n on.
                let from = |v: u32| (u128::from(v) << 64).div_ceil(n);
                let w = (from(j1) + u128::from(second) % (from(j1 + 1) - from(j1))) as u64;
                assert_eq!(((u128::from(w) * n) >> 64) as u32, j1);
                w
            }
        };
        words.extend([first, second]);
    }
    while words.len() < total {
        words.push(word());
    }
    words
        .into_iter()
        .flat_map(|w| [w as u32, (w >> 32) as u32])
        .collect()
}

/// The choices of the fixed class, and the order they give: 3 swaps with 2, 2 with 0, 1 stays.
const SHUFFLE_FIXED: [u32; 3] = [2, 0, 1];
const SHUFFLE_FIXED_ORDER: [u32; 4] = [3, 1, 0, 2];

#[test]
#[ignore = "needs the program of embedded/leakage, see the top of this file"]
fn the_compiled_drawing_of_a_shuffle_gives_its_permutation() {
    let p = program();
    let mut rng = generator(3);
    for _ in 0..200 {
        let run = p
            .call(
                "shuffle_order_4",
                &[
                    words(&shuffle_words(4, 208, Some(&SHUFFLE_FIXED), &mut rng)),
                    words(&[0; 4]),
                ],
            )
            .unwrap();
        assert_eq!(u32s(&run.buffers[1]), SHUFFLE_FIXED_ORDER);
        let run = p
            .call(
                "shuffle_order_4",
                &[
                    words(&shuffle_words(4, 208, None, &mut rng)),
                    words(&[0; 4]),
                ],
            )
            .unwrap();
        let mut order = u32s(&run.buffers[1]);
        order.sort_unstable();
        assert_eq!(order, [0, 1, 2, 3]);
    }
}

/// A drawing of 16 on the Cortex-M0: the permutation of its choices, and the instructions it
/// runs.
#[test]
#[ignore = "needs the program of embedded/leakage, see the top of this file"]
fn the_compiled_drawing_of_a_shuffle_of_16_gives_its_permutation() {
    let p = program();
    let mut rng = generator(5);
    let choices = [3, 14, 0, 12, 11, 1, 9, 2, 7, 5, 0, 4, 1, 2, 1];
    let mut expected: Vec<u32> = (0..16).collect();
    for (step, i) in (1..16usize).rev().enumerate() {
        expected.swap(i, choices[step] as usize);
    }
    for _ in 0..20 {
        let run = p
            .call(
                "shuffle_order_16",
                &[
                    words(&shuffle_words(16, 2900, Some(&choices), &mut rng)),
                    words(&[0; 16]),
                ],
            )
            .unwrap();
        assert_eq!(u32s(&run.buffers[1]), expected);
        eprintln!("a drawing of 16: {} instructions", run.steps.len());
    }
}

/// Assesses a drawing of a shuffle of 4, the choices fixed against random ones.
fn assess_shuffle(p: &Program, function: &str, model: Model, runs: usize) -> (f64, u32, usize) {
    let runs = std::env::var("SIDE_CHANNEL_TOOLKIT_LEAKAGE_RUNS")
        .ok()
        .and_then(|r| r.parse().ok())
        .unwrap_or(runs);
    let rng = std::cell::RefCell::new(generator(11));
    let assessment = tvla(
        p,
        function,
        || {
            vec![words(&shuffle_words(
                4,
                208,
                Some(&SHUFFLE_FIXED),
                &mut *rng.borrow_mut(),
            ))]
        },
        || vec![words(&shuffle_words(4, 208, None, &mut *rng.borrow_mut()))],
        runs,
        model,
    )
    .unwrap();
    let (t, address) = assessment.largest();
    eprintln!(
        "{function} {model:?}: {} instructions, {runs} runs a class, largest |t| {t:.2} at {address:#x}",
        assessment.t.len()
    );
    (t, address, assessment.t.len())
}

/// The masked drawing of a shuffle shows neither the values nor the transitions of its choices nor
/// what its buses carry, drawn in place (`Permutation::random_into`), and its twin, which sums the
/// choices in the clear and swaps by `ct::Mask`, shows all three.
#[test]
#[ignore = "needs the program of embedded/leakage, see the top of this file"]
fn the_masked_drawing_of_a_shuffle_leaks_no_order_and_the_plain_one_does() {
    let p = program();
    for model in [Model::Value, Model::Transition, Model::Bus] {
        let (t, address, _) = assess_shuffle(&p, "leak_shuffle_masked_4", model, 5000);
        assert!(
            t < 4.5,
            "the masked drawing leaks in {model:?} at {address:#x}: |t| {t:.2}"
        );
        let (t, _, _) = assess_shuffle(&p, "leak_shuffle_plain_4", model, 5000);
        assert!(
            t > 50.0,
            "the plain drawing must leak in {model:?}: |t| {t:.2}"
        );
    }
}

/// The model of a fault, for the tallies of a campaign.
fn model(fault: &Fault) -> &'static str {
    match *fault {
        Fault::Skip { count: 1, .. } => "skip of one instruction",
        Fault::Skip { count: 2, .. } => "skip of two instructions",
        Fault::Skip { .. } => "skip of three instructions",
        Fault::Flip { .. } => "flip of a bit of a result",
        Fault::Set { value: 0, .. } => "result reset to zero",
        Fault::Set { .. } => "result set to all ones",
        Fault::Load { .. } => "flip of a bit loaded",
        Fault::Store { .. } => "flip of a bit stored",
        Fault::Instruction { .. } => "flip of a bit of an instruction",
        Fault::Condition { .. } => "condition taken the other way",
        _ => "other",
    }
}

/// Every single fault of every model at the steps of `clean` whose instructions lie in `range`,
/// each with the address of its instruction: skips of one to three instructions in a row, a flip
/// of each bit of each register, load and store of the instruction, its results reset to zero and
/// set to all ones, a flip of each bit of the instruction as it is fetched, and its condition taken
/// the other way where it has one.
fn single_faults(clean: &Run, range: &std::ops::Range<u32>) -> Vec<(Fault, u32)> {
    let mut faults = Vec::new();
    for (step, s) in clean.steps.iter().enumerate() {
        if !range.contains(&s.address) {
            continue;
        }
        let mut add = |fault| faults.push((fault, s.address));
        for count in 1..=3 {
            add(Fault::Skip { step, count });
        }
        let (mut registers, mut loads, mut stores) = (0, Vec::new(), Vec::new());
        for event in &s.events {
            match *event {
                Event::Register { .. } => registers += 1,
                Event::Load { width, .. } => loads.push(width),
                Event::Store { width, .. } => stores.push(width),
                _ => {}
            }
        }
        for bit in 0..32 * registers {
            add(Fault::Flip { step, bit });
        }
        if registers > 0 {
            add(Fault::Set { step, value: 0 });
            add(Fault::Set {
                step,
                value: u32::MAX,
            });
        }
        for (k, width) in loads.iter().enumerate() {
            for bit in 0..8 * width {
                add(Fault::Load {
                    step,
                    bit: 32 * k as u32 + bit,
                });
            }
        }
        for (k, width) in stores.iter().enumerate() {
            for bit in 0..8 * width {
                add(Fault::Store {
                    step,
                    bit: 32 * k as u32 + bit,
                });
            }
        }
        for bit in 0..8 * s.size {
            add(Fault::Instruction { step, bit });
        }
        if s.condition.is_some() {
            add(Fault::Condition { step });
        }
    }
    faults
}

/// The outcomes of the faults of one model.
#[derive(Default, Debug)]
struct Tally {
    faults: usize,
    /// The faults whose run the campaign judged bad, with the address of their instruction.
    bad: Vec<(Fault, u32)>,
    /// Runs that the processor would crash or hang on.
    crashes: usize,
    /// Runs that met an instruction that the interpreter does not run: outcomes the simulation
    /// does not know.
    unsupported: usize,
}

/// Injects each fault, judging each run with `bad`, and tallies the outcomes by model.
fn campaign(
    faults: &[(Fault, u32)],
    mut bad: impl FnMut(Fault) -> Result<bool, Error>,
) -> std::collections::BTreeMap<&'static str, Tally> {
    let mut tallies = std::collections::BTreeMap::<&'static str, Tally>::new();
    for &(fault, address) in faults {
        let tally = tallies.entry(model(&fault)).or_default();
        tally.faults += 1;
        match bad(fault) {
            Ok(true) => tally.bad.push((fault, address)),
            Ok(false) => {}
            Err(e) if e.unsupported() => tally.unsupported += 1,
            Err(_) => tally.crashes += 1,
        }
    }
    tallies
}

/// Prints the tallies of a campaign.
fn report(what: &str, tallies: &std::collections::BTreeMap<&'static str, Tally>) {
    let total: usize = tallies.values().map(|t| t.faults).sum();
    let bad: usize = tallies.values().map(|t| t.bad.len()).sum();
    eprintln!("{what}: {total} single faults, {bad} bad");
    for (model, t) in tallies {
        eprintln!(
            "  {model}: {} faults, {} bad, {} crashes or hangs, {} unsupported",
            t.faults,
            t.bad.len(),
            t.crashes,
            t.unsupported
        );
        for (fault, address) in &t.bad {
            eprintln!("    {fault:?} at {address:#x}");
        }
    }
}

/// Asserts that no fault of any model is bad, the flips of bits of instructions included.
fn assert_faults_harmless(what: &str, tallies: &std::collections::BTreeMap<&'static str, Tally>) {
    for (model, t) in tallies {
        assert!(t.bad.is_empty(), "{what}: {model}: {:?}", t.bad);
    }
}

/// The addresses of the function whose symbol contains `name`: from its start to the start of
/// the next function.
fn range_of(p: &Program, name: &str) -> std::ops::Range<u32> {
    let start = p
        .functions()
        .find(|(n, _)| n.contains(name))
        .map(|(_, address)| address)
        .unwrap_or_else(|| panic!("{name} in the program"));
    let end = p
        .functions()
        .map(|(_, address)| address)
        .filter(|&a| a > start)
        .min()
        .unwrap_or(u32::MAX);
    start..end
}

/// The arguments of a comparison of two strings of 16 bytes that differ at `position`.
/// The symbol of the comparison: on Arm the function in assembly that `fault::eq_slices` calls
/// since 0.2.6, with traps around its code.
fn eq_symbol(p: &Program) -> &'static str {
    if matches!(p.isa(), Isa::Rv32) {
        "5fault9eq_slices"
    } else {
        "3arm9eq_slices"
    }
}

/// The symbol of the combination, on Arm the function in assembly that `Verdict::and` calls.
fn and_symbol(p: &Program) -> &'static str {
    if matches!(p.isa(), Isa::Rv32) {
        "7Verdict3and"
    } else {
        "3arm3and"
    }
}

/// The symbol of the release: on Arm the function in assembly that `fault::release` calls, which
/// takes its arguments where the calling convention puts them.
fn release_symbol(p: &Program) -> &'static str {
    if matches!(p.isa(), Isa::Rv32) {
        "5fault7release"
    } else {
        "3arm7release"
    }
}

/// Where the interpreter puts the bytes of each [`Arg::Bytes`] of `args`, with their length: one
/// after the other from 0x3000_0000, each at a multiple of 8.
fn placed(args: &[Arg]) -> Vec<(u32, u32)> {
    let mut next = 0u32;
    let mut all = Vec::new();
    for arg in args {
        if let Arg::Bytes(b) = arg {
            all.push((0x3000_0000 + next, b.len() as u32));
            next = (next + b.len() as u32 + 7) & !7;
        }
    }
    all
}

fn unequal(position: usize) -> [Arg; 3] {
    let a = [0x5au8; 16];
    let mut b = a;
    b[position] ^= 0x01;
    [
        Arg::Bytes(a.to_vec()),
        Arg::Bytes(b.to_vec()),
        Arg::Word(16),
    ]
}

/// Every single fault of every model in `fault::eq_slices` comparing unequal strings: none makes it
/// pass, the flips of bits of instructions included. The strings differ in their first, eighth or
/// last byte of 16, in one byte of 16 random ones, in the last of 3, or are a string and the same
/// string without its last byte. Faults in the caller's moves of the arguments can make the
/// comparison pass, by making both lengths zero or both pointers equal: the operands are only as
/// safe as the code that computes them, as the docs of `fault` say, and the test counts them
/// apart.
#[test]
#[ignore = "needs the program of embedded/leakage, see the top of this file"]
fn no_single_fault_in_the_hardened_comparison_makes_it_pass() {
    let mut p = program();
    let equal = p
        .call(
            "fault_eq_hardened",
            &[
                Arg::Bytes(vec![3; 16]),
                Arg::Bytes(vec![3; 16]),
                Arg::Word(16),
            ],
        )
        .unwrap();
    assert_eq!(equal.result, Verdict::PASS);
    let inside = range_of(&p, eq_symbol(&p));
    let mut random = generator(0x6571_5f73);
    let mut a = [0u8; 16];
    for byte in &mut a {
        *byte = random() as u8;
    }
    let mut b = a;
    b[9] ^= 0x10;
    let mut cases = Vec::new();
    for position in [0, 7, 15] {
        cases.push((
            format!("difference at {position}"),
            "fault_eq_hardened",
            unequal(position).to_vec(),
        ));
    }
    cases.push((
        "random strings, difference at 9".to_string(),
        "fault_eq_hardened",
        vec![
            Arg::Bytes(a.to_vec()),
            Arg::Bytes(b.to_vec()),
            Arg::Word(16),
        ],
    ));
    cases.push((
        "3 bytes, difference at 2".to_string(),
        "fault_eq_hardened",
        vec![
            Arg::Bytes(vec![0xc3, 0x3c, 0x5a]),
            Arg::Bytes(vec![0xc3, 0x3c, 0x5b]),
            Arg::Word(3),
        ],
    ));
    cases.push((
        "16 bytes against their first 15".to_string(),
        "fault_eq_lengths",
        vec![
            Arg::Bytes(a.to_vec()),
            Arg::Word(16),
            Arg::Bytes(a[..15].to_vec()),
            Arg::Word(15),
        ],
    ));
    // The registers that hold no argument of the comparison, and the words below the stack
    // pointer, hold the addresses and the lengths of both strings and the pass code in turn, from
    // another one in each case of 16 bytes, and from each one for 16 bytes against their first 15,
    // whose lengths differ: a fault that makes the comparison read one in place of an operand finds
    // the other, and one that makes it read its result from there finds the pass code of another
    // verdict, as a caller may leave it (since 0.2.6).
    for (index, (case, probe, args)) in cases.iter().enumerate() {
        let strings = placed(args);
        let values = [
            strings[0].0,
            strings[1].0,
            strings[0].1,
            strings[1].1,
            Verdict::PASS,
        ];
        let rotations = if strings[0].1 == strings[1].1 {
            index % 5..index % 5 + 1
        } else {
            0..5
        };
        for rotation in rotations {
            let rotated: Vec<u32> = (0..5).map(|n| values[(n + rotation) % 5]).collect();
            p.set_poison(inside.start, 4, &rotated);
            let case = if strings[0].1 == strings[1].1 {
                case.clone()
            } else {
                format!("{case}, registers from {rotation}")
            };
            let clean = p.call(probe, args).unwrap();
            assert_ne!(clean.result, Verdict::PASS, "{case}: unequal strings pass");
            p.set_step_limit(4 * clean.steps.len() + 1000);
            for (place, range) in [
                ("in the comparison", inside.clone()),
                ("in the caller", 0..inside.start),
            ] {
                let faults = single_faults(&clean, &range);
                let tallies = campaign(&faults, |fault| {
                    p.call_with_fault(probe, args, fault)
                        .map(|run| run.result == Verdict::PASS)
                });
                report(
                    &format!("{:?}, fault::eq_slices, {case}, {place}", p.isa()),
                    &tallies,
                );
                if place == "in the comparison" {
                    assert_faults_harmless("fault::eq_slices", &tallies);
                }
            }
        }
    }
}

#[test]
#[ignore = "needs the program of embedded/leakage, see the top of this file"]
fn single_faults_make_the_plain_comparison_pass() {
    let mut p = program();
    let mut passes = 0;
    for position in [0, 7, 15] {
        let args = unequal(position);
        let clean = p.call("fault_eq_plain", &args).unwrap();
        assert_eq!(clean.result, 0);
        p.set_step_limit(4 * clean.steps.len() + 1000);
        let faults = single_faults(&clean, &(0..u32::MAX));
        let tallies = campaign(&faults, |fault| {
            p.call_with_fault("fault_eq_plain", &args, fault)
                .map(|run| run.result == 1)
        });
        passes += tallies.values().map(|t| t.bad.len()).sum::<usize>();
        let summary: Vec<String> = tallies
            .iter()
            .map(|(m, t)| format!("{m} {}/{}", t.bad.len(), t.faults))
            .collect();
        eprintln!(
            "{:?}, the plain comparison, difference at {position}, passes: {}",
            p.isa(),
            summary.join(", ")
        );
    }
    assert!(
        passes > 0,
        "no single fault makes the plain comparison pass: the campaign may not reach it"
    );
}

/// What a function does, whatever the values: the address of each instruction that it runs in
/// `range`, the condition that each took, and the address of each load and store.
fn trace(run: &Run, range: &std::ops::Range<u32>) -> Vec<(u32, Option<bool>, Vec<u32>)> {
    run.steps
        .iter()
        .filter(|s| range.contains(&s.address))
        .map(|s| {
            let addresses = s
                .events
                .iter()
                .filter_map(|e| match *e {
                    Event::Load { address, .. } | Event::Store { address, .. } => Some(address),
                    _ => None,
                })
                .collect();
            (s.address, s.condition, addresses)
        })
        .collect()
}

/// The countermeasures of `fault` take the same steps whatever the bytes and verdicts: the same
/// instructions, the same conditions and the same addresses of loads and stores, for equal and
/// unequal strings, random ones, passed and failed verdicts and two secrets. So they branch on no
/// secret and use none as an address, on the assembly of 32-bit Arm and RV32 as on compiled code.
#[test]
#[ignore = "needs the program of embedded/leakage, see the top of this file"]
fn the_countermeasures_take_the_same_steps_whatever_the_secrets() {
    let p = program();
    let mut random = generator(0x7374_6570);
    let mut bytes = || -> Vec<u8> { (0..16).map(|_| random() as u8).collect() };
    let (x, y) = (bytes(), bytes());
    let comparison = range_of(&p, eq_symbol(&p));
    let pairs = [
        (vec![3; 16], vec![3; 16]),
        (vec![0x5a; 16], {
            let mut b = vec![0x5a; 16];
            b[0] ^= 1;
            b
        }),
        (vec![0x5a; 16], {
            let mut b = vec![0x5a; 16];
            b[15] ^= 0x80;
            b
        }),
        (x.clone(), x.clone()),
        (x.clone(), y.clone()),
    ];
    let traces: Vec<_> = pairs
        .iter()
        .map(|(a, b)| {
            let args = [Arg::Bytes(a.clone()), Arg::Bytes(b.clone()), Arg::Word(16)];
            trace(&p.call("fault_eq_hardened", &args).unwrap(), &comparison)
        })
        .collect();
    assert!(
        traces.iter().all(|t| *t == traces[0] && !t.is_empty()),
        "fault::eq_slices"
    );

    let and = range_of(&p, and_symbol(&p));
    let traces: Vec<_> = [(true, true), (true, false), (false, true), (false, false)]
        .iter()
        .map(|&(first, second)| {
            let mut s = vec![0x3cu8; 64];
            if !first {
                s[20] ^= 0x40;
            }
            if !second {
                s[50] ^= 0x02;
            }
            trace(&p.call("fault_and", &[Arg::Bytes(s)]).unwrap(), &and)
        })
        .collect();
    assert!(
        traces.iter().all(|t| *t == traces[0] && !t.is_empty()),
        "Verdict::and"
    );

    let release = range_of(&p, release_symbol(&p));
    let traces: Vec<_> = [(7, 0x5a), (7, 0xa5), (8, 0x5a), (8, 0xa5)]
        .iter()
        .map(|&(b, secret)| {
            let args = [
                Arg::Bytes(vec![7; 16]),
                Arg::Bytes(vec![b; 16]),
                Arg::Bytes(vec![secret; 16]),
                Arg::Bytes(vec![0; 16]),
            ];
            trace(&p.call("fault_release", &args).unwrap(), &release)
        })
        .collect();
    assert!(
        traces.iter().all(|t| *t == traces[0] && !t.is_empty()),
        "fault::release"
    );
}

/// The verdicts of two comparisons combined by `Verdict::and`: every single fault of every model in
/// `and`, the flips of bits of instructions included, leaves a failed pair failed, whichever of the
/// two failed.
#[test]
#[ignore = "needs the program of embedded/leakage, see the top of this file"]
fn no_single_fault_in_the_combination_of_verdicts_makes_it_pass() {
    let mut p = program();
    let strings = |first: bool, second: bool| {
        let mut s = vec![0x3cu8; 64];
        if !first {
            s[20] ^= 0x40;
        }
        if !second {
            s[50] ^= 0x02;
        }
        [Arg::Bytes(s)]
    };
    assert_eq!(
        p.call("fault_and", &strings(true, true)).unwrap().result,
        Verdict::PASS
    );
    let inside = range_of(&p, and_symbol(&p));
    // The pass code in every register that holds no argument, as a caller that made another
    // verdict may leave it.
    p.set_poison(inside.start, 2, &[Verdict::PASS]);
    for (first, second) in [(false, true), (true, false), (false, false)] {
        let args = strings(first, second);
        let clean = p.call("fault_and", &args).unwrap();
        assert_ne!(clean.result, Verdict::PASS);
        p.set_step_limit(4 * clean.steps.len() + 1000);
        let faults = single_faults(&clean, &inside);
        let tallies = campaign(&faults, |fault| {
            p.call_with_fault("fault_and", &args, fault)
                .map(|run| run.result == Verdict::PASS)
        });
        report(
            &format!(
                "{:?}, Verdict::and, first {}, second {}",
                p.isa(),
                if first { "passed" } else { "failed" },
                if second { "passed" } else { "failed" }
            ),
            &tallies,
        );
        assert_faults_harmless("Verdict::and", &tallies);
    }
}

/// The step of the instruction that a fault hits, the first of a skip.
fn step_of(fault: &Fault) -> usize {
    match *fault {
        Fault::Skip { step, .. }
        | Fault::Flip { step, .. }
        | Fault::Set { step, .. }
        | Fault::Load { step, .. }
        | Fault::Store { step, .. }
        | Fault::Instruction { step, .. }
        | Fault::Condition { step } => step,
        _ => unreachable!("a model that no campaign makes"),
    }
}

/// The outcomes of the pairs of faults of two models, the first fault of one and the second of the
/// other.
#[derive(Default, Debug)]
struct PairTally {
    pairs: u64,
    bad: u64,
    crashes: u64,
    unsupported: u64,
    /// Up to 40 of the bad pairs, with the addresses of their instructions in the run without a
    /// fault.
    examples: Vec<[(Fault, u32); 2]>,
}

type PairTallies = std::collections::BTreeMap<(&'static str, &'static str), PairTally>;

/// Injects pairs of the faults of `singles` at two different steps, the earlier first, and judges
/// each run with `bad`: every such pair with `SIDE_CHANNEL_TOOLKIT_PAIRS=all`, as many drawn at
/// random with a number there, and 2,000 drawn at random without it, as CI runs it. In as many
/// threads as `SIDE_CHANNEL_TOOLKIT_THREADS` says, or one on each processor.
fn pair_campaign(
    singles: &[(Fault, u32)],
    bad: &(dyn Fn(&[Fault]) -> Result<bool, Error> + Sync),
) -> PairTallies {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let threads = std::env::var("SIDE_CHANNEL_TOOLKIT_THREADS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, usize::from));
    let sample = match std::env::var("SIDE_CHANNEL_TOOLKIT_PAIRS").as_deref() {
        Ok("all") => None,
        Ok(n) => Some(
            n.parse::<usize>()
                .expect("SIDE_CHANNEL_TOOLKIT_PAIRS: all or a number"),
        ),
        Err(_) => Some(2_000),
    };
    // The pairs drawn, as indices into `singles`, with a fixed seed.
    let mut drawn = Vec::new();
    if let Some(n) = sample {
        let mut random = generator(0x7061_6972);
        while drawn.len() < n {
            let i = random() as usize % singles.len();
            let j = random() as usize % singles.len();
            let (i, j) = if step_of(&singles[i].0) < step_of(&singles[j].0) {
                (i, j)
            } else {
                (j, i)
            };
            if step_of(&singles[i].0) < step_of(&singles[j].0) {
                drawn.push((i, j));
            }
        }
    }
    let run = |i: usize, j: usize, tallies: &mut PairTallies| {
        let (a, b) = (singles[i], singles[j]);
        let t = tallies.entry((model(&a.0), model(&b.0))).or_default();
        t.pairs += 1;
        match bad(&[a.0, b.0]) {
            Ok(true) => {
                t.bad += 1;
                if t.examples.len() < 40 {
                    t.examples.push([a, b]);
                }
            }
            Ok(false) => {}
            Err(e) if e.unsupported() => t.unsupported += 1,
            Err(_) => t.crashes += 1,
        }
    };
    let next = AtomicUsize::new(0);
    let all = std::sync::Mutex::new(PairTallies::new());
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                let mut tallies = PairTallies::new();
                loop {
                    let k = next.fetch_add(1, Ordering::Relaxed);
                    if sample.is_some() {
                        let Some(&(i, j)) = drawn.get(k) else { break };
                        run(i, j, &mut tallies);
                    } else {
                        // The faults come in the order of their steps.
                        let Some(&(first, _)) = singles.get(k) else {
                            break;
                        };
                        for (j, (second, _)) in singles.iter().enumerate().skip(k + 1) {
                            if step_of(second) > step_of(&first) {
                                run(k, j, &mut tallies);
                            }
                        }
                    }
                }
                let mut all = all.lock().unwrap();
                for (key, t) in tallies {
                    let a = all.entry(key).or_default();
                    a.pairs += t.pairs;
                    a.bad += t.bad;
                    a.crashes += t.crashes;
                    a.unsupported += t.unsupported;
                    for e in t.examples {
                        if a.examples.len() < 40 {
                            a.examples.push(e);
                        }
                    }
                }
            });
        }
    });
    all.into_inner().unwrap()
}

/// Prints the tallies of a campaign of pairs, by the models of the first and the second fault.
fn report_pairs(what: &str, tallies: &PairTallies, seconds: f64) {
    let pairs: u64 = tallies.values().map(|t| t.pairs).sum();
    let bad: u64 = tallies.values().map(|t| t.bad).sum();
    let crashes: u64 = tallies.values().map(|t| t.crashes).sum();
    eprintln!(
        "{what}: {pairs} pairs of faults, {bad} bad, {crashes} crashes or hangs, {seconds:.0} s"
    );
    for ((first, second), t) in tallies {
        eprintln!(
            "  {first}, then {second}: {} pairs, {} bad, {} crashes or hangs, {} unsupported",
            t.pairs, t.bad, t.crashes, t.unsupported
        );
        for [(a, x), (b, y)] in &t.examples {
            eprintln!("    {a:?} at {x:#x}, then {b:?} at {y:#x}");
        }
    }
}

/// Two faults in one run, at two instructions, the earlier first: how many pairs make the hardened
/// comparison pass unequal strings, or the combination of a failed verdict with another one pass.
/// Measured, not asserted: the countermeasures of `fault` are made to hold against one fault in a
/// run (the tests above), and these numbers are what a second one does (since 0.2.6, the threat
/// model gives them). The models and the poison are those of the tests of single faults, the
/// poison unrotated, and the faults lie in the function itself. `SIDE_CHANNEL_TOOLKIT_PAIRS_OF`
/// set to `eq_slices` or `and` measures one of the two functions alone.
#[test]
#[ignore = "needs the program of embedded/leakage, see the top of this file"]
fn pairs_of_faults_in_the_comparison_and_the_combination_of_verdicts() {
    let of = std::env::var("SIDE_CHANNEL_TOOLKIT_PAIRS_OF").ok();
    assert!(
        matches!(of.as_deref(), None | Some("eq_slices" | "and")),
        "SIDE_CHANNEL_TOOLKIT_PAIRS_OF: eq_slices or and"
    );
    let measures = |function: &str| of.as_deref().is_none_or(|of| of == function);
    let mut p = program();
    let inside = range_of(&p, eq_symbol(&p));
    let a = [0x5au8; 16];
    let cases = [
        ("difference at 7", "fault_eq_hardened", unequal(7).to_vec()),
        (
            "16 bytes against their first 15",
            "fault_eq_lengths",
            vec![
                Arg::Bytes(a.to_vec()),
                Arg::Word(16),
                Arg::Bytes(a[..15].to_vec()),
                Arg::Word(15),
            ],
        ),
    ];
    for (case, probe, args) in cases.iter().filter(|_| measures("eq_slices")) {
        let strings = placed(args);
        p.set_poison(
            inside.start,
            4,
            &[
                strings[0].0,
                strings[1].0,
                strings[0].1,
                strings[1].1,
                Verdict::PASS,
            ],
        );
        let clean = p.call(probe, args).unwrap();
        assert_ne!(clean.result, Verdict::PASS, "{case}: unequal strings pass");
        p.set_step_limit(4 * clean.steps.len() + 1000);
        let singles = single_faults(&clean, &inside);
        let start = std::time::Instant::now();
        let q = &p;
        let tallies = pair_campaign(&singles, &|faults| {
            q.call_with_faults(probe, args, faults)
                .map(|run| run.result == Verdict::PASS)
        });
        report_pairs(
            &format!(
                "{:?}, fault::eq_slices, {case}, {} single faults",
                p.isa(),
                singles.len()
            ),
            &tallies,
            start.elapsed().as_secs_f64(),
        );
        assert!(tallies.values().any(|t| t.pairs > 0));
    }
    if !measures("and") {
        return;
    }
    let strings = |first: bool, second: bool| {
        let mut s = vec![0x3cu8; 64];
        if !first {
            s[20] ^= 0x40;
        }
        if !second {
            s[50] ^= 0x02;
        }
        [Arg::Bytes(s)]
    };
    let inside = range_of(&p, and_symbol(&p));
    p.set_poison(inside.start, 2, &[Verdict::PASS]);
    for (first, second) in [(false, true), (true, false)] {
        let args = strings(first, second);
        // The limit of the case before is that of a comparison that fails at once, shorter than
        // the two comparisons that the probe makes before it combines their verdicts.
        p.set_step_limit(10_000_000);
        let clean = p.call("fault_and", &args).unwrap();
        assert_ne!(clean.result, Verdict::PASS);
        p.set_step_limit(4 * clean.steps.len() + 1000);
        let singles = single_faults(&clean, &inside);
        let start = std::time::Instant::now();
        let q = &p;
        let tallies = pair_campaign(&singles, &|faults| {
            q.call_with_faults("fault_and", &args, faults)
                .map(|run| run.result == Verdict::PASS)
        });
        report_pairs(
            &format!(
                "{:?}, Verdict::and, first {}, second {}, {} single faults",
                p.isa(),
                if first { "passed" } else { "failed" },
                if second { "passed" } else { "failed" },
                singles.len()
            ),
            &tallies,
            start.elapsed().as_secs_f64(),
        );
        assert!(tallies.values().any(|t| t.pairs > 0));
    }
}

/// `fault::release` on a failed verdict: every single fault of every model in it, the flips of bits
/// of instructions included, leaves the output independent of the secret, run with two secrets that
/// differ in every bit. A fault after which one run crashes and the other does not makes the crash
/// depend on the secret, and none may. Nor may a fault make what the release writes past its output
/// depend on the secret: the output is followed by a guard of 512 bytes that are not zero, which a
/// store at an address that depends on a byte of the secret, such as one through an index that a
/// flipped bit loaded the byte into, writes at a place that depends on the byte. Up to 0.2.3 an
/// instruction that a flipped bit turned into a load or a store through the register of a byte of
/// the secret did so on the Cortex-M0, whose loads of a word or a halfword fault at an address that
/// is no multiple of their size: 55 flips. And 31 flips wrote past the output by the secret on
/// each of the M3, M4 and M33. On 32-bit Arm the release is now assembly in which the register of
/// the byte is never that of an address, and no flipped bit of its load makes the byte an index
/// (src/fault/arm.rs).
#[test]
#[ignore = "needs the program of embedded/leakage, see the top of this file"]
fn no_single_fault_in_a_release_lets_the_secret_out() {
    let mut p = program();
    const GUARD: u8 = 0x5c;
    let args = |b: u8, secret: [u8; 16]| {
        let mut out = vec![GUARD; 16 + 512];
        out[..16].fill(0);
        [
            Arg::Bytes(vec![7; 16]),
            Arg::Bytes(vec![b; 16]),
            Arg::Bytes(secret.to_vec()),
            Arg::Bytes(out),
        ]
    };
    // Two secrets that differ in every bit, and a third whose first 8 bytes are the address of the
    // middle of the guard and whose last 8 are zero: a fault that makes a pointer of words of the
    // secret writes into the guard with it alone, and a branch on a byte being zero is taken with
    // it alone. The interpreter places the bytes of the arguments one after the other from
    // 0x3000_0000, each at a multiple of 8: the output at 0x3000_0030, its guard from 0x3000_0040.
    let address = (0x3000_0040u32 + 256).to_le_bytes();
    let secrets: [[u8; 16]; 3] = [
        [0x5a; 16],
        [0xa5; 16],
        core::array::from_fn(|i| if i < 8 { address[i % 4] } else { 0 }),
    ];
    let guard_intact = |out: &[u8]| out[16..].iter().all(|&x| x == GUARD);
    let inside = range_of(&p, release_symbol(&p));
    // The pass code in every register that holds no argument, as in the combination.
    p.set_poison(inside.start, 5, &[Verdict::PASS]);
    let passed = p.call("fault_release", &args(7, secrets[0])).unwrap();
    assert_eq!(passed.buffers[3][..16], [0x5a; 16]);
    assert!(guard_intact(&passed.buffers[3]));
    let failed = p.call("fault_release", &args(8, secrets[0])).unwrap();
    assert_eq!(failed.buffers[3][..16], [0; 16]);
    assert!(guard_intact(&failed.buffers[3]));
    p.set_step_limit(4 * failed.steps.len() + 1000);
    let faults = single_faults(&failed, &inside);
    let mut crashes = std::collections::BTreeMap::<&'static str, Vec<Fault>>::new();
    let mut writes = std::collections::BTreeMap::<&'static str, Vec<Fault>>::new();
    let tallies = campaign(&faults, |fault| {
        let runs: Vec<_> = secrets
            .iter()
            .map(|&secret| p.call_with_fault("fault_release", &args(8, secret), fault))
            .collect();
        let outs: Vec<&Vec<u8>> = runs
            .iter()
            .filter_map(|r| r.as_ref().ok())
            .map(|r| &r.buffers[3])
            .collect();
        if outs.len() == runs.len() {
            if outs.iter().any(|o| o[..16] != outs[0][..16]) {
                return Ok(true);
            }
            if outs.iter().any(|o| *o != outs[0]) {
                writes.entry(model(&fault)).or_default().push(fault);
            }
            return Ok(false);
        }
        if !outs.is_empty() {
            crashes.entry(model(&fault)).or_default().push(fault);
        }
        Err(runs
            .into_iter()
            .find_map(Result::err)
            .expect("a run that crashed"))
    });
    report(
        &format!("{:?}, fault::release, verdict failed", p.isa()),
        &tallies,
    );
    for (model, faults) in &crashes {
        eprintln!(
            "  {model}: {} crashes that depend on the secret",
            faults.len()
        );
    }
    for (model, faults) in &writes {
        eprintln!(
            "  {model}: {} writes past the output that depend on the secret, such as {:?}",
            faults.len(),
            faults[0]
        );
    }
    assert_faults_harmless("fault::release", &tallies);
    assert!(
        crashes.is_empty(),
        "release makes a crash depend on the secret: {crashes:?}"
    );
    assert!(
        writes.is_empty(),
        "release makes a write past its output depend on the secret: {writes:?}"
    );
}

/// The random 32-bit words of the probes with three shares, `WORDS3` in embedded/leakage.
const WORDS3: usize = 2048;

/// The |t| above which the tests with three shares take an instruction to leak. Their traces are
/// long, up to 27,998 instructions, and the test of pairs makes up to twelve assessments of each,
/// in each of three models, about 1.6 million values of t in both tests: at the usual 4.5 about
/// eleven of them would pass by chance (the largest |t| reached 4.43 at 5,000 runs a class and 4.80
/// at 20,000, which 80,000 runs put at 3.86). A single value of t passes 6 by chance with a
/// probability of 2e-9, so 1.6 million of them about once in 300 runs, as far as the values are
/// independent, which those of nearby instructions are not.
const LONG_THRESHOLD: f64 = 6.0;

/// The kind of sharing of an input of a probe with three shares.
#[derive(Clone, Copy)]
enum Sharing {
    /// Modulo `Q`.
    Modular,
    /// Boolean, of `u32` or, for the conversion to shares modulo `Q`, of `u16`.
    Boolean(u32),
    /// Modulo 2^32.
    Arithmetic,
}

/// Three shares of `x`, or, with `pair = Some((i, j, c))`, three shares of a random secret whose
/// shares `i` and `j` combine to `c`: the secret is then uniform, and only that pair is fixed.
fn triple(
    sharing: Sharing,
    x: u32,
    pair: Option<(usize, usize, u32)>,
    rng: &mut (impl FnMut() -> u32 + ?Sized),
) -> [u32; 3] {
    let mut s = [rng(), rng(), rng()];
    match sharing {
        Sharing::Modular => {
            s = s.map(|v| v % Q);
            match pair {
                Some((i, j, c)) => s[j] = (c % Q + Q - s[i]) % Q,
                None => s[2] = (x % Q + 2 * Q - s[0] - s[1]) % Q,
            }
        }
        Sharing::Boolean(mask) => {
            s = s.map(|v| v & mask);
            match pair {
                Some((i, j, c)) => s[j] = (c ^ s[i]) & mask,
                None => s[2] = (x ^ s[0] ^ s[1]) & mask,
            }
        }
        Sharing::Arithmetic => match pair {
            Some((i, j, c)) => s[j] = c.wrapping_sub(s[i]),
            None => s[2] = x.wrapping_sub(s[0]).wrapping_sub(s[1]),
        },
    }
    s
}

/// The probes with three shares: their name, the sharing of their inputs, and how many inputs.
const THREE_SHARES: [(&str, Sharing, usize); 8] = [
    ("leak_mask_mod_mul_3329_3", Sharing::Modular, 2),
    ("leak_mask_mod_to_boolean_3329_3", Sharing::Modular, 1),
    (
        "leak_mask_mod_from_boolean_3329_3",
        Sharing::Boolean(0xffff),
        1,
    ),
    ("leak_mask_mod_linear_3329_3", Sharing::Modular, 2),
    ("leak_mask_and_u32_3", Sharing::Boolean(u32::MAX), 2),
    ("leak_mask_add_u32_3", Sharing::Boolean(u32::MAX), 2),
    (
        "leak_mask_to_arithmetic_u32_3",
        Sharing::Boolean(u32::MAX),
        1,
    ),
    ("leak_mask_to_boolean_u32_3", Sharing::Arithmetic, 1),
];

/// The arguments of a probe with three shares for the secrets `a` and `b`, or with the pair of
/// shares `pair` of input `which` fixed, the other input of random shares.
fn arguments3(
    function: &str,
    (a, b): (u32, u32),
    pair: Option<(usize, usize, usize, u32)>,
    rng: &mut dyn FnMut() -> u32,
) -> Vec<Arg> {
    if function == "leak_pair_mod_3329_3" {
        let pair = pair.map(|p| (p.1, p.2, p.3));
        return vec![
            words(&triple(Sharing::Modular, a, pair, &mut *rng)),
            words(&[0, 0]),
        ];
    }
    let &(_, sharing, inputs) = THREE_SHARES
        .iter()
        .find(|(f, ..)| *f == function)
        .expect("a probe with three shares");
    let pair_of = |input: usize| pair.filter(|p| p.0 == input).map(|p| (p.1, p.2, p.3));
    // The conversion from Boolean shares of `u16` takes the low halves.
    let first = triple(sharing, a, pair_of(0), &mut *rng);
    let mut args = vec![if function == "leak_mask_mod_from_boolean_3329_3" {
        halves(&first)
    } else {
        words(&first)
    }];
    if inputs == 2 {
        args.push(words(&triple(sharing, b, pair_of(1), &mut *rng)));
    }
    let r: Vec<u32> = (0..WORDS3).map(|_| rng()).collect();
    args.push(words(&r));
    args.push(words(&[0, 0, 0]));
    args
}

/// The value of three shares of a probe's output.
fn unmask3(sharing: Sharing, s: &[u32]) -> u32 {
    match sharing {
        Sharing::Modular => (s[0] + s[1] + s[2]) % Q,
        Sharing::Boolean(_) => s[0] ^ s[1] ^ s[2],
        Sharing::Arithmetic => s[0].wrapping_add(s[1]).wrapping_add(s[2]),
    }
}

#[test]
#[ignore = "needs the program of embedded/leakage, see the top of this file"]
fn the_compiled_gadgets_with_three_shares_compute_the_right_values() {
    let p = program();
    let mut rng = generator(11);
    for _ in 0..50 {
        let (a, b) = (rng(), rng());
        for (function, sharing, _) in THREE_SHARES {
            let run = p
                .call(function, &arguments3(function, (a, b), None, &mut rng))
                .unwrap_or_else(|e| panic!("{function}: {e}"));
            let out = u32s(run.buffers.last().unwrap());
            let (aq, bq) = (a % Q, b % Q);
            let expected = match function {
                "leak_mask_mod_mul_3329_3" => (
                    unmask3(Sharing::Modular, &out),
                    (u64::from(aq) * u64::from(bq) % u64::from(Q)) as u32,
                ),
                "leak_mask_mod_to_boolean_3329_3" => (unmask3(Sharing::Boolean(0), &out), aq),
                "leak_mask_mod_from_boolean_3329_3" => {
                    (unmask3(Sharing::Modular, &out), (a & 0xffff) % Q)
                }
                "leak_mask_mod_linear_3329_3" => (
                    unmask3(Sharing::Modular, &out),
                    ((Q - aq + 5) % Q * 1234 % Q),
                ),
                "leak_mask_and_u32_3" => (unmask3(sharing, &out), a & b),
                "leak_mask_add_u32_3" => (unmask3(sharing, &out), a.wrapping_add(b)),
                "leak_mask_to_arithmetic_u32_3" => (unmask3(Sharing::Arithmetic, &out), a),
                _ => (unmask3(Sharing::Boolean(0), &out), a),
            };
            assert_eq!(expected.0, expected.1, "{function} for {a:#x} and {b:#x}");
        }
    }
}

/// Assesses a probe with three shares: the secrets fixed at zero against random ones, or, with
/// `pair`, a pair of shares of one input combined to a constant against random shares.
fn assess3(
    p: &Program,
    function: &str,
    pair: Option<(usize, usize, usize, u32)>,
    model: Model,
    runs: usize,
) -> (f64, u32) {
    let runs = std::env::var("SIDE_CHANNEL_TOOLKIT_LEAKAGE_RUNS")
        .ok()
        .and_then(|r| r.parse().ok())
        .unwrap_or(runs);
    let rng = std::cell::RefCell::new(generator(13));
    // In a test of a pair, both classes have random secrets, and the fixed one only that pair
    // combined to a constant.
    let assessment = tvla(
        p,
        function,
        || {
            let mut g = rng.borrow_mut();
            let secrets = if pair.is_some() { (g(), g()) } else { (0, 0) };
            arguments3(function, secrets, pair, &mut *g)
        },
        || {
            let mut g = rng.borrow_mut();
            let (a, b) = (g(), g());
            arguments3(function, (a, b), None, &mut *g)
        },
        runs,
        model,
    )
    .unwrap();
    let (t, address) = assessment.largest();
    eprintln!(
        "{function} {model:?} {}: {} instructions, {runs} runs a class, largest |t| {t:.2} at {address:#x}",
        pair.map_or(String::from("first order"), |(input, i, j, c)| format!(
            "shares {i} and {j} of input {input} at {c:#x}"
        )),
        assessment.t.len()
    );
    (t, address)
}

/// With three shares, no single instruction may depend on the secret, in any model: the
/// first-order test of the gadgets on the Cortex-M0, the AND, the addition, the conversions to and
/// from arithmetic shares, the product and the conversion from Boolean shares modulo q in the
/// assembly of `mask::arm`, the others in Rust. On a bus, two shares in a row show only their
/// combination, which the third still masks.
#[test]
#[ignore = "needs the program of embedded/leakage, see the top of this file"]
fn the_gadgets_with_three_shares_leak_no_secret_at_first_order() {
    let p = program();
    for model in [Model::Value, Model::Transition, Model::Bus] {
        for (function, ..) in THREE_SHARES {
            let (t, address) = assess3(&p, function, None, model, 5000);
            assert!(
                t < LONG_THRESHOLD,
                "{function} leaks in {model:?} at {address:#x}: |t| {t:.2}"
            );
        }
    }
}

/// With three shares, an instruction that depends on two shares of one secret at once loses the
/// second order: a second instruction that depends on the third gives the secret to an attack
/// that combines the two. The test fixes how each pair of shares of an input combines, with the
/// third share random, so that the secret is uniform in both classes, and finds an instruction
/// whose power depends on that pair. The twin sums two shares in a register.
///
/// In Rust on the Cortex-M0, the compiled AND, addition and conversion to arithmetic shares of
/// Boolean shares, and the product and the conversion from Boolean shares modulo q, wrote one share
/// of a secret into a register that held another, which the model of the bits that each
/// instruction flips finds (docs/testing.md). With three shares they run in assembly there, as
/// with two, and every gadget must keep the second order in all three models: on the buses too,
/// each probe reading its inputs and writing its output in place.
#[test]
#[ignore = "needs the program of embedded/leakage, see the top of this file"]
fn pairs_of_three_shares() {
    let p = program();
    for model in [Model::Value, Model::Transition, Model::Bus] {
        let (t, _) = assess3(
            &p,
            "leak_pair_mod_3329_3",
            Some((0, 0, 1, 2047)),
            model,
            5000,
        );
        assert!(
            t > 10.0,
            "the twin must leak its pair in {model:?}: |t| {t:.2}"
        );
    }
    for model in [Model::Value, Model::Transition, Model::Bus] {
        for (function, sharing, inputs) in THREE_SHARES {
            let mut worst: f64 = 0.0;
            for input in 0..inputs {
                for (i, j) in [(0, 1), (0, 2), (1, 2)] {
                    for c in pair_constants(sharing) {
                        worst =
                            worst.max(assess3(&p, function, Some((input, i, j, c)), model, 5000).0);
                    }
                }
            }
            assert!(
                worst < LONG_THRESHOLD,
                "{function} leaks a pair of shares in {model:?}: |t| {worst:.2}"
            );
        }
    }
}

/// The constants that a pair of shares is fixed to: 0 and all ones, whose leakage in either model
/// stands apart from that of a random pair, as one in the middle would not.
fn pair_constants(sharing: Sharing) -> [u32; 2] {
    match sharing {
        Sharing::Modular => [0, 2047],
        Sharing::Boolean(mask) => [0, mask],
        Sharing::Arithmetic => [0, u32::MAX],
    }
}

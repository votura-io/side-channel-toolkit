//! The leakage simulation on the masking gadgets compiled for the Cortex-M0, from the program that
//! embedded/leakage builds. Its path is in SIDE_CHANNEL_TOOLKIT_LEAKAGE_PROBES:
//!
//! ```text
//! (cd embedded/leakage && RUSTFLAGS="-C link-arg=-Tlink.x -C link-arg=--no-gc-sections" \
//!     cargo build --release --target thumbv6m-none-eabi)
//! SIDE_CHANNEL_TOOLKIT_LEAKAGE_PROBES=embedded/leakage/target/thumbv6m-none-eabi/release/leakage-probes \
//!     cargo test --release --features leakage --test leakage -- --ignored
//! ```

#![cfg(feature = "leakage")]

use side_channel_toolkit::fault::Verdict;
use side_channel_toolkit::leakage::{Arg, Fault, Model, Program, tvla};

fn program() -> Program {
    let path = std::env::var("SIDE_CHANNEL_TOOLKIT_LEAKAGE_PROBES")
        .expect("SIDE_CHANNEL_TOOLKIT_LEAKAGE_PROBES: the path of the program of embedded/leakage");
    Program::load(&std::fs::read(path).expect("the program")).expect("an ARMv6-M program")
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

fn words(xs: &[u32]) -> Arg {
    Arg::Bytes(xs.iter().flat_map(|x| x.to_le_bytes()).collect())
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

#[test]
#[ignore = "needs the program of embedded/leakage, see the top of this file"]
fn the_compiled_gadgets_compute_the_right_values() {
    let p = program();
    let mut rng = generator(1);
    for _ in 0..200 {
        let (a, b) = (rng(), rng());
        let r: Vec<u32> = (0..128).map(|_| rng()).collect();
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
        let run = p
            .call(
                "leak_plain_and_u32",
                &[words(&[a]), words(&[b]), words(&[0])],
            )
            .unwrap();
        assert_eq!(u32s(&run.buffers[2])[0], a & b);
    }
}

/// The arguments of a probe for the secrets `a` and `b`, in fresh shares, with fresh random words.
fn arguments(function: &str, a: u32, b: u32, rng: &mut dyn FnMut() -> u32) -> Vec<Arg> {
    let r: Vec<u32> = (0..128).map(|_| rng()).collect();
    let (ra, rb) = (rng(), rng());
    match function {
        "leak_plain_and_u32" => vec![words(&[a]), words(&[b]), words(&[0])],
        "leak_mask_to_arithmetic_u32_2" => vec![words(&[a ^ ra, ra]), words(&r), words(&[0, 0])],
        _ => vec![
            words(&[a ^ ra, ra]),
            words(&[b ^ rb, rb]),
            words(&r),
            words(&[0, 0]),
        ],
    }
}

/// Assesses `function`, the secrets fixed at zero against random ones, in the model.
fn assess(p: &Program, function: &str, model: Model, runs: usize) -> (f64, u32, usize) {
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

#[test]
#[ignore = "needs the program of embedded/leakage, see the top of this file"]
fn masked_and_flips_no_bits_that_depend_on_the_secret() {
    let p = program();
    let (t, address, _) = assess(&p, "leak_mask_and_u32_2", Model::Transition, 5000);
    assert!(
        t < 4.5,
        "masked AND leaks a transition at {address:#x}: |t| {t:.2}"
    );
}

/// A known leak, documented in docs/testing.md: in the compiled addition, rustc's register
/// allocator loads one share of the generated carries into the register that held the other
/// share (`ldr r0, [sp, #8]` over the share loaded the iteration before), so the bits that flip
/// are those of `a & b`. The conversion adds the same way. When this test fails, the leak is gone:
/// update the docs and turn this into a check that it stays gone.
#[test]
#[ignore = "needs the program of embedded/leakage, see the top of this file"]
fn the_compiled_addition_leaks_a_transition_as_documented() {
    let p = program();
    for function in ["leak_mask_add_u32_2", "leak_mask_to_arithmetic_u32_2"] {
        let (t, address, _) = assess(&p, function, Model::Transition, 5000);
        assert!(
            t > 4.5,
            "{function} no longer leaks a transition (|t| {t:.2} at {address:#x}): update the docs"
        );
    }
}

/// Every single fault in a comparison of unequal strings: a skip of each instruction, and a flip
/// of each bit of the register each instruction writes. Returns the faults that make it return
/// `pass` with the address of their instruction, the count of those that crash or hang, and the
/// count of all.
fn campaign(
    p: &Program,
    function: &str,
    pass: u32,
    position: usize,
) -> (Vec<(Fault, u32)>, usize, usize) {
    let a = [0x5au8; 16];
    let mut b = a;
    b[position] ^= 0x01;
    let args = [
        Arg::Bytes(a.to_vec()),
        Arg::Bytes(b.to_vec()),
        Arg::Word(16),
    ];
    let clean = p.call(function, &args).unwrap();
    assert_ne!(
        clean.result, pass,
        "{function} passes unequal strings without a fault"
    );
    let (mut passes, mut crashes, mut total) = (Vec::new(), 0, 0);
    for (step, instruction) in clean.steps.iter().enumerate() {
        let faults = std::iter::once(Fault::Skip { step })
            .chain((0..32).map(|bit| Fault::Flip { step, bit }));
        for fault in faults {
            total += 1;
            match p.call_with_fault(function, &args, fault) {
                Ok(run) if run.result == pass => passes.push((fault, instruction.address)),
                Ok(_) => {}
                Err(_) => crashes += 1,
            }
        }
    }
    eprintln!(
        "{function}, difference at {position}: {total} faults, {} passes, {crashes} crashes or hangs",
        passes.len()
    );
    (passes, crashes, total)
}

/// The address of `fault::eq_slices` in the program, found by its demangled name.
fn eq_slices_address(p: &Program) -> u32 {
    p.functions()
        .find(|(name, _)| name.contains("5fault9eq_slices"))
        .map(|(_, address)| address)
        .expect("fault::eq_slices in the program")
}

#[test]
#[ignore = "needs the program of embedded/leakage, see the top of this file"]
fn no_single_fault_in_the_hardened_comparison_makes_it_pass() {
    let p = program();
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
    // Faults in the comparison itself must not pass. Faults in the caller's moves of the arguments
    // can, by making both lengths zero or both pointers equal: the operands are only as safe as
    // the code that computes them, as the docs of `fault` say.
    let start = eq_slices_address(&p);
    for position in [0, 7, 15] {
        let (passes, _, _) = campaign(&p, "fault_eq_hardened", Verdict::PASS, position);
        for (fault, address) in &passes {
            let place = if *address >= start {
                "in the comparison"
            } else {
                "in the caller"
            };
            eprintln!("  pass: {fault:?} at {address:#x}, {place}");
        }
        let within: Vec<_> = passes.iter().filter(|(_, a)| *a >= start).collect();
        assert!(
            within.is_empty(),
            "single faults in the comparison make it pass: {within:?}"
        );
    }
}

#[test]
#[ignore = "needs the program of embedded/leakage, see the top of this file"]
fn single_faults_make_the_plain_comparison_pass() {
    let p = program();
    let passes: usize = [0, 7, 15]
        .iter()
        .map(|&i| campaign(&p, "fault_eq_plain", 1, i).0.len())
        .sum();
    assert!(
        passes > 0,
        "no single fault makes the plain comparison pass: the campaign may not reach it"
    );
}

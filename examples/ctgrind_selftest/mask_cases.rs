//! The cases of the masking gadgets of `side_channel_toolkit::mask`.
//!
//! `mask-clean` runs every gadget on shares marked as secret, with random words from a generator
//! whose output is marked as secret too, on every word type and modulo ML-KEM's, ML-DSA's and
//! Falcon's moduli, with two and three shares, and
//! Memcheck must report nothing: the gadgets neither branch on their shares nor use them as
//! addresses. It also draws a shuffled order from secret random words, compares secret bytes with
//! `fault::eq_slices`, combines the verdicts with `Verdict::and` and releases secret bytes on them
//! with `fault::release`, none of which may either. `mask-leaky` runs three leaky twins, a branch
//! on a Boolean share, a reduction modulo q that branches on a share and a load at an address
//! made from a share modulo q, and Memcheck must report each of them.

use std::hint::black_box;

use side_channel_toolkit::ctgrind::{self, Plain};
use side_channel_toolkit::fault;
use side_channel_toolkit::mask::{Arithmetic, Boolean, Modular, Word};
use side_channel_toolkit::shuffle::Permutation;

/// Random words marked as secret, as the masks of a real computation are.
fn generator(seed: u64) -> impl FnMut() -> u64 {
    let mut state = black_box(seed);
    move || {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        let mut word = z ^ (z >> 31);
        ctgrind::secret(&mut word);
        word
    }
}

/// The word types, with what the cases need of them.
trait Int: Word + Plain + Copy + PartialEq + std::fmt::Debug {
    fn of(x: u64) -> Self;
    fn wrapping_add(self, other: Self) -> Self;
}

macro_rules! int {
    ($($t:ty),*) => {$(
        impl Int for $t {
            fn of(x: u64) -> Self {
                x as $t
            }
            fn wrapping_add(self, other: Self) -> Self {
                <$t>::wrapping_add(self, other)
            }
        }
    )*};
}

int!(u8, u16, u32, u64, u128, usize);

/// A masking of `x` whose shares are marked as secret.
fn secret_boolean<T: Int, const N: usize>(x: T, rng: &mut impl FnMut() -> u64) -> Boolean<T, N> {
    let mut shares = *Boolean::<T, N>::mask(x, rng).shares();
    ctgrind::secret(&mut shares);
    Boolean::from_shares(shares)
}

fn secret_arithmetic<T: Int, const N: usize>(
    x: T,
    rng: &mut impl FnMut() -> u64,
) -> Arithmetic<T, N> {
    let mut shares = *Arithmetic::<T, N>::mask(x, rng).shares();
    ctgrind::secret(&mut shares);
    Arithmetic::from_shares(shares)
}

/// A masking modulo `Q` of `x` whose shares are marked as secret.
fn secret_modular<const Q: u32, const N: usize>(
    x: u32,
    rng: &mut impl FnMut() -> u64,
) -> Modular<Q, N> {
    let mut shares = *Modular::<Q, N>::mask(x, rng).shares();
    ctgrind::secret(&mut shares);
    Modular::from_shares(shares)
}

/// Every gadget on secret shares. Only the results are declassified, to compare them.
#[inline(never)]
fn gadgets<T: Int, const N: usize>(rng: &mut impl FnMut() -> u64) -> usize {
    let (a, b) = (T::of(0x0123_4567_89ab_cdef), T::of(0xfedc_ba98_7654_3210));
    let ma = secret_boolean::<T, N>(a, rng);
    let mb = secret_boolean::<T, N>(b, rng);
    let results = [
        ma.xor(&mb)
            .xor_public(b)
            .and_public(a)
            .not()
            .shl(3)
            .shr(1)
            .rotate_left(5),
        ma.and(&mb, rng),
        ma.or(&mb, rng),
        ma.add(&mb, rng),
        ma.refresh(rng),
        ma.to_arithmetic(rng).to_boolean(rng),
    ];
    let aa = secret_arithmetic::<T, N>(a, rng);
    let ab = secret_arithmetic::<T, N>(b, rng);
    let sums = [
        aa.add(&ab)
            .sub(&ab)
            .neg()
            .neg()
            .add_public(b)
            .mul_public(T::of(3)),
        aa.refresh(rng),
        aa.to_boolean(rng).to_arithmetic(rng),
    ];
    // Declassified only to check the values, which a real computation would not reveal.
    let sum = ctgrind::declassify(ma.add(&mb, rng).unmask());
    assert_eq!(sum, a.wrapping_add(b));
    assert_eq!(ctgrind::declassify(results[4].unmask()), a);
    assert_eq!(ctgrind::declassify(sums[1].unmask()), a);
    for r in &results {
        black_box(r.shares());
    }
    for s in &sums {
        black_box(s.shares());
    }
    results.len() + sums.len()
}

/// Every gadget modulo `Q` on secret shares, and the conversions from Boolean shares of `u16` and
/// `u32`. Only the results are declassified, to compare them.
#[inline(never)]
fn modular<const Q: u32, const N: usize>(rng: &mut impl FnMut() -> u64) -> usize {
    let (a, b) = (0x0123_4567u32, 0xfedc_ba98u32);
    let ma = secret_modular::<Q, N>(a, rng);
    let mb = secret_modular::<Q, N>(b, rng);
    let results = [
        ma.add(&mb).sub(&mb).neg().neg().add_public(b).mul_public(3),
        ma.mul(&mb, rng),
        ma.refresh(rng),
        ma.to_boolean(rng).to_modular::<Q>(rng),
        secret_boolean::<u16, N>(0xbeef, rng).to_modular::<Q>(rng),
        secret_boolean::<u32, N>(a, rng).to_modular::<Q>(rng),
    ];
    // Declassified only to check the values, which a real computation would not reveal.
    let (x, y) = (u64::from(a) % u64::from(Q), u64::from(b) % u64::from(Q));
    assert_eq!(
        u64::from(ctgrind::declassify(results[1].unmask())),
        x * y % u64::from(Q)
    );
    assert_eq!(u64::from(ctgrind::declassify(results[3].unmask())), x);
    for r in &results {
        black_box(r.shares());
    }
    results.len()
}

/// Runs every gadget on every word type with two and three shares, and prints a summary.
pub(crate) fn clean() {
    let mut rng = generator(1);
    let mut cases = 0;
    cases += gadgets::<u8, 2>(&mut rng) + gadgets::<u8, 3>(&mut rng);
    cases += gadgets::<u16, 2>(&mut rng) + gadgets::<u16, 3>(&mut rng);
    cases += gadgets::<u32, 2>(&mut rng) + gadgets::<u32, 3>(&mut rng);
    cases += gadgets::<u64, 2>(&mut rng) + gadgets::<u64, 3>(&mut rng);
    cases += gadgets::<u128, 2>(&mut rng) + gadgets::<u128, 3>(&mut rng);
    cases += gadgets::<usize, 2>(&mut rng) + gadgets::<usize, 3>(&mut rng);
    let mut modular_cases = modular::<3329, 2>(&mut rng) + modular::<3329, 3>(&mut rng);
    modular_cases += modular::<8380417, 2>(&mut rng) + modular::<8380417, 3>(&mut rng);
    modular_cases += modular::<12289, 2>(&mut rng);
    // A shuffled order, drawn from secret random words.
    let order = Permutation::<16>::random(&mut rng);
    black_box(order.iter().fold(0, |acc, i| acc ^ i));
    // The comparison of `fault` on secret bytes, equal and not: only the verdicts are declassified.
    let mut tag = [0x3cu8; 32];
    let mut other = tag;
    other[31] ^= 1;
    ctgrind::secret(&mut tag);
    ctgrind::secret(&mut other);
    assert!(
        ctgrind::declassify(fault::eq_slices(&tag, &tag.clone()).code()) == fault::Verdict::PASS
    );
    assert!(ctgrind::declassify(fault::eq_slices(&tag, &other).code()) != fault::Verdict::PASS);
    // Their combination, and the release of a secret on each verdict: neither the verdicts nor
    // the secret are branched on, and only the results are declassified.
    let passed = fault::eq_slices(&tag, &tag.clone());
    let failed = fault::eq_slices(&tag, &other);
    assert!(ctgrind::declassify(passed.and(passed).code()) == fault::Verdict::PASS);
    assert!(ctgrind::declassify(passed.and(failed).code()) != fault::Verdict::PASS);
    let mut released = [0u8; 32];
    fault::release(passed, &tag, &mut released);
    ctgrind::public(&mut released);
    assert_eq!(released, [0x3c; 32]);
    fault::release(failed, &tag, &mut released);
    ctgrind::public(&mut released);
    assert_eq!(released, [0; 32]);
    println!(
        "clean: {cases} masked gadget results on secret shares, {modular_cases} modulo q, \
         a shuffle of 16, two fault-hardened comparisons, their combination and two releases"
    );
}

/// Runs the leaky twins, each of which Memcheck must report, prints a summary, and exits with
/// status 1 if one was not reported. As in `ct-leaky`, the self-test counts Memcheck's errors
/// around each twin (`ctgrind::error_count`), so that the report of one cannot stand in for
/// another. In a MemorySanitizer build each twin runs in a window where a report is expected.
pub(crate) fn leaky() {
    let twins: [(&str, fn()); 3] = [
        ("a branch on a Boolean share", branch_on_share),
        (
            "a reduction modulo q that branches on a share",
            reduction_by_branch,
        ),
        (
            "a load at an address made from a share modulo q",
            load_at_share,
        ),
    ];
    let mut failed = 0;
    for (name, twin) in twins {
        if ctgrind::MSAN {
            crate::expect_report(name, twin);
            continue;
        }
        let before = ctgrind::error_count();
        twin();
        if ctgrind::error_count() == before {
            println!("FAIL: {name} was not reported");
            failed += 1;
        }
    }
    println!(
        "leaky: {} twins of the masking gadgets, {failed} failed",
        twins.len()
    );
    if failed > 0 {
        std::process::exit(1);
    }
}

/// A branch on one share.
#[inline(never)]
fn branch_on_share() {
    let mut rng = generator(2);
    let m = secret_boolean::<u32, 2>(0x5a5a_5a5a, &mut rng);
    if m.shares()[0] & 1 == 1 {
        black_box(1);
    } else {
        black_box(2);
    }
}

/// A sum of two shares modulo 3329 reduced by a subtraction that runs only when the sum reaches
/// 3329, as a sum modulo q is often written.
#[inline(never)]
fn reduction_by_branch() {
    let mut rng = generator(3);
    let a = secret_modular::<3329, 2>(1234, &mut rng);
    let b = secret_modular::<3329, 2>(2345, &mut rng);
    let mut sum = a.shares()[0] + b.shares()[0];
    if sum >= 3329 {
        sum = black_box(sum - 3329);
    }
    black_box(sum);
}

/// A load from a table of residues modulo 3329 at the low byte of a share, as a product by a
/// public constant through a table would do.
#[inline(never)]
fn load_at_share() {
    let mut rng = generator(4);
    let a = secret_modular::<3329, 2>(1234, &mut rng);
    let table: [u32; 256] = core::array::from_fn(|i| i as u32 * 17 % 3329);
    let table = black_box(table);
    black_box(table[(a.shares()[1] & 255) as usize]);
}

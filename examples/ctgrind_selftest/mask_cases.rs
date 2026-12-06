//! The cases of the masking gadgets of `side_channel_toolkit::mask`.
//!
//! `mask-clean` runs every gadget on shares marked as secret, with random words from a generator
//! whose output is marked as secret too, on every word type, with two and three shares, and
//! Memcheck must report nothing: the gadgets neither branch on their shares nor use them as
//! addresses. It also draws a shuffled order from secret random words and compares secret bytes
//! with `fault::eq_slices`, which must not either. `mask-leaky` branches on one share, which Memcheck must report.

use std::hint::black_box;

use side_channel_toolkit::ctgrind::{self, Plain};
use side_channel_toolkit::fault;
use side_channel_toolkit::mask::{Arithmetic, Boolean, Word};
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
    println!(
        "clean: {cases} masked gadget results on secret shares, a shuffle of 16, and two fault-hardened comparisons"
    );
}

/// A branch on one share, which Memcheck must report.
#[inline(never)]
pub(crate) fn leaky() {
    let mut rng = generator(2);
    let m = secret_boolean::<u32, 2>(0x5a5a_5a5a, &mut rng);
    if m.shares()[0] & 1 == 1 {
        black_box(1);
    } else {
        black_box(2);
    }
    println!("leaky: a branch on a share");
}

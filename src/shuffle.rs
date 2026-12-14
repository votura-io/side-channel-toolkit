//! Shuffling: independent operations run in a random order, so that a power or electromagnetic
//! trace does not show which operation handles which secret at a given time.
//!
//! A [`Permutation`] of `0..N` is drawn uniformly at random by the shuffle of Fisher and Yates, and
//! the drawing is itself masked, so that its own power does not give the order away. The order
//! exists only in two Boolean shares until [`Permutation::get`] or [`Permutation::iter`] gives an
//! index. Each step of the shuffle picks a choice `j` in `0..=i` as two shares, each uniform in
//! `0..=i` from a random word of its own, the choice being their sum modulo `i + 1`, so neither
//! share alone says anything about it. The step then visits every entry up to `i`: a zero test on
//! masked words finds whether the entry is the one at `j`, in two shares of a word of all ones or
//! zero, and an AND of [`mask`](crate::mask) with it swaps that entry with the one at `i`. No value
//! that the drawing computes depends on the order on its own, which the probing check of the tests
//! covers, and no branch or address depends on the random words.
//!
//! ```
//! use side_channel_toolkit::shuffle::Permutation;
//!
//! let mut state = 1u64;
//! let mut rng = || {
//!     state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
//!     state
//! };
//!
//! let mut out = [0u32; 8];
//! let input = [3u32, 1, 4, 1, 5, 9, 2, 6];
//! // Each entry is processed once, in a random order.
//! for i in Permutation::<8>::random(&mut rng).iter() {
//!     out[i] = input[i] * 2;
//! }
//! assert_eq!(out, [6, 2, 8, 2, 10, 18, 4, 12]);
//! ```
//!
//! The masking costs: a step visits `i + 1` entries, and each visit draws 21 random words, 1 for
//! the AND of the swap and 10 for each of two zero tests on 32-bit words. A permutation of 16
//! draws 2,896 random words in all, one of 8 draws 764, and the cost grows with the square of `N`.
//!
//! On 32-bit Arm, the Cortex-M above all, and on RV32, the steps of the drawing run in assembly
//! with every register chosen by hand, as the gadgets of [`mask`](crate::mask) do, and each share
//! of a choice is stored by a block that clears its register, computed there too on RV32. Compiled
//! from Rust, the drawing passed the simulation of `leakage` in the Hamming weight of its values,
//! but the compiler copied the two shares of a result through one register, and on Thumb-2 and RV32
//! the two shares of a choice, and the bits that flipped were those of the result or the choice. In
//! assembly, the drawing of 4 leaks neither values nor transitions on the Cortex-M0, M3, M4 and M33
//! and on RV32, and drawn in place by [`Permutation::random_into`] nothing on the buses either (see
//! below), and a drawing of 16 runs 130,876 instructions on the Cortex-M0, 97,212 before its buses
//! were kept apart.
//!
//! # What it does not do
//!
//! The indices that [`Permutation::get`] and [`Permutation::iter`] give are in the clear, and the
//! operations follow them, so their memory accesses depend on the order. That is the point on a
//! processor without a data cache, such as most microcontrollers. On a processor with a cache, an
//! attacker who measures the cache may learn the order, and Valgrind's Memcheck reports the
//! accesses if the random words are marked as secret. The code that uses an index leaks it as it
//! leaks any value, through its Hamming weight among others, which tells some indices apart, such
//! as 0 and 15 among 16. A move of a [`Permutation`] copies its shares, and compiled code that
//! copies the two shares of an index through one register leaks the same: the simulation covers
//! the drawing, not what the caller does with the result. Shuffling adds noise rather than
//! removing the leak: it multiplies the traces an attacker needs by about the number of positions
//! an operation can take, and it is meant to go with masking, not to replace it.
//!
//! Each share of a choice is the high half of the product of a 64-bit random word with the number
//! of choices, so each choice has a probability within `N / 2^64` of exactly uniform. The masking
//! has two shares, order 1: an attacker who combines two values of the drawing, such as the two
//! shares of a choice, learns the choice. The tests check the masking in the model of probing, on
//! the code itself, and in the simulation of the power of the code compiled for the Cortex-M and
//! RV32. A bus that keeps its last value makes that combination for the attacker when two shares
//! follow each other on it, which the bus model of the simulation (`leakage::Model::Bus`) finds:
//! in version 0.2.0 the drawing leaked there, |t| 89.5 to 98.2 at 5,000 runs a class, its zero
//! test moving and storing the two shares of each partial result one after the other. Its blocks
//! now put zero on the operand buses after every instruction that reads a share and a public word
//! on the memory bus between two shares of a value, and drawn in place, the drawing leaks nothing
//! on the buses (docs/testing.md). [`Permutation::random`] returns the permutation, and that copy
//! moves the two shares of each index one after the other.

use crate::mask::gadget::{self, Ring};

/// Items for 32-bit Arm, outside Miri, MemorySanitizer and the portable build, where the steps of
/// the drawing run in assembly.
macro_rules! arm {
    ($($item:item)*) => {$(
        #[cfg(all(
            target_arch = "arm",
            not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
        ))]
        $item
    )*};
}

arm! {
    mod arm;
}

/// Items for RV32, outside Miri, MemorySanitizer and the portable build, where the steps of the
/// drawing run in assembly.
macro_rules! riscv {
    ($($item:item)*) => {$(
        #[cfg(all(
            target_arch = "riscv32",
            not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
        ))]
        $item
    )*};
}

riscv! {
    mod riscv;
    use riscv as asm;
}

arm! {
    use arm as asm;
}

/// Fails to compile for a permutation whose indices, and the sums of the choices, do not fit the
/// 32-bit words of the masking.
macro_rules! fits {
    () => {
        const { assert!(N as u64 <= 1 << 31, "a permutation of at most 2^31 indices") }
    };
}

/// A permutation of `0..N`, drawn at random, held in two Boolean shares.
#[derive(Clone)]
pub struct Permutation<const N: usize> {
    /// Each index in two Boolean shares, whose XOR is the index.
    shares: [[u32; 2]; N],
}

impl<const N: usize> Permutation<N> {
    /// The permutation that keeps every index in place.
    pub fn identity() -> Self {
        fits!();
        Self {
            shares: core::array::from_fn(|k| [k as u32, 0]),
        }
    }

    /// A uniformly random permutation, drawn masked from random words of `rng`: two for the choice
    /// of each of the `N - 1` steps, drawn first, then those of the masks.
    pub fn random(rng: &mut impl FnMut() -> u64) -> Self {
        let mut p = Self::identity();
        Self::random_into(rng, &mut p);
        p
    }

    /// [`random`](Self::random), into `out`, which it overwrites: the drawing works on `out` where
    /// it is, without the copy that returning a permutation makes, which on a bus that keeps its
    /// last value carries the two shares of each index one after the other (see
    /// [`mask`](crate::mask#on-a-bus)).
    pub fn random_into(rng: &mut impl FnMut() -> u64, out: &mut Self) {
        fits!();
        let mut choices = [[0u32; 2]; N];
        for (i, choice) in choices.iter_mut().enumerate().skip(1).rev() {
            #[cfg(all(
                any(target_arch = "arm", target_arch = "riscv32"),
                not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
            ))]
            {
                let [first, second] = choice;
                asm::share(first, rng(), i);
                asm::share(second, rng(), i);
            }
            #[cfg(not(all(
                any(target_arch = "arm", target_arch = "riscv32"),
                not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
            )))]
            {
                *choice = [pick(rng(), i), pick(rng(), i)];
            }
        }
        // The identity is public, so its copy into `out` shows nothing.
        out.shares = masked_identity(rng);
        #[cfg(all(
            any(target_arch = "arm", target_arch = "riscv32"),
            not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
        ))]
        asm::steps(&mut out.shares, &choices, rng);
        #[cfg(not(all(
            any(target_arch = "arm", target_arch = "riscv32"),
            not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
        )))]
        steps(&mut out.shares, &choices, rng);
        if crate::wipe::ENABLED {
            zeroize::Zeroize::zeroize(&mut choices);
        }
    }

    /// The index at position `position`, unmasked. The value is secret: using it as an address
    /// reveals it to a cache, which is the point of shuffling on a processor without one.
    pub fn get(&self, position: usize) -> usize {
        let [a, b] = self.shares[position];
        (a ^ b) as usize
    }

    /// The indices in their shuffled order, each unmasked when the iterator reaches it.
    pub fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        (0..N).map(move |position| self.get(position))
    }
}

/// A share of the choice of the step of `i`: the high half of the product of a random word with
/// the number of choices, in `0..=i`, uniform to within `(i + 1) / 2^64`.
#[cfg_attr(
    all(
        target_arch = "riscv32",
        target_feature = "m",
        not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable)),
        not(test)
    ),
    allow(dead_code)
)]
fn pick(word: u64, i: usize) -> u32 {
    ((u128::from(word) * (i as u128 + 1)) >> 64) as u32
}

/// The drawing on masked words, written over the operations of [`mask`](crate::mask) so that its
/// probing check runs the same code. `choices[i]` holds the choice of the step of `i` in two
/// shares, each in `0..=i`, the choice being their sum modulo `i + 1`. Returns each index in two
/// Boolean shares.
#[cfg(test)]
pub(crate) fn draw<W: Ring, const N: usize>(
    choices: &[[W; 2]; N],
    rng: &mut impl FnMut() -> u64,
) -> [[W; 2]; N] {
    let mut order = masked_identity(rng);
    steps(&mut order, choices, rng);
    order
}

/// The identity in two Boolean shares, `k ^ r` and `r` with a fresh word `r` for each index.
fn masked_identity<W: Ring, const N: usize>(rng: &mut impl FnMut() -> u64) -> [[W; 2]; N] {
    core::array::from_fn(|k| gadget::mask_bool(W::mask_public(k as u64), rng))
}

/// The steps of the shuffle on `order`, from the last entry down.
///
/// The sum of the two shares of the choice, `0` to `2 i`, is the choice `j` or `j + i + 1`. The
/// step makes it two arithmetic shares of uniform words with a fresh random word, `first = j0 + r`
/// and `j1 - r`, and keeps `minus = r - j1`. The sum minus a constant `c` is zero exactly when
/// `first - c` equals `minus`, so `first - c` and `minus` are two Boolean shares of a word that is
/// zero exactly when the sum is `c`. The entry at `k` is the one at `j` exactly when one of the
/// zero tests for `c = k` and `c = k + i + 1` passes, and at most one can, so their XOR is the
/// mask of the swap. The swap adds `mask & (entry ^ last)` to the entry and to the picked entry,
/// which then holds the entry at `j`. On 32-bit Arm and RV32, `arm::steps` and `riscv::steps` do
/// the same in assembly.
#[cfg_attr(
    all(
        any(target_arch = "arm", target_arch = "riscv32"),
        not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable)),
        not(test)
    ),
    allow(dead_code)
)]
fn steps<W: Ring, const N: usize>(
    order: &mut [[W; 2]; N],
    choices: &[[W; 2]; N],
    rng: &mut impl FnMut() -> u64,
) {
    for i in (1..N).rev() {
        let [j0, j1] = choices[i];
        let r = W::mask_random(rng);
        let first = j0.mask_add(r);
        let minus = r.mask_sub(j1);
        let last = order[i];
        let mut picked = last;
        for (k, entry) in order[..=i].iter_mut().enumerate() {
            let at = |c: usize| [first.mask_sub(W::mask_public(c as u64)), minus];
            let here = gadget::xor(
                &gadget::is_zero(&at(k), rng),
                &gadget::is_zero(&at(k + i + 1), rng),
            );
            let swap = gadget::and(&here, &gadget::xor(entry, &last), rng);
            *entry = gadget::xor(entry, &swap);
            picked = gadget::xor(&picked, &swap);
        }
        order[i] = picked;
    }
}

impl<const N: usize> Drop for Permutation<N> {
    fn drop(&mut self) {
        if crate::wipe::ENABLED {
            zeroize::Zeroize::zeroize(&mut self.shares);
        }
    }
}

impl<const N: usize> core::fmt::Debug for Permutation<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Permutation of {N}")
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::collections::BTreeSet;
    use std::vec::Vec;

    use super::{Permutation, draw, pick};

    /// The shuffle of Fisher and Yates in the clear, from the choices `j`, step by step from the
    /// last entry: the reference.
    fn plain<const N: usize>(choices: &[usize]) -> [usize; N] {
        let mut order: [usize; N] = core::array::from_fn(|k| k);
        for (step, i) in (1..N).rev().enumerate() {
            order.swap(i, choices[step]);
        }
        order
    }

    /// Every sequence of choices, one in `0..=i` at the step of `i`.
    fn all_choices(n: usize) -> Vec<Vec<usize>> {
        let mut all = std::vec![Vec::new()];
        for i in (1..n).rev() {
            all = all
                .into_iter()
                .flat_map(|prefix| {
                    (0..=i).map(move |j| {
                        let mut c = prefix.clone();
                        c.push(j);
                        c
                    })
                })
                .collect();
        }
        all
    }

    /// The `N!` sequences of choices give the `N!` permutations, each once: with uniform choices,
    /// the permutation is uniform.
    fn bijection<const N: usize>() {
        let choices = all_choices(N);
        let perms: BTreeSet<[usize; N]> = choices.iter().map(|c| plain::<N>(c)).collect();
        let factorial: usize = (1..=N).product();
        assert_eq!(choices.len(), factorial);
        assert_eq!(
            perms.len(),
            factorial,
            "two sequences of choices give the same permutation"
        );
        for p in &perms {
            let mut sorted = *p;
            sorted.sort_unstable();
            assert_eq!(sorted, core::array::from_fn::<usize, N, _>(|i| i));
        }
    }

    #[test]
    fn choices_map_one_to_one_onto_permutations() {
        bijection::<1>();
        bijection::<2>();
        bijection::<3>();
        bijection::<4>();
        bijection::<5>();
        bijection::<6>();
        bijection::<7>();
    }

    /// The masked drawing, on 32-bit and on 8-bit words, gives the permutation of the reference
    /// for every sequence of choices, each shared at random as [`Permutation::random`] shares it.
    fn masked_as_plain<const N: usize>() {
        let mut rng = generator();
        for choices in all_choices(N) {
            let mut wide = [[0u32; 2]; N];
            let mut narrow = [[0u8; 2]; N];
            for (step, i) in (1..N).rev().enumerate() {
                let n = i as u32 + 1;
                let j0 = pick(rng(), i);
                let j1 = (choices[step] as u32 + n - j0) % n;
                wide[i] = [j0, j1];
                narrow[i] = [j0 as u8, j1 as u8];
            }
            let expected = plain::<N>(&choices);
            let order = draw(&wide, &mut rng).map(|[a, b]| (a ^ b) as usize);
            assert_eq!(order, expected, "32-bit words, choices {choices:?}");
            let order = draw(&narrow, &mut rng).map(|[a, b]| usize::from(a ^ b));
            assert_eq!(order, expected, "8-bit words, choices {choices:?}");
        }
    }

    #[test]
    fn the_masked_drawing_gives_the_permutation_of_its_choices() {
        masked_as_plain::<1>();
        masked_as_plain::<2>();
        masked_as_plain::<3>();
        masked_as_plain::<4>();
        masked_as_plain::<5>();
        masked_as_plain::<6>();
        masked_as_plain::<7>();
    }

    /// A random word that [`pick`] turns into `v` at the step of `i`: the smallest.
    fn word_for(v: u32, i: usize) -> u64 {
        (u128::from(v) << 64).div_ceil(i as u128 + 1) as u64
    }

    /// `random` draws the two shares of every choice first, the first share first, from the last
    /// step down, then the words of the masks: 21 for each visit of an entry, one for each step
    /// and one for each index. The simulation of tests/leakage.rs relies on that order.
    #[test]
    fn random_draws_the_choices_first_and_then_the_masks() {
        fn run<const N: usize>(choices: &[usize], extra: u32) -> usize {
            let mut words = Vec::new();
            for (step, i) in (1..N).rev().enumerate() {
                let n = i as u32 + 1;
                let j0 = (choices[step] as u32 + extra) % n;
                let j1 = (choices[step] as u32 + n - j0) % n;
                words.push(word_for(j0, i));
                words.push(word_for(j1, i));
            }
            let mut masks = generator();
            let mut used = 0;
            let mut rng = || {
                used += 1;
                words.get(used - 1).copied().unwrap_or_else(&mut masks)
            };
            let p = Permutation::<N>::random(&mut rng);
            let order: [usize; N] = core::array::from_fn(|k| p.get(k));
            assert_eq!(order, plain::<N>(choices), "choices {choices:?}");
            assert!(p.iter().eq(order.iter().copied()));
            used
        }
        let visits = |n: usize| n * (n + 1) / 2 - 1;
        for extra in 0..3 {
            let used = run::<16>(&[3, 14, 0, 12, 11, 1, 9, 2, 7, 5, 0, 4, 1, 2, 1], extra);
            assert_eq!(used, 2 * 15 + 16 + 15 + 21 * visits(16));
            assert_eq!(used, 2896);
            let used = run::<8>(&[7, 0, 5, 1, 3, 0, 1], extra);
            assert_eq!(used, 764);
            assert_eq!(run::<1>(&[], extra), 1);
        }
    }

    #[test]
    fn the_identity_keeps_every_index() {
        let p = Permutation::<9>::identity();
        assert!(p.iter().eq(0..9));
        assert_eq!(p.get(4), 4);
    }

    /// The shuffle that swaps each entry with any entry, a classic mistake: its `N^N` sequences
    /// cannot map evenly onto `N!` permutations, so some come out more often.
    fn naive<const N: usize>(rng: &mut impl FnMut() -> u64) -> [usize; N] {
        let mut order: [usize; N] = core::array::from_fn(|k| k);
        for i in 0..N {
            let j = ((u128::from(rng()) * N as u128) >> 64) as usize;
            order.swap(i, j);
        }
        order
    }

    fn generator() -> impl FnMut() -> u64 {
        let mut state = 0x5eed_u64;
        move || {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
    }

    /// Pearson's statistic of the counts of each permutation against the uniform distribution,
    /// and the value it exceeds with probability about 1e-6 under it, by the approximation of
    /// Wilson and Hilferty.
    fn chi_square(
        counts: &std::collections::BTreeMap<Vec<usize>, u64>,
        cells: usize,
        draws: u64,
    ) -> (f64, f64) {
        let expected = draws as f64 / cells as f64;
        let observed: f64 = counts
            .values()
            .map(|&c| (c as f64 - expected).powi(2) / expected)
            .sum();
        let missing = (cells - counts.len()) as f64 * expected;
        let statistic = observed + missing;
        let k = (cells - 1) as f64;
        let z = 4.753_424_31; // the one-sided normal quantile of 1 - 1e-6
        let limit = k * (1.0 - 2.0 / (9.0 * k) + z * (2.0 / (9.0 * k)).sqrt()).powi(3);
        (statistic, limit)
    }

    fn counts<const N: usize>(
        draw: impl Fn(&mut dyn FnMut() -> u64) -> [usize; N],
        draws: u64,
    ) -> std::collections::BTreeMap<Vec<usize>, u64> {
        let mut rng = generator();
        let mut counts = std::collections::BTreeMap::new();
        for _ in 0..draws {
            *counts.entry(draw(&mut rng).to_vec()).or_insert(0) += 1;
        }
        counts
    }

    #[test]
    fn random_permutations_are_uniform_and_the_naive_shuffle_is_not() {
        const DRAWS: u64 = 240_000;
        let fair = counts::<5>(
            |rng| {
                let p = Permutation::<5>::random(&mut &mut *rng);
                core::array::from_fn(|k| p.get(k))
            },
            DRAWS,
        );
        let (statistic, limit) = chi_square(&fair, 120, DRAWS);
        std::eprintln!(
            "random: chi-square {statistic:.1}, limit {limit:.1}, 119 degrees of freedom"
        );
        assert!(statistic < limit, "random: {statistic} over {limit}");
        let biased = counts::<5>(|rng| naive::<5>(&mut &mut *rng), DRAWS);
        let (statistic, limit) = chi_square(&biased, 120, DRAWS);
        std::eprintln!("naive: chi-square {statistic:.1}, limit {limit:.1}");
        assert!(statistic > limit, "naive: {statistic} under {limit}");
    }
}

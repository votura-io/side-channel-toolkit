//! Shuffling: independent operations run in a random order, so that a power or electromagnetic
//! trace does not show which operation handles which secret at a given time.
//!
//! A [`Permutation`] of `0..N` is drawn uniformly at random by the shuffle of Fisher and Yates. The
//! drawing is itself constant-time: each step picks its index from a random word by a
//! multiplication, without rejection, and swaps two entries by reading and writing every entry up
//! to the step with [`ct::Mask`](crate::ct::Mask), so no branch and no address depends on the
//! random words.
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
//! What it does not do: once drawn, the order is a secret that the operations follow, so their
//! memory accesses depend on it. That is the point on a processor without a data cache, such as
//! most microcontrollers, where the order shows only in power and timing that does not depend on
//! the address. On a processor with a cache, an attacker who measures the cache may learn the
//! order, and Valgrind's Memcheck reports the accesses if the random words are marked as secret.
//! Shuffling adds noise rather than removing the leak: it multiplies the traces an attacker needs
//! by about the number of positions an operation can take, and it is meant to go with masking,
//! not to replace it.
//!
//! The index of each step is the high half of the product of a 64-bit random word with the number
//! of choices, so each choice has a probability within `N / 2^64` of exactly uniform.

use crate::ct::Mask;

/// A permutation of `0..N`, drawn at random.
#[derive(Clone)]
pub struct Permutation<const N: usize> {
    order: [usize; N],
}

impl<const N: usize> Permutation<N> {
    /// The permutation that keeps every index in place.
    pub fn identity() -> Self {
        Self {
            order: core::array::from_fn(|i| i),
        }
    }

    /// A uniformly random permutation, from `N - 1` random words of `rng`, drawn without a branch or
    /// an address that depends on them.
    pub fn random(rng: &mut impl FnMut() -> u64) -> Self {
        let mut p = Self::identity();
        for i in (1..N).rev() {
            // A choice in `0..=i`, the high half of the product, uniform to within (i + 1) / 2^64.
            let j = ((u128::from(rng()) * (i as u128 + 1)) >> 64) as usize;
            p.swap_with_last(i, j);
        }
        p
    }

    /// Swaps the entries at `i` and `j <= i`, reading and writing every entry up to `i`, so that
    /// the addresses do not depend on `j`.
    fn swap_with_last(&mut self, i: usize, j: usize) {
        let last = self.order[i];
        let mut picked = last;
        for (k, entry) in self.order[..=i].iter_mut().enumerate() {
            let here = Mask::eq(k, j);
            picked = here.select(*entry, picked);
            *entry = here.select(last, *entry);
        }
        self.order[i] = picked;
    }

    /// The index at position `position`. The value is secret: using it as an address reveals it
    /// to a cache, which is the point of shuffling on a processor without one.
    pub fn get(&self, position: usize) -> usize {
        self.order[position]
    }

    /// The indices in their shuffled order.
    pub fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        self.order.iter().copied()
    }
}

impl<const N: usize> Drop for Permutation<N> {
    fn drop(&mut self) {
        if crate::wipe::ENABLED {
            zeroize::Zeroize::zeroize(&mut self.order);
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

    use super::Permutation;

    /// The permutation that the choices `j` give, step by step from the last entry.
    fn from_choices<const N: usize>(choices: &[usize]) -> [usize; N] {
        let mut p = Permutation::<N>::identity();
        for (step, i) in (1..N).rev().enumerate() {
            p.swap_with_last(i, choices[step]);
        }
        p.order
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
        let perms: BTreeSet<[usize; N]> = choices.iter().map(|c| from_choices::<N>(c)).collect();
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

    /// The shuffle that swaps each entry with any entry, a classic mistake: its `N^N` sequences
    /// cannot map evenly onto `N!` permutations, so some come out more often.
    fn naive<const N: usize>(rng: &mut impl FnMut() -> u64) -> [usize; N] {
        let mut p = Permutation::<N>::identity();
        for i in 0..N {
            let j = ((u128::from(rng()) * N as u128) >> 64) as usize;
            p.order.swap(i, j);
        }
        p.order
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
        let fair = counts::<5>(|rng| Permutation::<5>::random(&mut &mut *rng).order, DRAWS);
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

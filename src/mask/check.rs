//! The probing check of the gadgets, in the tests.
//!
//! The gadgets run on [`Probe`], a word of one to eight bits that records every value it takes,
//! so the check sees the intermediate values of the same code that the API runs. For a gadget and
//! an order `t`, the check runs the gadget on every value of its secret inputs, each shared
//! uniformly at random, and on every value of all its randomness, and requires every set of up to
//! `t` recorded values, the input shares included, to have the same distribution whatever the
//! secrets: security in the probing model of Ishai, Sahai and Wagner at order `t`. With exact
//! enumeration the distributions must be equal to the count. Where the randomness has too many
//! bits to enumerate, the check draws a sample of it instead and flags a set whose frequencies
//! differ between secrets by more than [`Z_LIMIT`] standard errors, which is a statistical test
//! and says so in its outcome.
//!
//! Every check of a gadget is matched by one of a gadget with a planted flaw, which must fail.
//! [`check_draw`] checks the drawing of `shuffle` in the same way at order 1, its secrets the
//! choices of the shuffle.
//!
//! The gadgets modulo `q` run on the same word, with a small `q`, at most 15. An operation modulo
//! `q` records the sum, the difference or the product before its reduction as well as the result:
//! every value that the reduction of [`super::modular`] computes is a function of the one before
//! it, so a probe on any of them learns no more than one on that. A random value modulo `q` takes
//! its `q` values in the enumeration, a random word its 2 to the width.

extern crate std;

use std::cell::{Cell, RefCell};
use std::vec::Vec;

use super::gadget::{self, Ring, Zq};

std::thread_local! {
    static TRACE: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static WIDTH: Cell<u32> = const { Cell::new(1) };
    /// The modulus of the operations modulo `q`, 0 in a check without them.
    static MODULUS: Cell<u8> = const { Cell::new(0) };
    /// Whether the random word that a gadget draws now is for a value modulo `q`.
    static DRAW_MODULAR: Cell<bool> = const { Cell::new(false) };
}

fn modulus() -> u8 {
    let q = MODULUS.with(Cell::get);
    assert!(q >= 2, "an operation modulo q in a check without a modulus");
    q
}

/// Records a value as it is, which an operation modulo `q` computes.
fn trace(value: u8) -> Probe {
    TRACE.with(|t| t.borrow_mut().push(value));
    Probe(value)
}

/// The most bits of randomness that the check enumerates. Beyond, it samples.
const EXHAUSTIVE_BITS: u32 = 22;

/// The number of standard errors beyond which a sampled frequency counts as a leak.
const Z_LIMIT: f64 = 7.0;

fn width_mask() -> u8 {
    ((1u16 << WIDTH.with(Cell::get)) - 1) as u8
}

fn record(value: u8) -> Probe {
    let value = value & width_mask();
    TRACE.with(|t| t.borrow_mut().push(value));
    Probe(value)
}

/// A word that records every value it takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Probe(u8);

impl Ring for Probe {
    const MASK_ZERO: Self = Probe(0);

    fn mask_xor(self, other: Self) -> Self {
        record(self.0 ^ other.0)
    }
    fn mask_and(self, other: Self) -> Self {
        record(self.0 & other.0)
    }
    fn mask_not(self) -> Self {
        record(!self.0)
    }
    fn mask_add(self, other: Self) -> Self {
        record(self.0.wrapping_add(other.0))
    }
    fn mask_sub(self, other: Self) -> Self {
        record(self.0.wrapping_sub(other.0))
    }
    fn mask_neg(self) -> Self {
        record(self.0.wrapping_neg())
    }
    fn mask_mul(self, other: Self) -> Self {
        record(self.0.wrapping_mul(other.0))
    }
    fn mask_shl(self, k: u32) -> Self {
        record(self.0.checked_shl(k).unwrap_or(0))
    }
    fn mask_shr(self, k: u32) -> Self {
        record(self.0.checked_shr(k).unwrap_or(0))
    }
    fn mask_rotl(self, k: u32) -> Self {
        let w = Self::mask_bits();
        let k = k % w;
        let v = u16::from(self.0);
        record(((v << k) | (v >> ((w - k) % w))) as u8)
    }
    fn mask_bits() -> u32 {
        WIDTH.with(Cell::get)
    }
    fn mask_public(value: u64) -> Self {
        Probe(value as u8 & width_mask())
    }
    fn mask_random(rng: &mut impl FnMut() -> u64) -> Self {
        DRAW_MODULAR.with(|d| d.set(false));
        record(rng() as u8)
    }
    fn mask_to_u64(self) -> u64 {
        u64::from(self.0)
    }
}

impl Zq for Probe {
    type Word = Probe;

    const ZQ_ZERO: Self = Probe(0);
    const ZQ_ONE: Self = Probe(1);

    fn zq_add(self, other: Self) -> Self {
        let q = u16::from(modulus());
        let sum = u16::from(self.0) + u16::from(other.0);
        trace(sum as u8);
        trace((sum % q) as u8)
    }
    /// The difference before its reduction is above `-q`: recorded plus `q`.
    fn zq_sub(self, other: Self) -> Self {
        let q = u16::from(modulus());
        let shifted = u16::from(self.0) + q - u16::from(other.0);
        trace(shifted as u8);
        trace((shifted % q) as u8)
    }
    fn zq_mul(self, other: Self) -> Self {
        let q = u16::from(modulus());
        let product = u16::from(self.0) * u16::from(other.0);
        trace(product as u8);
        trace((product % q) as u8)
    }
    fn zq_random(rng: &mut impl FnMut() -> u64) -> Self {
        DRAW_MODULAR.with(|d| d.set(true));
        trace((rng() % u64::from(modulus())) as u8)
    }
    fn zq_from_bit<W: Ring>(bit: W) -> Self {
        Probe(bit.mask_to_u64() as u8)
    }
    fn zq_to_word(self) -> Probe {
        self
    }
    fn zq_modulus() -> u64 {
        u64::from(modulus())
    }
}

/// How a secret is shared.
#[derive(Clone, Copy, Debug)]
pub(super) enum Sharing {
    Boolean,
    Arithmetic,
    /// Modulo `q`, with shares in `0..q`.
    Modular,
}

impl Sharing {
    fn unmask<const N: usize>(self, shares: &[Probe; N]) -> u8 {
        let m = width_mask();
        match self {
            Sharing::Boolean => shares.iter().fold(0, |acc, s| acc ^ s.0) & m,
            Sharing::Arithmetic => shares.iter().fold(0u8, |acc, s| acc.wrapping_add(s.0)) & m,
            Sharing::Modular => {
                let q = u16::from(modulus());
                (shares
                    .iter()
                    .fold(0u16, |acc, s| (acc + u16::from(s.0)) % q)) as u8
            }
        }
    }

    /// The number of values of a secret or of a share.
    fn range(self) -> u64 {
        match self {
            Sharing::Boolean | Sharing::Arithmetic => 1 << WIDTH.with(Cell::get),
            Sharing::Modular => u64::from(modulus()),
        }
    }

    /// Shares `secret` with the random words `r`, each in the range, without recording: the
    /// inputs of a gadget are given shared.
    fn share<const N: usize>(self, secret: u8, r: &[u8]) -> [Probe; N] {
        let m = width_mask();
        let mut shares = [Probe(0); N];
        let mut first = secret;
        for (share, &word) in shares[1..].iter_mut().zip(r) {
            first = match self {
                Sharing::Boolean => {
                    *share = Probe(word & m);
                    first ^ share.0
                }
                Sharing::Arithmetic => {
                    *share = Probe(word & m);
                    first.wrapping_sub(share.0)
                }
                Sharing::Modular => {
                    let q = modulus();
                    *share = Probe(word % q);
                    (first + q - share.0) % q
                }
            };
        }
        shares[0] = Probe(match self {
            Sharing::Modular => first,
            _ => first & m,
        });
        shares
    }
}

/// A run of a gadget on its shared inputs, with a source of random words.
pub(super) type Run<const N: usize> = fn(&[[Probe; N]], &mut dyn FnMut() -> u64) -> [Probe; N];

/// A gadget under check: its inputs, its output and the function it computes.
pub(super) struct Gadget<const N: usize> {
    pub name: &'static str,
    pub inputs: &'static [Sharing],
    pub output: Sharing,
    pub run: Run<N>,
    /// The value of the output for the secret inputs, on words of the width of the check.
    pub expect: fn(&[u8], u8) -> u8,
}

/// What a check covered.
#[derive(Debug)]
pub(super) struct Outcome {
    /// The number of recorded values, the input shares included.
    pub probes: usize,
    /// The runs for each value of the secrets.
    pub runs: u64,
    pub exhaustive: bool,
}

/// A set of recorded values whose distribution depends on the secrets.
#[derive(Debug)]
pub(super) struct Leak {
    pub probes: Vec<usize>,
    pub secrets: (Vec<u8>, Vec<u8>),
    pub exhaustive: bool,
}

/// A 64-bit generator for the samples of the randomness, splitmix64.
fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// One run: the recorded values, the input shares first, for the secrets and the random words.
fn run<const N: usize>(gadget: &Gadget<N>, secrets: &[u8], words: &[u8]) -> Vec<u8> {
    TRACE.with(|t| t.borrow_mut().clear());
    let (input_words, gadget_words) = words.split_at(gadget.inputs.len() * (N - 1));
    let inputs: Vec<[Probe; N]> = gadget
        .inputs
        .iter()
        .zip(secrets)
        .zip(input_words.chunks(N - 1))
        .map(|((sharing, &secret), r)| sharing.share(secret, r))
        .collect();
    TRACE.with(|t| {
        t.borrow_mut()
            .extend(inputs.iter().flat_map(|s| s.iter().map(|p| p.0)))
    });
    let mut next = gadget_words.iter();
    let mut rng = || u64::from(*next.next().expect("the counted random words"));
    let out = (gadget.run)(&inputs, &mut rng);
    let expected = (gadget.expect)(secrets, width_mask());
    assert_eq!(
        gadget.output.unmask(&out),
        expected,
        "{} computes a wrong value for {secrets:?}",
        gadget.name
    );
    TRACE.with(|t| t.borrow().clone())
}

/// The number of values of each random word of a run: the shares of the inputs first, then the
/// draws of the gadget, a word or a value modulo `q` each.
fn ranges<const N: usize>(gadget: &Gadget<N>) -> Vec<u64> {
    let mut ranges: Vec<u64> = gadget
        .inputs
        .iter()
        .flat_map(|sharing| std::iter::repeat_n(sharing.range(), N - 1))
        .collect();
    let inputs = std::vec![[Probe(0); N]; gadget.inputs.len()];
    let mut draws = Vec::new();
    let mut rng = || {
        draws.push(if DRAW_MODULAR.with(Cell::get) {
            u64::from(modulus())
        } else {
            1 << WIDTH.with(Cell::get)
        });
        0
    };
    (gadget.run)(&inputs, &mut rng);
    ranges.extend(draws);
    ranges
}

/// All sets of `t` indices below `n`, in order.
fn combinations(n: usize, t: usize, mut f: impl FnMut(&[usize]) -> bool) -> bool {
    fn go(
        start: usize,
        n: usize,
        set: &mut Vec<usize>,
        t: usize,
        f: &mut dyn FnMut(&[usize]) -> bool,
    ) -> bool {
        if set.len() == t {
            return f(set);
        }
        for i in start..n {
            set.push(i);
            if !go(i + 1, n, set, t, f) {
                return false;
            }
            set.pop();
        }
        true
    }
    go(0, n, &mut Vec::with_capacity(t), t, &mut f)
}

/// Checks that every set of up to `order` recorded values of the gadget, on words of `width`
/// bits, has a distribution that does not depend on the secrets. `samples` is the number of runs
/// for each value of the secrets when the randomness is too large to enumerate.
pub(super) fn check<const N: usize>(
    gadget: &Gadget<N>,
    width: u32,
    order: usize,
    samples: u64,
) -> Result<Outcome, Leak> {
    check_mod(gadget, width, 0, order, samples)
}

/// [`check`] for a gadget with operations modulo `q`, at most 15, so that a product of two values
/// fits the 8 bits of a recorded value. Its Boolean words have `width` bits.
pub(super) fn check_mod<const N: usize>(
    gadget: &Gadget<N>,
    width: u32,
    q: u8,
    order: usize,
    samples: u64,
) -> Result<Outcome, Leak> {
    assert!((1..=8).contains(&width) && order >= 1 && q <= 15);
    WIDTH.with(|w| w.set(width));
    MODULUS.with(|m| m.set(q));
    let ranges = ranges(gadget);
    let total = ranges
        .iter()
        .try_fold(1u64, |acc, &r| acc.checked_mul(r))
        .filter(|&t| t <= 1 << EXHAUSTIVE_BITS);
    let exhaustive = total.is_some();
    let runs = total.unwrap_or(samples);

    // Every value of the secrets, and for each, the recorded values of every run, by probe.
    let secret_ranges: Vec<u64> = gadget.inputs.iter().map(|s| s.range()).collect();
    let secret_values: Vec<Vec<u8>> = (0..secret_ranges.iter().product::<u64>())
        .map(|s| digits(s, &secret_ranges))
        .collect();
    let mut columns: Vec<Vec<Vec<u8>>> = Vec::with_capacity(secret_values.len());
    let mut probes = 0;
    for secrets in &secret_values {
        let mut state = 0x5eed_u64;
        let mut by_probe: Vec<Vec<u8>> = Vec::new();
        for r in 0..runs {
            let words: Vec<u8> = if exhaustive {
                digits(r, &ranges)
            } else {
                ranges
                    .iter()
                    .map(|&range| (splitmix(&mut state) % range) as u8)
                    .collect()
            };
            let trace = run(gadget, secrets, &words);
            if by_probe.is_empty() {
                probes = trace.len();
                by_probe = std::vec![Vec::with_capacity(runs as usize); probes];
            }
            assert_eq!(
                trace.len(),
                probes,
                "{} records a varying number of values",
                gadget.name
            );
            for (column, value) in by_probe.iter_mut().zip(trace) {
                column.push(value);
            }
        }
        columns.push(by_probe);
    }

    // The bits that every recorded value fits in.
    let largest = columns
        .iter()
        .flatten()
        .flatten()
        .copied()
        .max()
        .unwrap_or(0);
    let bits = (u8::BITS - largest.leading_zeros()).max(1);
    match compare(
        &columns,
        &secret_values,
        bits,
        order,
        probes,
        runs,
        exhaustive,
    ) {
        Some(leak) => Err(leak),
        None => Ok(Outcome {
            probes,
            runs,
            exhaustive,
        }),
    }
}

/// The digits of `x` in the mixed radix of `ranges`, the first digit the least significant.
fn digits(mut x: u64, ranges: &[u64]) -> Vec<u8> {
    ranges
        .iter()
        .map(|&range| {
            let digit = x % range;
            x /= range;
            digit as u8
        })
        .collect()
}

/// The first set of up to `order` probes whose values have a distribution that differs between
/// the first secret and another: `columns[s][p]` holds the values of probe `p` in the runs for
/// `secret_values[s]`.
fn compare(
    columns: &[Vec<Vec<u8>>],
    secret_values: &[Vec<u8>],
    width: u32,
    order: usize,
    probes: usize,
    runs: u64,
    exhaustive: bool,
) -> Option<Leak> {
    let mut leak = None;
    for t in 1..=order.min(probes) {
        let bins = 1usize << (width as usize * t);
        let mut reference = std::vec![0u32; bins];
        let mut histogram = std::vec![0u32; bins];
        let ok = combinations(probes, t, |set| {
            let fill = |columns: &Vec<Vec<u8>>, h: &mut Vec<u32>| {
                h.iter_mut().for_each(|c| *c = 0);
                let probed: Vec<&[u8]> = set.iter().map(|&p| columns[p].as_slice()).collect();
                for r in 0..runs as usize {
                    let index = probed.iter().fold(0usize, |acc, column| {
                        (acc << width) | usize::from(column[r])
                    });
                    h[index] += 1;
                }
            };
            fill(&columns[0], &mut reference);
            for (s, by_probe) in columns.iter().enumerate().skip(1) {
                fill(by_probe, &mut histogram);
                let differs = if exhaustive {
                    histogram != reference
                } else {
                    reference.iter().zip(&histogram).any(|(&a, &b)| {
                        let n = runs as f64;
                        let pooled = (f64::from(a) + f64::from(b)) / (2.0 * n);
                        let se = (2.0 * pooled * (1.0 - pooled) / n).sqrt();
                        se > 0.0 && ((f64::from(a) - f64::from(b)) / n).abs() > Z_LIMIT * se
                    })
                };
                if differs {
                    leak = Some(Leak {
                        probes: set.to_vec(),
                        secrets: (secret_values[0].clone(), secret_values[s].clone()),
                        exhaustive,
                    });
                    return false;
                }
            }
            true
        });
        if !ok {
            break;
        }
    }
    leak
}

/// A drawing of a shuffle of `N` on masked words, as [`crate::shuffle`] runs it: from the choices
/// in two shares each, the order in two Boolean shares.
pub(super) type Draw<const N: usize> =
    fn(&[[Probe; 2]; N], &mut dyn FnMut() -> u64) -> [[Probe; 2]; N];

/// The probing check of a drawing of a shuffle of `N` at order 1, on words of `width` bits. The
/// secrets are the choices, every sequence of them, `j` in `0..=i` at the step of `i`. Each run
/// shares each choice as the drawing takes it, `j0` uniform in `0..=i` and `j1` the rest modulo
/// `i + 1`, records the shares as inputs, and draws the random words of the masks. The randomness
/// is always sampled, `samples` runs for each sequence of choices.
pub(super) fn check_draw<const N: usize>(
    width: u32,
    samples: u64,
    draw: Draw<N>,
) -> Result<Outcome, Leak> {
    assert!((1..=8).contains(&width) && 2 * N <= 1 << width);
    WIDTH.with(|w| w.set(width));
    let mut secret_values: Vec<Vec<u8>> = std::vec![Vec::new()];
    for i in (1..N).rev() {
        secret_values = secret_values
            .into_iter()
            .flat_map(|prefix| {
                (0..=i as u8).map(move |j| {
                    let mut c = prefix.clone();
                    c.push(j);
                    c
                })
            })
            .collect();
    }
    let mut columns: Vec<Vec<Vec<u8>>> = Vec::with_capacity(secret_values.len());
    let mut probes = 0;
    for secrets in &secret_values {
        let mut state = 0x5eed_u64;
        let mut by_probe: Vec<Vec<u8>> = Vec::new();
        for _ in 0..samples {
            TRACE.with(|t| t.borrow_mut().clear());
            let mut choices = [[Probe(0); 2]; N];
            let mut expected: [u8; N] = core::array::from_fn(|k| k as u8);
            for (step, i) in (1..N).rev().enumerate() {
                let n = i as u64 + 1;
                let j0 = splitmix(&mut state) % n;
                let j1 = (u64::from(secrets[step]) + n - j0) % n;
                choices[i] = [Probe(j0 as u8), Probe(j1 as u8)];
                TRACE.with(|t| t.borrow_mut().extend([j0 as u8, j1 as u8]));
                expected.swap(i, usize::from(secrets[step]));
            }
            let mut rng = || splitmix(&mut state);
            let out = draw(&choices, &mut rng);
            let order: Vec<u8> = out
                .iter()
                .map(|s| (s[0].0 ^ s[1].0) & width_mask())
                .collect();
            assert_eq!(order, expected, "a wrong order for the choices {secrets:?}");
            let trace = TRACE.with(|t| t.borrow().clone());
            if by_probe.is_empty() {
                probes = trace.len();
                by_probe = std::vec![Vec::with_capacity(samples as usize); probes];
            }
            assert_eq!(
                trace.len(),
                probes,
                "the drawing records a varying number of values"
            );
            for (column, value) in by_probe.iter_mut().zip(trace) {
                column.push(value);
            }
        }
        columns.push(by_probe);
    }
    match compare(&columns, &secret_values, width, 1, probes, samples, false) {
        Some(leak) => Err(leak),
        None => Ok(Outcome {
            probes,
            runs: samples,
            exhaustive: false,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Sharing::{Arithmetic, Boolean};

    const B2: &[Sharing] = &[Boolean, Boolean];
    const B1: &[Sharing] = &[Boolean];
    const A1: &[Sharing] = &[Arithmetic];

    fn and<const N: usize>() -> Gadget<N> {
        Gadget {
            name: "and",
            inputs: B2,
            output: Boolean,
            run: |x, mut rng| gadget::and(&x[0], &x[1], &mut rng),
            expect: |s, _| s[0] & s[1],
        }
    }

    fn refresh<const N: usize>() -> Gadget<N> {
        Gadget {
            name: "refresh",
            inputs: B1,
            output: Boolean,
            run: |x, mut rng| gadget::refresh_bool(&x[0], &mut rng),
            expect: |s, _| s[0],
        }
    }

    fn add<const N: usize>() -> Gadget<N> {
        Gadget {
            name: "add",
            inputs: B2,
            output: Boolean,
            run: |x, mut rng| gadget::add_bool(&x[0], &x[1], &mut rng),
            expect: |s, m| s[0].wrapping_add(s[1]) & m,
        }
    }

    fn arith_to_bool<const N: usize>() -> Gadget<N> {
        Gadget {
            name: "arith_to_bool",
            inputs: A1,
            output: Boolean,
            run: |x, mut rng| gadget::arith_to_bool(&x[0], &mut rng),
            expect: |s, _| s[0],
        }
    }

    fn bool_to_arith<const N: usize>() -> Gadget<N> {
        Gadget {
            name: "bool_to_arith",
            inputs: B1,
            output: Arithmetic,
            run: |x, mut rng| gadget::bool_to_arith(&x[0], &mut rng),
            expect: |s, _| s[0],
        }
    }

    /// The flaws. The cross products of a pair meet before the random word does.
    fn and_unprotected_cross<const N: usize>() -> Gadget<N> {
        Gadget {
            name: "and, cross products first",
            inputs: B2,
            output: Boolean,
            run: |x, mut rng| {
                let (a, b) = (&x[0], &x[1]);
                let mut z: [Probe; N] = core::array::from_fn(|i| a[i].mask_and(b[i]));
                for i in 0..N {
                    for j in i + 1..N {
                        let r = Probe::mask_random(&mut rng);
                        z[i] = z[i].mask_xor(r);
                        let cross = a[i]
                            .mask_and(b[j])
                            .mask_xor(a[j].mask_and(b[i]))
                            .mask_xor(r);
                        z[j] = z[j].mask_xor(cross);
                    }
                }
                z
            },
            expect: |s, _| s[0] & s[1],
        }
    }

    /// One random word for every pair.
    fn and_one_random<const N: usize>() -> Gadget<N> {
        Gadget {
            name: "and, one random word",
            inputs: B2,
            output: Boolean,
            run: |x, mut rng| {
                let (a, b) = (&x[0], &x[1]);
                let r = Probe::mask_random(&mut rng);
                let mut z: [Probe; N] = core::array::from_fn(|i| a[i].mask_and(b[i]));
                for i in 0..N {
                    for j in i + 1..N {
                        z[i] = z[i].mask_xor(r);
                        let cross = r
                            .mask_xor(a[i].mask_and(b[j]))
                            .mask_xor(a[j].mask_and(b[i]));
                        z[j] = z[j].mask_xor(cross);
                    }
                }
                z
            },
            expect: |s, _| s[0] & s[1],
        }
    }

    /// The value in the clear, then masked again.
    fn remask<const N: usize>() -> Gadget<N> {
        Gadget {
            name: "unmask and mask again",
            inputs: B1,
            output: Boolean,
            run: |x, mut rng| gadget::mask_bool(gadget::unmask_bool(&x[0]), &mut rng),
            expect: |s, _| s[0],
        }
    }

    /// The arithmetic shares expanded without a refresh.
    fn arith_to_bool_unrefreshed<const N: usize>() -> Gadget<N> {
        Gadget {
            name: "arith_to_bool without refresh",
            inputs: A1,
            output: Boolean,
            run: |x, mut rng| {
                let plain = |v: Probe| {
                    let mut s = [Probe::MASK_ZERO; N];
                    s[0] = v;
                    s
                };
                let mut b = plain(x[0][0]);
                for &share in &x[0][1..] {
                    b = gadget::add_bool(&b, &plain(share), &mut rng);
                }
                b
            },
            expect: |s, _| s[0],
        }
    }

    /// `(a ^ b) & a`, with the two inputs of the AND computed from the same masking.
    fn and_of_dependent<const N: usize>() -> Gadget<N> {
        Gadget {
            name: "(a ^ b) & a",
            inputs: B2,
            output: Boolean,
            run: |x, mut rng| gadget::and(&gadget::xor(&x[0], &x[1]), &x[0], &mut rng),
            expect: |s, _| (s[0] ^ s[1]) & s[0],
        }
    }

    /// The same, with `a` refreshed before the AND.
    fn and_of_refreshed<const N: usize>() -> Gadget<N> {
        Gadget {
            name: "(a ^ b) & refresh(a)",
            inputs: B2,
            output: Boolean,
            run: |x, mut rng| {
                let a = gadget::refresh_bool(&x[0], &mut rng);
                gadget::and(&gadget::xor(&x[0], &x[1]), &a, &mut rng)
            },
            expect: |s, _| (s[0] ^ s[1]) & s[0],
        }
    }

    fn is_zero<const N: usize>() -> Gadget<N> {
        Gadget {
            name: "is_zero",
            inputs: B1,
            output: Boolean,
            run: |x, mut rng| gadget::is_zero(&x[0], &mut rng),
            expect: |s, m| if s[0] == 0 { m } else { 0 },
        }
    }

    /// The zero test without the refresh of the rotated copy.
    fn is_zero_unrefreshed<const N: usize>() -> Gadget<N> {
        Gadget {
            name: "is_zero without refresh",
            inputs: B1,
            output: Boolean,
            run: |x, mut rng| {
                let mut y = x[0];
                y[0] = y[0].mask_not();
                let mut k = 1;
                while k < Probe::mask_bits() {
                    let rotated = gadget::map(&y, |s| s.mask_rotl(k));
                    y = gadget::and(&y, &rotated, &mut rng);
                    k *= 2;
                }
                y
            },
            expect: |s, m| if s[0] == 0 { m } else { 0 },
        }
    }

    /// The drawing of a shuffle, as `shuffle::Permutation::random` runs it.
    fn draw<const N: usize>(
        choices: &[[Probe; 2]; N],
        mut rng: &mut dyn FnMut() -> u64,
    ) -> [[Probe; 2]; N] {
        crate::shuffle::draw(choices, &mut rng)
    }

    /// The same drawing with each zero test on the XOR of its two shares, the word in the clear
    /// that is zero exactly at the chosen entry: the flaw of a drawing that compares the choice
    /// itself, as the drawing of 0.1.8 before its release did with `ct::Mask::eq`.
    fn draw_in_the_clear<const N: usize>(
        choices: &[[Probe; 2]; N],
        mut rng: &mut dyn FnMut() -> u64,
    ) -> [[Probe; 2]; N] {
        let rng = &mut rng;
        let mut order: [[Probe; 2]; N] =
            core::array::from_fn(|k| gadget::mask_bool(Probe::mask_public(k as u64), rng));
        for i in (1..N).rev() {
            let [j0, j1] = choices[i];
            let r = Probe::mask_random(rng);
            let first = j0.mask_add(r);
            let minus = r.mask_sub(j1);
            let last = order[i];
            let mut picked = last;
            for (k, entry) in order[..=i].iter_mut().enumerate() {
                let at = |c: usize| {
                    [
                        first.mask_sub(Probe::mask_public(c as u64)).mask_xor(minus),
                        Probe::MASK_ZERO,
                    ]
                };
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
        order
    }

    fn secure<const N: usize>(gadget: Gadget<N>, width: u32, samples: u64) -> Outcome {
        match check(&gadget, width, N - 1, samples) {
            Ok(outcome) => {
                std::eprintln!(
                    "secure: {}, {N} shares, {width} bits: {} values, {} runs per secret, {}",
                    gadget.name,
                    outcome.probes,
                    outcome.runs,
                    if outcome.exhaustive {
                        "every value of the randomness"
                    } else {
                        "sampled"
                    },
                );
                outcome
            }
            Err(leak) => panic!("{} leaks at order {}: {leak:?}", gadget.name, N - 1),
        }
    }

    fn leaks<const N: usize>(gadget: Gadget<N>, width: u32, samples: u64) -> Leak {
        match check(&gadget, width, N - 1, samples) {
            Ok(outcome) => panic!("{} passes, but has a flaw: {outcome:?}", gadget.name),
            Err(leak) => {
                std::eprintln!(
                    "leaks: {}, {N} shares, {width} bits: values {:?} differ between secrets {:?} and {:?}, {}",
                    gadget.name,
                    leak.probes,
                    leak.secrets.0,
                    leak.secrets.1,
                    if leak.exhaustive {
                        "exactly"
                    } else {
                        "sampled"
                    },
                );
                leak
            }
        }
    }

    #[test]
    fn and_is_probing_secure() {
        assert!(secure(and::<2>(), 1, 0).exhaustive);
        assert!(secure(and::<3>(), 1, 0).exhaustive);
        assert!(secure(and::<2>(), 2, 0).exhaustive);
    }

    #[test]
    fn and_with_a_flaw_leaks() {
        leaks(and_unprotected_cross::<2>(), 1, 0);
        leaks(and_one_random::<3>(), 1, 0);
        leaks(remask::<3>(), 2, 0);
    }

    #[test]
    fn refresh_is_probing_secure() {
        secure(refresh::<3>(), 2, 0);
    }

    #[test]
    fn add_is_probing_secure_at_order_1() {
        assert!(secure(add::<2>(), 3, 0).exhaustive);
    }

    #[test]
    fn conversions_are_probing_secure_at_order_1() {
        assert!(secure(arith_to_bool::<2>(), 3, 0).exhaustive);
        assert!(secure(bool_to_arith::<2>(), 3, 0).exhaustive);
    }

    #[test]
    fn is_zero_is_probing_secure() {
        assert!(secure(is_zero::<2>(), 3, 0).exhaustive);
        assert!(secure(is_zero::<3>(), 2, 0).exhaustive);
    }

    #[test]
    fn is_zero_without_refresh_leaks() {
        assert!(leaks(is_zero_unrefreshed::<2>(), 3, 0).exhaustive);
    }

    fn draw_secure<const N: usize>(width: u32, samples: u64) {
        match check_draw::<N>(width, samples, draw::<N>) {
            Ok(outcome) => std::eprintln!(
                "secure: the drawing of a shuffle of {N}, {width} bits: {} values, {} runs for each sequence of choices, sampled",
                outcome.probes,
                outcome.runs,
            ),
            Err(leak) => panic!("the drawing of a shuffle of {N} leaks at order 1: {leak:?}"),
        }
    }

    #[test]
    fn the_drawing_of_a_shuffle_is_probing_secure() {
        draw_secure::<2>(2, 1 << 14);
    }

    #[test]
    #[ignore = "a release build: cargo test --release --lib mask -- --ignored"]
    fn the_drawing_of_a_shuffle_of_3_and_4_is_probing_secure() {
        draw_secure::<3>(3, 1 << 16);
        draw_secure::<4>(3, 1 << 14);
    }

    #[test]
    fn a_drawing_that_tests_the_choice_in_the_clear_leaks() {
        match check_draw::<2>(2, 1 << 14, draw_in_the_clear::<2>) {
            Ok(outcome) => panic!("the drawing in the clear passes: {outcome:?}"),
            Err(leak) => std::eprintln!(
                "leaks: the drawing in the clear, values {:?} differ between choices {:?} and {:?}",
                leak.probes,
                leak.secrets.0,
                leak.secrets.1,
            ),
        }
    }

    #[test]
    #[ignore = "a release build: cargo test --release --lib mask -- --ignored"]
    fn and_is_probing_secure_at_order_3() {
        assert!(secure(and::<4>(), 1, 0).exhaustive);
    }

    #[test]
    #[ignore = "a release build: cargo test --release --lib mask -- --ignored"]
    fn add_is_probing_secure_at_order_2() {
        assert!(secure(add::<3>(), 2, 0).exhaustive);
    }

    #[test]
    #[ignore = "a release build: cargo test --release --lib mask -- --ignored"]
    fn conversions_are_probing_secure_at_order_2() {
        secure(arith_to_bool::<3>(), 2, 1 << 16);
        secure(bool_to_arith::<3>(), 2, 1 << 16);
    }

    #[test]
    #[ignore = "a release build: cargo test --release --lib mask -- --ignored"]
    fn conversion_without_refresh_leaks_at_order_2() {
        leaks(arith_to_bool_unrefreshed::<3>(), 2, 1 << 16);
    }

    const M1: &[Sharing] = &[Sharing::Modular];
    const M2: &[Sharing] = &[Sharing::Modular, Sharing::Modular];

    fn mul_mod<const N: usize>() -> Gadget<N> {
        Gadget {
            name: "mul modulo q",
            inputs: M2,
            output: Sharing::Modular,
            run: |x, mut rng| gadget::mul_mod(&x[0], &x[1], &mut rng),
            expect: |s, _| (u16::from(s[0]) * u16::from(s[1]) % u16::from(modulus())) as u8,
        }
    }

    fn refresh_mod<const N: usize>() -> Gadget<N> {
        Gadget {
            name: "refresh modulo q",
            inputs: M1,
            output: Sharing::Modular,
            run: |x, mut rng| gadget::refresh_mod(&x[0], &mut rng),
            expect: |s, _| s[0],
        }
    }

    /// The conversion of a bit, on Boolean words of one bit.
    fn bit_to_mod<const N: usize>() -> Gadget<N> {
        Gadget {
            name: "bit_to_mod",
            inputs: B1,
            output: Sharing::Modular,
            run: |x, mut rng| gadget::bit_to_mod::<Probe, Probe, N>(&x[0], &mut rng),
            expect: |s, _| s[0],
        }
    }

    fn bool_to_mod<const N: usize>() -> Gadget<N> {
        Gadget {
            name: "bool_to_mod",
            inputs: B1,
            output: Sharing::Modular,
            run: |x, mut rng| gadget::bool_to_mod::<Probe, Probe, N>(&x[0], &mut rng),
            expect: |s, _| s[0] % modulus(),
        }
    }

    fn mod_to_bool<const N: usize>() -> Gadget<N> {
        Gadget {
            name: "mod_to_bool",
            inputs: M1,
            output: Boolean,
            run: |x, mut rng| gadget::mod_to_bool(&x[0], &mut rng),
            expect: |s, _| s[0],
        }
    }

    /// The flaws modulo q. The cross products of a pair meet before the random value does.
    fn mul_mod_unprotected_cross<const N: usize>() -> Gadget<N> {
        Gadget {
            name: "mul modulo q, cross products first",
            inputs: M2,
            output: Sharing::Modular,
            run: |x, mut rng| {
                let (a, b) = (&x[0], &x[1]);
                let mut z: [Probe; N] = core::array::from_fn(|i| a[i].zq_mul(b[i]));
                for i in 0..N {
                    for j in i + 1..N {
                        let r = Probe::zq_random(&mut rng);
                        z[i] = z[i].zq_sub(r);
                        let cross = a[i].zq_mul(b[j]).zq_add(a[j].zq_mul(b[i])).zq_add(r);
                        z[j] = z[j].zq_add(cross);
                    }
                }
                z
            },
            expect: |s, _| (u16::from(s[0]) * u16::from(s[1]) % u16::from(modulus())) as u8,
        }
    }

    /// One random value for every pair.
    fn mul_mod_one_random<const N: usize>() -> Gadget<N> {
        Gadget {
            name: "mul modulo q, one random value",
            inputs: M2,
            output: Sharing::Modular,
            run: |x, mut rng| {
                let (a, b) = (&x[0], &x[1]);
                let r = Probe::zq_random(&mut rng);
                let mut z: [Probe; N] = core::array::from_fn(|i| a[i].zq_mul(b[i]));
                for i in 0..N {
                    for j in i + 1..N {
                        z[i] = z[i].zq_sub(r);
                        let cross = r.zq_add(a[i].zq_mul(b[j])).zq_add(a[j].zq_mul(b[i]));
                        z[j] = z[j].zq_add(cross);
                    }
                }
                z
            },
            expect: |s, _| (u16::from(s[0]) * u16::from(s[1]) % u16::from(modulus())) as u8,
        }
    }

    /// The conversion of a bit without the refreshes.
    fn bit_to_mod_unrefreshed<const N: usize>() -> Gadget<N> {
        Gadget {
            name: "bit_to_mod without refresh",
            inputs: B1,
            output: Sharing::Modular,
            run: |x, _| {
                let bits = &x[0];
                let mut a = [Probe::ZQ_ZERO; N];
                a[0] = Probe::zq_from_bit(bits[0]);
                for i in 1..N {
                    let b = Probe::zq_from_bit(bits[i]);
                    let sign = Probe::ZQ_ONE.zq_sub(b.zq_add(b));
                    for share in a[..=i].iter_mut() {
                        *share = share.zq_mul(sign);
                    }
                    a[i] = a[i].zq_add(b);
                }
                a
            },
            expect: |s, _| s[0],
        }
    }

    /// The value in the clear, then masked again.
    fn remask_mod<const N: usize>() -> Gadget<N> {
        Gadget {
            name: "unmask and mask again modulo q",
            inputs: M1,
            output: Sharing::Modular,
            run: |x, mut rng| gadget::mask_mod(gadget::unmask_mod(&x[0]), &mut rng),
            expect: |s, _| s[0],
        }
    }

    /// The shares modulo q expanded into Boolean maskings without a refresh.
    fn mod_to_bool_unrefreshed<const N: usize>() -> Gadget<N> {
        Gadget {
            name: "mod_to_bool without refresh",
            inputs: M1,
            output: Boolean,
            run: |x, mut rng| {
                let plain = |v: Probe| {
                    let mut s = [Probe::MASK_ZERO; N];
                    s[0] = v;
                    s
                };
                let q = Probe::zq_modulus();
                let mut b = plain(x[0][0]);
                for &share in &x[0][1..] {
                    b = gadget::add_mod_bool(&b, &plain(share), q, &mut rng);
                }
                b
            },
            expect: |s, _| s[0],
        }
    }

    fn secure_mod<const N: usize>(gadget: Gadget<N>, width: u32, q: u8, samples: u64) -> Outcome {
        match check_mod(&gadget, width, q, N - 1, samples) {
            Ok(outcome) => {
                std::eprintln!(
                    "secure: {}, {N} shares, q = {q}, words of {width} bits: {} values, {} runs per secret, {}",
                    gadget.name,
                    outcome.probes,
                    outcome.runs,
                    if outcome.exhaustive {
                        "every value of the randomness"
                    } else {
                        "sampled"
                    },
                );
                outcome
            }
            Err(leak) => panic!(
                "{} leaks at order {} modulo {q}: {leak:?}",
                gadget.name,
                N - 1
            ),
        }
    }

    fn leaks_mod<const N: usize>(gadget: Gadget<N>, width: u32, q: u8, samples: u64) -> Leak {
        match check_mod(&gadget, width, q, N - 1, samples) {
            Ok(outcome) => panic!(
                "{} passes modulo {q}, but has a flaw: {outcome:?}",
                gadget.name
            ),
            Err(leak) => {
                std::eprintln!(
                    "leaks: {}, {N} shares, q = {q}: values {:?} differ between secrets {:?} and {:?}, {}",
                    gadget.name,
                    leak.probes,
                    leak.secrets.0,
                    leak.secrets.1,
                    if leak.exhaustive {
                        "exactly"
                    } else {
                        "sampled"
                    },
                );
                leak
            }
        }
    }

    #[test]
    fn mul_mod_is_probing_secure_at_order_1() {
        for q in [2, 3, 5, 7, 11, 13] {
            assert!(secure_mod(mul_mod::<2>(), 8, q, 0).exhaustive);
        }
    }

    #[test]
    fn mul_mod_is_probing_secure_at_order_2() {
        assert!(secure_mod(mul_mod::<3>(), 8, 3, 0).exhaustive);
    }

    #[test]
    fn mul_mod_with_a_flaw_leaks() {
        assert!(leaks_mod(mul_mod_unprotected_cross::<2>(), 8, 5, 0).exhaustive);
        assert!(leaks_mod(mul_mod_one_random::<3>(), 8, 3, 0).exhaustive);
        assert!(leaks_mod(remask_mod::<3>(), 8, 5, 0).exhaustive);
    }

    #[test]
    fn refresh_mod_is_probing_secure() {
        assert!(secure_mod(refresh_mod::<3>(), 8, 5, 0).exhaustive);
    }

    #[test]
    fn bit_to_mod_is_probing_secure() {
        for q in [3, 5, 7, 13] {
            assert!(secure_mod(bit_to_mod::<2>(), 1, q, 0).exhaustive);
            assert!(secure_mod(bit_to_mod::<3>(), 1, q, 0).exhaustive);
        }
    }

    #[test]
    fn bit_to_mod_without_refresh_leaks() {
        assert!(leaks_mod(bit_to_mod_unrefreshed::<2>(), 1, 5, 0).exhaustive);
        assert!(leaks_mod(bit_to_mod_unrefreshed::<3>(), 1, 5, 0).exhaustive);
    }

    #[test]
    fn bool_to_mod_is_probing_secure_at_order_1() {
        assert!(secure_mod(bool_to_mod::<2>(), 3, 5, 0).exhaustive);
        assert!(secure_mod(bool_to_mod::<2>(), 3, 7, 0).exhaustive);
    }

    #[test]
    #[ignore = "a release build: cargo test --release --lib mask -- --ignored"]
    fn bool_to_mod_is_probing_secure_at_order_1_on_wider_words() {
        assert!(secure_mod(bool_to_mod::<2>(), 4, 13, 0).exhaustive);
    }

    #[test]
    fn mod_to_bool_is_probing_secure_at_order_1() {
        secure_mod(mod_to_bool::<2>(), 4, 3, 1 << 14);
        secure_mod(mod_to_bool::<2>(), 5, 5, 1 << 14);
    }

    #[test]
    fn mod_to_bool_without_refresh_leaks() {
        leaks_mod(mod_to_bool_unrefreshed::<2>(), 4, 3, 1 << 14);
    }

    #[test]
    #[ignore = "a release build: cargo test --release --lib mask -- --ignored"]
    fn mul_mod_is_probing_secure_at_order_2_for_larger_moduli() {
        assert!(secure_mod(mul_mod::<3>(), 8, 5, 0).exhaustive);
    }

    #[test]
    #[ignore = "a release build: cargo test --release --lib mask -- --ignored"]
    fn conversions_modulo_q_are_probing_secure_at_order_2() {
        assert!(secure_mod(bool_to_mod::<3>(), 2, 3, 0).exhaustive);
        secure_mod(bool_to_mod::<3>(), 3, 5, 1 << 16);
        secure_mod(mod_to_bool::<3>(), 4, 3, 1 << 16);
    }

    #[test]
    #[ignore = "a release build: cargo test --release --lib mask -- --ignored"]
    fn mod_to_bool_without_refresh_leaks_at_order_2() {
        leaks_mod(mod_to_bool_unrefreshed::<3>(), 4, 3, 1 << 16);
    }

    /// AND on two maskings computed from the same one: secure in the probing model at these
    /// orders on its own, refreshed or not. A composition of more gadgets may still need the
    /// refresh, which is why the check exists.
    #[test]
    fn and_of_dependent_inputs_is_probing_secure() {
        secure(and_of_dependent::<2>(), 1, 0);
        secure(and_of_dependent::<3>(), 1, 0);
        secure(and_of_refreshed::<3>(), 1, 0);
    }

    #[test]
    #[ignore = "a release build: cargo test --release --lib mask -- --ignored"]
    fn and_of_dependent_inputs_is_probing_secure_at_order_3() {
        secure(and_of_dependent::<4>(), 1, 0);
        secure(and_of_refreshed::<4>(), 1, 0);
    }
}

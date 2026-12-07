//! The gadgets, written once over [`Ring`], the operations on one share.
//!
//! The words of the API implement [`Ring`] with an optimization barrier after every operation, so
//! that the compiler computes each intermediate value as written and cannot reassociate a chain
//! of XORs into one that combines the shares of a secret. The probing check of the tests
//! implements it with a word that records every value it takes, so that the check sees exactly
//! the intermediate values that the code computes.

/// The operations of the gadgets on one share. Every result is a new intermediate value.
pub trait Ring: Copy {
    /// Zero, a constant and not an intermediate value.
    const MASK_ZERO: Self;

    fn mask_xor(self, other: Self) -> Self;
    fn mask_and(self, other: Self) -> Self;
    fn mask_not(self) -> Self;
    /// Addition modulo 2 to the number of bits.
    fn mask_add(self, other: Self) -> Self;
    fn mask_sub(self, other: Self) -> Self;
    fn mask_neg(self) -> Self;
    fn mask_mul(self, other: Self) -> Self;
    /// A shift by a public amount, at most the number of bits, which gives zero.
    fn mask_shl(self, k: u32) -> Self;
    fn mask_shr(self, k: u32) -> Self;
    fn mask_rotl(self, k: u32) -> Self;
    /// The number of bits of a word.
    fn mask_bits() -> u32;
    /// A public value, cut to the number of bits: a constant and not an intermediate value.
    fn mask_public(value: u64) -> Self;
    /// A fresh random word, from words of 64 random bits.
    fn mask_random(rng: &mut impl FnMut() -> u64) -> Self;

    /// [`and`] of two maskings of two shares in assembly, where this crate has it for the type and
    /// the target, reading the shares where they are. `None` elsewhere.
    #[inline(always)]
    fn mask_and2(_: &[Self], _: &[Self], _: &mut impl FnMut() -> u64) -> Option<[Self; 2]> {
        None
    }

    /// [`add_bool`] of two maskings of two shares in assembly, likewise.
    #[inline(always)]
    fn mask_add2(_: &[Self], _: &[Self], _: &mut impl FnMut() -> u64) -> Option<[Self; 2]> {
        None
    }

    /// [`bool_to_arith`] of two shares in assembly, likewise.
    #[inline(always)]
    fn mask_bool_to_arith2(_: &[Self], _: &mut impl FnMut() -> u64) -> Option<[Self; 2]> {
        None
    }

    /// [`arith_to_bool`] of two shares in assembly, likewise.
    #[inline(always)]
    fn mask_arith_to_bool2(_: &[Self], _: &mut impl FnMut() -> u64) -> Option<[Self; 2]> {
        None
    }
}

/// Applies `f` to every share, an operation that is linear for the masking at hand.
#[inline(always)]
pub(crate) fn map<W: Ring, const N: usize>(a: &[W; N], f: impl Fn(W) -> W) -> [W; N] {
    core::array::from_fn(|i| f(a[i]))
}

/// The XOR of two Boolean maskings, share by share.
#[inline(always)]
pub(crate) fn xor<W: Ring, const N: usize>(a: &[W; N], b: &[W; N]) -> [W; N] {
    core::array::from_fn(|i| a[i].mask_xor(b[i]))
}

/// The sum of two arithmetic maskings, share by share.
#[inline(always)]
pub(crate) fn add_arith<W: Ring, const N: usize>(a: &[W; N], b: &[W; N]) -> [W; N] {
    core::array::from_fn(|i| a[i].mask_add(b[i]))
}

/// The difference of two arithmetic maskings, share by share.
#[inline(always)]
pub(crate) fn sub_arith<W: Ring, const N: usize>(a: &[W; N], b: &[W; N]) -> [W; N] {
    core::array::from_fn(|i| a[i].mask_sub(b[i]))
}

/// `x` in `N` Boolean shares: `N - 1` random words and the XOR of `x` with all of them.
#[inline(always)]
pub(crate) fn mask_bool<W: Ring, const N: usize>(x: W, rng: &mut impl FnMut() -> u64) -> [W; N] {
    let mut s = [W::MASK_ZERO; N];
    let mut first = x;
    for share in s.iter_mut().skip(1) {
        *share = W::mask_random(rng);
        first = first.mask_xor(*share);
    }
    s[0] = first;
    s
}

/// `x` in `N` arithmetic shares: `N - 1` random words and `x` minus all of them.
#[inline(always)]
pub(crate) fn mask_arith<W: Ring, const N: usize>(x: W, rng: &mut impl FnMut() -> u64) -> [W; N] {
    let mut s = [W::MASK_ZERO; N];
    let mut first = x;
    for share in s.iter_mut().skip(1) {
        *share = W::mask_random(rng);
        first = first.mask_sub(*share);
    }
    s[0] = first;
    s
}

/// The value of a Boolean masking: the XOR of its shares.
#[inline(always)]
pub(crate) fn unmask_bool<W: Ring, const N: usize>(s: &[W; N]) -> W {
    s[1..].iter().fold(s[0], |acc, &share| acc.mask_xor(share))
}

/// The value of an arithmetic masking: the sum of its shares.
#[inline(always)]
pub(crate) fn unmask_arith<W: Ring, const N: usize>(s: &[W; N]) -> W {
    s[1..].iter().fold(s[0], |acc, &share| acc.mask_add(share))
}

/// The AND of two Boolean maskings by the multiplication of Ishai, Sahai and Wagner (CRYPTO 2003),
/// with a fresh random word for each pair of shares, `N (N - 1) / 2` in all. Each pair adds its
/// random word to the cross products before they meet, `(r ^ a_i b_j) ^ a_j b_i` in that order:
/// `a_i b_j ^ a_j b_i` alone would depend on the secrets.
#[inline(always)]
pub(crate) fn and<W: Ring, const N: usize>(
    a: &[W; N],
    b: &[W; N],
    rng: &mut impl FnMut() -> u64,
) -> [W; N] {
    if N == 2 {
        if let Some(z) = W::mask_and2(a, b, rng) {
            return core::array::from_fn(|i| z[i]);
        }
    }
    let mut z: [W; N] = core::array::from_fn(|i| a[i].mask_and(b[i]));
    for i in 0..N {
        for j in i + 1..N {
            let r = W::mask_random(rng);
            z[i] = z[i].mask_xor(r);
            let cross = r
                .mask_xor(a[i].mask_and(b[j]))
                .mask_xor(a[j].mask_and(b[i]));
            z[j] = z[j].mask_xor(cross);
        }
    }
    z
}

/// New Boolean shares of the same value: a fresh random word added to both shares of each pair,
/// `N (N - 1) / 2` in all, the refresh that Barthe et al. (CCS 2016) show strongly
/// non-interfering. A cheaper refresh with `N - 1` random words does not compose as well.
#[inline(always)]
pub(crate) fn refresh_bool<W: Ring, const N: usize>(
    a: &[W; N],
    rng: &mut impl FnMut() -> u64,
) -> [W; N] {
    let mut z = *a;
    for i in 0..N {
        for j in i + 1..N {
            let r = W::mask_random(rng);
            z[i] = z[i].mask_xor(r);
            z[j] = z[j].mask_xor(r);
        }
    }
    z
}

/// New arithmetic shares of the same value: a fresh random word added to one share and subtracted
/// from the other of each pair.
#[inline(always)]
pub(crate) fn refresh_arith<W: Ring, const N: usize>(
    a: &[W; N],
    rng: &mut impl FnMut() -> u64,
) -> [W; N] {
    let mut z = *a;
    for i in 0..N {
        for j in i + 1..N {
            let r = W::mask_random(rng);
            z[i] = z[i].mask_add(r);
            z[j] = z[j].mask_sub(r);
        }
    }
    z
}

/// `x` alone in the first of `N` Boolean shares, the others zero, then refreshed into a full
/// masking.
#[inline(always)]
pub(crate) fn expand<W: Ring, const N: usize>(x: W, rng: &mut impl FnMut() -> u64) -> [W; N] {
    let mut s = [W::MASK_ZERO; N];
    s[0] = x;
    refresh_bool(&s, rng)
}

/// All ones where the value of a Boolean masking is zero, and zero elsewhere, in Boolean shares.
/// The complement is ANDed with itself rotated by 1, 2, 4 and so on bits, until every bit is the
/// AND of all the bits, with one AND and one refresh for each doubling. The rotated copy takes its
/// refresh first: the AND of a masking with a rotation of the same shares has a cross product, one
/// share ANDed with the other rotated, whose distribution depends on the value, which the probing
/// check finds.
#[inline(always)]
pub(crate) fn is_zero<W: Ring, const N: usize>(
    x: &[W; N],
    rng: &mut impl FnMut() -> u64,
) -> [W; N] {
    let mut y = *x;
    y[0] = y[0].mask_not();
    let mut k = 1;
    while k < W::mask_bits() {
        let rotated = refresh_bool(&map(&y, |s| s.mask_rotl(k)), rng);
        y = and(&y, &rotated, rng);
        k *= 2;
    }
    y
}

/// The sum of two Boolean maskings modulo 2 to the number of bits, by a ripple of carries computed
/// with [`and`], one per bit but the first, in the manner of Coron, Großschädl and Vadnala (CHES
/// 2014). The carries follow `c(j + 1) = x(j) y(j) ^ c(j) (x(j) ^ y(j))`, all bits of a word at
/// once.
#[inline(always)]
pub(crate) fn add_bool<W: Ring, const N: usize>(
    x: &[W; N],
    y: &[W; N],
    rng: &mut impl FnMut() -> u64,
) -> [W; N] {
    if N == 2 {
        if let Some(z) = W::mask_add2(x, y, rng) {
            return core::array::from_fn(|i| z[i]);
        }
    }
    let generate = and(x, y, rng);
    let propagate = xor(x, y);
    // The carries into each bit after one step, from no carries at all: the generated ones.
    let mut carries = map(&generate, |s| s.mask_shl(1));
    for _ in 2..W::mask_bits() {
        let carried = and(&carries, &propagate, rng);
        carries = map(&xor(&carried, &generate), |s| s.mask_shl(1));
    }
    xor(&propagate, &carries)
}

/// Boolean shares of the value of an arithmetic masking: each arithmetic share expanded into a
/// Boolean masking of its own and added with [`add_bool`].
#[inline(always)]
pub(crate) fn arith_to_bool<W: Ring, const N: usize>(
    a: &[W; N],
    rng: &mut impl FnMut() -> u64,
) -> [W; N] {
    if N == 2 {
        if let Some(z) = W::mask_arith_to_bool2(a, rng) {
            return core::array::from_fn(|i| z[i]);
        }
    }
    let mut b = expand(a[0], rng);
    for &share in &a[1..] {
        let y = expand(share, rng);
        b = add_bool(&b, &y, rng);
    }
    b
}

/// Arithmetic shares of the value of a Boolean masking of two shares, by the method of Goubin
/// (CHES 2001), with one random word `g`: `A = ((x0 ^ g) - g) ^ x0 ^ ((x0 ^ g ^ x1) - (g ^ x1))`,
/// so that `x0 ^ x1 = A + x1`, and `x1` itself is the other share.
#[inline(always)]
fn goubin<W: Ring>(x: &[W], rng: &mut impl FnMut() -> u64) -> [W; 2] {
    let g = W::mask_random(rng);
    let t = x[0].mask_xor(g).mask_sub(g).mask_xor(x[0]);
    let g = g.mask_xor(x[1]);
    let a = x[0].mask_xor(g).mask_sub(g).mask_xor(t);
    [a, x[1]]
}

/// Arithmetic shares of the value of a Boolean masking. With two shares, the method of Goubin,
/// in assembly where this crate has it. Otherwise `N - 1` random arithmetic shares,
/// subtracted from the value with [`add_bool`] on Boolean shares, and the difference, refreshed
/// and then combined, as the last share. The difference is masked by the random shares, so it may
/// appear in the clear.
#[inline(always)]
pub(crate) fn bool_to_arith<W: Ring, const N: usize>(
    x: &[W; N],
    rng: &mut impl FnMut() -> u64,
) -> [W; N] {
    if N == 2 {
        let z = W::mask_bool_to_arith2(x, rng).unwrap_or_else(|| goubin(x, rng));
        return core::array::from_fn(|i| z[i]);
    }
    let mut out = [W::MASK_ZERO; N];
    let mut b = *x;
    for share in out.iter_mut().skip(1) {
        *share = W::mask_random(rng);
        let y = expand(share.mask_neg(), rng);
        b = add_bool(&b, &y, rng);
    }
    let b = refresh_bool(&b, rng);
    out[0] = unmask_bool(&b);
    out
}

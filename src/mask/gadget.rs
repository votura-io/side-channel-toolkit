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
    /// The word cut to 64 bits: a conversion and not an intermediate value.
    fn mask_to_u64(self) -> u64;

    /// [`and`] of two maskings of two shares in assembly, where this crate has it for the type and
    /// the target: it reads the shares where they are, writes the result into `out`, and returns
    /// true. Elsewhere it does nothing and returns false.
    #[inline(always)]
    fn mask_and2(_: &[Self], _: &[Self], _: &mut impl FnMut() -> u64, _: &mut [Self]) -> bool {
        false
    }

    /// [`and`] of two maskings of three shares in assembly, likewise.
    #[inline(always)]
    fn mask_and3(_: &[Self], _: &[Self], _: &mut impl FnMut() -> u64, _: &mut [Self]) -> bool {
        false
    }

    /// [`add_bool`] of two maskings of two shares in assembly, likewise.
    #[inline(always)]
    fn mask_add2(_: &[Self], _: &[Self], _: &mut impl FnMut() -> u64, _: &mut [Self]) -> bool {
        false
    }

    /// [`add_bool`] of two maskings of three shares in assembly, likewise.
    #[inline(always)]
    fn mask_add3(_: &[Self], _: &[Self], _: &mut impl FnMut() -> u64, _: &mut [Self]) -> bool {
        false
    }

    /// [`bool_to_arith`] of two shares in assembly, likewise.
    #[inline(always)]
    fn mask_bool_to_arith2(_: &[Self], _: &mut impl FnMut() -> u64, _: &mut [Self]) -> bool {
        false
    }

    /// [`arith_to_bool`] of two shares in assembly, likewise.
    #[inline(always)]
    fn mask_arith_to_bool2(_: &[Self], _: &mut impl FnMut() -> u64, _: &mut [Self]) -> bool {
        false
    }

    /// The last step of [`add_mod_bool`] with two shares in assembly, likewise: `t ^ ((s ^ t) & m)`
    /// for the sign `m` of `t` spread over the word, refreshed with one random word, by the AND
    /// with another.
    #[inline(always)]
    fn mask_select_sign2(
        _: &[Self],
        _: &[Self],
        _: &mut impl FnMut() -> u64,
        _: &mut [Self],
    ) -> bool {
        false
    }
}

/// The operations of the gadgets modulo `q` on one share, a value in `0..q`. Every result is a new
/// intermediate value.
pub(crate) trait Zq: Copy {
    /// The Boolean word that holds a value modulo `q`, in the conversions.
    type Word: Ring;

    /// Zero and one, constants and not intermediate values.
    const ZQ_ZERO: Self;
    const ZQ_ONE: Self;

    fn zq_add(self, other: Self) -> Self;
    fn zq_sub(self, other: Self) -> Self;
    fn zq_mul(self, other: Self) -> Self;
    /// A fresh random value, from words of 64 random bits.
    fn zq_random(rng: &mut impl FnMut() -> u64) -> Self;
    /// The value of a word that is 0 or 1: a conversion and not an intermediate value.
    fn zq_from_bit<W: Ring>(bit: W) -> Self;
    /// The value as a Boolean word: a conversion and not an intermediate value.
    fn zq_to_word(self) -> Self::Word;
    /// The modulus `q`.
    fn zq_modulus() -> u64;

    /// [`mul_mod`] of two maskings of two shares in assembly, where this crate has it for the
    /// type and the target: it reads the shares where they are, writes the result into `out`, and
    /// returns true. Elsewhere it does nothing and returns false.
    #[inline(always)]
    fn zq_mul2(_: &[Self], _: &[Self], _: &mut impl FnMut() -> u64, _: &mut [Self]) -> bool {
        false
    }

    /// [`mul_mod`] of two maskings of three shares in assembly, likewise.
    #[inline(always)]
    fn zq_mul3(_: &[Self], _: &[Self], _: &mut impl FnMut() -> u64, _: &mut [Self]) -> bool {
        false
    }

    /// The share expanded into three Boolean shares, in assembly where the type has it: the
    /// share read where it is, so that no register holds two shares of one secret in turn.
    #[inline(always)]
    fn zq_expand3(_: &Self, _: &mut impl FnMut() -> u64, _: &mut [Self::Word]) -> bool {
        false
    }

    /// [`mod_to_bool`] of two shares in assembly, likewise.
    #[inline(always)]
    fn zq_to_bool2(_: &[Self], _: &mut impl FnMut() -> u64, _: &mut [Self::Word]) -> bool {
        false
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
    let mut z = [W::MASK_ZERO; N];
    and_into(a, b, rng, &mut z);
    z
}

/// [`and`], into `out`: in assembly, where the type and the target have it, the shares go from
/// where they are to where `out` is without a copy.
#[inline(always)]
pub(crate) fn and_into<W: Ring, const N: usize>(
    a: &[W; N],
    b: &[W; N],
    rng: &mut impl FnMut() -> u64,
    out: &mut [W; N],
) {
    if N == 2 && W::mask_and2(a, b, rng, out) || N == 3 && W::mask_and3(a, b, rng, out) {
        return;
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
    *out = z;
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
    let mut z = [W::MASK_ZERO; N];
    add_bool_into(x, y, rng, &mut z);
    z
}

/// [`add_bool`], into `out`, as [`and_into`].
#[inline(always)]
pub(crate) fn add_bool_into<W: Ring, const N: usize>(
    x: &[W; N],
    y: &[W; N],
    rng: &mut impl FnMut() -> u64,
    out: &mut [W; N],
) {
    if N == 2 && W::mask_add2(x, y, rng, out) || N == 3 && W::mask_add3(x, y, rng, out) {
        return;
    }
    let generate = and(x, y, rng);
    let propagate = xor(x, y);
    // The carries into each bit after one step, from no carries at all: the generated ones.
    let mut carries = map(&generate, |s| s.mask_shl(1));
    for _ in 2..W::mask_bits() {
        let carried = and(&carries, &propagate, rng);
        carries = map(&xor(&carried, &generate), |s| s.mask_shl(1));
    }
    *out = xor(&propagate, &carries);
}

/// Boolean shares of the value of an arithmetic masking: each arithmetic share expanded into a
/// Boolean masking of its own and added with [`add_bool`].
#[inline(always)]
pub(crate) fn arith_to_bool<W: Ring, const N: usize>(
    a: &[W; N],
    rng: &mut impl FnMut() -> u64,
) -> [W; N] {
    let mut z = [W::MASK_ZERO; N];
    arith_to_bool_into(a, rng, &mut z);
    z
}

/// [`arith_to_bool`], into `out`, as [`and_into`].
#[inline(always)]
pub(crate) fn arith_to_bool_into<W: Ring, const N: usize>(
    a: &[W; N],
    rng: &mut impl FnMut() -> u64,
    out: &mut [W; N],
) {
    if N == 2 && W::mask_arith_to_bool2(a, rng, out) {
        return;
    }
    let mut b = expand(a[0], rng);
    for &share in &a[1..] {
        let y = expand(share, rng);
        b = add_bool(&b, &y, rng);
    }
    *out = b;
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
    let mut z = [W::MASK_ZERO; N];
    bool_to_arith_into(x, rng, &mut z);
    z
}

/// [`bool_to_arith`], into `out`, as [`and_into`].
#[inline(always)]
pub(crate) fn bool_to_arith_into<W: Ring, const N: usize>(
    x: &[W; N],
    rng: &mut impl FnMut() -> u64,
    out: &mut [W; N],
) {
    if N == 2 {
        if !W::mask_bool_to_arith2(x, rng, out) {
            let z = goubin(x, rng);
            out[0] = z[0];
            out[1] = z[1];
        }
        return;
    }
    // Each sum goes into a buffer of its own, the first reading `x` where it is: a copy of a
    // masking moves its shares one after the other, which a bus that keeps its last value shows.
    // The passes are counted over constant bounds, so that every buffer has a fixed place: two
    // buffers that traded places by their references left Rust 1.85 a loop whose pointer
    // ct-asmcheck cannot follow.
    let mut sums = [[W::MASK_ZERO; N]; N];
    out[1] = W::mask_random(rng);
    let y = expand(out[1].mask_neg(), rng);
    add_bool_into(x, &y, rng, &mut sums[1]);
    for k in 2..N {
        out[k] = W::mask_random(rng);
        let y = expand(out[k].mask_neg(), rng);
        let (done, rest) = sums.split_at_mut(k);
        add_bool_into(&done[k - 1], &y, rng, &mut rest[0]);
    }
    let sum = refresh_bool(&sums[N - 1], rng);
    out[0] = unmask_bool(&sum);
}

/// `x` in `N` shares modulo `q`: `N - 1` random values and `x` minus all of them.
#[inline(always)]
pub(crate) fn mask_mod<F: Zq, const N: usize>(x: F, rng: &mut impl FnMut() -> u64) -> [F; N] {
    let mut s = [F::ZQ_ZERO; N];
    let mut first = x;
    for share in s.iter_mut().skip(1) {
        *share = F::zq_random(rng);
        first = first.zq_sub(*share);
    }
    s[0] = first;
    s
}

/// The value of a masking modulo `q`: the sum of its shares.
#[inline(always)]
pub(crate) fn unmask_mod<F: Zq, const N: usize>(s: &[F; N]) -> F {
    s[1..].iter().fold(s[0], |acc, &share| acc.zq_add(share))
}

/// New shares modulo `q` of the same value: a fresh random value added to one share and
/// subtracted from the other of each pair, `N (N - 1) / 2` in all.
#[inline(always)]
pub(crate) fn refresh_mod<F: Zq, const N: usize>(
    a: &[F; N],
    rng: &mut impl FnMut() -> u64,
) -> [F; N] {
    let mut z = *a;
    for i in 0..N {
        for j in i + 1..N {
            let r = F::zq_random(rng);
            z[i] = z[i].zq_add(r);
            z[j] = z[j].zq_sub(r);
        }
    }
    z
}

/// The product of two maskings modulo `q` by the multiplication of Ishai, Sahai and Wagner, as
/// [`and`] for Boolean shares: a fresh random value for each pair of shares, which the cross
/// products take before they meet, `(r + a_i b_j) + a_j b_i` in that order.
#[inline(always)]
pub(crate) fn mul_mod<F: Zq, const N: usize>(
    a: &[F; N],
    b: &[F; N],
    rng: &mut impl FnMut() -> u64,
) -> [F; N] {
    let mut z = [F::ZQ_ZERO; N];
    mul_mod_into(a, b, rng, &mut z);
    z
}

/// [`mul_mod`], into `out`, as [`and_into`].
#[inline(always)]
pub(crate) fn mul_mod_into<F: Zq, const N: usize>(
    a: &[F; N],
    b: &[F; N],
    rng: &mut impl FnMut() -> u64,
    out: &mut [F; N],
) {
    if N == 2 && F::zq_mul2(a, b, rng, out) || N == 3 && F::zq_mul3(a, b, rng, out) {
        return;
    }
    let mut z: [F; N] = core::array::from_fn(|i| a[i].zq_mul(b[i]));
    for i in 0..N {
        for j in i + 1..N {
            let r = F::zq_random(rng);
            z[i] = z[i].zq_sub(r);
            let cross = r.zq_add(a[i].zq_mul(b[j])).zq_add(a[j].zq_mul(b[i]));
            z[j] = z[j].zq_add(cross);
        }
    }
    *out = z;
}

/// Shares modulo `q` of a bit in `N` Boolean shares, each a word that is 0 or 1, one share at a
/// time. With shares `a` of the bits up to `i - 1`, XORed, and a zero share at `i`, the shares
/// up to `i` are refreshed, then each multiplied by `1 - 2 b_i`, and `b_i` added to the last:
/// `B ^ b = b + (1 - 2 b) B` for bits. Without the refresh, the first product shows the first
/// share with a sign that depends on the second, which the probing check finds.
#[inline(always)]
pub(crate) fn bit_to_mod<W: Ring, F: Zq, const N: usize>(
    bits: &[W; N],
    rng: &mut impl FnMut() -> u64,
) -> [F; N] {
    let mut a = [F::ZQ_ZERO; N];
    a[0] = F::zq_from_bit(bits[0]);
    for i in 1..N {
        for j in 0..=i {
            for k in j + 1..=i {
                let r = F::zq_random(rng);
                a[j] = a[j].zq_add(r);
                a[k] = a[k].zq_sub(r);
            }
        }
        let b = F::zq_from_bit(bits[i]);
        let sign = F::ZQ_ONE.zq_sub(b.zq_add(b));
        for share in a[..=i].iter_mut() {
            *share = share.zq_mul(sign);
        }
        a[i] = a[i].zq_add(b);
    }
    a
}

/// Shares modulo `q` of the value of a Boolean masking, whatever its word: each bit converted by
/// [`bit_to_mod`], from the highest, and the shares doubled before each next bit is added, so
/// that the result is the value of the whole word modulo `q`.
#[inline(always)]
pub(crate) fn bool_to_mod<W: Ring, F: Zq, const N: usize>(
    x: &[W; N],
    rng: &mut impl FnMut() -> u64,
) -> [F; N] {
    let one = W::mask_public(1);
    let top = W::mask_bits() - 1;
    let bit = |j: u32| map(x, |s| s.mask_shr(j).mask_and(one));
    let mut acc = bit_to_mod::<W, F, N>(&bit(top), rng);
    for j in (0..top).rev() {
        let next = bit_to_mod::<W, F, N>(&bit(j), rng);
        acc = core::array::from_fn(|i| acc[i].zq_add(acc[i]).zq_add(next[i]));
    }
    acc
}

/// The sum modulo `q` of two Boolean maskings of values below `q`, where `q` is at most 2 to the
/// number of bits minus 2: the sum `s` by [`add_bool`], then `t = s - q`, negative exactly where
/// `s` is below `q`, and `s` there, else `t`, chosen by an AND with the sign of `t` spread over
/// the word, refreshed, since it comes from the same shares as the other input of the AND.
#[inline(always)]
pub(crate) fn add_mod_bool<W: Ring, const N: usize>(
    x: &[W; N],
    y: &[W; N],
    q: u64,
    rng: &mut impl FnMut() -> u64,
) -> [W; N] {
    let s = add_bool(x, y, rng);
    let mut minus_q = [W::MASK_ZERO; N];
    minus_q[0] = W::mask_public(0u64.wrapping_sub(q));
    let t = add_bool(&s, &minus_q, rng);
    if N == 2 {
        let mut z = [W::MASK_ZERO; N];
        if W::mask_select_sign2(&s, &t, rng, &mut z) {
            return z;
        }
    }
    let top = W::mask_bits() - 1;
    let negative = refresh_bool(&map(&t, |w| w.mask_shr(top).mask_neg()), rng);
    let keep = and(&xor(&s, &t), &negative, rng);
    xor(&t, &keep)
}

/// Boolean shares of the value of a masking modulo `q`: each share expanded into a Boolean
/// masking of its own and added with [`add_mod_bool`].
#[inline(always)]
pub(crate) fn mod_to_bool<F: Zq, const N: usize>(
    a: &[F; N],
    rng: &mut impl FnMut() -> u64,
) -> [F::Word; N] {
    let mut z = [<F::Word as Ring>::MASK_ZERO; N];
    mod_to_bool_into(a, rng, &mut z);
    z
}

/// [`mod_to_bool`], into `out`, as [`and_into`].
#[inline(always)]
pub(crate) fn mod_to_bool_into<F: Zq, const N: usize>(
    a: &[F; N],
    rng: &mut impl FnMut() -> u64,
    out: &mut [F::Word; N],
) {
    if N == 2 && F::zq_to_bool2(a, rng, out) {
        return;
    }
    let q = F::zq_modulus();
    let mut b = expand_share(&a[0], rng);
    for share in &a[1..] {
        let y = expand_share(share, rng);
        b = add_mod_bool(&b, &y, q, rng);
    }
    *out = b;
}

/// A share modulo `q` expanded into a Boolean masking of its own, with three shares in assembly
/// where the type has it ([`Zq::zq_expand3`]).
#[inline(always)]
fn expand_share<F: Zq, const N: usize>(share: &F, rng: &mut impl FnMut() -> u64) -> [F::Word; N] {
    let mut z = [<F::Word as Ring>::MASK_ZERO; N];
    if N == 3 && F::zq_expand3(share, rng, &mut z) {
        return z;
    }
    expand(share.zq_to_word(), rng)
}

//! Masking modulo `Q`, for lattice schemes: [`Modular`], and the residues its gadgets run on.

use super::gadget::{self, Ring, Zq};
use super::{Boolean, Word};
use crate::barrier;

/// A value in `0..Q`, a share of a [`Modular`] masking. Every operation runs without a branch,
/// and its result goes through the barrier, as the words of `Boolean` do.
#[derive(Clone, Copy)]
#[repr(transparent)]
pub(crate) struct Residue<const Q: u32>(pub(crate) u32);

impl<const Q: u32> Residue<Q> {
    /// The bits of `Q`: `2^(BITS - 1) <= Q < 2^BITS`.
    pub(crate) const BITS: u32 = 32 - Q.leading_zeros();
    /// [`Self::reduce`] takes values below 2^K: every `u32`, and the products of two residues,
    /// which are below `Q^2`.
    const K: u32 = if 2 * Self::BITS > 32 {
        2 * Self::BITS
    } else {
        32
    };
    /// `floor(2^K / Q)`, at most `2^(K - BITS + 1)`, which is at most 2^31.
    pub(crate) const MU: u64 = (1u64 << Self::K) / Q as u64;
    pub(crate) const SHIFT: u32 = Self::K - Self::BITS + 1;

    /// `x` modulo `Q`, for `x` below 2^K, by the reduction of Barrett (CRYPTO 1986) in base 2.
    /// The quotient estimate `((x >> (BITS - 1)) MU) >> SHIFT` is at most the quotient and at
    /// least the quotient minus 2, so the rest is below `3 Q`, and two subtractions of `Q` where
    /// it is at least `Q` bring it below `Q`. Every product is of two words below 2^32.
    #[inline(always)]
    pub(crate) fn reduce(x: u64) -> u32 {
        let q1 = (x >> (Self::BITS - 1)) as u32;
        let q3 = ((u64::from(q1) * Self::MU) >> Self::SHIFT) as u32;
        let r = (x as u32).wrapping_sub(q3.wrapping_mul(Q));
        Self::fold(Self::fold(r))
    }

    /// `r - Q` where `r` is at least `Q`, else `r`, for `r` below `3 Q`. `r - Q` is then above
    /// `-2^31` and below `2^31`, so its sign says which: spread over the word, behind the barrier
    /// so that the compiler does not turn it into a branch, it selects the `Q` to add back.
    #[inline(always)]
    fn fold(r: u32) -> u32 {
        let t = r.wrapping_sub(Q);
        let below = barrier::u32(0u32.wrapping_sub(t >> 31));
        t.wrapping_add(Q & below)
    }

    /// `value` modulo `Q`, without a branch.
    #[inline(always)]
    pub(crate) fn of(value: u32) -> Self {
        let mut out = 0;
        Self::reduce_into(&value, &mut out);
        Residue(out)
    }

    /// The word at `x` modulo `Q`, into `out`: in assembly on 32-bit Arm and RV32, which reads the
    /// word where it is, so that the reductions of two shares meet in no register.
    #[inline(always)]
    fn reduce_into(x: &u32, out: &mut u32) {
        if !super::arm::mod_reduce::<Q>(x, out) && !super::riscv::mod_reduce::<Q>(x, out) {
            *out = barrier::u32(Self::reduce(u64::from(*x)));
        }
    }

    /// The residues as the words they are.
    #[inline(always)]
    fn words(residues: &[Self]) -> &[u32] {
        // SAFETY: `Residue` is a `u32`, by `repr(transparent)`.
        unsafe { core::slice::from_raw_parts(residues.as_ptr().cast::<u32>(), residues.len()) }
    }

    /// The residues as the words they are, for the assembly to write values modulo `Q` into.
    #[inline(always)]
    fn words_mut(residues: &mut [Self]) -> &mut [u32] {
        // SAFETY: as in `words`.
        unsafe {
            core::slice::from_raw_parts_mut(residues.as_mut_ptr().cast::<u32>(), residues.len())
        }
    }
}

impl<const Q: u32> Zq for Residue<Q> {
    type Word = u32;

    const ZQ_ZERO: Self = Residue(0);
    const ZQ_ONE: Self = Residue(1);

    #[inline(always)]
    fn zq_add(self, other: Self) -> Self {
        Residue(barrier::u32(Self::fold(self.0.wrapping_add(other.0))))
    }

    #[inline(always)]
    fn zq_sub(self, other: Self) -> Self {
        let d = self.0.wrapping_sub(other.0);
        let negative = barrier::u32(0u32.wrapping_sub(d >> 31));
        Residue(barrier::u32(d.wrapping_add(Q & negative)))
    }

    #[inline(always)]
    fn zq_mul(self, other: Self) -> Self {
        Residue(barrier::u32(Self::reduce(
            u64::from(self.0) * u64::from(other.0),
        )))
    }

    /// `floor(w Q / 2^64)` for a random 64-bit word `w`, from two products of 32-bit words: each
    /// value comes from `floor(2^64 / Q)` or one more of the words, so the distribution is at most
    /// `Q / 2^66` from uniform in statistical distance.
    #[inline(always)]
    fn zq_random(rng: &mut impl FnMut() -> u64) -> Self {
        let w = rng();
        let (high, low) = ((w >> 32) as u32, w as u32);
        let carry = (u64::from(low) * u64::from(Q)) >> 32;
        Residue(barrier::u32(
            ((u64::from(high) * u64::from(Q) + carry) >> 32) as u32,
        ))
    }

    #[inline(always)]
    fn zq_from_bit<W: Ring>(bit: W) -> Self {
        Residue(bit.mask_to_u64() as u32)
    }

    #[inline(always)]
    fn zq_to_word(self) -> u32 {
        self.0
    }

    #[inline(always)]
    fn zq_modulus() -> u64 {
        u64::from(Q)
    }

    #[inline(always)]
    fn zq_mul2(a: &[Self], b: &[Self], rng: &mut impl FnMut() -> u64, out: &mut [Self]) -> bool {
        let (a, b, out) = (Self::words(a), Self::words(b), Self::words_mut(out));
        super::arm::mod_mul::<Q>(a, b, rng, out) || super::riscv::mod_mul::<Q>(a, b, rng, out)
    }

    #[inline(always)]
    fn zq_mul3(a: &[Self], b: &[Self], rng: &mut impl FnMut() -> u64, out: &mut [Self]) -> bool {
        let (a, b, out) = (Self::words(a), Self::words(b), Self::words_mut(out));
        super::arm::mod_mul3::<Q>(a, b, rng, out) || super::riscv::mod_mul3::<Q>(a, b, rng, out)
    }

    #[inline(always)]
    fn zq_expand3(share: &Self, rng: &mut impl FnMut() -> u64, out: &mut [u32]) -> bool {
        super::arm::expand3(&share.0, rng, out) || super::riscv::expand3(&share.0, rng, out)
    }

    #[inline(always)]
    fn zq_to_bool2(a: &[Self], rng: &mut impl FnMut() -> u64, out: &mut [u32]) -> bool {
        super::arm::mod_to_bool::<Q>(Self::words(a), rng, out)
            || super::riscv::mod_to_bool::<Q>(Self::words(a), rng, out)
    }
}

/// Fails to compile for fewer than two shares, or a modulus below 2 or from 2^30 on.
macro_rules! valid {
    () => {
        const {
            assert!(N >= 2, "a masking needs at least two shares");
            assert!(
                Q >= 2 && Q < 1 << 30,
                "the modulus of a masking is at least 2 and below 2^30"
            );
        }
    };
}

/// A secret modulo `Q` in `N` shares in `0..Q`, whose sum modulo `Q` is the secret: the masking
/// of lattice schemes, with `Q` such as 3329 (ML-KEM), 8380417 (ML-DSA) or 12289 (Falcon), from 2
/// up to 2^30. See [the module](super).
#[repr(transparent)]
pub struct Modular<const Q: u32, const N: usize> {
    shares: [u32; N],
}

impl<const Q: u32, const N: usize> Modular<Q, N> {
    #[inline(always)]
    fn of(shares: [Residue<Q>; N]) -> Self {
        valid!();
        Self {
            shares: shares.map(|s| s.0),
        }
    }

    #[inline(always)]
    fn residues(&self) -> [Residue<Q>; N] {
        self.shares.map(Residue)
    }

    /// The shares as residues, where they are.
    #[inline(always)]
    fn as_residues(&self) -> &[Residue<Q>; N] {
        // SAFETY: `Residue` is a `u32`, by `repr(transparent)`, and the shares are in `0..Q`.
        unsafe { &*core::ptr::from_ref(&self.shares).cast::<[Residue<Q>; N]>() }
    }

    /// The shares as residues, where they are, to write values modulo `Q` into.
    #[inline(always)]
    fn as_residues_mut(&mut self) -> &mut [Residue<Q>; N] {
        // SAFETY: as in `as_residues`.
        unsafe { &mut *core::ptr::from_mut(&mut self.shares).cast::<[Residue<Q>; N]>() }
    }

    /// Masks `secret` modulo `Q` with `N - 1` random values from `rng`.
    #[inline]
    pub fn mask(secret: u32, rng: &mut impl FnMut() -> u64) -> Self {
        Self::of(gadget::mask_mod(Residue::of(secret), rng))
    }

    /// The masking that these shares make, each taken modulo `Q`, such as shares from another
    /// masked implementation.
    #[cfg_attr(target_arch = "arm", inline(never))]
    #[cfg_attr(not(target_arch = "arm"), inline)]
    pub fn from_shares(shares: [u32; N]) -> Self {
        valid!();
        // Each share reduced into its place, with no copy of the shares after: a copy may move
        // both through one register. On 32-bit Arm the function stays out of line, so that the
        // caller gets the masking where it wants it rather than a copy in its own frame, which
        // the simulation found moved through one register on the Cortex-M0.
        let mut masking = Self { shares: [0; N] };
        for (share, out) in shares.iter().zip(masking.shares.iter_mut()) {
            Residue::<Q>::reduce_into(share, out);
        }
        masking
    }

    /// The masking that the shares at `shares` make, where they are: without the copy of
    /// [`from_shares`](Self::from_shares), which on a bus that keeps its last value carries one
    /// share right after the other (see [the module](super#on-a-bus)). The shares must be in
    /// `0..Q`, as those of a masking modulo `Q` are: this takes them as they are, and shares at
    /// `Q` or above make the results wrong, though nothing worse.
    #[inline]
    pub fn from_shares_ref(shares: &[u32; N]) -> &Self {
        valid!();
        debug_assert!(shares.iter().all(|&s| s < Q), "shares in 0..Q");
        // SAFETY: the type is `repr(transparent)` over its array of shares, which `shares` is.
        unsafe { &*core::ptr::from_ref(shares).cast::<Self>() }
    }

    /// The masking that the shares at `shares` make, where they are, for a method that ends in
    /// `_into` to write its result into without a copy. As an input its shares must be in `0..Q`,
    /// as for [`from_shares_ref`](Self::from_shares_ref).
    #[inline]
    pub fn from_shares_mut(shares: &mut [u32; N]) -> &mut Self {
        valid!();
        // SAFETY: as in `from_shares_ref`.
        unsafe { &mut *core::ptr::from_mut(shares).cast::<Self>() }
    }

    /// The shares, each in `0..Q`.
    #[inline]
    pub fn shares(&self) -> &[u32; N] {
        &self.shares
    }

    /// The secret in the clear, in `0..Q`: the sum of the shares modulo `Q`. Call it only where
    /// the code reveals the secret anyway, such as on a result that it is about to publish.
    #[inline]
    pub fn unmask(&self) -> u32 {
        gadget::unmask_mod(&self.residues()).0
    }

    /// The shares of `x` and `y` added, or with `SUB` subtracted, share by share, into `out`: in
    /// assembly on 32-bit Arm and RV32, which reads each share where it is and writes each result
    /// into its place. Each operation builds its result in the one masking it returns, since the
    /// compiler moved a masking from one place to another through one register on the Cortex-M0.
    #[inline(always)]
    fn add_sub_into<const SUB: bool>(x: &[u32; N], y: &[u32; N], out: &mut [u32; N]) {
        for ((a, b), z) in x.iter().zip(y).zip(out.iter_mut()) {
            if !super::arm::mod_add::<Q, SUB>(a, b, z) && !super::riscv::mod_add::<Q, SUB>(a, b, z)
            {
                let (a, b) = (Residue::<Q>(*a), Residue::<Q>(*b));
                *z = if SUB { a.zq_sub(b) } else { a.zq_add(b) }.0;
            }
        }
    }

    /// The sum of two secrets modulo `Q`, share by share.
    #[cfg_attr(target_arch = "arm", inline(never))]
    #[cfg_attr(not(target_arch = "arm"), inline)]
    pub fn add(&self, other: &Self) -> Self {
        let mut out = Self { shares: [0; N] };
        self.add_into(other, &mut out);
        out
    }

    /// [`add`](Self::add), into `out`: on 32-bit Arm and RV32 the assembly reads each share where
    /// it is and writes each result where `out` is, with no copy between.
    #[inline]
    pub fn add_into(&self, other: &Self, out: &mut Self) {
        Self::add_sub_into::<false>(&self.shares, &other.shares, &mut out.shares);
    }

    /// The difference of two secrets modulo `Q`, share by share.
    #[cfg_attr(target_arch = "arm", inline(never))]
    #[cfg_attr(not(target_arch = "arm"), inline)]
    pub fn sub(&self, other: &Self) -> Self {
        let mut out = Self { shares: [0; N] };
        self.sub_into(other, &mut out);
        out
    }

    /// [`sub`](Self::sub), into `out`, as [`add_into`](Self::add_into).
    #[inline]
    pub fn sub_into(&self, other: &Self, out: &mut Self) {
        Self::add_sub_into::<true>(&self.shares, &other.shares, &mut out.shares);
    }

    /// The negation modulo `Q`, share by share.
    #[cfg_attr(target_arch = "arm", inline(never))]
    #[cfg_attr(not(target_arch = "arm"), inline)]
    pub fn neg(&self) -> Self {
        let mut out = Self { shares: [0; N] };
        self.neg_into(&mut out);
        out
    }

    /// [`neg`](Self::neg), into `out`, as [`add_into`](Self::add_into).
    #[inline]
    pub fn neg_into(&self, out: &mut Self) {
        Self::add_sub_into::<true>(&[0; N], &self.shares, &mut out.shares);
    }

    /// The sum with a public value modulo `Q`, which goes into the first share.
    #[cfg_attr(target_arch = "arm", inline(never))]
    #[cfg_attr(not(target_arch = "arm"), inline)]
    pub fn add_public(&self, value: u32) -> Self {
        let mut out = Self { shares: [0; N] };
        self.add_public_into(value, &mut out);
        out
    }

    /// [`add_public`](Self::add_public), into `out`, as [`add_into`](Self::add_into).
    #[inline]
    pub fn add_public_into(&self, value: u32, out: &mut Self) {
        let mut public = [0; N];
        public[0] = Residue::<Q>::of(value).0;
        Self::add_sub_into::<false>(&self.shares, &public, &mut out.shares);
    }

    /// The product with a public value modulo `Q`, share by share.
    #[cfg_attr(target_arch = "arm", inline(never))]
    #[cfg_attr(not(target_arch = "arm"), inline)]
    pub fn mul_public(&self, value: u32) -> Self {
        let mut product = Self { shares: [0; N] };
        self.mul_public_into(value, &mut product);
        product
    }

    /// [`mul_public`](Self::mul_public), into `out`, as [`add_into`](Self::add_into).
    #[inline]
    pub fn mul_public_into(&self, value: u32, out: &mut Self) {
        let c = Residue::<Q>::of(value);
        // Each product into its place, as in `from_shares`.
        for (share, out) in self.shares.iter().zip(out.shares.iter_mut()) {
            if !super::arm::mod_mul_public::<Q>(share, c.0, out)
                && !super::riscv::mod_mul_public::<Q>(share, c.0, out)
            {
                *out = Residue::<Q>(*share).zq_mul(c).0;
            }
        }
    }

    /// The product of two secrets modulo `Q`, with `N (N - 1) / 2` random values.
    #[inline]
    pub fn mul(&self, other: &Self, rng: &mut impl FnMut() -> u64) -> Self {
        Self::of(gadget::mul_mod(&self.residues(), &other.residues(), rng))
    }

    /// [`mul`](Self::mul), into `out`: with two or three shares on 32-bit Arm and RV32 the
    /// assembly reads the shares where they are and writes the result where `out` is, with no
    /// copy between.
    #[inline]
    pub fn mul_into(&self, other: &Self, rng: &mut impl FnMut() -> u64, out: &mut Self) {
        gadget::mul_mod_into(
            self.as_residues(),
            other.as_residues(),
            rng,
            out.as_residues_mut(),
        );
    }

    /// New shares of the same secret, with `N (N - 1) / 2` random values.
    #[cfg_attr(target_arch = "arm", inline(never))]
    #[cfg_attr(not(target_arch = "arm"), inline)]
    pub fn refresh(&self, rng: &mut impl FnMut() -> u64) -> Self {
        let mut out = Self { shares: [0; N] };
        self.refresh_into(rng, &mut out);
        out
    }

    /// [`refresh`](Self::refresh), into `out`, as [`add_into`](Self::add_into).
    #[inline]
    pub fn refresh_into(&self, rng: &mut impl FnMut() -> u64, out: &mut Self) {
        if !(super::arm::ASM || super::riscv::ASM) {
            *out = Self::of(gadget::refresh_mod(&self.residues(), rng));
            return;
        }
        // In assembly, `gadget::refresh_mod` on the shares where they are: a copy of each into
        // its place, then each pair's random value added to one and subtracted from the other.
        Self::add_sub_into::<false>(&self.shares, &[0; N], &mut out.shares);
        for i in 0..N {
            for j in i + 1..N {
                let r = Residue::<Q>::zq_random(rng).0;
                let (head, tail) = out.shares.split_at_mut(j);
                if !super::arm::mod_add_in_place::<Q, false>(&mut head[i], &r) {
                    super::riscv::mod_add_in_place::<Q, false>(&mut head[i], &r);
                }
                if !super::arm::mod_add_in_place::<Q, true>(&mut tail[0], &r) {
                    super::riscv::mod_add_in_place::<Q, true>(&mut tail[0], &r);
                }
            }
        }
    }

    /// Boolean shares of the same secret, in `0..Q`.
    #[inline]
    pub fn to_boolean(&self, rng: &mut impl FnMut() -> u64) -> Boolean<u32, N> {
        Boolean::from_shares(gadget::mod_to_bool(&self.residues(), rng))
    }

    /// [`to_boolean`](Self::to_boolean), into `out`, as [`mul_into`](Self::mul_into).
    #[inline]
    pub fn to_boolean_into(&self, rng: &mut impl FnMut() -> u64, out: &mut Boolean<u32, N>) {
        gadget::mod_to_bool_into(self.as_residues(), rng, &mut out.shares);
    }
}

impl<T: Word, const N: usize> Boolean<T, N> {
    /// Shares modulo `Q` of the secret modulo `Q`. Each bit of the word costs a conversion, so a
    /// secret below 2^12 converts faster from a `u16` than from a `u32`.
    #[cfg_attr(target_arch = "arm", inline(never))]
    #[cfg_attr(not(target_arch = "arm"), inline)]
    pub fn to_modular<const Q: u32>(&self, rng: &mut impl FnMut() -> u64) -> Modular<Q, N> {
        let mut out = Modular::<Q, N> { shares: [0; N] };
        self.to_modular_into(rng, &mut out);
        out
    }

    /// [`to_modular`](Self::to_modular), into `out`: with two or three shares on 32-bit Arm and
    /// RV32 the assembly reads the shares where they are and writes the result where `out` is,
    /// with no copy between.
    #[inline]
    pub fn to_modular_into<const Q: u32>(
        &self,
        rng: &mut impl FnMut() -> u64,
        out: &mut Modular<Q, N>,
    ) {
        if N == 2 && (super::arm::ASM || super::riscv::ASM) {
            // On 32-bit Arm and RV32, each bit in assembly, `gadget::bool_to_mod` with two shares:
            // the bytes of each share that hold the bit are read where they are, and the shares
            // modulo `Q` grow in their places, from zero.
            out.shares = [0; N];
            let size = core::mem::size_of::<T>();
            let share0 = self.shares.as_ptr().cast::<u8>();
            for j in (0..T::mask_bits()).rev() {
                let byte = (j / 8) as usize;
                let byte = if cfg!(target_endian = "little") {
                    byte
                } else {
                    size - 1 - byte
                };
                let r = Residue::<Q>::zq_random(rng).0;
                // SAFETY: `byte` is below the size of a share, and the shares are two words of
                // `T` in a row, so both bytes are in `self.shares`, and `out.shares` has two words.
                unsafe {
                    let (x0, x1) = (share0.add(byte), share0.add(size + byte));
                    let acc = out.shares.as_mut_ptr();
                    if !super::arm::bit_to_mod_step::<Q>(x0, x1, j % 8, r, acc) {
                        super::riscv::bit_to_mod_step::<Q>(x0, x1, j % 8, r, acc);
                    }
                }
            }
            return;
        }
        if N == 3 && (super::arm::ASM || super::riscv::ASM) {
            // Likewise with three shares, four random values for each bit, drawn in the order of
            // `gadget::bit_to_mod`.
            out.shares = [0; N];
            let size = core::mem::size_of::<T>();
            let share0 = self.shares.as_ptr().cast::<u8>();
            for j in (0..T::mask_bits()).rev() {
                let byte = (j / 8) as usize;
                let byte = if cfg!(target_endian = "little") {
                    byte
                } else {
                    size - 1 - byte
                };
                let r = core::array::from_fn(|_| Residue::<Q>::zq_random(rng).0);
                // SAFETY: `byte` is below the size of a share, and the shares are three words of
                // `T` in a row, so the three bytes are in `self.shares`, and `out.shares` has three
                // words.
                unsafe {
                    let x = [
                        share0.add(byte),
                        share0.add(size + byte),
                        share0.add(2 * size + byte),
                    ];
                    let acc = out.shares.as_mut_ptr();
                    if !super::arm::bit_to_mod_step3::<Q>(x[0], x[1], x[2], j % 8, r, acc) {
                        super::riscv::bit_to_mod_step3::<Q>(x[0], x[1], x[2], j % 8, r, acc);
                    }
                }
            }
            return;
        }
        *out = Modular::of(gadget::bool_to_mod(&self.shares, rng));
    }
}

impl<const Q: u32, const N: usize> Clone for Modular<Q, N> {
    #[inline]
    fn clone(&self) -> Self {
        Self {
            shares: self.shares,
        }
    }
}

impl<const Q: u32, const N: usize> Drop for Modular<Q, N> {
    #[inline]
    fn drop(&mut self) {
        if crate::wipe::ENABLED {
            zeroize::Zeroize::zeroize(&mut self.shares);
        }
    }
}

impl<const Q: u32, const N: usize> core::fmt::Debug for Modular<Q, N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "masking modulo {Q} in {N} shares")
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    /// Primes and other moduli, the smallest and the largest that a masking takes among them.
    fn check_reduce<const Q: u32>(rng: &mut impl FnMut() -> u64) {
        let q = u64::from(Q);
        let mut edges = std::vec![0, 1, q - 1, q, q + 1, 2 * q - 1, 2 * q, 3 * q - 1];
        edges.extend([
            q * q - 1,
            q * (q - 1),
            (q - 1) * (q - 1),
            u64::from(u32::MAX),
        ]);
        edges.extend((0..4096).map(|i| u64::from(u32::MAX) - i));
        edges.extend((0..4096).map(|i| q * q - 1 - i.min(q * q - 1)));
        edges.extend((0..100_000).map(|_| rng() % (q * q)));
        edges.extend((0..100_000).map(|_| rng() & u64::from(u32::MAX)));
        for x in edges {
            if x < 1 << Residue::<Q>::K {
                assert_eq!(u64::from(Residue::<Q>::reduce(x)), x % q, "{x} modulo {Q}");
            }
        }
    }

    fn splitmix(seed: u64) -> impl FnMut() -> u64 {
        let mut state = seed;
        move || {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
    }

    #[test]
    fn barrett_reduction_matches_the_remainder() {
        let mut rng = splitmix(1);
        check_reduce::<2>(&mut rng);
        check_reduce::<3>(&mut rng);
        check_reduce::<5>(&mut rng);
        check_reduce::<7681>(&mut rng);
        check_reduce::<3329>(&mut rng);
        check_reduce::<12289>(&mut rng);
        check_reduce::<65536>(&mut rng);
        check_reduce::<65537>(&mut rng);
        check_reduce::<8380417>(&mut rng);
        check_reduce::<{ (1 << 25) - 39 }>(&mut rng);
        check_reduce::<{ 1 << 29 }>(&mut rng);
        check_reduce::<{ (1 << 30) - 35 }>(&mut rng);
        check_reduce::<{ (1 << 30) - 1 }>(&mut rng);
    }

    /// Every input below 2^20 for small moduli, and every `u32` for one.
    #[test]
    fn barrett_reduction_is_exact_on_every_small_input() {
        fn all<const Q: u32>(limit: u64) {
            for x in 0..limit {
                assert_eq!(u64::from(Residue::<Q>::reduce(x)), x % u64::from(Q));
            }
        }
        all::<2>(1 << 20);
        all::<3>(1 << 20);
        all::<7>(1 << 20);
        all::<13>(1 << 20);
        all::<3329>(1 << 20);
    }

    #[test]
    #[ignore = "a release build: cargo test --release --lib mask -- --ignored"]
    fn barrett_reduction_is_exact_on_every_u32() {
        fn all<const Q: u32>() {
            for x in 0..=u32::MAX {
                assert_eq!(Residue::<Q>::reduce(u64::from(x)), x % Q, "{x} modulo {Q}");
            }
        }
        all::<3329>();
        all::<8380417>();
    }

    /// The draw is `floor(w Q / 2^64)` exactly.
    #[test]
    fn random_values_are_the_multiply_shift_of_the_word() {
        fn draws<const Q: u32>(rng: &mut impl FnMut() -> u64) {
            for _ in 0..100_000 {
                let w = rng();
                let expected = ((u128::from(w) * u128::from(Q)) >> 64) as u32;
                let r = Residue::<Q>::zq_random(&mut || w);
                assert_eq!(r.0, expected);
                assert!(r.0 < Q);
            }
            let top = Residue::<Q>::zq_random(&mut || u64::MAX);
            assert_eq!(top.0, Q - 1);
            assert_eq!(Residue::<Q>::zq_random(&mut || 0).0, 0);
        }
        let mut rng = splitmix(2);
        draws::<3>(&mut rng);
        draws::<3329>(&mut rng);
        draws::<8380417>(&mut rng);
        draws::<{ (1 << 30) - 35 }>(&mut rng);
    }

    /// Every operation on every pair of residues of small moduli.
    #[test]
    fn operations_on_residues_are_exact() {
        fn all<const Q: u32>() {
            for a in 0..Q {
                for b in 0..Q {
                    let (x, y) = (Residue::<Q>(a), Residue::<Q>(b));
                    assert_eq!(x.zq_add(y).0, (a + b) % Q);
                    assert_eq!(x.zq_sub(y).0, (a + Q - b) % Q);
                    assert_eq!(Residue::<Q>::ZQ_ZERO.zq_sub(x).0, (Q - a) % Q);
                    assert_eq!(x.zq_mul(y).0, a * b % Q);
                }
            }
        }
        all::<2>();
        all::<3>();
        all::<5>();
        all::<251>();
        all::<256>();
        all::<3329>();
    }

    #[test]
    fn operations_on_large_residues_are_exact() {
        fn some<const Q: u32>(rng: &mut impl FnMut() -> u64) {
            let q = u64::from(Q);
            for i in 0..200_000u64 {
                let (a, b) = match i {
                    0 => (q - 1, q - 1),
                    1 => (0, q - 1),
                    2 => (q - 1, 0),
                    _ => (rng() % q, rng() % q),
                };
                let (x, y) = (Residue::<Q>(a as u32), Residue::<Q>(b as u32));
                assert_eq!(u64::from(x.zq_add(y).0), (a + b) % q);
                assert_eq!(u64::from(x.zq_sub(y).0), (a + q - b) % q);
                assert_eq!(u64::from(Residue::<Q>::ZQ_ZERO.zq_sub(x).0), (q - a) % q);
                assert_eq!(u64::from(x.zq_mul(y).0), a * b % q);
            }
        }
        let mut rng = splitmix(3);
        some::<8380417>(&mut rng);
        some::<{ (1 << 30) - 35 }>(&mut rng);
        some::<{ (1 << 30) - 1 }>(&mut rng);
        some::<{ 1 << 29 }>(&mut rng);
    }
}

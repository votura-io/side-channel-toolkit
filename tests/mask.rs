//! The masked operations against plain arithmetic, on every word type and two to five shares,
//! and modulo several moduli, for random secrets. The probing check of the gadgets is in `src/mask/check.rs`.

use side_channel_toolkit::mask::{Arithmetic, Boolean, Modular, Word};

/// A generator for the tests, splitmix64.
fn generator(seed: u64) -> impl FnMut() -> u64 {
    let mut state = seed;
    move || {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

macro_rules! for_each_word {
    ($check:ident) => {
        $check::<u8, 2>();
        $check::<u8, 3>();
        $check::<u16, 4>();
        $check::<u32, 2>();
        $check::<u32, 3>();
        $check::<u32, 5>();
        $check::<u64, 3>();
        $check::<u128, 2>();
        $check::<u128, 4>();
        $check::<usize, 3>();
    };
}

/// The plain operations of a word type, for the comparison.
trait Plain: Word + Copy + PartialEq + core::fmt::Debug {
    fn from_u64(x: u64) -> Self;
    fn xor(self, o: Self) -> Self;
    fn and(self, o: Self) -> Self;
    fn or(self, o: Self) -> Self;
    fn not(self) -> Self;
    fn add(self, o: Self) -> Self;
    fn sub(self, o: Self) -> Self;
    fn neg(self) -> Self;
    fn mul(self, o: Self) -> Self;
    fn shl(self, k: u32) -> Self;
    fn shr(self, k: u32) -> Self;
    fn rotl(self, k: u32) -> Self;
    const BITS: u32;
}

macro_rules! plain {
    ($($t:ty),*) => {$(
        impl Plain for $t {
            fn from_u64(x: u64) -> Self { x as $t ^ ((x as $t) << (Self::BITS / 2) % Self::BITS) }
            fn xor(self, o: Self) -> Self { self ^ o }
            fn and(self, o: Self) -> Self { self & o }
            fn or(self, o: Self) -> Self { self | o }
            fn not(self) -> Self { !self }
            fn add(self, o: Self) -> Self { self.wrapping_add(o) }
            fn sub(self, o: Self) -> Self { self.wrapping_sub(o) }
            fn neg(self) -> Self { self.wrapping_neg() }
            fn mul(self, o: Self) -> Self { self.wrapping_mul(o) }
            fn shl(self, k: u32) -> Self { self.checked_shl(k).unwrap_or(0) }
            fn shr(self, k: u32) -> Self { self.checked_shr(k).unwrap_or(0) }
            fn rotl(self, k: u32) -> Self { self.rotate_left(k) }
            const BITS: u32 = <$t>::BITS;
        }
    )*};
}

plain!(u8, u16, u32, u64, u128, usize);

fn boolean_operations<T: Plain, const N: usize>() {
    let mut rng = generator(N as u64 * 1000 + u64::from(T::BITS));
    for round in 0..200 {
        let (a, b) = (T::from_u64(rng()), T::from_u64(rng()));
        let (a, b) = match round {
            0 => (T::from_u64(0), T::from_u64(0)),
            1 => (T::from_u64(0).not(), T::from_u64(0).not()),
            _ => (a, b),
        };
        let k = (rng() % u64::from(T::BITS + 1)) as u32;
        let ma = Boolean::<T, N>::mask(a, &mut rng);
        let mb = Boolean::<T, N>::mask(b, &mut rng);
        assert_eq!(ma.unmask(), a);
        assert_eq!(ma.xor(&mb).unmask(), a.xor(b));
        assert_eq!(ma.xor_public(b).unmask(), a.xor(b));
        assert_eq!(ma.and_public(b).unmask(), a.and(b));
        assert_eq!(ma.not().unmask(), a.not());
        assert_eq!(ma.shl(k).unmask(), a.shl(k));
        assert_eq!(ma.shr(k).unmask(), a.shr(k));
        assert_eq!(ma.rotate_left(k).unmask(), a.rotl(k));
        assert_eq!(ma.and(&mb, &mut rng).unmask(), a.and(b));
        assert_eq!(ma.or(&mb, &mut rng).unmask(), a.or(b));
        assert_eq!(ma.add(&mb, &mut rng).unmask(), a.add(b));
        let refreshed = ma.refresh(&mut rng);
        assert_eq!(refreshed.unmask(), a);
        assert_eq!(ma.to_arithmetic(&mut rng).unmask(), a);
        assert_eq!(Boolean::<T, N>::from_shares(*ma.shares()).unmask(), a);
    }
}

fn arithmetic_operations<T: Plain, const N: usize>() {
    let mut rng = generator(N as u64 * 7000 + u64::from(T::BITS));
    for _ in 0..200 {
        let (a, b) = (T::from_u64(rng()), T::from_u64(rng()));
        let ma = Arithmetic::<T, N>::mask(a, &mut rng);
        let mb = Arithmetic::<T, N>::mask(b, &mut rng);
        assert_eq!(ma.unmask(), a);
        assert_eq!(ma.add(&mb).unmask(), a.add(b));
        assert_eq!(ma.sub(&mb).unmask(), a.sub(b));
        assert_eq!(ma.neg().unmask(), a.neg());
        assert_eq!(ma.add_public(b).unmask(), a.add(b));
        assert_eq!(ma.mul_public(b).unmask(), a.mul(b));
        assert_eq!(ma.refresh(&mut rng).unmask(), a);
        assert_eq!(ma.to_boolean(&mut rng).unmask(), a);
        assert_eq!(Arithmetic::<T, N>::from_shares(*ma.shares()).unmask(), a);
    }
}

/// Masking draws fresh shares: the same secret masked twice gives different shares.
fn fresh_shares<T: Plain, const N: usize>() {
    let mut rng = generator(42);
    let secret = T::from_u64(0x1234_5678_9abc_def0);
    let first = Boolean::<T, N>::mask(secret, &mut rng);
    let second = Boolean::<T, N>::mask(secret, &mut rng);
    assert_ne!(first.shares(), second.shares());
    assert_ne!(first.refresh(&mut rng).shares(), first.shares());
}

#[test]
fn boolean_operations_match_plain_ones() {
    for_each_word!(boolean_operations);
}

#[test]
fn arithmetic_operations_match_plain_ones() {
    for_each_word!(arithmetic_operations);
}

#[test]
fn masking_draws_fresh_shares() {
    for_each_word!(fresh_shares);
}

#[test]
fn debug_hides_the_shares() {
    let mut rng = generator(1);
    let m = Boolean::<u32, 3>::mask(7, &mut rng);
    assert_eq!(format!("{m:?}"), "Boolean masking in 3 shares");
    let a = Arithmetic::<u32, 2>::mask(7, &mut rng);
    assert_eq!(format!("{a:?}"), "arithmetic masking in 2 shares");
}

/// The operations modulo `Q` against plain arithmetic modulo `Q`, with secrets and public values
/// from the whole of `u32`, which the masking takes modulo `Q`, and the edges of `0..Q`.
fn modular_operations<const Q: u32, const N: usize>() {
    let mut rng = generator(u64::from(Q) * 31 + N as u64);
    let q = u64::from(Q);
    let modq = |x: u64| (x % q) as u32;
    for round in 0..200 {
        let (a, b) = match round {
            0 => (0, 0),
            1 => (Q - 1, Q - 1),
            2 => (Q, u32::MAX),
            _ => (rng() as u32, rng() as u32),
        };
        let (x, y) = (u64::from(a) % q, u64::from(b) % q);
        let ma = Modular::<Q, N>::mask(a, &mut rng);
        let mb = Modular::<Q, N>::mask(b, &mut rng);
        assert!(ma.shares().iter().all(|&s| s < Q));
        assert_eq!(ma.unmask(), modq(x));
        assert_eq!(ma.add(&mb).unmask(), modq(x + y));
        assert_eq!(ma.sub(&mb).unmask(), modq(x + q - y));
        assert_eq!(ma.neg().unmask(), modq(q - x));
        assert_eq!(ma.add_public(b).unmask(), modq(x + y));
        assert_eq!(ma.mul_public(b).unmask(), modq(x * y));
        assert_eq!(ma.mul(&mb, &mut rng).unmask(), modq(x * y));
        assert_eq!(ma.refresh(&mut rng).unmask(), modq(x));
        let boolean = ma.to_boolean(&mut rng);
        assert_eq!(boolean.unmask(), modq(x));
        assert_eq!(boolean.to_modular::<Q>(&mut rng).unmask(), modq(x));
        assert_eq!(Modular::<Q, N>::from_shares(*ma.shares()).unmask(), modq(x));
        // Shares from elsewhere, each taken modulo Q.
        let raw: [u32; N] = core::array::from_fn(|_| rng() as u32);
        let sum = raw.iter().map(|&s| u64::from(s) % q).sum::<u64>();
        let from = Modular::<Q, N>::from_shares(raw);
        assert!(from.shares().iter().all(|&s| s < Q));
        assert_eq!(from.unmask(), modq(sum));
    }
}

/// Boolean maskings of every word type to shares modulo `Q`: the value of the whole word modulo
/// `Q`.
fn boolean_to_modular<const Q: u32, const N: usize>() {
    let mut rng = generator(u64::from(Q) * 17 + N as u64);
    let q = u128::from(Q);
    for _ in 0..50 {
        let w = rng();
        assert_eq!(
            Boolean::<u8, N>::mask(w as u8, &mut rng)
                .to_modular::<Q>(&mut rng)
                .unmask(),
            (u128::from(w as u8) % q) as u32
        );
        assert_eq!(
            Boolean::<u16, N>::mask(w as u16, &mut rng)
                .to_modular::<Q>(&mut rng)
                .unmask(),
            (u128::from(w as u16) % q) as u32
        );
        assert_eq!(
            Boolean::<u32, N>::mask(w as u32, &mut rng)
                .to_modular::<Q>(&mut rng)
                .unmask(),
            (u128::from(w as u32) % q) as u32
        );
        assert_eq!(
            Boolean::<u64, N>::mask(w, &mut rng)
                .to_modular::<Q>(&mut rng)
                .unmask(),
            (u128::from(w) % q) as u32
        );
        let wide = (u128::from(w) << 64) | u128::from(rng());
        assert_eq!(
            Boolean::<u128, N>::mask(wide, &mut rng)
                .to_modular::<Q>(&mut rng)
                .unmask(),
            (wide % q) as u32
        );
    }
}

macro_rules! for_each_modulus {
    ($check:ident) => {
        $check::<2, 2>();
        $check::<3, 3>();
        $check::<3329, 2>();
        $check::<3329, 3>();
        $check::<7681, 4>();
        $check::<12289, 2>();
        $check::<8380417, 2>();
        $check::<8380417, 5>();
        $check::<{ (1 << 25) - 39 }, 3>();
        $check::<{ 1 << 29 }, 2>();
        $check::<{ (1 << 30) - 35 }, 2>();
        $check::<{ (1 << 30) - 35 }, 3>();
    };
}

#[test]
fn modular_operations_match_plain_ones() {
    for_each_modulus!(modular_operations);
}

#[test]
fn boolean_maskings_convert_to_modular_ones() {
    for_each_modulus!(boolean_to_modular);
}

#[test]
fn modular_masking_draws_fresh_shares_and_hides_them() {
    let mut rng = generator(9);
    let first = Modular::<3329, 3>::mask(1234, &mut rng);
    let second = Modular::<3329, 3>::mask(1234, &mut rng);
    assert_ne!(first.shares(), second.shares());
    assert_ne!(first.refresh(&mut rng).shares(), first.shares());
    assert_eq!(format!("{first:?}"), "masking modulo 3329 in 3 shares");
}

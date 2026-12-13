//! Masking: a secret split into random shares, so that no value the code computes depends on it
//! alone.
//!
//! A [`Boolean`] masking holds `N` shares whose XOR is the secret, an [`Arithmetic`] one `N`
//! shares whose sum modulo 2 to the number of bits is the secret, and a [`Modular`] one `N` shares
//! in `0..Q` whose sum modulo `Q` is the secret, as lattice schemes compute. Any `N - 1` of the
//! shares are uniformly random whatever the secret, so a masking with `N` shares has order `N - 1`: an
//! attacker who sees `N - 1` intermediate values of the computation, by probing or in the power
//! or the electromagnetic field of the processor, learns nothing about the secret. What breaks
//! it is a combination of all the shares.
//!
//! ```
//! use side_channel_toolkit::mask::Boolean;
//!
//! // Any source of fresh random words that an attacker cannot predict, such as a cryptographic
//! // random number generator. A counter stands in for one here.
//! let mut state = 0x9e37_79b9_7f4a_7c15u64;
//! let mut rng = || {
//!     state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
//!     state
//! };
//!
//! // A key and a value in three shares each: secure against two probes.
//! let key = Boolean::<u32, 3>::mask(0xdead_beef, &mut rng);
//! let data = Boolean::<u32, 3>::mask(0x0f0f_0f0f, &mut rng);
//!
//! let mixed = key.and(&data, &mut rng).xor(&data);
//! let sum = key.add(&data, &mut rng);
//! assert_eq!(mixed.unmask(), (0xdead_beef & 0x0f0f_0f0f) ^ 0x0f0f_0f0f);
//! assert_eq!(sum.unmask(), 0xdead_beef_u32.wrapping_add(0x0f0f_0f0f));
//!
//! // Arithmetic masking for sums with public values, and conversions both ways.
//! let shifted = sum.to_arithmetic(&mut rng).add_public(1);
//! assert_eq!(shifted.to_boolean(&mut rng).unmask(), sum.unmask().wrapping_add(1));
//! ```
//!
//! # The gadgets
//!
//! Operations that are linear for a masking act on each share alone: XOR, NOT and shifts on
//! Boolean shares, sums and products with public values on arithmetic ones. The others need fresh
//! randomness, from the `rng` they take:
//!
//! | Operation | Method | Random words |
//! |---|---|---|
//! | AND | [`Boolean::and`], [`Boolean::or`] | `N (N - 1) / 2` |
//! | new shares of the same value | [`Boolean::refresh`], [`Arithmetic::refresh`] | `N (N - 1) / 2` |
//! | addition of Boolean maskings | [`Boolean::add`] | `(bits - 1) N (N - 1) / 2` |
//! | arithmetic to Boolean | [`Arithmetic::to_boolean`] | `N` refreshes and `N - 1` additions |
//! | Boolean to arithmetic | [`Boolean::to_arithmetic`] | `N - 1` words, `N` refreshes and `N - 1` additions |
//! | product modulo `Q` | [`Modular::mul`] | `N (N - 1) / 2` values modulo `Q` |
//! | new shares modulo `Q` | [`Modular::refresh`] | `N (N - 1) / 2` values modulo `Q` |
//! | modulo `Q` to Boolean | [`Modular::to_boolean`] | `N` refreshes and `N - 1` additions modulo `Q` on `u32` |
//! | Boolean to modulo `Q` | [`Boolean::to_modular`] | `(N - 1) N (N + 1) / 6` values modulo `Q` for each bit of the word |
//!
//! AND is the multiplication of Ishai, Sahai and Wagner (CRYPTO 2003), and refresh the one with a
//! random word for each pair of shares, which Barthe et al. (CCS 2016) show strongly
//! non-interfering. The addition of Boolean maskings and the conversions are built from these in
//! the manner of Coron, Großschädl and Vadnala (CHES 2014): a ripple of carries computed with AND,
//! and each arithmetic share expanded into a refreshed Boolean masking. The probing check below
//! covers them at orders 1 and 2. Beyond, their security rests on the composition of AND and
//! refresh, not on a check. A gadget that takes the same masking twice, or two maskings computed
//! from each other, may need a [`Boolean::refresh`] of one of them first, as the composition
//! results of Barthe et al. describe.
//!
//! # How it is checked, and what it does not cover
//!
//! The gadgets are written once over the operations on one share, and the tests run the same
//! code on a word that records every value it takes. A probing check then runs each gadget on
//! every secret and every value of its randomness, for words of one to three bits, and checks
//! that every set of up to `N - 1` recorded values has the same distribution whatever the
//! secrets, which is security in the probing model at order `N - 1`. Gadgets with a planted flaw
//! must fail the same check. Where the randomness is too large to enumerate, the check samples it
//! instead, and says so.
//!
//! The probing model counts the values that the code computes. Every operation of the gadgets
//! passes its result through an optimization barrier, so that the compiler computes them as
//! written and cannot merge two shares of a secret into one value. It does not keep the register
//! allocator from loading one share into a register that held the other, whose flipped bits are
//! those of the secret, which a processor leaks in its power. The simulation of the compiled code
//! (`leakage`) found exactly that in the addition and the conversions in Rust on the Cortex-M0,
//! and in others on RV32.
//!
//! So on 32-bit Arm, the Cortex-M above all, AND, the addition and both conversions of `u32` with
//! two shares run in assembly with every register chosen by hand: the shares come in and go out
//! through memory, and every register is cleared before it takes an unrelated value. The
//! conversion to arithmetic there is the method of Goubin (CHES 2001), which the Rust gadget for
//! two shares follows too, so that the probing check covers it. In the simulation they leak
//! neither values nor transitions at first order, at 50,000 runs a class. That covers what the
//! gadgets do, not what the code around them does with the shares: Rust code that moves both
//! shares of a value through one register can leak again, so check the compiled code of the whole
//! masked computation with `leakage`. Nothing here says anything yet about glitches or other
//! effects of real hardware.
//!
//! # Masking modulo `Q`
//!
//! [`Modular`] takes a modulus `Q` from 2 up to 2^30 as a constant: ML-KEM's 3329, ML-DSA's
//! 8380417, Falcon's 12289, any prime below 2^25 of ntru-trapdoor. A larger one, such as the
//! moduli near 2^40 of Jali, would need a type on 64-bit words. Secrets, shares from elsewhere and
//! public values are taken modulo `Q`, and every share stays in `0..Q`.
//!
//! ```
//! use side_channel_toolkit::mask::{Boolean, Modular};
//!
//! let mut state = 0x9e37_79b9_7f4a_7c15u64;
//! let mut rng = || {
//!     state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
//!     state
//! };
//!
//! // Two secrets modulo ML-KEM's q in two shares each.
//! let a = Modular::<3329, 2>::mask(1234, &mut rng);
//! let b = Modular::<3329, 2>::mask(2000, &mut rng);
//! let c = a.mul(&b, &mut rng).add_public(1);
//! assert_eq!(c.unmask(), (1234 * 2000 + 1) % 3329);
//!
//! // To Boolean shares and back, and a Boolean masking of a small value to shares modulo q.
//! assert_eq!(c.to_boolean(&mut rng).to_modular::<3329>(&mut rng).unmask(), c.unmask());
//! let small = Boolean::<u16, 2>::mask(4000, &mut rng);
//! assert_eq!(small.to_modular::<3329>(&mut rng).unmask(), 4000 % 3329);
//! ```
//!
//! The reduction modulo `Q` is the one of Barrett (CRYPTO 1986), with products of 32-bit words
//! and no division, and a random value modulo `Q` is `floor(w Q / 2^64)` for a random 64-bit word
//! `w`, at most `Q / 2^66` from uniform in statistical distance: 2^-54 for 3329, 2^-43 for
//! 8380417. Sums, differences and products with public values act on each share alone. The
//! product of two maskings is the multiplication of Ishai, Sahai and Wagner over the integers
//! modulo `Q`. The conversion from Boolean shares takes each bit of the word on its own, its
//! shares combined one at a time by `B ^ b = b + (1 - 2 b) B` with a refresh before each step, and
//! adds the bits with their weights, so each bit costs its own random values: a `u16` converts at
//! half the cost of a `u32`. The conversion to Boolean shares adds the shares as Boolean maskings
//! of `u32`, two at a time: the sum `s`, then `t = s - Q`, and `s` where `t` is negative, else `t`,
//! chosen by an AND with the sign of `t` spread over the word and refreshed. It costs 66 random
//! words with two shares, the other conversion of a `u16` 16.
//!
//! The probing check runs the same gadgets with moduli from 2 to 13, at orders 1 and 2, on every
//! value of their randomness, but for the conversion to Boolean shares, and at order 2 for the
//! conversion from Boolean shares modulo 5, whose randomness it samples.
//! Each operation modulo `Q` records its sum, difference or product before the reduction as well
//! as its result: every value that the reduction computes is a function of the one before it. The
//! check finds planted flaws: a product whose cross terms meet before their random value, one
//! random value for every pair, a conversion of a bit without its refreshes, and a conversion to
//! Boolean shares without its. That the gadgets are secure for a large modulus rests on their doing
//! the same for every modulus, not on a check.
//!
//! On 32-bit Arm the product and both conversions of two shares, and for any number of shares the
//! products with public values, the sums and differences, the refresh and the reduction in
//! [`Modular::from_shares`], run in assembly, with the registers chosen by hand and the shares
//! read and written where they are. In Rust, the simulation of their compiled code on the
//! Cortex-M0 found the bits of a secret flipped in a register that took one share after the other
//! (|t| up to 319 at 50,000 runs a class, and 12 at 200,000 in the conversion from Boolean shares,
//! which showed only when the secrets reached the top bit of the word), and in the stack frame of
//! `__aeabi_lmul`, through which the compiler multiplies into 64 bits there (|t| up to 100). The
//! functions that build a masking stay out of line on 32-bit Arm, so that the masking goes where
//! the caller wants it: the compiler moved one from its own place through one register otherwise
//! (|t| 159). In assembly, no operation leaks values or transitions in the simulation, at 200,000
//! runs a class. As with Boolean masking, that covers these functions, not the code that calls
//! them.
//!
//! With three shares, an instruction that depends on two shares of a secret at once gives, with
//! any instruction that depends on the third, an attack of the second order. In Rust, the product
//! and the conversion from Boolean shares modulo `Q`, and the Boolean AND, addition and conversion
//! to arithmetic shares, wrote one share of a secret into a register that held another, which the
//! simulation finds in the model of the bits that each instruction flips (|t| up to 407 at 5,000
//! runs a class). On 32-bit Arm these run in assembly with three shares too, and the simulation
//! finds no instruction that depends on two shares of an input, in either model, in any gadget
//! (docs/testing.md).
//!
//! On RV32 the gadgets whose compiled Rust leaked in the simulation run in assembly as well
//! (`src/mask/riscv.rs`): the addition, the AND and the conversions of Boolean shares with two and
//! three shares, and modulo `Q` the reduction, both products and the conversion from Boolean
//! shares, with the instructions of RV32I and the multiplications of M. The others keep their
//! order in Rust there, but a change to one gadget moved the compiler's registers in another more
//! than once, so the simulation runs in CI on every core it knows: the Cortex-M0, M3, M4 and M33,
//! and RV32 plain and with the bit manipulation of the Hazard3. On all of them no gadget leaks a
//! value or a transition at first order, and none of three shares an instruction that depends on
//! two shares (docs/testing.md). On other architectures the gadgets are Rust, and no simulation
//! checks them.
//!
//! The shares are wiped when a masking is dropped, with the feature `zeroize`
//! ([`wipe::ENABLED`](crate::wipe::ENABLED)).

mod arm;
pub(crate) mod gadget;
mod modular;
mod riscv;

#[cfg(test)]
mod check;

use gadget::Ring;
pub use modular::Modular;

/// The unsigned integer types that a masking takes: `u8`, `u16`, `u32`, `u64`, `u128` and
/// `usize`. Sealed: it cannot be implemented outside this crate.
pub trait Word: sealed::Sealed {}

mod sealed {
    pub trait Sealed: super::gadget::Ring + Default + zeroize::DefaultIsZeroes {}
}

use crate::barrier;

/// Implements [`Ring`] for each type, every result through the barrier `$hide` on the type `$h`
/// that holds it.
/// The gadgets in assembly that a type has: those of [`arm`] and [`riscv`] for `u32`.
macro_rules! fast {
    (u32) => {
        #[inline(always)]
        fn mask_and2(a: &[Self], b: &[Self], rng: &mut impl FnMut() -> u64) -> Option<[Self; 2]> {
            arm::and(a, b, rng)
        }

        #[inline(always)]
        fn mask_and3(a: &[Self], b: &[Self], rng: &mut impl FnMut() -> u64) -> Option<[Self; 3]> {
            arm::and3(a, b, rng).or_else(|| riscv::and3(a, b, rng))
        }

        #[inline(always)]
        fn mask_add2(x: &[Self], y: &[Self], rng: &mut impl FnMut() -> u64) -> Option<[Self; 2]> {
            arm::add(x, y, rng).or_else(|| riscv::add(x, y, rng))
        }

        #[inline(always)]
        fn mask_add3(x: &[Self], y: &[Self], rng: &mut impl FnMut() -> u64) -> Option<[Self; 3]> {
            arm::add3(x, y, rng).or_else(|| riscv::add3(x, y, rng))
        }

        #[inline(always)]
        fn mask_bool_to_arith2(x: &[Self], rng: &mut impl FnMut() -> u64) -> Option<[Self; 2]> {
            arm::bool_to_arith(x, rng).or_else(|| riscv::bool_to_arith(x, rng))
        }

        #[inline(always)]
        fn mask_arith_to_bool2(a: &[Self], rng: &mut impl FnMut() -> u64) -> Option<[Self; 2]> {
            arm::arith_to_bool(a, rng)
        }

        #[inline(always)]
        fn mask_select_sign2(
            s: &[Self],
            t: &[Self],
            rng: &mut impl FnMut() -> u64,
        ) -> Option<[Self; 2]> {
            riscv::select_sign(s, t, rng)
        }
    };
}

macro_rules! word {
    ($($t:ty => $h:ty, $hide:ident, $draw:expr $(, $fast:ident)?;)*) => {$(
        // The casts go through the type of the barrier, which some types already are.
        #[allow(clippy::unnecessary_cast)]
        impl Ring for $t {
            const MASK_ZERO: Self = 0;

            #[inline(always)]
            fn mask_xor(self, other: Self) -> Self {
                barrier::$hide((self ^ other) as $h) as $t
            }

            #[inline(always)]
            fn mask_and(self, other: Self) -> Self {
                barrier::$hide((self & other) as $h) as $t
            }

            #[inline(always)]
            fn mask_not(self) -> Self {
                barrier::$hide(!self as $h) as $t
            }

            #[inline(always)]
            fn mask_add(self, other: Self) -> Self {
                barrier::$hide(self.wrapping_add(other) as $h) as $t
            }

            #[inline(always)]
            fn mask_sub(self, other: Self) -> Self {
                barrier::$hide(self.wrapping_sub(other) as $h) as $t
            }

            #[inline(always)]
            fn mask_neg(self) -> Self {
                barrier::$hide(self.wrapping_neg() as $h) as $t
            }

            #[inline(always)]
            fn mask_mul(self, other: Self) -> Self {
                barrier::$hide(self.wrapping_mul(other) as $h) as $t
            }

            #[inline(always)]
            fn mask_shl(self, k: u32) -> Self {
                barrier::$hide(self.checked_shl(k).unwrap_or(0) as $h) as $t
            }

            #[inline(always)]
            fn mask_shr(self, k: u32) -> Self {
                barrier::$hide(self.checked_shr(k).unwrap_or(0) as $h) as $t
            }

            #[inline(always)]
            fn mask_rotl(self, k: u32) -> Self {
                barrier::$hide(self.rotate_left(k) as $h) as $t
            }

            #[inline(always)]
            fn mask_bits() -> u32 {
                <$t>::BITS
            }

            #[inline(always)]
            fn mask_public(value: u64) -> Self {
                value as $t
            }

            #[inline(always)]
            fn mask_random(rng: &mut impl FnMut() -> u64) -> Self {
                let draw: fn(&mut dyn FnMut() -> u64) -> $t = $draw;
                draw(rng)
            }

            #[inline(always)]
            fn mask_to_u64(self) -> u64 {
                self as u64
            }

            $(fast!($fast);)?
        }

        impl sealed::Sealed for $t {}
        impl Word for $t {}
    )*};
}

word! {
    u8 => u32, u32, |rng| rng() as u8;
    u16 => u32, u32, |rng| rng() as u16;
    u32 => u32, u32, |rng| rng() as u32, u32;
    u64 => u64, u64, |rng| rng();
    u128 => u128, u128, |rng| (u128::from(rng()) << 64) | u128::from(rng());
}

#[cfg(target_pointer_width = "64")]
word! {
    usize => u64, u64, |rng| rng() as usize;
}

#[cfg(any(target_pointer_width = "16", target_pointer_width = "32"))]
word! {
    usize => u32, u32, |rng| rng() as usize;
}

/// Fails to compile for a masking of fewer than two shares, which would hold the secret itself.
macro_rules! at_least_two_shares {
    () => {
        const { assert!(N >= 2, "a masking needs at least two shares") }
    };
}

/// A secret word in `N` Boolean shares, whose XOR is the secret. See [the module](self).
pub struct Boolean<T: Word, const N: usize> {
    shares: [T; N],
}

/// A secret word in `N` arithmetic shares, whose sum modulo 2 to the number of bits is the
/// secret. See [the module](self).
pub struct Arithmetic<T: Word, const N: usize> {
    shares: [T; N],
}

impl<T: Word, const N: usize> Boolean<T, N> {
    /// Masks `secret` with `N - 1` random words from `rng`.
    #[inline]
    pub fn mask(secret: T, rng: &mut impl FnMut() -> u64) -> Self {
        at_least_two_shares!();
        Self {
            shares: gadget::mask_bool(secret, rng),
        }
    }

    /// The masking that these shares make, such as shares from another masked implementation.
    #[inline]
    pub fn from_shares(shares: [T; N]) -> Self {
        at_least_two_shares!();
        Self { shares }
    }

    /// The shares.
    #[inline]
    pub fn shares(&self) -> &[T; N] {
        &self.shares
    }

    /// The secret in the clear: the XOR of the shares. Call it only where the code reveals the
    /// secret anyway, such as on a result that it is about to publish.
    #[inline]
    pub fn unmask(&self) -> T {
        gadget::unmask_bool(&self.shares)
    }

    /// The XOR of two secrets, share by share.
    #[inline]
    pub fn xor(&self, other: &Self) -> Self {
        Self::from_shares(gadget::xor(&self.shares, &other.shares))
    }

    /// The XOR with a public value, which goes into the first share.
    #[inline]
    pub fn xor_public(&self, value: T) -> Self {
        let mut shares = self.shares;
        shares[0] = shares[0].mask_xor(value);
        Self::from_shares(shares)
    }

    /// The AND with a public value, share by share.
    #[inline]
    pub fn and_public(&self, value: T) -> Self {
        Self::from_shares(gadget::map(&self.shares, |s| s.mask_and(value)))
    }

    /// The complement, of the first share.
    #[inline]
    pub fn not(&self) -> Self {
        let mut shares = self.shares;
        shares[0] = shares[0].mask_not();
        Self::from_shares(shares)
    }

    /// A shift left by a public number of bits, share by share. A shift by the number of bits or
    /// more gives zero.
    #[inline]
    pub fn shl(&self, bits: u32) -> Self {
        Self::from_shares(gadget::map(&self.shares, |s| s.mask_shl(bits)))
    }

    /// A logical shift right by a public number of bits, share by share. A shift by the number of
    /// bits or more gives zero.
    #[inline]
    pub fn shr(&self, bits: u32) -> Self {
        Self::from_shares(gadget::map(&self.shares, |s| s.mask_shr(bits)))
    }

    /// A rotation left by a public number of bits, share by share.
    #[inline]
    pub fn rotate_left(&self, bits: u32) -> Self {
        Self::from_shares(gadget::map(&self.shares, |s| s.mask_rotl(bits)))
    }

    /// The AND of two secrets, with `N (N - 1) / 2` random words.
    #[inline]
    pub fn and(&self, other: &Self, rng: &mut impl FnMut() -> u64) -> Self {
        Self::from_shares(gadget::and(&self.shares, &other.shares, rng))
    }

    /// The OR of two secrets, as the complement of the AND of their complements.
    #[inline]
    pub fn or(&self, other: &Self, rng: &mut impl FnMut() -> u64) -> Self {
        self.not().and(&other.not(), rng).not()
    }

    /// The sum of two secrets modulo 2 to the number of bits, on Boolean shares.
    #[inline]
    pub fn add(&self, other: &Self, rng: &mut impl FnMut() -> u64) -> Self {
        Self::from_shares(gadget::add_bool(&self.shares, &other.shares, rng))
    }

    /// New shares of the same secret, with `N (N - 1) / 2` random words.
    #[inline]
    pub fn refresh(&self, rng: &mut impl FnMut() -> u64) -> Self {
        Self::from_shares(gadget::refresh_bool(&self.shares, rng))
    }

    /// Arithmetic shares of the same secret.
    #[inline]
    pub fn to_arithmetic(&self, rng: &mut impl FnMut() -> u64) -> Arithmetic<T, N> {
        Arithmetic::from_shares(gadget::bool_to_arith(&self.shares, rng))
    }
}

impl<T: Word, const N: usize> Arithmetic<T, N> {
    /// Masks `secret` with `N - 1` random words from `rng`.
    #[inline]
    pub fn mask(secret: T, rng: &mut impl FnMut() -> u64) -> Self {
        at_least_two_shares!();
        Self {
            shares: gadget::mask_arith(secret, rng),
        }
    }

    /// The masking that these shares make, such as shares from another masked implementation.
    #[inline]
    pub fn from_shares(shares: [T; N]) -> Self {
        at_least_two_shares!();
        Self { shares }
    }

    /// The shares.
    #[inline]
    pub fn shares(&self) -> &[T; N] {
        &self.shares
    }

    /// The secret in the clear: the sum of the shares. Call it only where the code reveals the
    /// secret anyway, such as on a result that it is about to publish.
    #[inline]
    pub fn unmask(&self) -> T {
        gadget::unmask_arith(&self.shares)
    }

    /// The sum of two secrets, share by share.
    #[inline]
    pub fn add(&self, other: &Self) -> Self {
        Self::from_shares(gadget::add_arith(&self.shares, &other.shares))
    }

    /// The difference of two secrets, share by share.
    #[inline]
    pub fn sub(&self, other: &Self) -> Self {
        Self::from_shares(gadget::sub_arith(&self.shares, &other.shares))
    }

    /// The negation, share by share.
    #[inline]
    pub fn neg(&self) -> Self {
        Self::from_shares(gadget::map(&self.shares, Ring::mask_neg))
    }

    /// The sum with a public value, which goes into the first share.
    #[inline]
    pub fn add_public(&self, value: T) -> Self {
        let mut shares = self.shares;
        shares[0] = shares[0].mask_add(value);
        Self::from_shares(shares)
    }

    /// The product with a public value, share by share.
    #[inline]
    pub fn mul_public(&self, value: T) -> Self {
        Self::from_shares(gadget::map(&self.shares, |s| s.mask_mul(value)))
    }

    /// New shares of the same secret, with `N (N - 1) / 2` random words.
    #[inline]
    pub fn refresh(&self, rng: &mut impl FnMut() -> u64) -> Self {
        Self::from_shares(gadget::refresh_arith(&self.shares, rng))
    }

    /// Boolean shares of the same secret.
    #[inline]
    pub fn to_boolean(&self, rng: &mut impl FnMut() -> u64) -> Boolean<T, N> {
        Boolean::from_shares(gadget::arith_to_bool(&self.shares, rng))
    }
}

macro_rules! common {
    ($($name:ident, $kind:literal;)*) => {$(
        impl<T: Word, const N: usize> Clone for $name<T, N> {
            #[inline]
            fn clone(&self) -> Self {
                Self { shares: self.shares }
            }
        }

        impl<T: Word, const N: usize> Drop for $name<T, N> {
            #[inline]
            fn drop(&mut self) {
                if crate::wipe::ENABLED {
                    zeroize::Zeroize::zeroize(&mut self.shares);
                }
            }
        }

        impl<T: Word, const N: usize> core::fmt::Debug for $name<T, N> {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, concat!($kind, " masking in {} shares"), N)
            }
        }
    )*};
}

common! {
    Boolean, "Boolean";
    Arithmetic, "arithmetic";
}

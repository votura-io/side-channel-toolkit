//! Constant-time selection, comparison and table lookup, on a mask type.
//!
//! A [`Mask`] is a secret condition, true or false, held as a word of all ones or all zeros that
//! the compiler cannot see into. Masks come from comparisons of integers and of slices
//! ([`Mask::eq`], [`Mask::lt`], [`Mask::eq_slices`] and their kin), from an integer by a named
//! rule ([`Mask::nonzero`], [`Mask::lsb`]), from a public `bool` ([`Mask::from_bool`]), and, with
//! the features `subtle` and `ctutils`, from the `Choice` types of those crates. A mask selects
//! one of two values ([`Mask::select`]), assigns or swaps on its condition ([`Mask::assign`],
//! [`Mask::swap`], [`Mask::assign_slice`], [`Mask::swap_slices`]), and combines with `&`, `|`, `^`
//! and `!`. [`lookup`] and [`lookup_into`] read every entry of a table to fetch the one at a secret
//! index. A mask becomes a `bool` only through [`Mask::declassify`], where the code reveals the
//! condition on purpose, and which marks it as public for [`ctgrind`](crate::ctgrind) too.
//!
//! The primitives take the integer types `u8` to `u128`, `i8` to `i128`, `usize` and `isize`
//! ([`Word`]). Signed types compare as signed.
//!
//! ```
//! use side_channel_toolkit::ct::{self, Mask};
//!
//! /// `a - q` if `a >= q`, else `a`, without a branch on `a`.
//! fn reduce(a: u32, q: u32) -> u32 {
//!     Mask::ge(a, q).select(a.wrapping_sub(q), a)
//! }
//! assert_eq!(reduce(12, 7), 5);
//! assert_eq!(reduce(5, 7), 5);
//!
//! // The entry at a secret index, every entry read.
//! let table = [10u64, 20, 30, 40];
//! assert_eq!(ct::lookup(&table, 2), 30);
//!
//! // A check of a tag, revealed at the end.
//! let tag = [7u8; 16];
//! assert!(Mask::eq_slices(&tag, &[7u8; 16]).declassify());
//! ```
//!
//! # Back ends
//!
//! On x86-64, AArch64, 32-bit Arm and RISC-V, each primitive ends in inline assembly that takes
//! its operands in registers. On x86-64, `neg` or `cmp` and then `sbb` make a mask, and `test` and
//! `cmovnz` select. On AArch64, `cmp` (with `sbcs` for 128 bits) and then `csetm` make a mask, and
//! `tst` and `csel` select. On 32-bit Arm, in instructions that Thumb-1 has too, so on every
//! Cortex-M, `negs` or `cmp` (with `sbcs` for 64 bits) and then `sbcs` of a register with itself
//! make a mask, and `eors`, `ands` and `eors` select. On RISC-V, RV32 and RV64, `snez` or `sltu`
//! and then `neg` make a mask, and `xor`, `and` and `xor` select, all instructions on the list of
//! Zkt ([`zkt`](crate::zkt)). The compiler sees neither the mask nor the choice, so it can neither
//! branch on them nor turn a selection into a load from an address that depends on them, which
//! rustc 1.100 did to `b ^ (mask & (a ^ b))` on x86-64, as the crate's self-test records.
//!
//! Elsewhere the primitives are mask arithmetic whose intermediate values pass through a barrier
//! that keeps the optimizer from seeing through them on a best-effort basis: an empty assembly
//! block that takes and gives back the value in a register where stable Rust has inline assembly
//! for the target (x86, x86-64, Arm, AArch64, RISC-V, LoongArch and s390x), and
//! [`core::hint::black_box`] elsewhere and under Miri. The register keeps the values out of
//! memory: with `black_box`, which stores a value and reads it back, `Mask::eq` took longer on the
//! Apple M4 for a fixed secret than for random ones, even with DIT set. `--cfg
//! side_channel_toolkit_portable` in `RUSTFLAGS` selects this back end on the targets with an
//! assembly back end too, to test it there, and so does `--cfg side_channel_toolkit_msan`, with
//! `black_box` as the barrier, since MemorySanitizer reports a secret that enters inline assembly
//! at the assembly ([`ctgrind`](crate::ctgrind#memorysanitizer)). [`BACKEND`] names the back end
//! of the build.
//!
//! # What is checked
//!
//! The crate's CI runs every primitive, on every integer type, on secret inputs under Valgrind's
//! Memcheck, on x86-64 and arm64 Linux, with each back end. Memcheck must report nothing for the
//! primitives, and it must report a leaky twin of each one: a variable-time version of the same
//! operation on the same secrets, which shows that the check would see a leak there. The Valgrind
//! of 32-bit Arm, RISC-V 64 and PowerPC 64 does the same under QEMU.
//!
//! On a Cortex-M0, M3, M4 and M33 and on RV32 under qemu-system, CI runs every primitive against
//! plain Rust with each back end, and on RV32 it counts the instructions that each one retires,
//! which must not depend on the inputs, while a leaky twin's must. It reads the assembly of every
//! primitive on Thumb-1, Thumb-2, A32, RV32 and RV64 for conditional branches. This is evidence
//! about those builds, not a proof about others, and none of it measured time on a
//! microcontroller.
//!
//! # Limits
//!
//! - Lengths are public. The functions on slices return early or panic on lengths, never on
//!   contents, and their time grows with the lengths.
//! - Memcheck sees branches and addresses, not the time that an instruction takes. On AArch64 the
//!   architecture promises a time independent of the data only while DIT is set, and only for the
//!   instructions on its list: see [`dit`](crate::dit).
//! - A `bool` may come out of a branch, so [`Mask::from_bool`] is for conditions that are public,
//!   or that come from code checked otherwise.

use core::fmt;
use core::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign, BitXor, BitXorAssign, Not};

#[cfg(all(
    target_arch = "x86_64",
    not(any(miri, side_channel_toolkit_portable, side_channel_toolkit_msan))
))]
mod x86_64;
#[cfg(all(
    target_arch = "x86_64",
    not(any(miri, side_channel_toolkit_portable, side_channel_toolkit_msan))
))]
use x86_64 as backend;

#[cfg(all(
    target_arch = "aarch64",
    not(any(miri, side_channel_toolkit_portable, side_channel_toolkit_msan))
))]
mod aarch64;
#[cfg(all(
    target_arch = "aarch64",
    not(any(miri, side_channel_toolkit_portable, side_channel_toolkit_msan))
))]
use aarch64 as backend;

#[cfg(all(
    target_arch = "arm",
    not(any(miri, side_channel_toolkit_portable, side_channel_toolkit_msan))
))]
mod arm;
#[cfg(all(
    target_arch = "arm",
    not(any(miri, side_channel_toolkit_portable, side_channel_toolkit_msan))
))]
use arm as backend;

#[cfg(all(
    any(target_arch = "riscv32", target_arch = "riscv64"),
    not(any(miri, side_channel_toolkit_portable, side_channel_toolkit_msan))
))]
mod riscv;
#[cfg(all(
    any(target_arch = "riscv32", target_arch = "riscv64"),
    not(any(miri, side_channel_toolkit_portable, side_channel_toolkit_msan))
))]
use riscv as backend;

// Compiled in tests on every target, so that the tests can hold the assembly against it.
#[cfg(any(
    test,
    not(all(
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "riscv32",
            target_arch = "riscv64",
        ),
        not(any(miri, side_channel_toolkit_portable, side_channel_toolkit_msan))
    ))
))]
mod portable;
#[cfg(not(all(
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv32",
        target_arch = "riscv64",
    ),
    not(any(miri, side_channel_toolkit_portable, side_channel_toolkit_msan))
)))]
use portable as backend;

/// The back end of this build: `"x86_64"`, `"aarch64"`, `"arm"` or `"riscv"` for the inline
/// assembly, `"portable"` for the mask arithmetic behind a barrier (module docs).
pub const BACKEND: &str = backend::NAME;

/// A secret condition, true or false, held where the compiler cannot see which (module docs).
///
/// It has no `PartialEq`, no `PartialOrd` and no conversion to `bool` but
/// [`declassify`](Mask::declassify), since each of them would decide on the secret, and its
/// `Debug` output does not show it.
///
/// ```compile_fail,E0369
/// use side_channel_toolkit::ct::Mask;
///
/// let same = Mask::eq(1u8, 1) == Mask::TRUE;
/// ```
#[derive(Clone, Copy)]
#[must_use]
pub struct Mask(
    /// All ones for true, zero for false, and nothing else: every constructor makes one of the
    /// two, and the back ends rely on it.
    usize,
);

impl Mask {
    /// The condition that holds.
    pub const TRUE: Self = Self(usize::MAX);

    /// The condition that does not hold.
    pub const FALSE: Self = Self(0);

    /// `condition` as a mask.
    ///
    /// Rust promises nothing about how it computes a `bool`, and a comparison may come out of a
    /// branch, so this is for conditions that are public, or that come from code checked
    /// otherwise. For secrets, use the comparisons of this type.
    #[inline]
    pub fn from_bool(condition: bool) -> Self {
        Self::nonzero(u8::from(condition))
    }

    /// Whether `x` is not zero. Every value but zero counts as true, 2 and `0x80` as much as 1.
    #[inline]
    pub fn nonzero<T: Word>(x: T) -> Self {
        Self(x.ct_nonzero())
    }

    /// Whether the lowest bit of `x` is set.
    #[inline]
    pub fn lsb<T: Word>(x: T) -> Self {
        Self((x & T::ONE).ct_nonzero())
    }

    /// Whether `a == b`.
    #[inline]
    pub fn eq<T: Word>(a: T, b: T) -> Self {
        !Self::ne(a, b)
    }

    /// Whether `a != b`.
    #[inline]
    pub fn ne<T: Word>(a: T, b: T) -> Self {
        Self((a ^ b).ct_nonzero())
    }

    /// Whether `a < b`.
    #[inline]
    pub fn lt<T: Word>(a: T, b: T) -> Self {
        Self(a.ct_lt(b))
    }

    /// Whether `a <= b`.
    #[inline]
    pub fn le<T: Word>(a: T, b: T) -> Self {
        !Self::lt(b, a)
    }

    /// Whether `a > b`.
    #[inline]
    pub fn gt<T: Word>(a: T, b: T) -> Self {
        Self::lt(b, a)
    }

    /// Whether `a >= b`.
    #[inline]
    pub fn ge<T: Word>(a: T, b: T) -> Self {
        !Self::lt(a, b)
    }

    /// Whether `a` and `b` hold the same elements.
    ///
    /// Slices of different lengths are unequal. The lengths are public: the function returns at
    /// once when they differ.
    pub fn eq_slices<T: Word>(a: &[T], b: &[T]) -> Self {
        if a.len() != b.len() {
            return Self::FALSE;
        }
        let mut diff = T::ZERO;
        for (&x, &y) in a.iter().zip(b) {
            diff = diff | (x ^ y);
        }
        !Self::nonzero(diff)
    }

    /// Whether `a < b` in the order of Rust's slices: the first element that differs decides, and
    /// a proper prefix is smaller than the slice that it begins.
    ///
    /// The lengths are public. For numbers stored least significant element first, compare the
    /// slices reversed.
    pub fn lt_slices<T: Word>(a: &[T], b: &[T]) -> Self {
        let common = a.len().min(b.len());
        let mut lt = Self::from_bool(a.len() < b.len());
        // From the last common element to the first, so that the first difference decides.
        for i in (0..common).rev() {
            let (x, y) = (a[i], b[i]);
            let differ = Self::ne(x, y);
            lt = (differ & Self::lt(x, y)) | (!differ & lt);
        }
        lt
    }

    /// Whether `a <= b` in the order of Rust's slices ([`lt_slices`](Mask::lt_slices)).
    #[inline]
    pub fn le_slices<T: Word>(a: &[T], b: &[T]) -> Self {
        !Self::lt_slices(b, a)
    }

    /// Whether `a > b` in the order of Rust's slices ([`lt_slices`](Mask::lt_slices)).
    #[inline]
    pub fn gt_slices<T: Word>(a: &[T], b: &[T]) -> Self {
        Self::lt_slices(b, a)
    }

    /// Whether `a >= b` in the order of Rust's slices ([`lt_slices`](Mask::lt_slices)).
    #[inline]
    pub fn ge_slices<T: Word>(a: &[T], b: &[T]) -> Self {
        !Self::lt_slices(a, b)
    }

    /// `if_true` where the mask holds, `if_false` where it does not.
    #[inline]
    #[must_use]
    pub fn select<T: Word>(self, if_true: T, if_false: T) -> T {
        T::ct_select(self.0, if_true, if_false)
    }

    /// Sets `*dst` to `src` where the mask holds, and leaves it where it does not.
    #[inline]
    pub fn assign<T: Word>(self, dst: &mut T, src: T) {
        *dst = self.select(src, *dst);
    }

    /// Swaps `*a` and `*b` where the mask holds.
    #[inline]
    pub fn swap<T: Word>(self, a: &mut T, b: &mut T) {
        let (x, y) = (*a, *b);
        *a = self.select(y, x);
        *b = self.select(x, y);
    }

    /// Copies `src` into `dst` where the mask holds, element by element as
    /// [`assign`](Mask::assign) does.
    ///
    /// # Panics
    /// If the lengths differ.
    pub fn assign_slice<T: Word>(self, dst: &mut [T], src: &[T]) {
        assert_eq!(
            dst.len(),
            src.len(),
            "assign_slice: the slices differ in length"
        );
        for (d, &s) in dst.iter_mut().zip(src) {
            self.assign(d, s);
        }
    }

    /// Swaps the elements of `a` and `b` where the mask holds, pair by pair as
    /// [`swap`](Mask::swap) does.
    ///
    /// # Panics
    /// If the lengths differ.
    pub fn swap_slices<T: Word>(self, a: &mut [T], b: &mut [T]) {
        assert_eq!(a.len(), b.len(), "swap_slices: the slices differ in length");
        for (x, y) in a.iter_mut().zip(b) {
            self.swap(x, y);
        }
    }

    /// The condition as a `bool`, revealed on purpose: the code may branch on it from here on.
    ///
    /// It also marks the value as public to Memcheck, as
    /// [`ctgrind::declassify`](crate::ctgrind::declassify) does.
    #[inline]
    #[must_use]
    pub fn declassify(self) -> bool {
        crate::ctgrind::declassify(self.0) != 0
    }
}

/// The entry of `table` at `index`, read so that the addresses do not depend on `index`: every
/// entry is read, and a mask keeps the one at `index`.
///
/// Zero when `index` is out of range, without a panic, since a check of the index would reveal it.
/// The length of the table is public, and the time grows with it.
pub fn lookup<T: Word>(table: &[T], index: usize) -> T {
    let mut out = T::ZERO;
    for (i, &entry) in table.iter().enumerate() {
        Mask::eq(i, index).assign(&mut out, entry);
    }
    out
}

/// Copies row `index` of `table`, a table of rows of `out.len()` entries each, into `out`, reading
/// every row as [`lookup`] reads every entry.
///
/// `out` is all zeros when `index` is out of range, and is left alone when it is empty. A table of
/// arrays fits as `table.as_flattened()`.
///
/// # Panics
/// If the length of `table` is not a multiple of the length of `out`.
pub fn lookup_into<T: Word>(table: &[T], index: usize, out: &mut [T]) {
    let width = out.len();
    if width == 0 {
        return;
    }
    assert!(
        table.len().is_multiple_of(width),
        "lookup_into: the table does not hold whole rows of `out.len()` entries"
    );
    out.fill(T::ZERO);
    for (row, entries) in table.chunks_exact(width).enumerate() {
        Mask::eq(row, index).assign_slice(out, entries);
    }
}

impl BitAnd for Mask {
    type Output = Self;

    #[inline]
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

impl BitOr for Mask {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitXor for Mask {
    type Output = Self;

    #[inline]
    fn bitxor(self, rhs: Self) -> Self {
        Self(self.0 ^ rhs.0)
    }
}

impl Not for Mask {
    type Output = Self;

    #[inline]
    fn not(self) -> Self {
        Self(!self.0)
    }
}

impl BitAndAssign for Mask {
    #[inline]
    fn bitand_assign(&mut self, rhs: Self) {
        *self = *self & rhs;
    }
}

impl BitOrAssign for Mask {
    #[inline]
    fn bitor_assign(&mut self, rhs: Self) {
        *self = *self | rhs;
    }
}

impl BitXorAssign for Mask {
    #[inline]
    fn bitxor_assign(&mut self, rhs: Self) {
        *self = *self ^ rhs;
    }
}

/// [`Mask::FALSE`].
impl Default for Mask {
    #[inline]
    fn default() -> Self {
        Self::FALSE
    }
}

impl fmt::Debug for Mask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Mask(<redacted>)")
    }
}

/// A mask is a word, so [`ctgrind::secret`](crate::ctgrind::secret) can mark it.
impl crate::ctgrind::Plain for Mask {}

/// With the feature `subtle`: a `subtle::Choice` as a mask, where every value but 0 is true.
///
/// `subtle` keeps a `Choice` at 0 or 1 only by a `debug_assert`, so a release build may hand over
/// another value, which this conversion reads as [`Mask::nonzero`] does.
#[cfg(feature = "subtle")]
impl From<subtle::Choice> for Mask {
    #[inline]
    fn from(choice: subtle::Choice) -> Self {
        Self::nonzero(choice.unwrap_u8())
    }
}

/// With the feature `subtle`: the mask as a `subtle::Choice`, 1 for true and 0 for false.
#[cfg(feature = "subtle")]
impl From<Mask> for subtle::Choice {
    #[inline]
    fn from(mask: Mask) -> Self {
        Self::from((mask.0 & 1) as u8)
    }
}

/// With the feature `ctutils`: a `ctutils::Choice` as a mask, where every value but 0 is true.
#[cfg(feature = "ctutils")]
impl From<ctutils::Choice> for Mask {
    #[inline]
    fn from(choice: ctutils::Choice) -> Self {
        Self::nonzero(choice.to_u8())
    }
}

/// With the feature `ctutils`: the mask as a `ctutils::Choice`.
#[cfg(feature = "ctutils")]
impl From<Mask> for ctutils::Choice {
    #[inline]
    fn from(mask: Mask) -> Self {
        Self::from_u8_lsb((mask.0 & 1) as u8)
    }
}

/// The integer types that the primitives take: `u8`, `u16`, `u32`, `u64`, `u128`, `usize` and
/// their signed counterparts. Sealed: it cannot be implemented outside this crate.
pub trait Word: sealed::Sealed {}

mod sealed {
    use core::ops::{BitAnd, BitOr, BitXor};

    pub trait Sealed:
        Copy + BitAnd<Output = Self> + BitOr<Output = Self> + BitXor<Output = Self>
    {
        const ZERO: Self;
        const ONE: Self;

        /// All ones if the value is not zero, else zero.
        fn ct_nonzero(self) -> usize;

        /// All ones if `self < other` in the order of the type, signed or not, else zero.
        fn ct_lt(self, other: Self) -> usize;

        /// `a` where `mask` is all ones, `b` where it is zero.
        fn ct_select(mask: usize, a: Self, b: Self) -> Self;
    }
}

/// Implements [`Word`] for each type, through the back end's functions on the wide type that holds
/// it: `$t` is the type, `$u` its unsigned counterpart, `$w` the wide type, and `$flip` the bit to
/// flip before an unsigned comparison, the sign bit for signed types and 0 for unsigned ones.
macro_rules! word {
    ($($t:ty => $u:ty, $w:ty, $nonzero:ident, $lt:ident, $select:ident, $flip:expr;)*) => {$(
        // The casts go through the unsigned and the wide type, which some types already are.
        #[allow(clippy::unnecessary_cast, clippy::identity_op)]
        impl sealed::Sealed for $t {
            const ZERO: Self = 0;
            const ONE: Self = 1;

            #[inline(always)]
            fn ct_nonzero(self) -> usize {
                backend::$nonzero(self as $u as $w)
            }

            #[inline(always)]
            fn ct_lt(self, other: Self) -> usize {
                // Flipping the sign bit maps the order of the signed values onto the order of the
                // unsigned ones.
                backend::$lt((self as $u ^ $flip) as $w, (other as $u ^ $flip) as $w)
            }

            #[inline(always)]
            fn ct_select(mask: usize, a: Self, b: Self) -> Self {
                backend::$select(mask, a as $u as $w, b as $u as $w) as $u as $t
            }
        }

        impl Word for $t {}
    )*};
}

word! {
    u8 => u8, u32, nonzero_u32, lt_u32, select_u32, 0;
    u16 => u16, u32, nonzero_u32, lt_u32, select_u32, 0;
    u32 => u32, u32, nonzero_u32, lt_u32, select_u32, 0;
    u64 => u64, u64, nonzero_u64, lt_u64, select_u64, 0;
    u128 => u128, u128, nonzero_u128, lt_u128, select_u128, 0;
    i8 => u8, u32, nonzero_u32, lt_u32, select_u32, i8::MIN as u8;
    i16 => u16, u32, nonzero_u32, lt_u32, select_u32, i16::MIN as u16;
    i32 => u32, u32, nonzero_u32, lt_u32, select_u32, i32::MIN as u32;
    i64 => u64, u64, nonzero_u64, lt_u64, select_u64, i64::MIN as u64;
    i128 => u128, u128, nonzero_u128, lt_u128, select_u128, i128::MIN as u128;
}

#[cfg(target_pointer_width = "64")]
word! {
    usize => usize, u64, nonzero_u64, lt_u64, select_u64, 0;
    isize => usize, u64, nonzero_u64, lt_u64, select_u64, isize::MIN as usize;
}

#[cfg(any(target_pointer_width = "16", target_pointer_width = "32"))]
word! {
    usize => usize, u32, nonzero_u32, lt_u32, select_u32, 0;
    isize => usize, u32, nonzero_u32, lt_u32, select_u32, isize::MIN as usize;
}

#[cfg(test)]
mod tests {
    use super::{Mask, backend, portable};

    /// SplitMix64: inputs that look random and are the same in every run.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn wide(&mut self) -> u128 {
            (u128::from(self.next()) << 64) | u128::from(self.next())
        }
    }

    /// Values where comparisons and borrows change: zero, one, the top bit, all ones and their
    /// neighbours, then random ones, as a 128-bit pattern to truncate.
    fn patterns(rng: &mut Rng, i: usize) -> u128 {
        const EDGES: [u128; 12] = [
            0,
            1,
            2,
            3,
            0x7f,
            0x80,
            0xff,
            0x7fff_ffff,
            0x8000_0000,
            0xffff_ffff,
            1 << 63,
            u128::MAX,
        ];
        match EDGES.get(i) {
            Some(&e) => e,
            None if i.is_multiple_of(3) => !rng.wide(),
            None if i % 3 == 1 => rng.wide() >> (rng.next() % 128),
            None => rng.wide(),
        }
    }

    /// The back end of the build gives the same masks and selections as the portable one, which in
    /// a portable build is a check of the portable code against itself.
    #[test]
    fn the_back_end_agrees_with_the_portable_one() {
        let mut rng = Rng(1);
        for i in 0..400 {
            let a = patterns(&mut rng, i);
            for j in 0..60 {
                let b = match j {
                    0 => a,
                    1 => a.wrapping_add(1),
                    2 => a.wrapping_sub(1),
                    _ => patterns(&mut rng, j),
                };
                let (a32, b32, a64, b64) = (a as u32, b as u32, a as u64, b as u64);
                assert_eq!(backend::nonzero_u32(a32), portable::nonzero_u32(a32));
                assert_eq!(backend::nonzero_u64(a64), portable::nonzero_u64(a64));
                assert_eq!(backend::nonzero_u128(a), portable::nonzero_u128(a));
                assert_eq!(backend::lt_u32(a32, b32), portable::lt_u32(a32, b32));
                assert_eq!(backend::lt_u64(a64, b64), portable::lt_u64(a64, b64));
                assert_eq!(backend::lt_u128(a, b), portable::lt_u128(a, b));
                for m in [0, usize::MAX] {
                    assert_eq!(
                        backend::select_u32(m, a32, b32),
                        portable::select_u32(m, a32, b32)
                    );
                    assert_eq!(
                        backend::select_u64(m, a64, b64),
                        portable::select_u64(m, a64, b64)
                    );
                    assert_eq!(
                        backend::select_u128(m, a, b),
                        portable::select_u128(m, a, b)
                    );
                }
            }
        }
    }

    /// Every constructor makes all ones or zero, on the back end of the build.
    #[test]
    fn masks_are_all_ones_or_zero() {
        let whole = |m: Mask| assert!(m.0 == 0 || m.0 == usize::MAX, "{:#x}", m.0);
        let mut rng = Rng(2);
        for i in 0..300 {
            let (a, b) = (patterns(&mut rng, i), patterns(&mut rng, i + 7));
            whole(Mask::nonzero(a as u8));
            whole(Mask::nonzero(a as i16));
            whole(Mask::nonzero(a as u64));
            whole(Mask::nonzero(a));
            whole(Mask::lsb(a as u32));
            whole(Mask::eq(a as u8, b as u8));
            whole(Mask::lt(a as i8, b as i8));
            whole(Mask::lt(a as u32, b as u32));
            whole(Mask::lt(a as i64, b as i64));
            whole(Mask::lt(a, b));
            whole(Mask::lt(a as i128, b as i128));
            whole(Mask::ge(a as usize, b as usize));
            whole(Mask::from_bool(a & 1 == 1));
        }
        whole(Mask::lt_slices(&[1u8, 2], &[1, 3]));
        whole(Mask::eq_slices(&[1u8, 2], &[1, 2]));
    }
}

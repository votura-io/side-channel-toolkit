//! Fault countermeasures: checks that a single fault cannot turn into a pass.
//!
//! An attacker who glitches the clock or the supply of a chip, or shines a laser on it, can make
//! it skip an instruction or flip a bit of a result. The target is usually a check: a comparison
//! of a tag, a signature verification, a PIN. A plain comparison returns a `bool`, one bit that a
//! single fault can flip, and an `if` on it, one branch that a fault can skip.
//!
//! [`eq_slices`] compares two byte strings in two separate loops, with loads of their own, counts
//! the bytes each loop compared, and returns a [`Verdict`]: [`Verdict::PASS`], a 32-bit code with
//! 16 bits set, only if both comparisons say equal and both counts match the length of the other
//! string. Each of the four checks contributes a part of the code, chosen so that no set of failed
//! checks gives the pass code again and every set changes it by at least 12 bits, and every value
//! passes through a barrier that the compiler may neither merge with another nor remove, since
//! two computations that the compiler merges are no longer two.
//!
//! ```
//! use side_channel_toolkit::fault;
//!
//! let tag = [7u8; 16];
//! let verdict = fault::eq_slices(&tag, &[7u8; 16]);
//! assert!(verdict.passed());
//! assert!(!fault::eq_slices(&tag, &[8u8; 16]).passed());
//! ```
//!
//! What it does not do: the caller still branches on the verdict, and a fault can skip that
//! branch. Check the verdict again on the path that acts on the pass, so that one skipped branch
//! is not enough, and act on the code itself where the code allows it, such as by mixing it into
//! a key. The comparison takes the time of the full length whatever the bytes, as
//! [`ct::Mask::eq_slices`](crate::ct::Mask::eq_slices) does, and its operands are only as safe
//! from faults as the code that computed them.
//!
//! The simulation of the compiled code (`leakage`, on the Cortex-M0) injects every single fault
//! into a comparison of unequal 16-byte strings: a skip of each instruction, and a flip of each
//! bit of each result, 15,840 faults a run. None in [`eq_slices`] makes it pass, while the plain
//! comparison of [`ct`](crate::ct) passes under 86 to 107 of its 4,356. Three faults in the
//! caller's moves of the arguments make it pass, by making both lengths zero or both pointers
//! equal, which is the limit above. Getting there took three rounds of the simulation: a verdict
//! made by XOR of a failure mask into the pass code passed when that XOR was skipped, two failed
//! checks whose parts were complements cancelled out, and the compiler merged two barriers on
//! the two lengths into one and computed the verdict of empty strings in advance, on a path that a
//! skipped comparison reached.

use crate::barrier;
use crate::ct::Mask;

/// The outcome of a check that a single fault should not turn into a pass.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Verdict(u32);

impl Verdict {
    /// The code of a pass: 16 bits set, far from 0, from all ones and from the code of a failure,
    /// its complement.
    pub const PASS: u32 = 0x9a6c_53a5;

    /// The code, to act on where the code allows it.
    pub fn code(self) -> u32 {
        self.0
    }

    /// Whether the code is the pass code, exactly.
    pub fn passed(self) -> bool {
        barrier::opaque_u32(self.0) == Self::PASS
    }
}

impl core::fmt::Debug for Verdict {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            Self::PASS => f.write_str("Verdict(pass)"),
            code => write!(f, "Verdict(fail, {code:#010x})"),
        }
    }
}

/// The part of each check when it passes. The pass code is their XOR.
const PASSED: [u32; 4] = [
    0x3c5a_96e1,
    0xc369_a51e,
    0x5aa5_0ff0,
    Verdict::PASS ^ 0x3c5a_96e1 ^ 0xc369_a51e ^ 0x5aa5_0ff0,
];

/// What a failed check changes in its part. They are linearly independent, so no set of failed
/// checks gives the pass code again, and every combination of them flips at least 12 bits
/// (`tests::failures_stay_far_from_the_pass_code`).
const FAILED: [u32; 4] = [0xf0f0_3c3c, 0x0ff0_c3c3, 0x33cc_5aa5, 0xcc33_5aa5];

/// The part of check `i`.
#[inline(always)]
fn part(i: usize, passed: Mask) -> u32 {
    barrier::opaque_u32(passed.select(PASSED[i], PASSED[i] ^ FAILED[i]))
}

/// Whether `a` and `b` are equal, as a [`Verdict`] that a single fault cannot turn into a pass. The
/// lengths are public, and unequal lengths fail at once.
pub fn eq_slices(a: &[u8], b: &[u8]) -> Verdict {
    if a.len() != b.len() {
        return Verdict(!Verdict::PASS);
    }
    // Each check gets the length through a barrier of its own, so that the compiler cannot
    // specialize the code for a length, such as a path for empty strings whose verdict it knows
    // in advance, which a fault on a branch could reach.
    let (n1, n2) = (barrier::opaque(a.len()), barrier::opaque(b.len()));
    // First check: the OR of the differences, zero if equal.
    let mut differ = 0u32;
    let mut first = 0usize;
    for i in 0..n1 {
        // SAFETY: `i` is below `n1`, the common length, and the reads are of bytes.
        let (x, y) = unsafe { (*a.as_ptr().add(i), *b.as_ptr().add(i)) };
        differ = barrier::opaque_u32(differ | (u32::from(x) ^ u32::from(y)));
        first = barrier::opaque(first + 1);
    }
    // Second check, with loads of its own, so that one faulted load reaches one check only: the
    // AND of the agreements, 0xff if equal.
    let mut agree = 0xffu32;
    let mut second = 0usize;
    for i in 0..n2 {
        // SAFETY: as above, with `n2`.
        let (x, y) = unsafe {
            (
                a.as_ptr().add(i).read_volatile(),
                b.as_ptr().add(i).read_volatile(),
            )
        };
        agree = barrier::opaque_u32(agree & (!(u32::from(x) ^ u32::from(y)) & 0xff));
        second = barrier::opaque(second + 1);
    }
    // Each check gives its part of the code, the count of each loop against the length of the
    // other, through yet another barrier, so that a loop cut short by a fault fails.
    let code = part(0, Mask::eq(differ, 0))
        ^ part(1, Mask::eq(agree, 0xff))
        ^ part(2, Mask::eq(first, barrier::opaque(b.len())))
        ^ part(3, Mask::eq(second, barrier::opaque(a.len())));
    Verdict(barrier::opaque_u32(code))
}

#[cfg(test)]
mod tests {
    use super::{FAILED, PASSED, Verdict, eq_slices};

    #[test]
    fn the_parts_give_the_pass_code() {
        assert_eq!(PASSED.iter().fold(0, |acc, p| acc ^ p), Verdict::PASS);
        assert_eq!(Verdict::PASS.count_ones(), 16);
    }

    /// Every set of failed checks changes the code by at least 12 bits, so neither another set of
    /// failures nor one flipped bit gives the pass code.
    #[test]
    fn failures_stay_far_from_the_pass_code() {
        for set in 1u32..16 {
            let change = (0..4)
                .filter(|i| set & (1 << i) != 0)
                .fold(0, |acc, i| acc ^ FAILED[i]);
            assert!(
                change.count_ones() >= 12,
                "failures {set:#06b} change {} bits",
                change.count_ones()
            );
        }
    }

    #[test]
    fn equal_and_unequal() {
        assert!(eq_slices(&[1, 2, 3], &[1, 2, 3]).passed());
        assert!(eq_slices(&[], &[]).passed());
        for i in 0..3 {
            let mut b = [1, 2, 3];
            b[i] ^= 0x80;
            assert!(!eq_slices(&[1, 2, 3], &b).passed());
        }
        assert!(!eq_slices(&[1, 2], &[1, 2, 3]).passed());
    }
}

//! Fault countermeasures: checks that a single fault cannot turn into a pass, and the release of a
//! secret that a single fault cannot let out.
//!
//! An attacker who glitches the clock or the supply of a chip, or shines a laser on it, can make
//! it skip instructions, flip a bit of a result, of a value on its way to or from memory, or of an
//! instruction as it is fetched. The target is usually a check: a comparison of a tag, a signature
//! verification, a PIN. A plain comparison returns a `bool`, one bit that a single fault can flip,
//! and an `if` on it, one branch that a fault can skip.
//!
//! [`eq_slices`] compares two byte strings in two separate loops, each with copies of its own of
//! both pointers and both lengths and loads of its own, counts the bytes each loop compared, and
//! returns a [`Verdict`]: [`Verdict::PASS`], a 32-bit code with 16 bits set, only if both
//! comparisons say equal and both counts match the length of the other string. Each of the four
//! checks contributes a part of the code, chosen so that no set of failed checks gives the pass
//! code again and every set changes it by at least 12 bits, and every value passes through a
//! barrier that the compiler may neither merge with another nor remove, since two computations
//! that the compiler merges are no longer two. [`Verdict::and`] combines two verdicts the same way,
//! and [`release`] copies a secret only for a verdict that passed, such as a signature only after
//! its verification.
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
//! is not enough, act on the code itself where the code allows it, such as by mixing it into a
//! key, or let [`release`] act on it. The comparison takes the time of the full length whatever
//! the bytes, as [`ct::Mask::eq_slices`](crate::ct::Mask::eq_slices) does, and its operands are
//! only as safe from faults as the code that computed them.
//!
//! The simulation (`leakage`, `tests/leakage.rs`), on the Cortex-M0, M3, M4 and M33 and on RV32,
//! plain and for the Hazard3, injects every single fault of its models into each function: skips
//! of one to three instructions in a row, a flip of each bit of each register, load and store of
//! each instruction, its results reset to zero and set to all ones, its condition taken the other
//! way, and a flip of each bit of each instruction as it is fetched, 18,000 to 24,000 faults in a
//! comparison of unequal 16-byte strings. Since 0.2.5 every register that holds no argument starts
//! each function with what a caller could leave there, the pass code of another verdict or the
//! addresses and lengths of the strings, and the release runs with a third secret, whose first 8
//! bytes are an address after the output and whose last 8 are zero. No fault of any model makes
//! [`eq_slices`] or [`Verdict::and`] pass, or makes the output of [`release`] depend on the secret,
//! on any of the six, while the plain comparison of [`ct`](crate::ct) passes under 329 of its 7,695
//! on the Cortex-M0. A flipped bit of an instruction can turn it into a branch, which skips any part
//! of a function, into a store that rewrites an input, or into two instructions that write two
//! registers, and compiled code cannot rule that out: up to 0.2.2 one or two such faults made
//! [`eq_slices`] pass on Thumb-2. So on 32-bit Arm and RV32 all three are assembly, written so that
//! none does, the combination and the release on RV32 since 0.2.5: their compiled code passed the
//! same campaigns in the builds simulated, which another compiler could change. No fault of any
//! model makes whether a run of [`release`] crashes depend on the secret either, on any of the six,
//! nor what it writes past its output. Up to 0.2.3 an instruction that a flipped bit turned into a
//! load or a store through the register of a byte of the secret did the first, 55 times on the
//! Cortex-M0, whose loads and stores of a word or a halfword fault at an address that is no
//! multiple of their size, and 31 flipped bits on each of the M3, M4 and M33 did the second, which
//! neither the output nor a crash shows. In 0.2.4 the release on 32-bit Arm let the secret out
//! under one flipped bit when the caller left the pass code in r8: the compiler moved the code into
//! the register of the block with `mov r3, r0`, which the bit made `mov r3, r8`. Since 0.2.5 it is
//! a function of its own in assembly, which takes the code where it arrives.
//!
//! `tests/fault_native.rs` injects the faults of the same models, and flips of the flags, into the
//! code as it runs on Linux, through `ptrace`: on x86-64, AArch64 and 32-bit x86 on the processor,
//! and on RISC-V 64, PowerPC 64 and s390x in virtual machines under QEMU. It starts each function
//! with the registers that hold no argument set as the simulation does, and the floating-point and
//! vector registers holding the secret for the release. On all six the combination and the release
//! are assembly, and the comparison too on all but AArch64, whose compiled comparison withstands
//! the campaign. No fault makes them pass or let anything out, on any of the six. The compiled code
//! did not withstand it: on x86-64 the compiled release let the secret out under 286 of 76,485
//! faults, the compiled combination passed under 2 to 6 faults in each of its cases and the
//! compiled comparison under 1 or 2 in three of its cases, and on the other five the compiled
//! combination passed too, and the compiled release let the secret out on all of them but s390x.
//! And it found faults in the assembly of 0.2.4 that a caller's registers decide: on x86-64 a
//! flipped bit turned a copy of a code around and wrote what the caller left in r8 over it, and on
//! AArch64 one turned the store of each byte of the release into a store of v0, which a copy of the
//! secret with vector instructions fills. Faults in the caller's moves of the arguments can make
//! the comparison pass too, by making both lengths zero or both pointers equal, which is the limit
//! above. On other architectures the code is compiled and nothing checks it.

use crate::barrier;

#[cfg(all(
    target_arch = "aarch64",
    not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
))]
mod aarch64;
#[cfg(all(
    target_arch = "arm",
    not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
))]
mod arm;
#[cfg(all(
    target_arch = "powerpc64",
    not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
))]
mod powerpc64;
#[cfg(all(
    target_arch = "riscv32",
    not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
))]
mod riscv;
#[cfg(all(
    target_arch = "riscv64",
    not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
))]
mod riscv64;
#[cfg(all(
    target_arch = "s390x",
    not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
))]
mod s390x;
#[cfg(all(
    target_arch = "x86",
    not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
))]
mod x86;
#[cfg(all(
    target_arch = "x86_64",
    not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
))]
mod x86_64;

/// Items that the compiled versions of [`eq_slices`] and [`Verdict::and`] share, where either is
/// compiled: everywhere but the architectures that run both in assembly (`fault/*.rs`), outside
/// Miri, MemorySanitizer and the portable build.
macro_rules! compiled {
    ($($item:item)*) => {$(
        #[cfg(not(all(
            any(
                target_arch = "arm",
                target_arch = "riscv32",
                target_arch = "riscv64",
                target_arch = "s390x",
                target_arch = "powerpc64",
                target_arch = "x86",
                target_arch = "x86_64"
            ),
            not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
        )))]
        $item
    )*};
}

/// Items of the compiled versions of [`Verdict::and`] and [`release`], where they are not assembly:
/// the eight architectures of `fault/*.rs` run both in assembly.
macro_rules! compiled_and_release {
    ($($item:item)*) => {$(
        #[cfg(not(all(
            any(
                target_arch = "arm",
                target_arch = "riscv32",
                target_arch = "riscv64",
                target_arch = "s390x",
                target_arch = "powerpc64",
                target_arch = "x86",
                target_arch = "x86_64",
                target_arch = "aarch64"
            ),
            not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
        )))]
        $item
    )*};
}

/// Items of the compiled version of [`eq_slices`] alone, where it is not assembly.
macro_rules! compiled_comparison {
    ($($item:item)*) => {$(
        #[cfg(not(all(
            any(
                target_arch = "arm",
                target_arch = "riscv32",
                target_arch = "riscv64",
                target_arch = "s390x",
                target_arch = "powerpc64",
                target_arch = "x86",
                target_arch = "x86_64"
            ),
            not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
        )))]
        $item
    )*};
}

compiled! {
    use crate::ct::Mask;
}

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

compiled! {
    /// The part of check `i`.
    #[inline(always)]
    fn part(i: usize, passed: Mask) -> u32 {
        barrier::opaque_u32(passed.select(PASSED[i], PASSED[i] ^ FAILED[i]))
    }
}

compiled_and_release! {
    /// What the second comparison of a code with the pass code adds to both: the second
    /// comparison is of `code ^ OTHER` with `PASS ^ OTHER`, a computation of its own.
    const OTHER: u32 = 0x5f37_59df;

    /// Two copies of a code in registers of their own, the first through a barrier and the second
    /// loaded from memory, so that a fault on the register of one reaches one comparison only.
    #[inline(always)]
    fn copies(code: u32) -> (u32, u32) {
        let first = barrier::opaque_u32(code);
        // SAFETY: a read of a local variable.
        let second = barrier::opaque_u32(unsafe { core::ptr::read_volatile(&code) });
        (first, second)
    }

    /// The two comparisons of a code with the pass code, made apart.
    #[inline(always)]
    fn comparisons(code: u32) -> (Mask, Mask) {
        let (first, second) = copies(code);
        (
            Mask::eq(first, barrier::opaque_u32(Verdict::PASS)),
            Mask::eq(
                barrier::opaque_u32(second ^ OTHER),
                barrier::opaque_u32(Verdict::PASS ^ OTHER),
            ),
        )
    }
}

impl Verdict {
    /// Whether both checks passed: [`Verdict::PASS`] if both did, a failure otherwise, which a
    /// single fault in this function does not turn into a pass.
    ///
    /// Each verdict gives two parts of the code, from two comparisons with the pass code made
    /// apart, so that a fault that fixes one comparison of a failed verdict leaves the other, whose
    /// part keeps the code at least 12 bits from the pass code. A failed verdict stays failed
    /// whatever it is combined with, and two failures do not cancel out, as they would if the
    /// codes were combined by XOR.
    ///
    /// ```
    /// use side_channel_toolkit::fault;
    ///
    /// let tag = [7u8; 16];
    /// let both = fault::eq_slices(&tag, &[7u8; 16]).and(fault::eq_slices(&[1, 2], &[1, 2]));
    /// assert!(both.passed());
    /// assert!(!fault::eq_slices(&tag, &[8u8; 16]).and(both).passed());
    /// ```
    #[must_use]
    #[cfg_attr(
        all(
            any(
                target_arch = "arm",
                target_arch = "riscv32",
                target_arch = "riscv64",
                target_arch = "s390x",
                target_arch = "powerpc64",
                target_arch = "x86_64",
                target_arch = "aarch64"
            ),
            not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
        ),
        inline(never)
    )]
    #[cfg_attr(
        all(
            target_arch = "x86",
            not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
        ),
        inline(always)
    )]
    pub fn and(self, other: Verdict) -> Verdict {
        #[cfg(all(
            target_arch = "arm",
            not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
        ))]
        return Verdict(arm::and(self.0, other.0));
        #[cfg(all(
            target_arch = "x86_64",
            not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
        ))]
        return Verdict(x86_64::and(self.0, other.0));
        #[cfg(all(
            target_arch = "aarch64",
            not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
        ))]
        return Verdict(aarch64::and(self.0, other.0));
        #[cfg(all(
            target_arch = "riscv32",
            not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
        ))]
        return Verdict(riscv::and(self.0, other.0));
        #[cfg(all(
            target_arch = "riscv64",
            not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
        ))]
        return Verdict(riscv64::and(self.0, other.0));
        #[cfg(all(
            target_arch = "s390x",
            not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
        ))]
        return Verdict(s390x::and(self.0, other.0));
        #[cfg(all(
            target_arch = "powerpc64",
            not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
        ))]
        return Verdict(powerpc64::and(self.0, other.0));
        #[cfg(all(
            target_arch = "x86",
            not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
        ))]
        return Verdict(x86::and(self.0, other.0));
        #[cfg(not(all(
            any(
                target_arch = "arm",
                target_arch = "riscv32",
                target_arch = "riscv64",
                target_arch = "s390x",
                target_arch = "powerpc64",
                target_arch = "x86",
                target_arch = "x86_64",
                target_arch = "aarch64"
            ),
            not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
        )))]
        self.and_compiled(other)
    }

    /// [`Verdict::and`] in Rust, where it is not assembly.
    #[cfg(not(all(
        any(
            target_arch = "arm",
            target_arch = "riscv32",
            target_arch = "riscv64",
            target_arch = "s390x",
            target_arch = "powerpc64",
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "aarch64"
        ),
        not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
    )))]
    #[inline(always)]
    fn and_compiled(self, other: Verdict) -> Verdict {
        let (a1, a2) = comparisons(self.0);
        let (b1, b2) = comparisons(other.0);
        let code = part(0, a1) ^ part(1, a2) ^ part(2, b1) ^ part(3, b2);
        Verdict(barrier::opaque_u32(code))
    }
}

compiled_and_release! {
    /// A copy of a code stored to memory and loaded back, into a register of its own. The place
    /// holds the code of a failure just before the code: a store of the code that a flipped bit
    /// turns into a load then loads that failure into the register of the code, and not what the
    /// place held before, such as the code of a verdict that passed, which an earlier copy left
    /// there.
    #[inline(always)]
    fn spilled(code: u32) -> u32 {
        let mut place = 0u32;
        // SAFETY: writes and a read of a local variable.
        let copy = unsafe {
            core::ptr::write_volatile(&mut place, !Verdict::PASS);
            core::ptr::write_volatile(&mut place, code);
            core::ptr::read_volatile(&place)
        };
        barrier::opaque_u32(copy)
    }

    /// All ones if `code` is the pass code and zero otherwise, from a comparison of its own: by
    /// arithmetic on the difference with the pass code, both salted with `salt`, so that two masks
    /// share no constant and no register, as two selections between the same two constants would.
    /// Each step goes through a barrier and takes only immediates: the compiler recognizes the
    /// arithmetic of a test for zero and turns it into such a selection, and it keeps a constant
    /// such as -1 in one register for all the masks.
    #[inline(always)]
    fn pass_mask(code: u32, salt: u32) -> u32 {
        let difference =
            barrier::opaque_u32(code ^ salt) ^ barrier::opaque_u32(Verdict::PASS ^ salt);
        let negated = barrier::opaque_u32(difference.wrapping_neg());
        // The top bit is set unless the difference is zero, and the arithmetic shift spreads it.
        let spread = barrier::opaque_u32(difference | negated);
        let failed = barrier::opaque_u32(((spread as i32) >> 31) as u32);
        barrier::opaque_u32(!failed)
    }
}

/// Copies `secret` to `out` if `verdict` passed, and writes zeros to `out` if it failed: what acts
/// on a check, such as the release of a signature only after its verification, or of decrypted
/// data only after the check of its tag.
///
/// Every byte goes through four masks, all ones only for the pass code, each from a comparison of
/// its own copy of the code. On 32-bit Arm and in the compiled code they are made again for every
/// byte, so that a fault that skips their making finds no mask of an earlier byte to use. On x86-64
/// and AArch64 they are made once, before the first byte, and the native campaign checks that no
/// instruction that a flipped bit turns into a jump skips their making. A single fault in this
/// function can spoil one mask, drop the AND with one and overwrite the register of another, as an
/// instruction turned into another one by a flipped bit can, or skip up to three instructions in a
/// row, three ANDs, and a mask is left that clears the byte: nothing of the secret reaches `out`
/// when the verdict failed.
/// The bytes of the secret pass one at a time through a register, as they must to be copied, and
/// the campaigns (`tests/leakage.rs`, `tests/fault_native.rs`) check that no single fault of their
/// models makes `out`, what the release writes past it, or whether a run crashes, depend on the
/// secret when the verdict failed. On 32-bit Arm, x86-64 and AArch64 the release is assembly
/// (module docs), in which the masks of a byte are made before the byte is loaded, the register of
/// the byte is never that of an address, and no flipped bit of the load puts the byte in an index
/// or a count. What it does not do: guard the pointers. A fault in the caller that points `secret`
/// at other data, or `out` elsewhere, is beyond it, as are faults on the code that computed the
/// verdict.
///
/// ```
/// use side_channel_toolkit::fault;
///
/// let signature = [9u8; 32];
/// let mut out = [0u8; 32];
/// fault::release(fault::eq_slices(&[1, 2], &[1, 2]), &signature, &mut out);
/// assert_eq!(out, signature);
/// fault::release(fault::eq_slices(&[1, 2], &[1, 3]), &signature, &mut out);
/// assert_eq!(out, [0; 32]);
/// ```
///
/// # Panics
///
/// If `secret` and `out` differ in length.
#[cfg_attr(
    all(
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "s390x",
            target_arch = "powerpc64"
        ),
        not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
    ),
    inline(never)
)]
#[cfg_attr(
    all(
        any(target_arch = "x86", target_arch = "arm"),
        not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
    ),
    inline(always)
)]
pub fn release(verdict: Verdict, secret: &[u8], out: &mut [u8]) {
    assert_eq!(
        secret.len(),
        out.len(),
        "fault::release: the secret and the output differ in length"
    );
    #[cfg(all(
        target_arch = "arm",
        not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
    ))]
    // SAFETY: both point to `secret.len()` bytes, `out` writable, as checked above.
    unsafe {
        arm::release(verdict.0, secret.as_ptr(), out.as_mut_ptr(), secret.len())
    };
    #[cfg(all(
        target_arch = "x86_64",
        not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
    ))]
    x86_64::release(verdict.0, secret, out);
    #[cfg(all(
        target_arch = "aarch64",
        not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
    ))]
    aarch64::release(verdict.0, secret, out);
    #[cfg(all(
        target_arch = "riscv32",
        not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
    ))]
    riscv::release(verdict.0, secret, out);
    #[cfg(all(
        target_arch = "riscv64",
        not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
    ))]
    riscv64::release(verdict.0, secret, out);
    #[cfg(all(
        target_arch = "s390x",
        not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
    ))]
    s390x::release(verdict.0, secret, out);
    #[cfg(all(
        target_arch = "powerpc64",
        not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
    ))]
    powerpc64::release(verdict.0, secret, out);
    #[cfg(all(
        target_arch = "x86",
        not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
    ))]
    // SAFETY: both point to `secret.len()` bytes, `out` writable, as checked above.
    unsafe {
        x86::release(verdict.0, secret.as_ptr(), out.as_mut_ptr(), secret.len())
    };
    #[cfg(not(all(
        any(
            target_arch = "arm",
            target_arch = "riscv32",
            target_arch = "riscv64",
            target_arch = "s390x",
            target_arch = "powerpc64",
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "aarch64"
        ),
        not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
    )))]
    compiled_release(verdict.0, secret, out);
}

compiled_and_release! {
    /// The compiled version of [`release`], where it is not assembly.
    #[inline(always)]
    fn compiled_release(code: u32, secret: &[u8], out: &mut [u8]) {
        let first = barrier::opaque_u32(code);
        let (second, third, fourth) = (spilled(code), spilled(code), spilled(code));
        // The masks are made again for every byte, from the copies: a fault that skips their
        // making, as an instruction turned into a branch by a flipped bit can, finds no mask of an
        // earlier byte in a register, and a branch past the copies leaves registers that hold no
        // pass code.
        for (o, &s) in out.iter_mut().zip(secret) {
            let m1 = pass_mask(first, 0x3c96_5a0f);
            let m2 = pass_mask(second, 0xa50f_c369);
            let m3 = pass_mask(third, 0x0ff0_96c3);
            let m4 = pass_mask(fourth, 0x6c3a_e55a);
            let x = barrier::opaque_u32(u32::from(s) & m1);
            let x = barrier::opaque_u32(x & m2);
            let x = barrier::opaque_u32(x & m3);
            *o = barrier::opaque_u32(x & m4) as u8;
        }
    }
}

compiled_comparison! {
    /// A copy of a word that the compiler can tie neither to the word nor to another copy: it goes
    /// through a barrier whose input differs for each `salt`, and the compiler merges two barriers
    /// only when their inputs are the same.
    #[inline(always)]
    fn copy(x: usize, salt: usize) -> usize {
        barrier::opaque(x ^ salt) ^ salt
    }

    /// The salts of the copies of the operands of [`eq_slices`], one for each copy.
    const SALTS: [usize; 8] = [
        0x5a5a_c3c3,
        0xa5a5_3c3c,
        0x0ff0_6996,
        0xf00f_9669,
        0x3c3c_a5a5,
        0xc3c3_5a5a,
        0x6996_0ff0,
        0x9669_f00f,
    ];
}

/// Whether `a` and `b` are equal, as a [`Verdict`] that a single fault cannot turn into a pass. The
/// lengths are public, and unequal lengths fail at once.
///
/// On 32-bit Arm, RV32, RISC-V 64, PowerPC 64, s390x, x86 and x86-64 the comparison is assembly
/// (module docs), elsewhere compiled code.
#[cfg_attr(
    all(
        any(
            target_arch = "arm",
            target_arch = "riscv32",
            target_arch = "riscv64",
            target_arch = "s390x",
            target_arch = "powerpc64"
        ),
        not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
    ),
    inline(never)
)]
#[cfg_attr(
    all(
        any(target_arch = "x86", target_arch = "x86_64"),
        not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
    ),
    inline(always)
)]
pub fn eq_slices(a: &[u8], b: &[u8]) -> Verdict {
    #[cfg(all(
        target_arch = "arm",
        not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
    ))]
    return Verdict(arm::eq_slices(a, b));
    #[cfg(all(
        target_arch = "riscv32",
        not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
    ))]
    return Verdict(riscv::eq_slices(a, b));
    #[cfg(all(
        target_arch = "riscv64",
        not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
    ))]
    return Verdict(riscv64::eq_slices(a, b));
    #[cfg(all(
        target_arch = "s390x",
        not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
    ))]
    return Verdict(s390x::eq_slices(a, b));
    #[cfg(all(
        target_arch = "powerpc64",
        not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
    ))]
    return Verdict(powerpc64::eq_slices(a, b));
    #[cfg(all(
        target_arch = "x86",
        not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
    ))]
    // SAFETY: the pointers and lengths are those of the two slices.
    return Verdict(unsafe { x86::eq_slices(a.as_ptr(), b.as_ptr(), a.len(), b.len()) });
    #[cfg(all(
        target_arch = "x86_64",
        not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
    ))]
    // SAFETY: as on x86.
    return Verdict(unsafe { x86_64::eq_slices(a.as_ptr(), a.len(), b.as_ptr(), b.len()) });
    #[cfg(not(all(
        any(
            target_arch = "arm",
            target_arch = "riscv32",
            target_arch = "riscv64",
            target_arch = "s390x",
            target_arch = "powerpc64",
            target_arch = "x86",
            target_arch = "x86_64"
        ),
        not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
    )))]
    eq_slices_compiled(a, b)
}

/// [`eq_slices`] in Rust, where it is not assembly.
#[cfg(not(all(
    any(
        target_arch = "arm",
        target_arch = "riscv32",
        target_arch = "riscv64",
        target_arch = "s390x",
        target_arch = "powerpc64",
        target_arch = "x86",
        target_arch = "x86_64"
    ),
    not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
)))]
#[inline(always)]
fn eq_slices_compiled(a: &[u8], b: &[u8]) -> Verdict {
    // The test of the lengths goes through a barrier, so that the compiler does not learn that
    // they are equal, which would let it merge them into one register below.
    if barrier::opaque(a.len() ^ b.len()) != 0 {
        return Verdict(!Verdict::PASS);
    }
    // Each check has copies of its own of both pointers and both lengths, so that a fault on a
    // copy, on its register or on its slot on the stack reaches one check only. Each length
    // also goes through a barrier so that the compiler cannot specialize the code for a length,
    // such as a path for empty strings whose verdict it knows in advance, which a fault on a
    // branch could reach.
    let pointer = |s: &[u8], salt: usize| s.as_ptr().map_addr(|p| copy(p, salt));
    let (a1, b1) = (pointer(a, SALTS[0]), pointer(b, SALTS[1]));
    let (n1, m1) = (copy(a.len(), SALTS[2]), copy(b.len(), SALTS[3]));
    let (a2, b2) = (pointer(a, SALTS[4]), pointer(b, SALTS[5]));
    let (n2, m2) = (copy(b.len(), SALTS[6]), copy(a.len(), SALTS[7]));
    // First check: the OR of the differences, zero if equal.
    let mut differ = 0u32;
    let mut first = 0usize;
    for i in 0..n1 {
        // SAFETY: `i` is below `n1`, the length of both, and the reads are of bytes.
        let (x, y) = unsafe { (*a1.add(i), *b1.add(i)) };
        differ = barrier::opaque_u32(differ | (u32::from(x) ^ u32::from(y)));
        first = barrier::opaque(first + 1);
    }
    // The first check gives its parts of the code at once, the count of the loop against a copy
    // of the length of the other string, so that a loop cut short by a fault fails. They wait in
    // memory: volatile writes, which the compiler may not move past the volatile loads of the
    // second check, so that no value of the first check is in a register while the second runs,
    // where one faulted instruction could reach both.
    let mut parts = [0u32; 2];
    // SAFETY: writes to a local array.
    unsafe {
        core::ptr::write_volatile(&mut parts[0], part(0, Mask::eq(differ, 0)));
        core::ptr::write_volatile(&mut parts[1], part(2, Mask::eq(first, m1)));
    }
    // Second check, with loads of its own, so that one faulted load reaches one check only: the
    // AND of the agreements, 0xff if equal.
    let mut agree = 0xffu32;
    let mut second = 0usize;
    for i in 0..n2 {
        // SAFETY: as above, with `n2`.
        let (x, y) = unsafe { (a2.add(i).read_volatile(), b2.add(i).read_volatile()) };
        agree = barrier::opaque_u32(agree & (!(u32::from(x) ^ u32::from(y)) & 0xff));
        second = barrier::opaque(second + 1);
    }
    // SAFETY: reads of the local array.
    let (p0, p2) = unsafe {
        (
            core::ptr::read_volatile(&parts[0]),
            core::ptr::read_volatile(&parts[1]),
        )
    };
    let code = p0 ^ part(1, Mask::eq(agree, 0xff)) ^ p2 ^ part(3, Mask::eq(second, m2));
    Verdict(barrier::opaque_u32(code))
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::{FAILED, PASSED, Verdict, eq_slices, release};
    use std::vec;
    use std::vec::Vec;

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

    /// A fault on the XOR of the parts can leave some out: no XOR of some of the parts, with any
    /// set of failed checks, gives the pass code, and every one is at least 10 bits from it.
    #[test]
    fn some_parts_stay_far_from_the_pass_code() {
        for failed in 0u32..16 {
            for set in 1u32..16 {
                if failed == 0 && set == 15 {
                    continue;
                }
                let code = (0..4).filter(|i| set & (1 << i) != 0).fold(0, |acc, i| {
                    acc ^ PASSED[i] ^ if failed & (1 << i) != 0 { FAILED[i] } else { 0 }
                });
                let distance = (code ^ Verdict::PASS).count_ones();
                assert!(
                    distance >= 10,
                    "parts {set:#06b}, failed {failed:#06b}: {distance} bits"
                );
            }
        }
    }

    /// Codes to combine and release: the pass code, its complement, zero, all ones, every code
    /// one bit from the pass code and every code that the parts give.
    fn codes() -> Vec<u32> {
        let mut codes = vec![Verdict::PASS, !Verdict::PASS, 0, u32::MAX];
        codes.extend((0..32).map(|k| Verdict::PASS ^ (1 << k)));
        codes.extend((1u32..16).map(|failed| {
            (0..4).fold(Verdict::PASS, |acc, i| {
                acc ^ if failed & (1 << i) != 0 { FAILED[i] } else { 0 }
            })
        }));
        codes
    }

    /// The code that the parts give when the first verdict passed or not, and the second.
    fn combined(first: bool, second: bool) -> u32 {
        let part = |i: usize, passed: bool| PASSED[i] ^ if passed { 0 } else { FAILED[i] };
        part(0, first) ^ part(1, first) ^ part(2, second) ^ part(3, second)
    }

    /// In assembly or compiled, the combination of any two codes is the code of its parts, which
    /// is the pass code only for two passes.
    #[test]
    fn the_combination_gives_the_code_of_its_parts() {
        for &a in &codes() {
            for &b in &codes() {
                let code = Verdict(a).and(Verdict(b)).code();
                let (first, second) = (a == Verdict::PASS, b == Verdict::PASS);
                assert_eq!(code, combined(first, second), "{a:#010x} and {b:#010x}");
                assert_eq!(code == Verdict::PASS, first && second);
            }
        }
    }

    /// In assembly or compiled, the release copies the secret for the pass code alone, and writes
    /// zeros for any other, at every length up to 40 and at 255.
    #[test]
    fn the_release_copies_for_the_pass_code_alone() {
        for len in (0..=40).chain([255]) {
            let secret: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(29) | 1).collect();
            for &code in &codes() {
                let mut out = vec![0x77; len];
                release(Verdict(code), &secret, &mut out);
                if code == Verdict::PASS {
                    assert_eq!(out, secret, "length {len}");
                } else {
                    assert_eq!(out, vec![0; len], "length {len}, code {code:#010x}");
                }
            }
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

    /// In assembly or compiled, at every length up to 40 and at 255: equal strings pass, and a
    /// flipped bit of any byte, or a length one shorter on either side, fails.
    #[test]
    fn every_difference_fails() {
        for len in (0..=40).chain([255]) {
            let a: Vec<u8> = (0..len)
                .map(|i| (i as u8).wrapping_mul(37).wrapping_add(11))
                .collect();
            assert!(eq_slices(&a, &a.clone()).passed(), "{len}");
            let places: Vec<usize> = if len == 255 {
                vec![0, 127, 254]
            } else {
                (0..len).collect()
            };
            for i in places {
                for bit in 0..8 {
                    let mut b = a.clone();
                    b[i] ^= 1 << bit;
                    assert!(!eq_slices(&a, &b).passed(), "{len} {i} {bit}");
                    assert!(!eq_slices(&b, &a).passed(), "{len} {i} {bit}");
                }
            }
            if len > 0 {
                assert!(!eq_slices(&a, &a[..len - 1]).passed(), "{len}");
                assert!(!eq_slices(&a[..len - 1], &a).passed(), "{len}");
            }
        }
    }
}

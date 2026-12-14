//! Gadgets on `u32` in assembly for 32-bit Arm, the Cortex-M above all: AND and the addition of
//! two Boolean maskings, of two or three shares, and the conversions between Boolean and
//! arithmetic masking of two shares, and modulo `Q`: the reduction of a share, its sum or
//! difference with another and its product with a public value, the product of two maskings of two
//! or three shares, the conversion of a bit of two or three Boolean shares, and the last step of
//! the conversion of two shares to Boolean ones.
//!
//! The compiler decides which register holds which value, and when it loads one share of a
//! secret into a register that held the other share, the bits that flip are those of the secret,
//! which a processor leaks in its power. Here every register is chosen by hand. The shares come
//! in through pointers to where the caller keeps them, without a copy, and go out through one, so
//! no share sits in a register at the boundary, and every register is cleared before it takes a
//! value that is not computed from its own, so that each write flips the bits of one share, of a
//! product of shares of two different secrets, or of a value masked by a fresh random word, never
//! of a secret. The cross products of the AND take their random word before they meet. With three
//! shares the same holds for any two shares of a secret, so that no write depends on two of them,
//! and the addition keeps its shares in memory between its blocks, which the code between them
//! never reads. The simulation of `leakage` checks this on the Cortex-M0, in the model of the bits
//! that each write flips.
//!
//! On a bus that keeps its last value (`leakage::Model::Bus`) the shares of a value must not follow
//! each other either. The loads take the shares of two inputs in turn, a random or a public word
//! passes the memory bus between two shares of one value, and `cmp r9, r9`, with `r9` zero, puts
//! zero on both operand buses after every instruction that reads a share, so that each value on a
//! bus follows a public one. Thumb-1 code takes high registers only as clobbers, so each block sets
//! `r9` itself. The gadgets read their inputs and write their results where the caller keeps them
//! (the methods of the masking that end in `_into`), and each ends with a public word on the memory
//! bus, the frame pointer that it pops, so that gadgets that run one after the other in place
//! never put two shares of a value on the bus in a row.
//!
//! The instructions are those that Thumb-1 has, which every Cortex-M runs and A32 encodes too, as
//! in the Arm back end of `ct`, so the same code serves every 32-bit Arm target. `r6` and `r7`,
//! which the compiler reserves, are saved on the stack and restored. The portable build
//! (`--cfg side_channel_toolkit_portable`) uses the gadgets in Rust instead.
//!
//! Modulo `Q`, Thumb-1 multiplies only into 32 bits, and the compiler turns a product into 64
//! bits into a call of `__aeabi_lmul` on the Cortex-M0, which keeps its first operand in a slot of
//! its stack frame: two calls on the two shares of a secret write one share over the other there,
//! which the simulation found in the reduction of the shares and in the product. Here a product
//! into 64 bits is four products of 16-bit halves, in registers.

/// Items for 32-bit Arm, outside Miri, MemorySanitizer and the portable build, where the
/// assembly runs. Stable Rust has no cfg for Thumb code, and none is needed.
macro_rules! arm {
    ($($item:item)*) => {$(
        #[cfg(all(
            target_arch = "arm",
            not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
        ))]
        $item
    )*};
}

/// Items for everywhere else.
macro_rules! elsewhere {
    ($($item:item)*) => {$(
        #[cfg(not(all(
            target_arch = "arm",
            not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
        )))]
        $item
    )*};
}

elsewhere! {
    /// Whether the gadgets here run in assembly: not here.
    pub(super) const ASM: bool = false;

    /// No assembly here.
    #[inline(always)]
    pub(super) fn and(_: &[u32], _: &[u32], _: &mut impl FnMut() -> u64, _: &mut [u32]) -> bool {
        false
    }

    /// No assembly here.
    #[inline(always)]
    pub(super) fn and3(_: &[u32], _: &[u32], _: &mut impl FnMut() -> u64, _: &mut [u32]) -> bool {
        false
    }

    /// No assembly here.
    #[inline(always)]
    pub(super) fn add3(_: &[u32], _: &[u32], _: &mut impl FnMut() -> u64, _: &mut [u32]) -> bool {
        false
    }

    /// No assembly here.
    #[inline(always)]
    pub(super) fn add(_: &[u32], _: &[u32], _: &mut impl FnMut() -> u64, _: &mut [u32]) -> bool {
        false
    }

    /// No assembly here.
    #[inline(always)]
    pub(super) fn bool_to_arith(_: &[u32], _: &mut impl FnMut() -> u64, _: &mut [u32]) -> bool {
        false
    }

    /// No assembly here.
    #[inline(always)]
    pub(super) fn arith_to_bool(_: &[u32], _: &mut impl FnMut() -> u64, _: &mut [u32]) -> bool {
        false
    }

    /// No assembly here.
    #[inline(always)]
    pub(super) fn mod_reduce<const Q: u32>(_: &u32, _: &mut u32) -> bool {
        false
    }

    /// No assembly here.
    #[inline(always)]
    pub(super) fn mod_mul_public<const Q: u32>(_: &u32, _: u32, _: &mut u32) -> bool {
        false
    }

    /// No assembly here.
    #[inline(always)]
    pub(super) fn mod_add<const Q: u32, const SUB: bool>(_: &u32, _: &u32, _: &mut u32) -> bool {
        false
    }

    /// No assembly here.
    #[inline(always)]
    pub(super) fn mod_add_in_place<const Q: u32, const SUB: bool>(_: &mut u32, _: &u32) -> bool {
        false
    }

    /// No assembly here.
    ///
    /// # Safety
    /// None needed: it does nothing.
    #[inline(always)]
    pub(super) unsafe fn bit_to_mod_step<const Q: u32>(
        _: *const u8,
        _: *const u8,
        _: u32,
        _: u32,
        _: *mut u32,
    ) -> bool {
        false
    }

    /// No assembly here.
    ///
    /// # Safety
    /// None needed: it does nothing.
    #[inline(always)]
    pub(super) unsafe fn bit_to_mod_step3<const Q: u32>(
        _: *const u8,
        _: *const u8,
        _: *const u8,
        _: u32,
        _: [u32; 4],
        _: *mut u32,
    ) -> bool {
        false
    }

    /// No assembly here.
    #[inline(always)]
    pub(super) fn mod_mul<const Q: u32>(
        _: &[u32],
        _: &[u32],
        _: &mut impl FnMut() -> u64,
        _: &mut [u32],
    ) -> bool {
        false
    }

    /// No assembly here.
    #[inline(always)]
    pub(super) fn mod_mul3<const Q: u32>(
        _: &[u32],
        _: &[u32],
        _: &mut impl FnMut() -> u64,
        _: &mut [u32],
    ) -> bool {
        false
    }

    /// No assembly here.
    #[inline(always)]
    pub(super) fn expand3(_: &u32, _: &mut impl FnMut() -> u64, _: &mut [u32]) -> bool {
        false
    }

    /// No assembly here.
    #[inline(always)]
    pub(super) fn mod_to_bool<const Q: u32>(
        _: &[u32],
        _: &mut impl FnMut() -> u64,
        _: &mut [u32],
    ) -> bool {
        false
    }
}

/// The carries of the addition and the sum, from the Boolean shares x0 in r2, x1 in r3, y0 in r4
/// and y1 in r5, with the random words at the address in r8 and the count of rounds, 30, in r12,
/// zero in r9, and the address of the output pushed on the stack above the saved `r6` and `r7`. It
/// ends with the sum stored, every register it used cleared and `r6` and `r7` restored. After
/// every instruction that reads a share, `cmp r9, r9` puts zero on both operand buses, as in
/// [`and`], and the two shares of the sum go out with a word of the stack between them.
#[cfg(all(
    target_arch = "arm",
    not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
))]
macro_rules! carries {
    () => {
        concat!(
            // The first random word, in r6.
            "mov r7, r8\n",
            "ldr r6, [r7]\n",
            "adds r7, #4\n",
            "mov r8, r7\n",
            "movs r7, #0\n",
            // The generated carries g = x AND y: g0 in r0, the cross term in r7, g1 in r1.
            "mov r0, r2\n",
            "cmp r9, r9\n",
            "ands r0, r4\n",
            "cmp r9, r9\n",
            "eors r0, r6\n",
            "cmp r9, r9\n",
            "mov r7, r2\n",
            "cmp r9, r9\n",
            "ands r7, r5\n",
            "cmp r9, r9\n",
            "eors r7, r6\n",
            "cmp r9, r9\n",
            "movs r6, #0\n",
            "mov r6, r3\n",
            "cmp r9, r9\n",
            "ands r6, r4\n",
            "cmp r9, r9\n",
            "eors r7, r6\n",
            "cmp r9, r9\n",
            "mov r1, r3\n",
            "cmp r9, r9\n",
            "ands r1, r5\n",
            "cmp r9, r9\n",
            "eors r1, r7\n",
            "cmp r9, r9\n",
            "movs r6, #0\n",
            "movs r7, #0\n",
            // The propagated carries p = x XOR y: p0 in r2, p1 in r3.
            "eors r2, r4\n",
            "cmp r9, r9\n",
            "eors r3, r5\n",
            "cmp r9, r9\n",
            // g0 to r4 and g1 to r5, each cleared first, and the carries c = g << 1 in r0, r1.
            "movs r4, #0\n",
            "mov r4, r0\n",
            "cmp r9, r9\n",
            "movs r5, #0\n",
            "mov r5, r1\n",
            "cmp r9, r9\n",
            "lsls r0, r0, #1\n",
            "cmp r9, r9\n",
            "lsls r1, r1, #1\n",
            "cmp r9, r9\n",
            // 30 rounds: c = ((c AND p) ^ g) << 1, the AND with a random word of its own. The
            // count, a public value, sets the flags of the branch with no wipe between.
            "2:\n",
            "mov r7, r8\n",
            "ldr r6, [r7]\n",
            "adds r7, #4\n",
            "mov r8, r7\n",
            "movs r7, #0\n",
            "mov r7, r0\n",
            "cmp r9, r9\n",
            "ands r7, r3\n",
            "cmp r9, r9\n",
            "eors r7, r6\n",
            "cmp r9, r9\n",
            "ands r0, r2\n",
            "cmp r9, r9\n",
            "eors r0, r6\n",
            "cmp r9, r9\n",
            "movs r6, #0\n",
            "mov r6, r1\n",
            "cmp r9, r9\n",
            "ands r6, r2\n",
            "cmp r9, r9\n",
            "eors r7, r6\n",
            "cmp r9, r9\n",
            "ands r1, r3\n",
            "cmp r9, r9\n",
            "eors r1, r7\n",
            "cmp r9, r9\n",
            "movs r6, #0\n",
            "movs r7, #0\n",
            "eors r0, r4\n",
            "cmp r9, r9\n",
            "lsls r0, r0, #1\n",
            "cmp r9, r9\n",
            "eors r1, r5\n",
            "cmp r9, r9\n",
            "lsls r1, r1, #1\n",
            "cmp r9, r9\n",
            "mov r6, r12\n",
            "subs r6, #1\n",
            "mov r12, r6\n",
            "bne 2b\n",
            "movs r6, #0\n",
            // The sum z = p ^ c, stored: z0, then the saved r6, a public word, then z1.
            "eors r0, r2\n",
            "cmp r9, r9\n",
            "eors r1, r3\n",
            "cmp r9, r9\n",
            "pop {{r2}}\n",
            "str r0, [r2]\n",
            "cmp r9, r9\n",
            "ldr r3, [sp]\n",
            "str r1, [r2, #4]\n",
            "cmp r9, r9\n",
            "movs r0, #0\n",
            "movs r1, #0\n",
            "movs r3, #0\n",
            "movs r4, #0\n",
            "movs r5, #0\n",
            "movs r7, #0\n",
            "pop {{r6, r7}}\n",
        )
    };
}

/// The product of the words in `r1` and `r2`, both at most 2^31, into `r5` (high) and `r3`
/// (low), from the four products of their 16-bit halves: `ul vl`, `ul vh`, `uh vl` and `uh vh`.
/// The middle two add up to less than 2^32. Changes `r1`, `r2`, `r4` and `r6`, and clears each
/// register before it takes its first value.
#[cfg(all(
    target_arch = "arm",
    not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
))]
macro_rules! widen {
    () => {
        concat!(
            "movs r3, #0\n",
            "uxth r3, r1\n",
            "movs r4, #0\n",
            "uxth r4, r2\n",
            "lsrs r1, r1, #16\n",
            "lsrs r2, r2, #16\n",
            "movs r5, #0\n",
            "mov r5, r1\n",
            "muls r5, r2, r5\n",
            "movs r6, #0\n",
            "mov r6, r3\n",
            "muls r6, r2, r6\n",
            "muls r1, r4, r1\n",
            "muls r3, r4, r3\n",
            "adds r6, r6, r1\n",
            "lsls r1, r6, #16\n",
            "lsrs r6, r6, #16\n",
            "adds r3, r3, r1\n",
            "adcs r5, r6\n",
        )
    };
}

/// `r7 - Q` where `r7` is at least `Q`, else `r7`, with `Q` in `r2`, for `r7` below `3 Q`: the
/// sign of `r7 - Q` selects the `Q` to add back. Changes `r3`.
#[cfg(all(
    target_arch = "arm",
    not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
))]
macro_rules! fold {
    () => {
        concat!(
            "subs r7, r7, r2\n",
            "asrs r3, r7, #31\n",
            "ands r3, r2\n",
            "adds r7, r7, r3\n",
        )
    };
}

/// The value below 2^K in `r5` (high) and `r3` (low) modulo `Q`, into `r7`: the reduction of
/// Barrett of `Residue::reduce`, with `Q` and `MU` at offsets 0 and 4 of the context at `r0`, and
/// its shifts in the operands `shi` (33 - BITS), `slo` (BITS - 1), `phi` (32 - SHIFT) and `plo`
/// (SHIFT). Changes `r1` to `r6`.
#[cfg(all(
    target_arch = "arm",
    not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
))]
macro_rules! barrett {
    () => {
        concat!(
            // The low word of the value, for the remainder.
            "movs r7, #0\n",
            "mov r7, r3\n",
            // q1 = value >> (BITS - 1), below 2^31.
            "lsls r5, r5, #{shi}\n",
            "lsrs r1, r3, #{slo}\n",
            "orrs r1, r5\n",
            // q3 = (q1 MU) >> SHIFT.
            "ldr r2, [r0, #4]\n",
            widen!(),
            "lsls r5, r5, #{phi}\n",
            "lsrs r3, r3, #{plo}\n",
            "orrs r3, r5\n",
            // The rest value - q3 Q, below 3 Q, then Q off twice where it is at least Q.
            "ldr r2, [r0]\n",
            "muls r3, r2, r3\n",
            "subs r7, r7, r3\n",
            fold!(),
            fold!(),
        )
    };
}

/// The product modulo `Q` of the residues in `r1` and `r2`, into `r7`. Changes `r1` to `r6`.
#[cfg(all(
    target_arch = "arm",
    not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
))]
macro_rules! modmul {
    () => {
        concat!(widen!(), barrett!())
    };
}

/// The AND of the three shares at `r0` and the three at `r1`, with the three random words at `r2`,
/// into the three words at the address in `r12`: the body of [`and3`], which [`add3`] runs in
/// each round. `r3` to `r7` must be cleared before, and are cleared after.
#[cfg(all(
    target_arch = "arm",
    not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
))]
macro_rules! and3 {
    () => {
        concat!(
            // z0 = a0 b0 ^ r01 ^ r02, in r4, keeping r01 in r5 and r02 in r6.
            "ldr r4, [r0]\n",
            "ldr r3, [r1]\n",
            "ands r4, r3\n",
            "cmp r9, r9\n",
            "movs r3, #0\n",
            "ldr r5, [r2]\n",
            "eors r4, r5\n",
            "cmp r9, r9\n",
            "ldr r6, [r2, #4]\n",
            "eors r4, r6\n",
            "cmp r9, r9\n",
            "mov r7, r12\n",
            "str r4, [r7]\n",
            "cmp r9, r9\n",
            "movs r7, #0\n",
            "movs r4, #0\n",
            // The cross term of shares 0 and 1, r01 ^ a0 b1 ^ a1 b0, in r5.
            "ldr r7, [r0]\n",
            "ldr r3, [r1, #4]\n",
            "ands r7, r3\n",
            "cmp r9, r9\n",
            "movs r3, #0\n",
            "eors r5, r7\n",
            "cmp r9, r9\n",
            "movs r7, #0\n",
            "ldr r7, [r0, #4]\n",
            "ldr r3, [r1]\n",
            "ands r7, r3\n",
            "cmp r9, r9\n",
            "movs r3, #0\n",
            "eors r5, r7\n",
            "cmp r9, r9\n",
            "movs r7, #0\n",
            // z1 = a1 b1 ^ that cross term ^ r12, in r4, keeping r12 in r5.
            "ldr r4, [r0, #4]\n",
            "ldr r3, [r1, #4]\n",
            "ands r4, r3\n",
            "cmp r9, r9\n",
            "movs r3, #0\n",
            "eors r4, r5\n",
            "cmp r9, r9\n",
            "movs r5, #0\n",
            "ldr r5, [r2, #8]\n",
            "eors r4, r5\n",
            "cmp r9, r9\n",
            "mov r7, r12\n",
            "str r4, [r7, #4]\n",
            "cmp r9, r9\n",
            "movs r7, #0\n",
            "movs r4, #0\n",
            // The cross term of shares 0 and 2, r02 ^ a0 b2 ^ a2 b0, in r6.
            "ldr r7, [r0]\n",
            "ldr r3, [r1, #8]\n",
            "ands r7, r3\n",
            "cmp r9, r9\n",
            "movs r3, #0\n",
            "eors r6, r7\n",
            "cmp r9, r9\n",
            "movs r7, #0\n",
            "ldr r7, [r0, #8]\n",
            "ldr r3, [r1]\n",
            "ands r7, r3\n",
            "cmp r9, r9\n",
            "movs r3, #0\n",
            "eors r6, r7\n",
            "cmp r9, r9\n",
            "movs r7, #0\n",
            // The cross term of shares 1 and 2, r12 ^ a1 b2 ^ a2 b1, in r5.
            "ldr r7, [r0, #4]\n",
            "ldr r3, [r1, #8]\n",
            "ands r7, r3\n",
            "cmp r9, r9\n",
            "movs r3, #0\n",
            "eors r5, r7\n",
            "cmp r9, r9\n",
            "movs r7, #0\n",
            "ldr r7, [r0, #8]\n",
            "ldr r3, [r1, #4]\n",
            "ands r7, r3\n",
            "cmp r9, r9\n",
            "movs r3, #0\n",
            "eors r5, r7\n",
            "cmp r9, r9\n",
            "movs r7, #0\n",
            // z2 = a2 b2 ^ both cross terms, in r4.
            "ldr r4, [r0, #8]\n",
            "ldr r3, [r1, #8]\n",
            "ands r4, r3\n",
            "cmp r9, r9\n",
            "movs r3, #0\n",
            "eors r4, r6\n",
            "cmp r9, r9\n",
            "movs r6, #0\n",
            "eors r4, r5\n",
            "cmp r9, r9\n",
            "movs r5, #0\n",
            "mov r7, r12\n",
            "str r4, [r7, #8]\n",
            "cmp r9, r9\n",
            "movs r7, #0\n",
            "movs r4, #0\n",
        )
    };
}

/// `r3` modulo `Q`, with `Q` in `r2`, for `r3` in `0..2 Q`: `Q` off where that leaves no less
/// than zero. Uses `r7`, cleared after.
#[cfg(all(
    target_arch = "arm",
    not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
))]
macro_rules! reduce3 {
    () => {
        concat!(
            "subs r3, r3, r2\n",
            "asrs r7, r3, #31\n",
            "ands r7, r2\n",
            "adds r3, r3, r7\n",
            "movs r7, #0\n",
        )
    };
}

/// `r3` modulo `Q`, with `Q` in `r2`, for `r3` in `-Q..Q`: `Q` added where it is negative. Uses
/// `r7`, cleared after.
#[cfg(all(
    target_arch = "arm",
    not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
))]
macro_rules! lift3 {
    () => {
        concat!(
            "asrs r7, r3, #31\n",
            "ands r7, r2\n",
            "adds r3, r3, r7\n",
            "movs r7, #0\n",
        )
    };
}

/// `r3`, in `0..Q`, negated modulo `Q` where the mask in the register `$m` is all ones: `r3 ^ ((r3
/// ^ (-r3 mod Q)) & m)`, with `Q` in `r2`. Uses `r4` and `r7`, cleared before and after.
#[cfg(all(
    target_arch = "arm",
    not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
))]
macro_rules! negate_where {
    ($m:literal) => {
        concat!(
            "subs r4, r4, r3\n",
            "asrs r7, r4, #31\n",
            "ands r7, r2\n",
            "adds r4, r4, r7\n",
            "movs r7, #0\n",
            "eors r4, r3\n",
            "ands r4, ",
            $m,
            "\n",
            "eors r3, r4\n",
            "movs r4, #0\n",
        )
    };
}

/// Bit `bit` of the byte at the address at offset `$at` of the context at `r0`, into `r1`, cleared
/// before. Uses `r4`, cleared after.
#[cfg(all(
    target_arch = "arm",
    not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
))]
macro_rules! bit3 {
    ($at:literal) => {
        concat!(
            "ldr r1, [r0, #",
            $at,
            "]\n",
            "ldrb r1, [r1]\n",
            "ldr r4, [r0, #20]\n",
            "lsrs r1, r4\n",
            "movs r4, #1\n",
            "ands r1, r4\n",
            "movs r4, #0\n",
        )
    };
}

/// The share at offset `$at` of the shares modulo `Q` at the address at offset 36 of the context
/// at `r0` doubled and added to `r3`, modulo `Q` in `r2`. Uses `r1` and `r4`, both cleared before,
/// and `r7`, all cleared after.
#[cfg(all(
    target_arch = "arm",
    not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
))]
macro_rules! accumulate3 {
    ($at:literal) => {
        concat!(
            "ldr r1, [r0, #36]\n",
            "ldr r4, [r1, #",
            $at,
            "]\n",
            "adds r4, r4, r4\n",
            "subs r4, r4, r2\n",
            "asrs r7, r4, #31\n",
            "ands r7, r2\n",
            "adds r4, r4, r7\n",
            "adds r4, r4, r3\n",
            "subs r4, r4, r2\n",
            "asrs r7, r4, #31\n",
            "ands r7, r2\n",
            "adds r4, r4, r7\n",
            "movs r7, #0\n",
            "str r4, [r1, #",
            $at,
            "]\n",
            "movs r4, #0\n",
            "movs r1, #0\n",
        )
    };
}

/// Every register the gadgets modulo `Q` use but the context, cleared.
#[cfg(all(
    target_arch = "arm",
    not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
))]
macro_rules! clear {
    () => {
        concat!(
            "movs r1, #0\n",
            "movs r2, #0\n",
            "movs r3, #0\n",
            "movs r4, #0\n",
            "movs r5, #0\n",
            "movs r6, #0\n",
            "movs r7, #0\n",
        )
    };
}

arm! {
/// Whether the gadgets here run in assembly: they do.
pub(super) const ASM: bool = true;

/// The AND of `a` and `b`, two shares each, with one random word from `rng`, into `out`. On a bus
/// that keeps its last value (`leakage::Model::Bus`), the shares of one input never follow each
/// other: the loads take the two inputs in turn, the results go out with a word of the stack
/// between them, and `cmp r9, r9`, with `r9` zero, puts zero on both operand buses after every
/// instruction that reads a share, so that each value on a bus follows a public one.
#[inline(always)]
pub(super) fn and(a: &[u32], b: &[u32], rng: &mut impl FnMut() -> u64, out: &mut [u32]) -> bool {
    debug_assert!(a.len() >= 2 && b.len() >= 2 && out.len() >= 2);
    let r = rng() as u32;
    // SAFETY: the block reads two words at `a` and at `b` and writes two at `out`, all valid,
    // keeps the stack balanced, restores `r6` and `r7`, and declares every other register it
    // changes.
    unsafe {
        core::arch::asm!(
            "push {{r3, r6, r7}}",
            "movs r6, #0",
            "mov r6, r2",
            "movs r4, #0",
            "mov r9, r4",
            // The shares: a0 in r2, b0 in r4, a1 in r3, b1 in r5, each register cleared or
            // holding a public value before, loaded in that order.
            "ldr r2, [r0]",
            "ldr r4, [r1]",
            "ldr r3, [r0, #4]",
            "movs r5, #0",
            "ldr r5, [r1, #4]",
            "movs r7, #0",
            // z0 = a0 b0 ^ r, in r0.
            "mov r0, r2",
            "cmp r9, r9",
            "ands r0, r4",
            "cmp r9, r9",
            "eors r0, r6",
            "cmp r9, r9",
            // The cross term r ^ a0 b1 ^ a1 b0, in r7, the random word first.
            "mov r7, r2",
            "cmp r9, r9",
            "ands r7, r5",
            "cmp r9, r9",
            "eors r7, r6",
            "cmp r9, r9",
            "movs r6, #0",
            "mov r6, r3",
            "cmp r9, r9",
            "ands r6, r4",
            "cmp r9, r9",
            "eors r7, r6",
            "cmp r9, r9",
            // z1 = a1 b1 ^ cross, in r1.
            "mov r1, r3",
            "cmp r9, r9",
            "ands r1, r5",
            "cmp r9, r9",
            "eors r1, r7",
            "cmp r9, r9",
            // z0, then the saved r6, a public word, then z1.
            "pop {{r2}}",
            "str r0, [r2]",
            "cmp r9, r9",
            "ldr r3, [sp]",
            "str r1, [r2, #4]",
            "cmp r9, r9",
            "movs r0, #0",
            "movs r1, #0",
            "movs r3, #0",
            "movs r4, #0",
            "movs r5, #0",
            "movs r6, #0",
            "movs r7, #0",
            "pop {{r6, r7}}",
            inout("r0") a.as_ptr() => _,
            inout("r1") b.as_ptr() => _,
            inout("r2") r => _,
            inout("r3") out.as_mut_ptr() => _,
            out("r4") _,
            out("r5") _,
            out("r9") _,
        );
    }
    true
}

/// The AND of `a` and `b`, three shares each, with three random words from `rng`, one for each
/// pair of shares, in the order of the gadget in Rust: each cross product meets the random word of
/// its pair before the other cross product of the pair. Each share is loaded where it is used,
/// into a register cleared before, so that no register holds two shares of one secret in turn.
#[inline(always)]
pub(super) fn and3(a: &[u32], b: &[u32], rng: &mut impl FnMut() -> u64, out: &mut [u32]) -> bool {
    debug_assert!(a.len() >= 3 && b.len() >= 3);
    let r = [rng() as u32, rng() as u32, rng() as u32];
    debug_assert!(out.len() >= 3);
    // SAFETY: the block reads three words at `a`, at `b` and at `r` and writes three at `out`, all
    // valid, keeps the stack balanced, restores `r6` and `r7`, and declares every other register
    // it changes.
    unsafe {
        core::arch::asm!(
            "push {{r6, r7}}",
            "mov r12, r3",
            "movs r3, #0",
            "mov r9, r3",
            "movs r4, #0",
            "movs r5, #0",
            "movs r6, #0",
            "movs r7, #0",
            and3!(),
            "pop {{r6, r7}}",
            inout("r0") a.as_ptr() => _,
            inout("r1") b.as_ptr() => _,
            inout("r2") r.as_ptr() => _,
            inout("r3") out.as_mut_ptr() => _,
            out("r4") _,
            out("r5") _,
            out("r9") _,
            out("r12") _,
        );
    }
    true
}

/// The sum of `x` and `y` modulo 2^32, three Boolean shares each, with 93 random words from `rng`:
/// the ripple of carries of the gadget in Rust, three words for the generated carries and three for
/// each of its 30 rounds. The propagated carries, the generated ones, the carries and the product
/// of each round stay in `state`, which only the assembly reads and writes: one block for the
/// start, one for each round, the code between them moving pointers only, and one for the sum.
#[inline(always)]
pub(super) fn add3(x: &[u32], y: &[u32], rng: &mut impl FnMut() -> u64, out: &mut [u32]) -> bool {
    debug_assert!(x.len() >= 3 && y.len() >= 3);
    let mut words = [0u32; 93];
    for w in &mut words {
        *w = rng() as u32;
    }
    // Three shares each: p = x ^ y at word 0, g = x AND y at 3, the carries at 6, a product at 9.
    let mut state = [0u32; 12];
    debug_assert!(out.len() >= 3);
    let base = state.as_mut_ptr();
    // SAFETY: each block reads and writes words within `x`, `y`, `words`, `state` and `out`, all
    // valid, keeps the stack balanced, restores `r6` and `r7`, and declares every other register
    // it changes.
    unsafe {
        // g = x AND y, then p = x ^ y and the carries g << 1, share by share.
        core::arch::asm!(
            "push {{r6, r7}}",
            "mov r12, r4",
            "mov r8, r3",
            "movs r3, #0",
            "mov r9, r3",
            "movs r4, #0",
            "movs r5, #0",
            "movs r6, #0",
            "movs r7, #0",
            and3!(),
            "mov r7, r8",
            "ldr r4, [r0]",
            "ldr r5, [r1]",
            "eors r4, r5",
            "cmp r9, r9",
            "movs r5, #0",
            "str r4, [r7]",
            "cmp r9, r9",
            "movs r4, #0",
            "ldr r4, [r0, #4]",
            "ldr r5, [r1, #4]",
            "eors r4, r5",
            "cmp r9, r9",
            "movs r5, #0",
            "str r4, [r7, #4]",
            "cmp r9, r9",
            "movs r4, #0",
            "ldr r4, [r0, #8]",
            "ldr r5, [r1, #8]",
            "eors r4, r5",
            "cmp r9, r9",
            "movs r5, #0",
            "str r4, [r7, #8]",
            "cmp r9, r9",
            "movs r4, #0",
            "ldr r4, [r7, #12]",
            "lsls r4, r4, #1",
            "cmp r9, r9",
            "str r4, [r7, #24]",
            "cmp r9, r9",
            "movs r4, #0",
            "ldr r4, [r7, #16]",
            "lsls r4, r4, #1",
            "cmp r9, r9",
            "str r4, [r7, #28]",
            "cmp r9, r9",
            "movs r4, #0",
            "ldr r4, [r7, #20]",
            "lsls r4, r4, #1",
            "cmp r9, r9",
            "str r4, [r7, #32]",
            "cmp r9, r9",
            "movs r4, #0",
            "movs r7, #0",
            "pop {{r6, r7}}",
            inout("r0") x.as_ptr() => _,
            inout("r1") y.as_ptr() => _,
            inout("r2") words.as_ptr() => _,
            inout("r3") base => _,
            inout("r4") base.add(3) => _,
            out("r5") _,
            out("r8") _,
            out("r9") _,
            out("r12") _,
        );
        // 30 rounds: the carries become ((carries AND p) ^ g) << 1, each AND with three random
        // words of its own, its product at word 9.
        for round in 0..30 {
            core::arch::asm!(
                "push {{r6, r7}}",
                "mov r12, r3",
                "movs r3, #0",
                "mov r9, r3",
                "movs r4, #0",
                "movs r5, #0",
                "movs r6, #0",
                "movs r7, #0",
                and3!(),
                "mov r7, r12",
                "ldr r4, [r7]",
                "ldr r5, [r1, #12]",
                "eors r4, r5",
                "cmp r9, r9",
                "movs r5, #0",
                "lsls r4, r4, #1",
                "cmp r9, r9",
                "str r4, [r0]",
                "cmp r9, r9",
                "movs r4, #0",
                "ldr r4, [r7, #4]",
                "ldr r5, [r1, #16]",
                "eors r4, r5",
                "cmp r9, r9",
                "movs r5, #0",
                "lsls r4, r4, #1",
                "cmp r9, r9",
                "str r4, [r0, #4]",
                "cmp r9, r9",
                "movs r4, #0",
                "ldr r4, [r7, #8]",
                "ldr r5, [r1, #20]",
                "eors r4, r5",
                "cmp r9, r9",
                "movs r5, #0",
                "lsls r4, r4, #1",
                "cmp r9, r9",
                "str r4, [r0, #8]",
                "cmp r9, r9",
                "movs r4, #0",
                "movs r7, #0",
                "pop {{r6, r7}}",
                inout("r0") base.add(6) => _,
                inout("r1") base => _,
                inout("r2") words.as_ptr().add(3 + 3 * round) => _,
                inout("r3") base.add(9) => _,
                out("r4") _,
                out("r5") _,
                out("r9") _,
                out("r12") _,
            );
        }
        // The sum p ^ carries.
        core::arch::asm!(
            "movs r2, #0",
            "movs r3, #0",
            "mov r9, r3",
            "ldr r2, [r0]",
            "ldr r3, [r0, #24]",
            "eors r2, r3",
            "cmp r9, r9",
            "movs r3, #0",
            "str r2, [r1]",
            "cmp r9, r9",
            "movs r2, #0",
            "ldr r2, [r0, #4]",
            "ldr r3, [r0, #28]",
            "eors r2, r3",
            "cmp r9, r9",
            "movs r3, #0",
            "str r2, [r1, #4]",
            "cmp r9, r9",
            "movs r2, #0",
            "ldr r2, [r0, #8]",
            "ldr r3, [r0, #32]",
            "eors r2, r3",
            "cmp r9, r9",
            "movs r3, #0",
            "str r2, [r1, #8]",
            "cmp r9, r9",
            "movs r2, #0",
            inout("r0") base => _,
            inout("r1") out.as_mut_ptr() => _,
            out("r2") _,
            out("r3") _,
            out("r9") _,
        );
    }
    true
}

/// The sum of `x` and `y` modulo 2^32, two Boolean shares each, with 31 random words from `rng`:
/// the ripple of carries of the gadget in Rust.
#[inline(always)]
pub(super) fn add(x: &[u32], y: &[u32], rng: &mut impl FnMut() -> u64, out: &mut [u32]) -> bool {
    debug_assert!(out.len() >= 2);
    add_into(x, y, rng, out);
    true
}

/// [`add`], into `out`.
#[inline(always)]
fn add_into(x: &[u32], y: &[u32], rng: &mut impl FnMut() -> u64, out: &mut [u32]) {
    debug_assert!(x.len() >= 2 && y.len() >= 2);
    let mut words = [0u32; 31];
    for w in &mut words {
        *w = rng() as u32;
    }
    // SAFETY: the block reads two words at `x` and at `y` and the 31 words at `words`, writes two
    // at `out`, all valid, keeps the stack balanced, restores `r6` and `r7`, and declares every
    // other register it changes.
    unsafe {
        core::arch::asm!(
            "push {{r3, r6, r7}}",
            "mov r8, r2",
            "mov r12, r4",
            "movs r4, #0",
            "mov r9, r4",
            "movs r5, #0",
            "movs r6, #0",
            "movs r7, #0",
            // The shares: x0 in r2, y0 in r4, x1 in r3, y1 in r5, loaded in that order, so that
            // the memory bus never carries the two shares of one input in a row.
            "ldr r2, [r0]",
            "ldr r4, [r1]",
            "ldr r3, [r0, #4]",
            "ldr r5, [r1, #4]",
            carries!(),
            inout("r0") x.as_ptr() => _,
            inout("r1") y.as_ptr() => _,
            inout("r2") words.as_ptr() => _,
            inout("r3") out.as_mut_ptr() => _,
            inout("r4") 30u32 => _,
            out("r5") _,
            out("r8") _,
            out("r9") _,
            out("r12") _,
        );
    }
}

/// The word at `x`, a share modulo `Q`, expanded into three Boolean shares and refreshed as
/// `gadget::refresh_bool` refreshes `[x, 0, 0]`, with its three random words in its order:
/// `[x ^ r01 ^ r02, r01 ^ r12, r02 ^ r12]`. The share is read where it is into a register cleared
/// before and masked there, so that no register holds two shares of one secret in turn: on RV32
/// with the extensions of bit manipulation, rustc loaded two of them into one register in turn.
#[inline(always)]
pub(super) fn expand3(x: &u32, rng: &mut impl FnMut() -> u64, out: &mut [u32]) -> bool {
    let r = [rng() as u32, rng() as u32, rng() as u32];
    debug_assert!(out.len() >= 3);
    // SAFETY: the block reads the word at `x` and three at `r`, writes three at `out`, all valid,
    // and declares every register it changes.
    unsafe {
        core::arch::asm!(
            "movs r3, #0",
            "movs r4, #0",
            "movs r5, #0",
            "ldr r3, [r0]",
            "ldr r4, [r1]",
            "eors r3, r4",
            "ldr r5, [r1, #4]",
            "eors r3, r5",
            "str r3, [r2]",
            "movs r3, #0",
            "ldr r3, [r1, #8]",
            "eors r4, r3",
            "str r4, [r2, #4]",
            "eors r5, r3",
            "str r5, [r2, #8]",
            "movs r3, #0",
            "movs r4, #0",
            "movs r5, #0",
            in("r0") core::ptr::from_ref(x),
            in("r1") r.as_ptr(),
            in("r2") out.as_mut_ptr(),
            out("r3") _,
            out("r4") _,
            out("r5") _,
        );
    }
    true
}

/// Arithmetic shares of the value of the Boolean shares `x`, by the method of Goubin (CHES 2001)
/// with one random word: `A` with `x0 ^ x1 = A + x1`, and `x1` itself as the other share. The
/// random word passes the memory bus between the two shares of the input, between the input and
/// the output, and between the two shares of the output, and `cmp r9, r9` clears the operand
/// buses as in [`and`].
#[inline(always)]
pub(super) fn bool_to_arith(x: &[u32], rng: &mut impl FnMut() -> u64, out: &mut [u32]) -> bool {
    debug_assert!(x.len() >= 2 && out.len() >= 2);
    let gamma = [rng() as u32];
    // SAFETY: the block reads two words at `x` and the word at `gamma` and writes two at `out`,
    // all valid, keeps the stack balanced, restores `r6` and `r7`, and declares every other
    // register it changes.
    unsafe {
        core::arch::asm!(
            "push {{r6, r7}}",
            "movs r3, #0",
            "mov r9, r3",
            // x0 in r3, gamma in r6, x1 in r4, loaded in that order, each register cleared first.
            "ldr r3, [r0]",
            "movs r6, #0",
            "ldr r6, [r1]",
            "movs r4, #0",
            "ldr r4, [r0, #4]",
            // T = ((x0 ^ gamma) - gamma) ^ x0, in r5.
            "movs r5, #0",
            "mov r5, r3",
            "cmp r9, r9",
            "eors r5, r6",
            "cmp r9, r9",
            "subs r5, r5, r6",
            "cmp r9, r9",
            "eors r5, r3",
            "cmp r9, r9",
            // gamma ^ x1, in r6, then A = ((x0 ^ gamma ^ x1) - (gamma ^ x1)) ^ T, in r3.
            "eors r6, r4",
            "cmp r9, r9",
            "eors r3, r6",
            "cmp r9, r9",
            "subs r3, r3, r6",
            "cmp r9, r9",
            "eors r3, r5",
            "cmp r9, r9",
            // gamma again after x1, then A, gamma again, and x1.
            "ldr r5, [r1]",
            "str r3, [r2]",
            "cmp r9, r9",
            "ldr r5, [r1]",
            "str r4, [r2, #4]",
            "cmp r9, r9",
            "movs r3, #0",
            "movs r4, #0",
            "movs r5, #0",
            "movs r6, #0",
            "pop {{r6, r7}}",
            in("r0") x.as_ptr(),
            in("r1") gamma.as_ptr(),
            in("r2") out.as_mut_ptr(),
            out("r3") _,
            out("r4") _,
            out("r5") _,
            out("r9") _,
        );
    }
    true
}

/// Boolean shares of the value of the arithmetic shares `a`, with 33 random words from `rng`: each
/// share expanded into a Boolean masking of its own with a random word, `(a0 ^ r1, r1)` and
/// `(a1 ^ r2, r2)`, in the registers where [`add`] keeps its inputs, and then the addition.
#[inline(always)]
pub(super) fn arith_to_bool(a: &[u32], rng: &mut impl FnMut() -> u64, out: &mut [u32]) -> bool {
    debug_assert!(out.len() >= 2);
    arith_to_bool_into(a, rng, out);
    true
}

/// [`arith_to_bool`], into `out`.
#[inline(always)]
fn arith_to_bool_into(a: &[u32], rng: &mut impl FnMut() -> u64, out: &mut [u32]) {
    debug_assert!(a.len() >= 2);
    let mut words = [0u32; 33];
    for w in &mut words {
        *w = rng() as u32;
    }
    // SAFETY: the block reads two words at `a` and the 33 words at `words`, writes two at `out`,
    // all valid, keeps the stack balanced, restores `r6` and `r7`, and declares every other
    // register it changes.
    unsafe {
        core::arch::asm!(
            "push {{r3, r6, r7}}",
            "mov r8, r2",
            "mov r12, r4",
            "movs r4, #0",
            "movs r5, #0",
            "movs r6, #0",
            "movs r7, #0",
            "mov r9, r4",
            // r1 to x1 in r3, a0 ^ r1 to x0 in r2, r2 to y1 in r5 and a1 ^ r2 to y0 in r4, in
            // that order: a0 and a1 never meet in a register, and a random word passes the
            // memory bus between them.
            "mov r7, r8",
            "ldr r3, [r7]",
            "ldr r2, [r0]",
            "eors r2, r3",
            "cmp r9, r9",
            "ldr r5, [r7, #4]",
            "ldr r4, [r0, #4]",
            "eors r4, r5",
            "cmp r9, r9",
            "adds r7, #8",
            "mov r8, r7",
            "movs r7, #0",
            carries!(),
            inout("r0") a.as_ptr() => _,
            out("r1") _,
            inout("r2") words.as_ptr() => _,
            inout("r3") out.as_mut_ptr() => _,
            inout("r4") 30u32 => _,
            out("r5") _,
            out("r8") _,
            out("r9") _,
            out("r12") _,
        );
    }
}

/// `x` modulo `Q`, into `out`, from where the caller keeps it.
#[inline(always)]
pub(super) fn mod_reduce<const Q: u32>(x: &u32, out: &mut u32) -> bool {
    type R<const Q: u32> = super::modular::Residue<Q>;
    let context: [u32; 2] = [Q, R::<Q>::MU as u32];
    // SAFETY: the block reads the two words of the context, the word at `x`, and writes the word
    // at `out`, all valid, keeps the stack balanced, restores `r6` and `r7`, and declares every
    // other register it changes.
    unsafe {
        core::arch::asm!(
            "mov r8, r1",
            "mov r10, r2",
            "push {{r6, r7}}",
            "movs r5, #0",
            "mov r3, r8",
            "ldr r3, [r3]",
            barrett!(),
            "mov r1, r10",
            "str r7, [r1]",
            clear!(),
            "pop {{r6, r7}}",
            in("r0") context.as_ptr(),
            inout("r1") core::ptr::from_ref(x) => _,
            inout("r2") core::ptr::from_mut(out) => _,
            out("r8") _,
            out("r10") _,
            out("r3") _,
            out("r4") _,
            out("r5") _,
            shi = const 33 - R::<Q>::BITS,
            slo = const R::<Q>::BITS - 1,
            phi = const 32 - R::<Q>::SHIFT,
            plo = const R::<Q>::SHIFT,
        );
    }
    true
}

/// The sum modulo `Q` of the residues at `x` and `y`, or with `SUB` their difference, into the
/// word at `out`, which may be `x`. Uses `r1` to `r3` alone.
///
/// # Safety
/// `x` and `y` are valid for a read of a word, and `out` for a write.
#[inline(always)]
unsafe fn mod_add_raw<const Q: u32, const SUB: bool>(x: *const u32, y: *const u32, out: *mut u32) {
    let context: [u32; 1] = [Q];
    // SAFETY: the block reads the word of the context and the words at `x` and `y`, and writes the
    // word at `out`, valid by the caller's promise, and declares every register it changes.
    unsafe {
        if SUB {
            core::arch::asm!(
                "mov r8, r1",
                "mov r10, r2",
                "mov r12, r3",
                "mov r1, r8",
                "ldr r1, [r1]",
                "mov r2, r10",
                "ldr r2, [r2]",
                "subs r1, r1, r2",
                "ldr r2, [r0]",
                "asrs r3, r1, #31",
                "ands r3, r2",
                "adds r1, r1, r3",
                "mov r2, r12",
                "str r1, [r2]",
                "movs r1, #0",
                "movs r2, #0",
                "movs r3, #0",
                in("r0") context.as_ptr(),
                inout("r1") x => _,
                inout("r2") y => _,
                inout("r3") out => _,
                out("r8") _,
                out("r10") _,
                out("r12") _,
            );
        } else {
            core::arch::asm!(
                "mov r8, r1",
                "mov r10, r2",
                "mov r12, r3",
                "mov r1, r8",
                "ldr r1, [r1]",
                "mov r2, r10",
                "ldr r2, [r2]",
                "adds r1, r1, r2",
                "ldr r2, [r0]",
                "subs r1, r1, r2",
                "asrs r3, r1, #31",
                "ands r3, r2",
                "adds r1, r1, r3",
                "mov r2, r12",
                "str r1, [r2]",
                "movs r1, #0",
                "movs r2, #0",
                "movs r3, #0",
                in("r0") context.as_ptr(),
                inout("r1") x => _,
                inout("r2") y => _,
                inout("r3") out => _,
                out("r8") _,
                out("r10") _,
                out("r12") _,
            );
        }
    }
}

/// The sum modulo `Q` of the residues at `x` and `y`, or with `SUB` their difference, into `out`.
#[inline(always)]
pub(super) fn mod_add<const Q: u32, const SUB: bool>(x: &u32, y: &u32, out: &mut u32) -> bool {
    // SAFETY: references are valid.
    unsafe { mod_add_raw::<Q, SUB>(x, y, out) };
    true
}

/// The same, with `z` both an operand and the result.
#[inline(always)]
pub(super) fn mod_add_in_place<const Q: u32, const SUB: bool>(z: &mut u32, y: &u32) -> bool {
    let z = core::ptr::from_mut(z);
    // SAFETY: `z` comes from a reference, valid for a read and a write.
    unsafe { mod_add_raw::<Q, SUB>(z, y, z) };
    true
}

/// One step of the conversion of two Boolean shares to shares modulo `Q`, for bit `bit` of the
/// bytes at `x0` and `x1`, the bytes of the two shares that hold the bit, with the random value
/// `r` modulo `Q`, as `gadget::bit_to_mod` computes it: `a0 = b0 + r` and `a1 = -r`, each negated
/// where `b1` is 1, `b1` added to `a1`, and each added to twice the share in `acc`. The share 0
/// part runs first, with only the mask of `b1` from the other, and every register it used is
/// cleared before the share 1 part, so that no register holds a value of one share and then one of
/// the other.
///
/// # Safety
/// `x0` and `x1` are valid for a read of a byte, and `acc` for reads and writes of two words.
#[inline(always)]
pub(super) unsafe fn bit_to_mod_step<const Q: u32>(
    x0: *const u8,
    x1: *const u8,
    bit: u32,
    r: u32,
    acc: *mut u32,
) -> bool {
    let context: [u32; 3] = [Q, r, bit];
    // SAFETY: the block reads the three words of the context, a byte at `x0` and at `x1`, and two
    // words at `acc`, which it writes, valid by the caller's promise, keeps the stack balanced,
    // restores `r6` and `r7`, and declares every other register it changes.
    unsafe {
        core::arch::asm!(
            "mov r8, r1",
            "mov r10, r2",
            "mov r12, r3",
            "push {{r6, r7}}",
            "movs r5, #0",
            "mov r9, r5",
            // b1 in r1, and its mask m1 = -b1 in r5.
            "mov r1, r10",
            "ldrb r1, [r1]",
            "ldr r2, [r0, #8]",
            "lsrs r1, r2",
            "movs r2, #1",
            "ands r1, r2",
            "movs r5, #0",
            "subs r5, r5, r1",
            // a0 = b0 + r modulo Q, in r3.
            "movs r3, #0",
            "mov r3, r8",
            "ldrb r3, [r3]",
            "ldr r2, [r0, #8]",
            "lsrs r3, r2",
            "movs r2, #1",
            "ands r3, r2",
            "ldr r2, [r0, #4]",
            "adds r3, r3, r2",
            "ldr r2, [r0]",
            "subs r3, r3, r2",
            "asrs r4, r3, #31",
            "ands r4, r2",
            "adds r3, r3, r4",
            // a0, negated where b1 is 1: a0 ^ ((a0 ^ (-a0 mod Q)) & m1).
            "movs r4, #0",
            "subs r4, r4, r3",
            "asrs r6, r4, #31",
            "ands r6, r2",
            "adds r4, r4, r6",
            "eors r4, r3",
            "ands r4, r5",
            "eors r3, r4",
            // acc0 = 2 acc0 + a0 modulo Q.
            "mov r6, r12",
            "ldr r4, [r6]",
            "adds r4, r4, r4",
            "subs r4, r4, r2",
            "asrs r7, r4, #31",
            "ands r7, r2",
            "adds r4, r4, r7",
            "adds r4, r4, r3",
            "subs r4, r4, r2",
            "asrs r7, r4, #31",
            "ands r7, r2",
            "adds r4, r4, r7",
            "str r4, [r6]",
            "cmp r9, r9",
            "movs r3, #0",
            "movs r4, #0",
            "movs r6, #0",
            "movs r7, #0",
            // a1 = -r modulo Q, in r4, negated where b1 is 1, plus b1, with Q loaded between acc0,
            // which holds r, and r, and zero on the operand buses after the store of acc0.
            "ldr r3, [r0]",
            "ldr r3, [r0, #4]",
            "subs r4, r4, r3",
            "asrs r6, r4, #31",
            "ands r6, r2",
            "adds r4, r4, r6",
            "movs r3, #0",
            "subs r3, r3, r4",
            "asrs r6, r3, #31",
            "ands r6, r2",
            "adds r3, r3, r6",
            "eors r3, r4",
            "ands r3, r5",
            "eors r4, r3",
            "adds r4, r4, r1",
            "subs r4, r4, r2",
            "asrs r6, r4, #31",
            "ands r6, r2",
            "adds r4, r4, r6",
            // acc1 = 2 acc1 + a1 modulo Q.
            "mov r6, r12",
            "ldr r3, [r6, #4]",
            "adds r3, r3, r3",
            "subs r3, r3, r2",
            "asrs r7, r3, #31",
            "ands r7, r2",
            "adds r3, r3, r7",
            "adds r3, r3, r4",
            "subs r3, r3, r2",
            "asrs r7, r3, #31",
            "ands r7, r2",
            "adds r3, r3, r7",
            "str r3, [r6, #4]",
            clear!(),
            "pop {{r6, r7}}",
            in("r0") context.as_ptr(),
            inout("r1") x0 => _,
            inout("r2") x1 => _,
            inout("r3") acc => _,
            out("r8") _,
            out("r9") _,
            out("r10") _,
            out("r12") _,
            out("r4") _,
            out("r5") _,
        );
    }
    true
}

/// One step of the conversion of three Boolean shares to shares modulo `Q`, for bit `bit` of the
/// bytes at `x0`, `x1` and `x2`, the bytes of the shares that hold the bit, with the four random
/// values `r` modulo `Q`, as `gadget::bit_to_mod` computes it, each share then added to twice the
/// share in `acc`. With `s1 = 1 - 2 b1` and `s2 = 1 - 2 b2`, a product by each a negation where the
/// mask `-b1` or `-b2` is all ones: `a0 = ((b0 + r1) s1 + r2 + r3) s2`, `a1 = (-r1 s1 + b1 - r2 + r4)
/// s2` and `a2 = (-r3 - r4) s2 + b2`. Each share runs in a part of its own, with only the masks of
/// the other shares, and every register a part used is cleared before the next, so that no
/// register holds a value of one share and then one of another.
///
/// # Safety
/// `x0`, `x1` and `x2` are valid for a read of a byte, and `acc` for reads and writes of three
/// words.
#[inline(always)]
pub(super) unsafe fn bit_to_mod_step3<const Q: u32>(
    x0: *const u8,
    x1: *const u8,
    x2: *const u8,
    bit: u32,
    r: [u32; 4],
    acc: *mut u32,
) -> bool {
    let context: [u32; 10] = [
        Q,
        r[0],
        r[1],
        r[2],
        r[3],
        bit,
        x0 as u32,
        x1 as u32,
        x2 as u32,
        acc as u32,
    ];
    // SAFETY: the block reads the ten words of the context, a byte at `x0`, `x1` and `x2`, and
    // three words at `acc`, which it writes, valid by the caller's promise, keeps the stack
    // balanced, restores `r6` and `r7`, and declares every other register it changes.
    unsafe {
        core::arch::asm!(
            "push {{r6, r7}}",
            "movs r1, #0",
            "movs r2, #0",
            "movs r3, #0",
            "movs r4, #0",
            "movs r5, #0",
            "movs r6, #0",
            "movs r7, #0",
            "ldr r2, [r0]",
            // The masks -b1 in r5 and -b2 in r6.
            bit3!("28"),
            "subs r5, r5, r1",
            "movs r1, #0",
            bit3!("32"),
            "subs r6, r6, r1",
            "movs r1, #0",
            // a0 = ((b0 + r1) s1 + r2 + r3) s2, in r3.
            bit3!("24"),
            "mov r3, r1",
            "movs r1, #0",
            "ldr r4, [r0, #4]",
            "adds r3, r3, r4",
            "movs r4, #0",
            reduce3!(),
            negate_where!("r5"),
            "ldr r4, [r0, #8]",
            "adds r3, r3, r4",
            "movs r4, #0",
            reduce3!(),
            "ldr r4, [r0, #12]",
            "adds r3, r3, r4",
            "movs r4, #0",
            reduce3!(),
            negate_where!("r6"),
            accumulate3!("0"),
            "movs r3, #0",
            "movs r5, #0",
            // a1 = (-r1 s1 + b1 - r2 + r4) s2, in r3, with b1 in r1 and its mask again in r5.
            bit3!("28"),
            "subs r5, r5, r1",
            "ldr r4, [r0, #4]",
            "subs r3, r3, r4",
            "movs r4, #0",
            lift3!(),
            negate_where!("r5"),
            "adds r3, r3, r1",
            "movs r1, #0",
            reduce3!(),
            "ldr r4, [r0, #8]",
            "subs r3, r3, r4",
            "movs r4, #0",
            lift3!(),
            "ldr r4, [r0, #16]",
            "adds r3, r3, r4",
            "movs r4, #0",
            reduce3!(),
            negate_where!("r6"),
            accumulate3!("4"),
            "movs r3, #0",
            "movs r5, #0",
            // a2 = (-r3 - r4) s2 + b2, in r3, with b2 in r1.
            "ldr r4, [r0, #12]",
            "subs r3, r3, r4",
            "movs r4, #0",
            lift3!(),
            "ldr r4, [r0, #16]",
            "subs r3, r3, r4",
            "movs r4, #0",
            lift3!(),
            negate_where!("r6"),
            "movs r6, #0",
            bit3!("32"),
            "adds r3, r3, r1",
            "movs r1, #0",
            reduce3!(),
            accumulate3!("8"),
            "movs r3, #0",
            "movs r2, #0",
            "pop {{r6, r7}}",
            inout("r0") context.as_ptr() => _,
            out("r1") _,
            out("r2") _,
            out("r3") _,
            out("r4") _,
            out("r5") _,
        );
    }
    true
}

/// The product modulo `Q` of the residue at `x` and the public residue `c`, into `out`, from where
/// the caller keeps it.
#[inline(always)]
pub(super) fn mod_mul_public<const Q: u32>(x: &u32, c: u32, out: &mut u32) -> bool {
    type R<const Q: u32> = super::modular::Residue<Q>;
    let context: [u32; 3] = [Q, R::<Q>::MU as u32, c];
    // SAFETY: the block reads the three words of the context and the word at `x`, writes the word
    // at `out`, all valid, keeps the stack balanced, restores `r6` and `r7`, and declares every
    // other register it changes.
    unsafe {
        core::arch::asm!(
            "mov r8, r1",
            "mov r10, r2",
            "push {{r6, r7}}",
            "mov r1, r8",
            "ldr r1, [r1]",
            "ldr r2, [r0, #8]",
            modmul!(),
            "mov r1, r10",
            "str r7, [r1]",
            clear!(),
            "pop {{r6, r7}}",
            in("r0") context.as_ptr(),
            inout("r1") core::ptr::from_ref(x) => _,
            inout("r2") core::ptr::from_mut(out) => _,
            out("r8") _,
            out("r10") _,
            out("r3") _,
            out("r4") _,
            out("r5") _,
            shi = const 33 - R::<Q>::BITS,
            slo = const R::<Q>::BITS - 1,
            phi = const 32 - R::<Q>::SHIFT,
            plo = const R::<Q>::SHIFT,
        );
    }
    true
}

/// The product modulo `Q` of `a` and `b`, two shares each, with one random value from `rng`, in
/// the order of the gadget in Rust: the cross term `(r + a0 b1) + a1 b0` in `out[1]`, then
/// `a0 b0 - r` in `out[0]`, and `a1 b1` added to `out[1]`. Every register is cleared between the
/// products.
#[inline(always)]
pub(super) fn mod_mul<const Q: u32>(
    a: &[u32],
    b: &[u32],
    rng: &mut impl FnMut() -> u64,
    out: &mut [u32],
) -> bool {
    use super::gadget::Zq;
    type R<const Q: u32> = super::modular::Residue<Q>;
    debug_assert!(a.len() >= 2 && b.len() >= 2);
    let r = R::<Q>::zq_random(rng).0;
    debug_assert!(out.len() >= 2);
    let context: [u32; 3] = [Q, R::<Q>::MU as u32, r];
    // SAFETY: the block reads the three words of the context and two words at `a` and at `b`,
    // writes two at `out`, all valid, keeps the stack balanced, restores `r6` and `r7`, and
    // declares every other register it changes.
    unsafe {
        core::arch::asm!(
            "mov r8, r1",
            "mov r10, r2",
            "mov r12, r3",
            "push {{r6, r7}}",
            // c = r + a0 b1, to out[1].
            "mov r1, r8",
            "ldr r1, [r1]",
            "mov r2, r10",
            "ldr r2, [r2, #4]",
            modmul!(),
            "ldr r1, [r0, #8]",
            "adds r7, r7, r1",
            "ldr r2, [r0]",
            fold!(),
            "mov r1, r12",
            "str r7, [r1, #4]",
            clear!(),
            // c + a1 b0, to out[1].
            "mov r1, r8",
            "ldr r1, [r1, #4]",
            "mov r2, r10",
            "ldr r2, [r2]",
            modmul!(),
            "mov r1, r12",
            "ldr r1, [r1, #4]",
            "adds r7, r7, r1",
            "ldr r2, [r0]",
            fold!(),
            "mov r1, r12",
            "str r7, [r1, #4]",
            clear!(),
            // a0 b0 - r, to out[0].
            "mov r1, r8",
            "ldr r1, [r1]",
            "mov r2, r10",
            "ldr r2, [r2]",
            modmul!(),
            "ldr r1, [r0, #8]",
            "subs r7, r7, r1",
            "ldr r2, [r0]",
            "asrs r3, r7, #31",
            "ands r3, r2",
            "adds r7, r7, r3",
            "mov r1, r12",
            "str r7, [r1]",
            clear!(),
            // a1 b1 + c, to out[1].
            "mov r1, r8",
            "ldr r1, [r1, #4]",
            "mov r2, r10",
            "ldr r2, [r2, #4]",
            modmul!(),
            "mov r1, r12",
            "ldr r1, [r1, #4]",
            "adds r7, r7, r1",
            "ldr r2, [r0]",
            fold!(),
            "mov r1, r12",
            "str r7, [r1, #4]",
            clear!(),
            "pop {{r6, r7}}",
            in("r0") context.as_ptr(),
            inout("r1") a.as_ptr() => _,
            inout("r2") b.as_ptr() => _,
            inout("r3") out.as_mut_ptr() => _,
            out("r8") _,
            out("r10") _,
            out("r12") _,
            out("r4") _,
            out("r5") _,
            shi = const 33 - R::<Q>::BITS,
            slo = const R::<Q>::BITS - 1,
            phi = const 32 - R::<Q>::SHIFT,
            plo = const R::<Q>::SHIFT,
        );
    }
    true
}

/// The product modulo `Q` of `a` and `b`, three shares each, with three random values from `rng`,
/// one for each pair of shares, in the order of the gadget in Rust: each cross term `(r + ai bj) +
/// aj bi` built from its random value, `out[0] = a0 b0 - r01 - r02`, `out[1] = a1 b1 + c01 - r12`
/// and `out[2] = a2 b2 + c02 + c12`, the cross term of shares 1 and 2 in a word of the context.
/// Every register is cleared between the products, which multiply into 64 bits in registers.
#[inline(always)]
pub(super) fn mod_mul3<const Q: u32>(
    a: &[u32],
    b: &[u32],
    rng: &mut impl FnMut() -> u64,
    out: &mut [u32],
) -> bool {
    use super::gadget::Zq;
    type R<const Q: u32> = super::modular::Residue<Q>;
    debug_assert!(a.len() >= 3 && b.len() >= 3);
    let r: [u32; 3] = core::array::from_fn(|_| R::<Q>::zq_random(rng).0);
    debug_assert!(out.len() >= 3);
    let mut context: [u32; 6] = [Q, R::<Q>::MU as u32, r[0], r[1], r[2], 0];
    // SAFETY: the block reads and writes the six words of the context, reads three words at `a`
    // and at `b`, writes three at `out`, all valid, keeps the stack balanced, restores `r6` and
    // `r7`, and declares every other register it changes.
    unsafe {
        core::arch::asm!(
            "mov r8, r1",
            "mov r10, r2",
            "mov r12, r3",
            "push {{r6, r7}}",
            // c01 = (r01 + a0 b1) + a1 b0, in out[1].
            "mov r1, r8",
            "ldr r1, [r1, #0]",
            "mov r2, r10",
            "ldr r2, [r2, #4]",
            modmul!(),
            "ldr r1, [r0, #8]",
            "adds r7, r7, r1",
            "ldr r2, [r0]",
            fold!(),
            "mov r1, r12",
            "str r7, [r1, #4]",
            clear!(),
            "mov r1, r8",
            "ldr r1, [r1, #4]",
            "mov r2, r10",
            "ldr r2, [r2, #0]",
            modmul!(),
            "mov r1, r12",
            "ldr r1, [r1, #4]",
            "adds r7, r7, r1",
            "ldr r2, [r0]",
            fold!(),
            "mov r1, r12",
            "str r7, [r1, #4]",
            clear!(),
            // c02 = (r02 + a0 b2) + a2 b0, in out[2].
            "mov r1, r8",
            "ldr r1, [r1, #0]",
            "mov r2, r10",
            "ldr r2, [r2, #8]",
            modmul!(),
            "ldr r1, [r0, #12]",
            "adds r7, r7, r1",
            "ldr r2, [r0]",
            fold!(),
            "mov r1, r12",
            "str r7, [r1, #8]",
            clear!(),
            "mov r1, r8",
            "ldr r1, [r1, #8]",
            "mov r2, r10",
            "ldr r2, [r2, #0]",
            modmul!(),
            "mov r1, r12",
            "ldr r1, [r1, #8]",
            "adds r7, r7, r1",
            "ldr r2, [r0]",
            fold!(),
            "mov r1, r12",
            "str r7, [r1, #8]",
            clear!(),
            // out[0] = a0 b0 - r01 - r02.
            "mov r1, r8",
            "ldr r1, [r1, #0]",
            "mov r2, r10",
            "ldr r2, [r2, #0]",
            modmul!(),
            "ldr r2, [r0]",
            "ldr r1, [r0, #8]",
            "subs r7, r7, r1",
            "asrs r3, r7, #31",
            "ands r3, r2",
            "adds r7, r7, r3",
            "ldr r1, [r0, #12]",
            "subs r7, r7, r1",
            "asrs r3, r7, #31",
            "ands r3, r2",
            "adds r7, r7, r3",
            "mov r1, r12",
            "str r7, [r1]",
            clear!(),
            // out[1] = a1 b1 + c01 - r12.
            "mov r1, r8",
            "ldr r1, [r1, #4]",
            "mov r2, r10",
            "ldr r2, [r2, #4]",
            modmul!(),
            "mov r1, r12",
            "ldr r1, [r1, #4]",
            "adds r7, r7, r1",
            "ldr r2, [r0]",
            fold!(),
            "ldr r1, [r0, #16]",
            "subs r7, r7, r1",
            "asrs r3, r7, #31",
            "ands r3, r2",
            "adds r7, r7, r3",
            "mov r1, r12",
            "str r7, [r1, #4]",
            clear!(),
            // c12 = (r12 + a1 b2) + a2 b1, in the last word of the context.
            "mov r1, r8",
            "ldr r1, [r1, #4]",
            "mov r2, r10",
            "ldr r2, [r2, #8]",
            modmul!(),
            "ldr r1, [r0, #16]",
            "adds r7, r7, r1",
            "ldr r2, [r0]",
            fold!(),
            "str r7, [r0, #20]",
            clear!(),
            "mov r1, r8",
            "ldr r1, [r1, #8]",
            "mov r2, r10",
            "ldr r2, [r2, #4]",
            modmul!(),
            "ldr r1, [r0, #20]",
            "adds r7, r7, r1",
            "ldr r2, [r0]",
            fold!(),
            "str r7, [r0, #20]",
            clear!(),
            // out[2] = a2 b2 + c02 + c12.
            "mov r1, r8",
            "ldr r1, [r1, #8]",
            "mov r2, r10",
            "ldr r2, [r2, #8]",
            modmul!(),
            "mov r1, r12",
            "ldr r1, [r1, #8]",
            "adds r7, r7, r1",
            "ldr r2, [r0]",
            fold!(),
            "ldr r1, [r0, #20]",
            "adds r7, r7, r1",
            "ldr r2, [r0]",
            fold!(),
            "mov r1, r12",
            "str r7, [r1, #8]",
            clear!(),
            "pop {{r6, r7}}",
            in("r0") context.as_mut_ptr(),
            inout("r1") a.as_ptr() => _,
            inout("r2") b.as_ptr() => _,
            inout("r3") out.as_mut_ptr() => _,
            out("r8") _,
            out("r10") _,
            out("r12") _,
            out("r4") _,
            out("r5") _,
            shi = const 33 - R::<Q>::BITS,
            slo = const R::<Q>::BITS - 1,
            phi = const 32 - R::<Q>::SHIFT,
            plo = const R::<Q>::SHIFT,
        );
    }
    true
}

/// Boolean shares of the value of the shares modulo `Q` at `a`, as the gadget in Rust computes
/// them, from shares that pass from one block to the next through memory, never through a
/// register that the compiler chose: the sum `s` of the two shares by [`arith_to_bool_into`],
/// `t = s - Q` by [`add_into`], and then, in a block of its own, `t ^ ((s ^ t) & m)` for the sign
/// `m` of `t` spread over the word, refreshed with one random word, by the AND with another.
#[inline(always)]
pub(super) fn mod_to_bool<const Q: u32>(
    a: &[u32],
    rng: &mut impl FnMut() -> u64,
    out: &mut [u32],
) -> bool {
    debug_assert!(a.len() >= 2);
    let mut s = [0u32; 2];
    arith_to_bool_into(a, rng, &mut s);
    let minus_q = [0u32.wrapping_sub(Q), 0];
    let mut t = [0u32; 2];
    add_into(&s, &minus_q, rng, &mut t);
    let refresh = rng() as u32;
    let and = rng() as u32;
    debug_assert!(out.len() >= 2);
    let context: [u32; 2] = [refresh, and];
    // SAFETY: the block reads the two words of the context and two words at `s` and at `t`,
    // writes two at `out`, all valid, keeps the stack balanced, restores `r6` and `r7`, and
    // declares every other register it changes.
    unsafe {
        core::arch::asm!(
            "mov r8, r1",
            "mov r10, r2",
            "mov r12, r3",
            "push {{r6, r7}}",
            "movs r4, #0",
            "mov r9, r4",
            // The refresh word in r6, then t0 and s0: m0 = sign(t0) ^ refresh in r4, d0 = s0 ^ t0
            // in r1.
            "ldr r6, [r0]",
            "mov r1, r10",
            "ldr r1, [r1]",
            "asrs r4, r1, #31",
            "cmp r9, r9",
            "eors r4, r6",
            "cmp r9, r9",
            "mov r3, r8",
            "ldr r3, [r3]",
            "eors r1, r3",
            "cmp r9, r9",
            // The random word of the AND in r2, between the shares 0 and the shares 1, then t1
            // and s1: m1 = sign(t1) ^ refresh in r5, d1 = s1 ^ t1 in r3.
            "ldr r2, [r0, #4]",
            "mov r3, r10",
            "ldr r3, [r3, #4]",
            "movs r5, #0",
            "asrs r5, r3, #31",
            "cmp r9, r9",
            "eors r5, r6",
            "cmp r9, r9",
            "movs r6, #0",
            "mov r6, r8",
            "ldr r6, [r6, #4]",
            "eors r3, r6",
            "cmp r9, r9",
            "movs r6, #0",
            // The AND of d and m, the cross term with its random word first, in r7: z0 in r6,
            // z1 in r3.
            "movs r7, #0",
            "mov r7, r1",
            "cmp r9, r9",
            "ands r7, r5",
            "cmp r9, r9",
            "eors r7, r2",
            "cmp r9, r9",
            "mov r6, r3",
            "cmp r9, r9",
            "ands r6, r4",
            "cmp r9, r9",
            "eors r7, r6",
            "cmp r9, r9",
            "movs r6, #0",
            "mov r6, r1",
            "cmp r9, r9",
            "ands r6, r4",
            "cmp r9, r9",
            "eors r6, r2",
            "cmp r9, r9",
            "ands r3, r5",
            "cmp r9, r9",
            "eors r3, r7",
            "cmp r9, r9",
            // out = t ^ (d & m): the refresh word again after s1, whose XOR with t0 is masked but
            // for its lowest bit, then out0 = t0 ^ z0, the refresh word, and out1 = t1 ^ z1.
            "ldr r5, [r0]",
            "mov r1, r10",
            "ldr r4, [r1]",
            "eors r6, r4",
            "cmp r9, r9",
            "mov r2, r12",
            "str r6, [r2]",
            "cmp r9, r9",
            "ldr r5, [r0]",
            "movs r4, #0",
            "ldr r4, [r1, #4]",
            "eors r3, r4",
            "cmp r9, r9",
            "str r3, [r2, #4]",
            "cmp r9, r9",
            clear!(),
            "pop {{r6, r7}}",
            in("r0") context.as_ptr(),
            inout("r1") s.as_ptr() => _,
            inout("r2") t.as_ptr() => _,
            inout("r3") out.as_mut_ptr() => _,
            out("r8") _,
            out("r9") _,
            out("r10") _,
            out("r12") _,
            out("r4") _,
            out("r5") _,
        );
    }
    true
}
}

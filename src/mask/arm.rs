//! First-order gadgets on `u32` in assembly for 32-bit Arm, the Cortex-M above all: AND, the
//! addition of two Boolean maskings, and the conversions between Boolean and arithmetic masking,
//! all of two shares, and modulo `Q`: the reduction of a share, its sum or difference with
//! another and its product with a public value, the product of two maskings of two shares, the
//! conversion of a bit of two Boolean shares, and the last step of the conversion of two shares to
//! Boolean ones.
//!
//! The compiler decides which register holds which value, and when it loads one share of a
//! secret into a register that held the other share, the bits that flip are those of the secret,
//! which a processor leaks in its power. Here every register is chosen by hand. The shares come
//! in through pointers to where the caller keeps them, without a copy, and go out through one, so
//! no share sits in a register at the boundary, and every register is cleared before it takes a
//! value that is not computed from its own, so that each write flips the bits of one share, of a
//! product of shares of two different secrets, or of a value masked by a fresh random word, never
//! of a secret. The cross products of the AND take their random word before they meet. The
//! simulation of `leakage` checks this on the Cortex-M0, in the model of the bits that each write
//! flips.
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
    pub(super) fn and(_: &[u32], _: &[u32], _: &mut impl FnMut() -> u64) -> Option<[u32; 2]> {
        None
    }

    /// No assembly here.
    #[inline(always)]
    pub(super) fn add(_: &[u32], _: &[u32], _: &mut impl FnMut() -> u64) -> Option<[u32; 2]> {
        None
    }

    /// No assembly here.
    #[inline(always)]
    pub(super) fn bool_to_arith(_: &[u32], _: &mut impl FnMut() -> u64) -> Option<[u32; 2]> {
        None
    }

    /// No assembly here.
    #[inline(always)]
    pub(super) fn arith_to_bool(_: &[u32], _: &mut impl FnMut() -> u64) -> Option<[u32; 2]> {
        None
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
    #[inline(always)]
    pub(super) fn mod_mul<const Q: u32>(
        _: &[u32],
        _: &[u32],
        _: &mut impl FnMut() -> u64,
    ) -> Option<[u32; 2]> {
        None
    }

    /// No assembly here.
    #[inline(always)]
    pub(super) fn mod_to_bool<const Q: u32>(
        _: &[u32],
        _: &mut impl FnMut() -> u64,
    ) -> Option<[u32; 2]> {
        None
    }
}

/// The carries of the addition and the sum, from the Boolean shares x0 in r2, x1 in r3, y0 in r4
/// and y1 in r5, with the random words at the address in r8 and the count of rounds, 30, in r12,
/// and the address of the output pushed on the stack above the saved `r6` and `r7`. It ends with
/// the sum stored, every register it used cleared and `r6` and `r7` restored.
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
            "ands r0, r4\n",
            "eors r0, r6\n",
            "mov r7, r2\n",
            "ands r7, r5\n",
            "eors r7, r6\n",
            "movs r6, #0\n",
            "mov r6, r3\n",
            "ands r6, r4\n",
            "eors r7, r6\n",
            "mov r1, r3\n",
            "ands r1, r5\n",
            "eors r1, r7\n",
            "movs r6, #0\n",
            "movs r7, #0\n",
            // The propagated carries p = x XOR y: p0 in r2, p1 in r3.
            "eors r2, r4\n",
            "eors r3, r5\n",
            // g0 to r4 and g1 to r5, each cleared first, and the carries c = g << 1 in r0, r1.
            "movs r4, #0\n",
            "mov r4, r0\n",
            "movs r5, #0\n",
            "mov r5, r1\n",
            "lsls r0, r0, #1\n",
            "lsls r1, r1, #1\n",
            // 30 rounds: c = ((c AND p) ^ g) << 1, the AND with a random word of its own.
            "2:\n",
            "mov r7, r8\n",
            "ldr r6, [r7]\n",
            "adds r7, #4\n",
            "mov r8, r7\n",
            "movs r7, #0\n",
            "mov r7, r0\n",
            "ands r7, r3\n",
            "eors r7, r6\n",
            "ands r0, r2\n",
            "eors r0, r6\n",
            "movs r6, #0\n",
            "mov r6, r1\n",
            "ands r6, r2\n",
            "eors r7, r6\n",
            "ands r1, r3\n",
            "eors r1, r7\n",
            "movs r6, #0\n",
            "movs r7, #0\n",
            "eors r0, r4\n",
            "lsls r0, r0, #1\n",
            "eors r1, r5\n",
            "lsls r1, r1, #1\n",
            "mov r6, r12\n",
            "subs r6, #1\n",
            "mov r12, r6\n",
            "bne 2b\n",
            "movs r6, #0\n",
            // The sum z = p ^ c, stored.
            "eors r0, r2\n",
            "eors r1, r3\n",
            "pop {{r2}}\n",
            "str r0, [r2]\n",
            "str r1, [r2, #4]\n",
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

/// The AND of `a` and `b`, two shares each, with one random word from `rng`.
#[inline(always)]
pub(super) fn and(a: &[u32], b: &[u32], rng: &mut impl FnMut() -> u64) -> Option<[u32; 2]> {
    debug_assert!(a.len() >= 2 && b.len() >= 2);
    let r = rng() as u32;
    let mut out = [0u32; 2];
    // SAFETY: the block reads two words at `a` and at `b` and writes two at `out`, all valid,
    // keeps the stack balanced, restores `r6` and `r7`, and declares every other register it
    // changes.
    unsafe {
        core::arch::asm!(
            "push {{r3, r6, r7}}",
            "movs r6, #0",
            "mov r6, r2",
            // The shares: a0 in r2, a1 in r3, b0 in r4, b1 in r5, each register cleared or
            // holding a public value before.
            "ldr r2, [r0]",
            "ldr r3, [r0, #4]",
            "movs r4, #0",
            "ldr r4, [r1]",
            "movs r5, #0",
            "ldr r5, [r1, #4]",
            "movs r7, #0",
            // z0 = a0 b0 ^ r, in r0.
            "mov r0, r2",
            "ands r0, r4",
            "eors r0, r6",
            // The cross term r ^ a0 b1 ^ a1 b0, in r7, the random word first.
            "mov r7, r2",
            "ands r7, r5",
            "eors r7, r6",
            "movs r6, #0",
            "mov r6, r3",
            "ands r6, r4",
            "eors r7, r6",
            // z1 = a1 b1 ^ cross, in r1.
            "mov r1, r3",
            "ands r1, r5",
            "eors r1, r7",
            "pop {{r2}}",
            "str r0, [r2]",
            "str r1, [r2, #4]",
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
        );
    }
    Some(out)
}

/// The sum of `x` and `y` modulo 2^32, two Boolean shares each, with 31 random words from `rng`:
/// the ripple of carries of the gadget in Rust.
#[inline(always)]
pub(super) fn add(x: &[u32], y: &[u32], rng: &mut impl FnMut() -> u64) -> Option<[u32; 2]> {
    let mut out = [0u32; 2];
    add_into(x, y, rng, &mut out);
    Some(out)
}

/// [`add`], into `out`.
#[inline(always)]
fn add_into(x: &[u32], y: &[u32], rng: &mut impl FnMut() -> u64, out: &mut [u32; 2]) {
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
            "movs r5, #0",
            "movs r6, #0",
            "movs r7, #0",
            // The shares: x0 in r2, x1 in r3, y0 in r4, y1 in r5.
            "ldr r2, [r0]",
            "ldr r3, [r0, #4]",
            "ldr r4, [r1]",
            "ldr r5, [r1, #4]",
            carries!(),
            inout("r0") x.as_ptr() => _,
            inout("r1") y.as_ptr() => _,
            inout("r2") words.as_ptr() => _,
            inout("r3") out.as_mut_ptr() => _,
            inout("r4") 30u32 => _,
            out("r5") _,
            out("r8") _,
            out("r12") _,
        );
    }
}

/// Arithmetic shares of the value of the Boolean shares `x`, by the method of Goubin (CHES 2001)
/// with one random word: `A` with `x0 ^ x1 = A + x1`, and `x1` itself as the other share.
#[inline(always)]
pub(super) fn bool_to_arith(x: &[u32], rng: &mut impl FnMut() -> u64) -> Option<[u32; 2]> {
    debug_assert!(x.len() >= 2);
    let gamma = rng() as u32;
    let mut out = [0u32; 2];
    // SAFETY: the block reads two words at `x` and writes two at `out`, both valid, and declares
    // every register it changes.
    unsafe {
        core::arch::asm!(
            // x0 in r3 and x1 in r4, each register cleared first.
            "movs r3, #0",
            "ldr r3, [r0]",
            "movs r4, #0",
            "ldr r4, [r0, #4]",
            // T = ((x0 ^ gamma) - gamma) ^ x0, in r5.
            "movs r5, #0",
            "mov r5, r3",
            "eors r5, r1",
            "subs r5, r5, r1",
            "eors r5, r3",
            // gamma ^ x1, in r1, then A = ((x0 ^ gamma ^ x1) - (gamma ^ x1)) ^ T, in r3.
            "eors r1, r4",
            "eors r3, r1",
            "subs r3, r3, r1",
            "eors r3, r5",
            "str r3, [r2]",
            "str r4, [r2, #4]",
            "movs r1, #0",
            "movs r3, #0",
            "movs r4, #0",
            "movs r5, #0",
            inout("r0") x.as_ptr() => _,
            inout("r1") gamma => _,
            inout("r2") out.as_mut_ptr() => _,
            out("r3") _,
            out("r4") _,
            out("r5") _,
        );
    }
    Some(out)
}

/// Boolean shares of the value of the arithmetic shares `a`, with 33 random words from `rng`: each
/// share expanded into a Boolean masking of its own with a random word, `(a0 ^ r1, r1)` and
/// `(a1 ^ r2, r2)`, in the registers where [`add`] keeps its inputs, and then the addition.
#[inline(always)]
pub(super) fn arith_to_bool(a: &[u32], rng: &mut impl FnMut() -> u64) -> Option<[u32; 2]> {
    let mut out = [0u32; 2];
    arith_to_bool_into(a, rng, &mut out);
    Some(out)
}

/// [`arith_to_bool`], into `out`.
#[inline(always)]
fn arith_to_bool_into(a: &[u32], rng: &mut impl FnMut() -> u64, out: &mut [u32; 2]) {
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
            // r1 to x1 in r3 and r2 to y1 in r5, then a0 ^ r1 to x0 in r2 and a1 ^ r2 to y0 in
            // r4: a0 and a1 never meet in a register.
            "mov r7, r8",
            "ldr r3, [r7]",
            "ldr r5, [r7, #4]",
            "adds r7, #8",
            "mov r8, r7",
            "movs r7, #0",
            "ldr r2, [r0]",
            "eors r2, r3",
            "ldr r4, [r0, #4]",
            "eors r4, r5",
            carries!(),
            inout("r0") a.as_ptr() => _,
            out("r1") _,
            inout("r2") words.as_ptr() => _,
            inout("r3") out.as_mut_ptr() => _,
            inout("r4") 30u32 => _,
            out("r5") _,
            out("r8") _,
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
            "movs r3, #0",
            "movs r4, #0",
            "movs r6, #0",
            "movs r7, #0",
            // a1 = -r modulo Q, in r4, negated where b1 is 1, plus b1.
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
            out("r10") _,
            out("r12") _,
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
) -> Option<[u32; 2]> {
    use super::gadget::Zq;
    type R<const Q: u32> = super::modular::Residue<Q>;
    debug_assert!(a.len() >= 2 && b.len() >= 2);
    let r = R::<Q>::zq_random(rng).0;
    let mut out = [0u32; 2];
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
    Some(out)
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
) -> Option<[u32; 2]> {
    debug_assert!(a.len() >= 2);
    let mut s = [0u32; 2];
    arith_to_bool_into(a, rng, &mut s);
    let minus_q = [0u32.wrapping_sub(Q), 0];
    let mut t = [0u32; 2];
    add_into(&s, &minus_q, rng, &mut t);
    let refresh = rng() as u32;
    let and = rng() as u32;
    let mut out = [0u32; 2];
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
            // m0 = sign(t0) ^ refresh in r4, d0 = s0 ^ t0 in r1.
            "mov r1, r10",
            "ldr r1, [r1]",
            "movs r4, #0",
            "asrs r4, r1, #31",
            "ldr r2, [r0]",
            "eors r4, r2",
            "mov r3, r8",
            "ldr r3, [r3]",
            "eors r1, r3",
            // m1 = sign(t1) ^ refresh in r5, d1 = s1 ^ t1 in r3.
            "mov r3, r10",
            "ldr r3, [r3, #4]",
            "movs r5, #0",
            "asrs r5, r3, #31",
            "eors r5, r2",
            "mov r2, r8",
            "ldr r2, [r2, #4]",
            "eors r3, r2",
            "movs r2, #0",
            // The AND of d and m, the cross term with its random word first, in r7.
            "ldr r6, [r0, #4]",
            "movs r7, #0",
            "mov r7, r1",
            "ands r7, r5",
            "eors r7, r6",
            "mov r2, r3",
            "ands r2, r4",
            "eors r7, r2",
            "movs r2, #0",
            "mov r2, r1",
            "ands r2, r4",
            "eors r2, r6",
            "ands r3, r5",
            "eors r3, r7",
            // out = t ^ (d & m).
            "mov r1, r10",
            "ldr r4, [r1]",
            "eors r2, r4",
            "ldr r5, [r1, #4]",
            "eors r3, r5",
            "mov r1, r12",
            "str r2, [r1]",
            "str r3, [r1, #4]",
            clear!(),
            "pop {{r6, r7}}",
            in("r0") context.as_ptr(),
            inout("r1") s.as_ptr() => _,
            inout("r2") t.as_ptr() => _,
            inout("r3") out.as_mut_ptr() => _,
            out("r8") _,
            out("r10") _,
            out("r12") _,
            out("r4") _,
            out("r5") _,
        );
    }
    Some(out)
}
}

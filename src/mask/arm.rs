//! First-order gadgets on `u32` in assembly for 32-bit Arm, the Cortex-M above all: AND, the
//! addition of two Boolean maskings, and the conversions between Boolean and arithmetic masking,
//! all of two shares.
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

arm! {
/// The AND of `a` and `b`, two shares each, with one random word from `rng`.
#[inline]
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
#[inline]
pub(super) fn add(x: &[u32], y: &[u32], rng: &mut impl FnMut() -> u64) -> Option<[u32; 2]> {
    debug_assert!(x.len() >= 2 && y.len() >= 2);
    let mut words = [0u32; 31];
    for w in &mut words {
        *w = rng() as u32;
    }
    let mut out = [0u32; 2];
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
    Some(out)
}

/// Arithmetic shares of the value of the Boolean shares `x`, by the method of Goubin (CHES 2001)
/// with one random word: `A` with `x0 ^ x1 = A + x1`, and `x1` itself as the other share.
#[inline]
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
#[inline]
pub(super) fn arith_to_bool(a: &[u32], rng: &mut impl FnMut() -> u64) -> Option<[u32; 2]> {
    debug_assert!(a.len() >= 2);
    let mut words = [0u32; 33];
    for w in &mut words {
        *w = rng() as u32;
    }
    let mut out = [0u32; 2];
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
    Some(out)
}
}

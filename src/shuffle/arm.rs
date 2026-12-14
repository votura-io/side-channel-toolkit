//! The steps of the drawing in assembly for 32-bit Arm, the Cortex-M above all, with every
//! register chosen by hand, as the gadgets of `mask::arm` are.
//!
//! The drawing in Rust is secure in the probing model, but the compiler moves the shares of a
//! masked value through registers of its choice. On the Cortex-M0 it copied the two shares of the
//! result of an AND of the zero test through one register, one after the other, so the bits that
//! flipped were those of the value itself, which the simulation of `leakage` showed at |t| 71 in
//! the model of the bits that each write flips. Here three blocks do all the work of a step: the
//! first makes the shares of the sum of the choice and copies the last entry, the second visits
//! one entry, both zero tests and the swap, and the third stores the picked entry. Each reads and
//! writes shares only through memory, keeps the shares of one value in registers of their own, and
//! clears every register before it takes a value that is not computed from its own. The code in
//! Rust between the blocks only fills in random words and public constants.
//!
//! On a bus that keeps its last value (`leakage::Model::Bus`), every block also puts zero on both
//! operand buses after every instruction that reads a share, by `cmp r9, r9` with `r9` zero, and a
//! public word, the constants of the visit, on the memory bus between the two shares of a value,
//! as the gadgets of `mask::arm` do. The entries keep their two shares side by side, so a copy of
//! a permutation moves them one after the other: `Permutation::random_into` draws in place.
//!
//! The instructions are those that Thumb-1 has, which every Cortex-M runs and A32 encodes too.
//! `r6` and `r7`, which the compiler reserves, are saved on the stack and restored.

/// What the blocks of a step share, at the offsets that they read.
#[repr(C)]
#[derive(Default)]
struct Step {
    /// At 0: the sum of the two shares of the choice, as `first = j0 + r` and `minus = r - j1`.
    sum: [u32; 2],
    /// At 8: the entry at `i` as the step found it.
    last: [u32; 2],
    /// At 16: the entry picked so far, the one at `j` once the visit of `j` is over.
    picked: [u32; 2],
    /// At 24: the result of the first zero test of a visit.
    found: [u32; 2],
    /// At 32: the two constants of the zero tests of a visit, `k` and `k + i + 1`.
    constants: [u32; 2],
    /// At 40: the 21 random words of a visit, 10 for each zero test and 1 for the swap.
    words: [u32; 21],
}

/// One round of a zero test on the shares in r2 and r3: the rotated copy by the amount `rotate`
/// to the right, refreshed with the word at `refresh`, then the AND of the shares with it with
/// the word at `random`, the result back in r2 and r3. It expects the address of the step in r8
/// and every other low register cleared, and leaves them so.
macro_rules! round {
    ($rotate:literal, $refresh:literal, $random:literal) => {
        concat!(
            // The rotated copy refreshed: b0 in r4, b1 in r5.
            "mov r7, r8\n",
            "ldr r6, [r7, #",
            $refresh,
            "]\n",
            "movs r7, #",
            $rotate,
            "\n",
            "mov r4, r2\n",
            "cmp r9, r9\n",
            "rors r4, r7\n",
            "cmp r9, r9\n",
            "eors r4, r6\n",
            "cmp r9, r9\n",
            "mov r5, r3\n",
            "cmp r9, r9\n",
            "rors r5, r7\n",
            "cmp r9, r9\n",
            "eors r5, r6\n",
            "cmp r9, r9\n",
            "movs r6, #0\n",
            "mov r7, r8\n",
            "ldr r6, [r7, #",
            $random,
            "]\n",
            "movs r7, #0\n",
            // z0 = y0 b0 ^ r in r0, the cross term r ^ y0 b1 ^ y1 b0 in r7, z1 = y1 b1 ^ cross in
            // r1, as the AND of `mask::arm`.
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
            // Each share overwrites its own predecessor, which differs from it by a fresh word.
            "mov r2, r0\n",
            "cmp r9, r9\n",
            "mov r3, r1\n",
            "cmp r9, r9\n",
            "movs r0, #0\n",
            "movs r1, #0\n",
            "movs r4, #0\n",
            "movs r5, #0\n",
            "movs r6, #0\n",
            "movs r7, #0\n",
        )
    };
}

/// A zero test of the sum of the choice minus the constant at `constant`: the shares
/// `~(first - c)` in r2 and `minus` in r3, then the five rounds of a 32-bit word with the random
/// words from `w`, the result in r2 and r3, all ones where the sum is `c`.
macro_rules! zero_test {
    ($constant:literal, $w0:literal, $w1:literal, $w2:literal, $w3:literal, $w4:literal,
     $w5:literal, $w6:literal, $w7:literal, $w8:literal, $w9:literal) => {
        concat!(
            "mov r7, r8\n",
            "ldr r2, [r7, #0]\n",
            "ldr r6, [r7, #",
            $constant,
            "]\n",
            "subs r2, r2, r6\n",
            "cmp r9, r9\n",
            "mvns r2, r2\n",
            "cmp r9, r9\n",
            "movs r6, #0\n",
            "ldr r3, [r7, #4]\n",
            "movs r7, #0\n",
            round!(31, $w0, $w1),
            round!(30, $w2, $w3),
            round!(28, $w4, $w5),
            round!(24, $w6, $w7),
            round!(16, $w8, $w9),
        )
    };
}

/// Starts the step of `i`: the shares of the sum of the choice, made uniform words by `r`, and
/// the entry at `i` copied as the last and as the picked entry.
#[inline]
fn begin(step: &mut Step, choice: &[u32; 2], entry: &[u32; 2], r: u32) {
    // SAFETY: the block reads two words at `choice` and at `entry` and writes six in `step`, all
    // valid, and declares every register it changes.
    unsafe {
        core::arch::asm!(
            "movs r4, #0",
            "mov r9, r4",
            "movs r5, #0",
            // first = j0 + r in r4, minus = r - j1 in r3: j0 and j1 never meet in a register.
            "ldr r4, [r1]",
            "adds r4, r4, r3",
            "cmp r9, r9",
            "str r4, [r0]",
            "cmp r9, r9",
            "ldr r4, [r0, #32]",
            "movs r4, #0",
            "ldr r5, [r1, #4]",
            "subs r3, r3, r5",
            "cmp r9, r9",
            "str r3, [r0, #4]",
            "cmp r9, r9",
            "movs r3, #0",
            "movs r5, #0",
            // The entry, share 0 in r4 and share 1 in r5, to the last and the picked entry.
            "ldr r4, [r2]",
            "str r4, [r0, #8]",
            "cmp r9, r9",
            "str r4, [r0, #16]",
            "cmp r9, r9",
            "ldr r4, [r0, #32]",
            "movs r4, #0",
            "ldr r5, [r2, #4]",
            "str r5, [r0, #12]",
            "cmp r9, r9",
            "str r5, [r0, #20]",
            "cmp r9, r9",
            "ldr r5, [r0, #32]",
            "movs r5, #0",
            in("r0") step as *mut Step,
            in("r1") choice.as_ptr(),
            in("r2") entry.as_ptr(),
            inout("r3") r => _,
            out("r4") _,
            out("r5") _,
            out("r9") _,
        );
    }
}

/// Visits `entry` with the constants and the random words in `step`: both zero tests, their XOR
/// the mask of the swap, and the AND of the mask with `entry ^ last` added to `entry` and to the
/// picked entry.
#[inline]
fn visit(step: &mut Step, entry: &mut [u32; 2]) {
    // SAFETY: the block reads and writes the words of `step` and the two at `entry`, all valid,
    // keeps the stack balanced, restores `r6` and `r7`, and declares every other register it
    // changes.
    unsafe {
        core::arch::asm!(
            "push {{r6, r7}}",
            "mov r8, r0",
            "mov r12, r1",
            "movs r0, #0",
            "mov r9, r0",
            "movs r1, #0",
            "movs r2, #0",
            "movs r3, #0",
            "movs r4, #0",
            "movs r5, #0",
            "movs r6, #0",
            "movs r7, #0",
            zero_test!(32, 40, 44, 48, 52, 56, 60, 64, 68, 72, 76),
            // The first result to `found`.
            "mov r7, r8",
            "str r2, [r7, #24]",
            "cmp r9, r9",
            "ldr r6, [r7, #32]",
            "movs r6, #0",
            "str r3, [r7, #28]",
            "cmp r9, r9",
            "movs r2, #0",
            "movs r3, #0",
            "movs r7, #0",
            zero_test!(36, 80, 84, 88, 92, 96, 100, 104, 108, 112, 116),
            // The mask, the XOR of both results, in r2 and r3.
            "mov r7, r8",
            "ldr r4, [r7, #24]",
            "eors r2, r4",
            "cmp r9, r9",
            "movs r4, #0",
            "ldr r4, [r7, #32]",
            "movs r4, #0",
            "ldr r4, [r7, #28]",
            "eors r3, r4",
            "cmp r9, r9",
            "movs r4, #0",
            // d = entry ^ last, d0 in r4 and d1 in r5.
            "mov r6, r12",
            "ldr r4, [r6]",
            "ldr r5, [r7, #8]",
            "eors r4, r5",
            "cmp r9, r9",
            "movs r5, #0",
            "ldr r5, [r7, #32]",
            "movs r5, #0",
            "ldr r5, [r6, #4]",
            "ldr r1, [r7, #12]",
            "eors r5, r1",
            "cmp r9, r9",
            "movs r1, #0",
            "movs r6, #0",
            // t = mask AND d with the last random word: t0 in r0, t1 in r1.
            "ldr r6, [r7, #120]",
            "movs r7, #0",
            "mov r0, r2",
            "cmp r9, r9",
            "ands r0, r4",
            "cmp r9, r9",
            "eors r0, r6",
            "cmp r9, r9",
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
            "mov r1, r3",
            "cmp r9, r9",
            "ands r1, r5",
            "cmp r9, r9",
            "eors r1, r7",
            "cmp r9, r9",
            "movs r2, #0",
            "movs r3, #0",
            "movs r4, #0",
            "movs r5, #0",
            "movs r6, #0",
            "movs r7, #0",
            // entry ^= t and picked ^= t, share 0 through r2 and share 1 through r3.
            "mov r6, r12",
            "ldr r2, [r6]",
            "eors r2, r0",
            "cmp r9, r9",
            "str r2, [r6]",
            "cmp r9, r9",
            "movs r2, #0",
            "mov r7, r8",
            "ldr r2, [r7, #32]",
            "movs r2, #0",
            "movs r7, #0",
            "ldr r3, [r6, #4]",
            "eors r3, r1",
            "cmp r9, r9",
            "str r3, [r6, #4]",
            "cmp r9, r9",
            "movs r3, #0",
            "mov r6, r8",
            "ldr r3, [r6, #32]",
            "movs r3, #0",
            "ldr r2, [r6, #16]",
            "eors r2, r0",
            "cmp r9, r9",
            "str r2, [r6, #16]",
            "cmp r9, r9",
            "movs r2, #0",
            "ldr r2, [r6, #32]",
            "movs r2, #0",
            "ldr r3, [r6, #20]",
            "eors r3, r1",
            "cmp r9, r9",
            "str r3, [r6, #20]",
            "cmp r9, r9",
            "ldr r3, [r6, #32]",
            "movs r3, #0",
            "movs r0, #0",
            "movs r1, #0",
            "movs r6, #0",
            "pop {{r6, r7}}",
            inout("r0") step as *mut Step => _,
            inout("r1") entry.as_mut_ptr() => _,
            out("r2") _,
            out("r3") _,
            out("r4") _,
            out("r5") _,
            out("r8") _,
            out("r9") _,
            out("r12") _,
        );
    }
}

/// Ends the step: the picked entry to `entry`, the place of `i`.
#[inline]
fn end(step: &Step, entry: &mut [u32; 2]) {
    // SAFETY: the block reads two words of `step` and writes two at `entry`, all valid, and
    // declares every register it changes.
    unsafe {
        core::arch::asm!(
            "movs r2, #0",
            "movs r3, #0",
            "mov r9, r3",
            "ldr r2, [r0, #16]",
            "str r2, [r1]",
            "cmp r9, r9",
            "ldr r2, [r0, #32]",
            "movs r2, #0",
            "ldr r3, [r0, #20]",
            "str r3, [r1, #4]",
            "cmp r9, r9",
            "ldr r3, [r0, #32]",
            "movs r3, #0",
            in("r0") step as *const Step,
            in("r1") entry.as_mut_ptr(),
            out("r2") _,
            out("r3") _,
            out("r9") _,
        );
    }
}

/// Stores a share of a choice at `slot` and clears the register that held it, so that the register
/// does not go from one share of a choice to the other. The compiler computed the two shares of the
/// last choice, the top bits of two words, into one register in turn on Thumb-2, whose bits that
/// flipped were those of the choice itself, at |t| 71 in the model of the bits that each write
/// flips.
#[inline(always)]
pub(super) fn put(slot: &mut u32, share: u32) {
    // SAFETY: the block stores a word at `slot`, valid for writes, and clears r0, which it
    // declares as written.
    unsafe {
        core::arch::asm!(
            "str r0, [r1]",
            "movs r0, #0",
            inout("r0") share => _,
            in("r1") slot as *mut u32,
            options(nostack),
        );
    }
}

/// A share of the choice of the step of `i`, `pick(word, i)`, stored at `slot` by [`put`].
#[inline(always)]
pub(super) fn share(slot: &mut u32, word: u64, i: usize) {
    put(slot, super::pick(word, i));
}

/// The steps of the drawing on `order`, which holds the identity in two Boolean shares: the same
/// computation as `shuffle::steps`, with the random words drawn in the same order.
pub(super) fn steps<const N: usize>(
    order: &mut [[u32; 2]; N],
    choices: &[[u32; 2]; N],
    rng: &mut impl FnMut() -> u64,
) {
    let mut step = Step::default();
    for i in (1..N).rev() {
        let r = rng() as u32;
        begin(&mut step, &choices[i], &order[i], r);
        for (k, entry) in order[..=i].iter_mut().enumerate() {
            step.constants = [k as u32, (k + i + 1) as u32];
            for w in &mut step.words {
                *w = rng() as u32;
            }
            visit(&mut step, entry);
        }
        end(&step, &mut order[i]);
    }
    if crate::wipe::ENABLED {
        zeroize::Zeroize::zeroize(&mut step.sum);
        zeroize::Zeroize::zeroize(&mut step.last);
        zeroize::Zeroize::zeroize(&mut step.picked);
        zeroize::Zeroize::zeroize(&mut step.found);
        zeroize::Zeroize::zeroize(&mut step.words);
    }
}

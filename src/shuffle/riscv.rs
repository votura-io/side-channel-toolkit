//! The steps of the drawing in assembly for RV32, with every register chosen by hand, as those of
//! `shuffle::arm` are, and the same three blocks: the first makes the shares of the sum of the
//! choice and copies the last entry, the second visits one entry, both zero tests and the swap,
//! and the third stores the picked entry. Each reads and writes shares only through memory, keeps
//! the shares of one value in registers of their own, and clears every register before it takes a
//! value that is not computed from its own. The drawing in Rust leaked on RV32 at |t| 39 in the
//! model of the bits that each write flips. On a bus that keeps its last value, every block also
//! reads `a7`, zero, onto both operand buses after every instruction that reads a share, and puts
//! a public word, the constants of the visit, on the memory bus between the two shares of a value,
//! as `shuffle::arm` does. RV32I instructions only.

/// What the blocks of a step share, at the offsets that they read: those of `shuffle::arm`.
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

/// One round of a zero test on the shares in `t2` and `t3`: the copy rotated to the right by
/// `rotate`, refreshed with the word at `refresh`, then the AND of the shares with it with the
/// word at `random`, the result back in `t2` and `t3`. It expects the address of the step in `a0`
/// and every other register it uses cleared, and leaves them so.
macro_rules! round {
    ($rotate:literal, $left:literal, $refresh:literal, $random:literal) => {
        concat!(
            // The rotated copy refreshed: b0 in a4, b1 in a5.
            "lw t1, ",
            $refresh,
            "(a0)\n",
            "srli a4, t2, ",
            $rotate,
            "\n",
            "and a7, a7, a7\n",
            "slli t4, t2, ",
            $left,
            "\n",
            "and a7, a7, a7\n",
            "or a4, a4, t4\n",
            "and a7, a7, a7\n",
            "li t4, 0\n",
            "xor a4, a4, t1\n",
            "and a7, a7, a7\n",
            "srli a5, t3, ",
            $rotate,
            "\n",
            "and a7, a7, a7\n",
            "slli t4, t3, ",
            $left,
            "\n",
            "and a7, a7, a7\n",
            "or a5, a5, t4\n",
            "and a7, a7, a7\n",
            "li t4, 0\n",
            "xor a5, a5, t1\n",
            "and a7, a7, a7\n",
            "li t1, 0\n",
            // z0 = y0 b0 ^ r in t5, the cross term r ^ y0 b1 ^ y1 b0 in t6, z1 = y1 b1 ^ cross in
            // t0, as the AND of `mask::riscv`.
            "lw t1, ",
            $random,
            "(a0)\n",
            "and t5, t2, a4\n",
            "and a7, a7, a7\n",
            "xor t5, t5, t1\n",
            "and a7, a7, a7\n",
            "and t6, t2, a5\n",
            "and a7, a7, a7\n",
            "xor t6, t6, t1\n",
            "and a7, a7, a7\n",
            "li t1, 0\n",
            "and t1, t3, a4\n",
            "and a7, a7, a7\n",
            "xor t6, t6, t1\n",
            "and a7, a7, a7\n",
            "and t0, t3, a5\n",
            "and a7, a7, a7\n",
            "xor t0, t0, t6\n",
            "and a7, a7, a7\n",
            // Each share overwrites its own predecessor, which differs from it by a fresh word.
            "mv t2, t5\n",
            "and a7, a7, a7\n",
            "mv t3, t0\n",
            "and a7, a7, a7\n",
            "li t0, 0\n",
            "li t1, 0\n",
            "li t5, 0\n",
            "li t6, 0\n",
            "li a4, 0\n",
            "li a5, 0\n",
        )
    };
}

/// A zero test of the sum of the choice minus the constant at `constant`: the shares
/// `~(first - c)` in `t2` and `minus` in `t3`, then the five rounds of a 32-bit word with the
/// random words from `w`, the result in `t2` and `t3`, all ones where the sum is `c`.
macro_rules! zero_test {
    ($constant:literal, $w0:literal, $w1:literal, $w2:literal, $w3:literal, $w4:literal,
     $w5:literal, $w6:literal, $w7:literal, $w8:literal, $w9:literal) => {
        concat!(
            "lw t2, 0(a0)\n",
            "lw t1, ",
            $constant,
            "(a0)\n",
            "sub t2, t2, t1\n",
            "and a7, a7, a7\n",
            "not t2, t2\n",
            "and a7, a7, a7\n",
            "li t1, 0\n",
            "lw t3, 4(a0)\n",
            round!("31", "1", $w0, $w1),
            round!("30", "2", $w2, $w3),
            round!("28", "4", $w4, $w5),
            round!("24", "8", $w6, $w7),
            round!("16", "16", $w8, $w9),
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
            "li a4, 0",
            "li a5, 0",
            "li a7, 0",
            // first = j0 + r in a4, minus = r - j1 in a3: j0 and j1 never meet in a register.
            "lw a4, 0(a1)",
            "add a4, a4, a3",
            "and a7, a7, a7",
            "sw a4, 0(a0)",
            "and a7, a7, a7",
            "lw a4, 32(a0)",
            "li a4, 0",
            "lw a5, 4(a1)",
            "sub a3, a3, a5",
            "and a7, a7, a7",
            "sw a3, 4(a0)",
            "and a7, a7, a7",
            "li a3, 0",
            "li a5, 0",
            // The entry, share 0 in a4 and share 1 in a5, to the last and the picked entry.
            "lw a4, 0(a2)",
            "sw a4, 8(a0)",
            "and a7, a7, a7",
            "sw a4, 16(a0)",
            "and a7, a7, a7",
            "lw a4, 32(a0)",
            "li a4, 0",
            "lw a5, 4(a2)",
            "sw a5, 12(a0)",
            "and a7, a7, a7",
            "sw a5, 20(a0)",
            "and a7, a7, a7",
            "lw a5, 32(a0)",
            "li a5, 0",
            in("a0") step as *mut Step,
            in("a1") choice.as_ptr(),
            in("a2") entry.as_ptr(),
            inout("a3") r => _,
            out("a4") _,
            out("a5") _,
            out("a7") _,
            options(nostack),
        );
    }
}

/// Visits `entry` with the constants and the random words in `step`: both zero tests, their XOR
/// the mask of the swap, and the AND of the mask with `entry ^ last` added to `entry` and to the
/// picked entry.
#[inline]
fn visit(step: &mut Step, entry: &mut [u32; 2]) {
    // SAFETY: the block reads and writes the words of `step` and the two at `entry`, all valid,
    // and declares every register it changes.
    unsafe {
        core::arch::asm!(
            "li t0, 0",
            "li t1, 0",
            "li t2, 0",
            "li t3, 0",
            "li t4, 0",
            "li t5, 0",
            "li t6, 0",
            "li a4, 0",
            "li a5, 0",
            "li a7, 0",
            zero_test!("32", "40", "44", "48", "52", "56", "60", "64", "68", "72", "76"),
            // The first result to `found`.
            "sw t2, 24(a0)",
            "and a7, a7, a7",
            "lw t4, 32(a0)",
            "li t4, 0",
            "sw t3, 28(a0)",
            "and a7, a7, a7",
            "li t2, 0",
            "li t3, 0",
            zero_test!("36", "80", "84", "88", "92", "96", "100", "104", "108", "112", "116"),
            // The mask, the XOR of both results, in t2 and t3.
            "lw a4, 24(a0)",
            "xor t2, t2, a4",
            "and a7, a7, a7",
            "li a4, 0",
            "lw a4, 32(a0)",
            "li a4, 0",
            "lw a4, 28(a0)",
            "xor t3, t3, a4",
            "and a7, a7, a7",
            "li a4, 0",
            // d = entry ^ last, d0 in a4 and d1 in a5.
            "lw a4, 0(a1)",
            "lw a5, 8(a0)",
            "xor a4, a4, a5",
            "and a7, a7, a7",
            "li a5, 0",
            "lw a5, 32(a0)",
            "li a5, 0",
            "lw a5, 4(a1)",
            "lw t1, 12(a0)",
            "xor a5, a5, t1",
            "and a7, a7, a7",
            "li t1, 0",
            // t = mask AND d with the last random word: t0 in t5, t1 in t0.
            "lw t1, 120(a0)",
            "and t5, t2, a4",
            "and a7, a7, a7",
            "xor t5, t5, t1",
            "and a7, a7, a7",
            "and t6, t2, a5",
            "and a7, a7, a7",
            "xor t6, t6, t1",
            "and a7, a7, a7",
            "li t1, 0",
            "and t1, t3, a4",
            "and a7, a7, a7",
            "xor t6, t6, t1",
            "and a7, a7, a7",
            "and t0, t3, a5",
            "and a7, a7, a7",
            "xor t0, t0, t6",
            "and a7, a7, a7",
            "li t1, 0",
            "li t2, 0",
            "li t3, 0",
            "li t6, 0",
            "li a4, 0",
            "li a5, 0",
            // entry ^= t and picked ^= t, share 0 through t2 and share 1 through t3.
            "lw t2, 0(a1)",
            "xor t2, t2, t5",
            "and a7, a7, a7",
            "sw t2, 0(a1)",
            "and a7, a7, a7",
            "li t2, 0",
            "lw t2, 32(a0)",
            "li t2, 0",
            "lw t3, 4(a1)",
            "xor t3, t3, t0",
            "and a7, a7, a7",
            "sw t3, 4(a1)",
            "and a7, a7, a7",
            "li t3, 0",
            "lw t3, 32(a0)",
            "li t3, 0",
            "lw t2, 16(a0)",
            "xor t2, t2, t5",
            "and a7, a7, a7",
            "sw t2, 16(a0)",
            "and a7, a7, a7",
            "li t2, 0",
            "lw t2, 32(a0)",
            "li t2, 0",
            "lw t3, 20(a0)",
            "xor t3, t3, t0",
            "and a7, a7, a7",
            "sw t3, 20(a0)",
            "and a7, a7, a7",
            "li t3, 0",
            "lw t3, 32(a0)",
            "li t3, 0",
            "li t0, 0",
            "li t5, 0",
            in("a0") step as *mut Step,
            in("a1") entry.as_mut_ptr(),
            out("t0") _,
            out("t1") _,
            out("t2") _,
            out("t3") _,
            out("t4") _,
            out("t5") _,
            out("t6") _,
            out("a4") _,
            out("a5") _,
            out("a7") _,
            options(nostack),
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
            "li t2, 0",
            "li t3, 0",
            "li a7, 0",
            "lw t2, 16(a0)",
            "sw t2, 0(a1)",
            "and a7, a7, a7",
            "lw t2, 32(a0)",
            "li t2, 0",
            "lw t3, 20(a0)",
            "sw t3, 4(a1)",
            "and a7, a7, a7",
            "lw t3, 32(a0)",
            "li t3, 0",
            in("a0") step as *const Step,
            in("a1") entry.as_mut_ptr(),
            out("t2") _,
            out("t3") _,
            out("a7") _,
            options(nostack),
        );
    }
}

/// A share of the choice of the step of `i`, `pick(word, i)`, the high word of the product of
/// `word` and `i + 1`, computed in registers of its own, stored at `slot`, and every register it
/// used cleared, the halves of `word` included. With the multiplications of M only: the product in
/// Rust left a partial product of one share in a register that the next share overwrote, at |t| 27
/// in the model of the bits that each write flips.
#[cfg(target_feature = "m")]
#[inline(always)]
pub(super) fn share(slot: &mut u32, word: u64, i: usize) {
    // SAFETY: the block stores a word at `slot`, valid for writes, and declares every register it
    // changes.
    unsafe {
        core::arch::asm!(
            "li t0, 0",
            "li t1, 0",
            "li t2, 0",
            // floor((hi 2^32 + lo) n / 2^64) = (hi n + floor(lo n / 2^32)) >> 32.
            "mulhu t0, a0, a2",
            "mul t1, a1, a2",
            "mulhu t2, a1, a2",
            "add t1, t1, t0",
            "sltu t0, t1, t0",
            "add t2, t2, t0",
            "sw t2, 0(a3)",
            "li t0, 0",
            "li t1, 0",
            "li t2, 0",
            "li a0, 0",
            "li a1, 0",
            inout("a0") word as u32 => _,
            inout("a1") (word >> 32) as u32 => _,
            in("a2") (i + 1) as u32,
            in("a3") slot as *mut u32,
            out("t0") _,
            out("t1") _,
            out("t2") _,
            options(nostack),
        );
    }
}

/// A share of the choice of the step of `i`, without M: `pick` in Rust, stored by [`put`].
#[cfg(not(target_feature = "m"))]
#[inline(always)]
pub(super) fn share(slot: &mut u32, word: u64, i: usize) {
    put(slot, super::pick(word, i));
}

/// Stores a share of a choice at `slot` and clears the register that held it, as
/// `shuffle::arm::put` does.
#[cfg_attr(target_feature = "m", allow(dead_code))]
#[inline(always)]
pub(super) fn put(slot: &mut u32, share: u32) {
    // SAFETY: the block stores a word at `slot`, valid for writes, and clears `a0`, which it
    // declares as written.
    unsafe {
        core::arch::asm!(
            "sw a0, 0(a1)",
            "li a0, 0",
            inout("a0") share => _,
            in("a1") slot as *mut u32,
            options(nostack),
        );
    }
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

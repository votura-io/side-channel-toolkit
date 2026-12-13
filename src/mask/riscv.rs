//! Gadgets in assembly for RV32, the RISC-V of microcontrollers, where the compiled Rust leaks in
//! the simulation of `leakage`, or where a change elsewhere made it leak: the addition of two
//! Boolean shares, the conversions of Boolean shares to arithmetic shares and to shares modulo
//! `Q`, the reduction modulo `Q`, the sums and differences modulo `Q`, the products modulo `Q` of
//! two and of three shares, and the select that ends the Boolean addition modulo `Q`.
//!
//! RV32 has 31 registers, more than the gadgets need, and its compiled gadgets leak less than
//! those of the Cortex-M0: the AND, the conversion of arithmetic shares to Boolean ones, and the
//! gadgets with three shares but the product modulo `Q` keep their order in the simulation as
//! rustc compiles them. Four did not. In the addition, the register allocator computed both cross
//! products of an AND into one register in turn, a leak of `x & y` at |t| 312 in the model of the
//! bits that each write flips. The conversions to arithmetic shares and to shares modulo `Q`
//! leaked at |t| 401 and 73 in the same model, and the product with three shares lost the second
//! order, two of its shares in one register in turn at |t| 86 in the test of pairs. Later, built
//! for the Hazard3 of the RP2350, whose compressed instructions change the choices of the register
//! allocator, the AND of the select that ends the conversion to Boolean shares leaked too, and at
//! 20,000 runs a class the sums and differences modulo `Q` with three shares lost the second order
//! on plain RV32, a leak too weak for 5,000. Here each share keeps registers of its own, and every
//! register is cleared before it takes a value that is not computed from its own share, as in
//! `mask::arm`.
//!
//! RV32I instructions only, and the product modulo `Q` with those of M: `mul` and `mulhu`.

/// Items for RV32, outside Miri, MemorySanitizer and the portable build, where the assembly runs.
macro_rules! riscv {
    ($($item:item)*) => {$(
        #[cfg(all(
            target_arch = "riscv32",
            not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
        ))]
        $item
    )*};
}

/// Items for everywhere else.
macro_rules! elsewhere {
    ($($item:item)*) => {$(
        #[cfg(not(all(
            target_arch = "riscv32",
            not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
        )))]
        $item
    )*};
}

/// Items for RV32 with the multiplications of M or Zmmul.
macro_rules! multiply {
    ($($item:item)*) => {$(
        #[cfg(all(
            target_arch = "riscv32",
            target_feature = "m",
            not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
        ))]
        $item
    )*};
}

/// Items for everywhere without them.
macro_rules! no_multiply {
    ($($item:item)*) => {$(
        #[cfg(not(all(
            target_arch = "riscv32",
            target_feature = "m",
            not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
        )))]
        $item
    )*};
}

elsewhere! {
    /// Whether the conversion to shares modulo `Q` runs in assembly here: not here.
    pub(super) const ASM: bool = false;

    /// No assembly here.
    #[inline(always)]
    pub(super) fn bool_to_arith(_: &[u32], _: &mut impl FnMut() -> u64) -> Option<[u32; 2]> {
        None
    }

    /// No assembly here.
    #[inline(always)]
    pub(super) fn expand3(_: &u32, _: &mut impl FnMut() -> u64) -> Option<[u32; 3]> {
        None
    }

    /// No assembly here.
    #[inline(always)]
    pub(super) fn add(_: &[u32], _: &[u32], _: &mut impl FnMut() -> u64) -> Option<[u32; 2]> {
        None
    }

    /// No assembly here.
    #[inline(always)]
    pub(super) fn and3(_: &[u32], _: &[u32], _: &mut impl FnMut() -> u64) -> Option<[u32; 3]> {
        None
    }

    /// No assembly here.
    #[inline(always)]
    pub(super) fn add3(_: &[u32], _: &[u32], _: &mut impl FnMut() -> u64) -> Option<[u32; 3]> {
        None
    }

    /// No assembly here.
    #[inline(always)]
    pub(super) fn mod_add<const Q: u32, const SUB: bool>(_: &u32, _: &u32, _: &mut u32) -> bool {
        false
    }

    /// No assembly here.
    #[inline(always)]
    pub(super) fn select_sign(
        _: &[u32],
        _: &[u32],
        _: &mut impl FnMut() -> u64,
    ) -> Option<[u32; 2]> {
        None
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
}

no_multiply! {
    /// No assembly here.
    #[inline(always)]
    pub(super) fn mod_reduce<const Q: u32>(_: &u32, _: &mut u32) -> bool {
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
    pub(super) fn mod_mul3<const Q: u32>(
        _: &[u32],
        _: &[u32],
        _: &mut impl FnMut() -> u64,
    ) -> Option<[u32; 3]> {
        None
    }
}

/// The AND of the three shares at `a0` and the three at `a1`, with the three random words at `a2`,
/// into the three words at `a3`: the body of `mask::arm::and3`, with `t3` to `t6` and `a4` for its
/// `r3` to `r7`, which [`add3`] runs in each round. They must be cleared before, and are cleared
/// after.
#[cfg(all(
    target_arch = "riscv32",
    not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
))]
macro_rules! and3 {
    () => {
        concat!(
            // z0 = a0 b0 ^ r01 ^ r02, in t4, keeping r01 in t5 and r02 in t6.
            "lw t4, 0(a0)\n",
            "lw t3, 0(a1)\n",
            "and t4, t4, t3\n",
            "li t3, 0\n",
            "lw t5, 0(a2)\n",
            "xor t4, t4, t5\n",
            "lw t6, 4(a2)\n",
            "xor t4, t4, t6\n",
            "sw t4, 0(a3)\n",
            "li t4, 0\n",
            // The cross term of shares 0 and 1, r01 ^ a0 b1 ^ a1 b0, in t5.
            "lw a4, 0(a0)\n",
            "lw t3, 4(a1)\n",
            "and a4, a4, t3\n",
            "li t3, 0\n",
            "xor t5, t5, a4\n",
            "li a4, 0\n",
            "lw a4, 4(a0)\n",
            "lw t3, 0(a1)\n",
            "and a4, a4, t3\n",
            "li t3, 0\n",
            "xor t5, t5, a4\n",
            "li a4, 0\n",
            // z1 = a1 b1 ^ that cross term ^ r12, in t4, keeping r12 in t5.
            "lw t4, 4(a0)\n",
            "lw t3, 4(a1)\n",
            "and t4, t4, t3\n",
            "li t3, 0\n",
            "xor t4, t4, t5\n",
            "li t5, 0\n",
            "lw t5, 8(a2)\n",
            "xor t4, t4, t5\n",
            "sw t4, 4(a3)\n",
            "li t4, 0\n",
            // The cross term of shares 0 and 2, r02 ^ a0 b2 ^ a2 b0, in t6.
            "lw a4, 0(a0)\n",
            "lw t3, 8(a1)\n",
            "and a4, a4, t3\n",
            "li t3, 0\n",
            "xor t6, t6, a4\n",
            "li a4, 0\n",
            "lw a4, 8(a0)\n",
            "lw t3, 0(a1)\n",
            "and a4, a4, t3\n",
            "li t3, 0\n",
            "xor t6, t6, a4\n",
            "li a4, 0\n",
            // The cross term of shares 1 and 2, r12 ^ a1 b2 ^ a2 b1, in t5.
            "lw a4, 4(a0)\n",
            "lw t3, 8(a1)\n",
            "and a4, a4, t3\n",
            "li t3, 0\n",
            "xor t5, t5, a4\n",
            "li a4, 0\n",
            "lw a4, 8(a0)\n",
            "lw t3, 4(a1)\n",
            "and a4, a4, t3\n",
            "li t3, 0\n",
            "xor t5, t5, a4\n",
            "li a4, 0\n",
            // z2 = a2 b2 ^ both cross terms, in t4.
            "lw t4, 8(a0)\n",
            "lw t3, 8(a1)\n",
            "and t4, t4, t3\n",
            "li t3, 0\n",
            "xor t4, t4, t6\n",
            "li t6, 0\n",
            "xor t4, t4, t5\n",
            "li t5, 0\n",
            "sw t4, 8(a3)\n",
            "li t4, 0\n",
        )
    };
}

/// Bit `bit` of the byte at the address at offset `$at` of the context at `a0`, into `t1`,
/// cleared before. Uses `t4`, cleared after.
#[cfg(all(
    target_arch = "riscv32",
    not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
))]
macro_rules! bit3 {
    ($at:literal) => {
        concat!(
            "lw t1, ",
            $at,
            "(a0)\n",
            "lbu t1, 0(t1)\n",
            "lw t4, 20(a0)\n",
            "srl t1, t1, t4\n",
            "andi t1, t1, 1\n",
            "li t4, 0\n",
        )
    };
}

/// `t3` modulo `Q`, with `Q` in `t2`, for `t3` in `0..2 Q`. Uses `a4`, cleared after.
#[cfg(all(
    target_arch = "riscv32",
    not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
))]
macro_rules! reduce3 {
    () => {
        concat!(
            "sub t3, t3, t2\n",
            "srai a4, t3, 31\n",
            "and a4, a4, t2\n",
            "add t3, t3, a4\n",
            "li a4, 0\n",
        )
    };
}

/// `t3` modulo `Q`, with `Q` in `t2`, for `t3` in `-Q..Q`. Uses `a4`, cleared after.
#[cfg(all(
    target_arch = "riscv32",
    not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
))]
macro_rules! lift3 {
    () => {
        concat!(
            "srai a4, t3, 31\n",
            "and a4, a4, t2\n",
            "add t3, t3, a4\n",
            "li a4, 0\n",
        )
    };
}

/// `t3`, in `0..Q`, negated modulo `Q` where the mask in the register `$m` is all ones, with `Q` in
/// `t2`. Uses `t4` and `a4`, cleared before and after.
#[cfg(all(
    target_arch = "riscv32",
    not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
))]
macro_rules! negate_where {
    ($m:literal) => {
        concat!(
            "sub t4, zero, t3\n",
            "srai a4, t4, 31\n",
            "and a4, a4, t2\n",
            "add t4, t4, a4\n",
            "li a4, 0\n",
            "xor t4, t4, t3\n",
            "and t4, t4, ",
            $m,
            "\n",
            "xor t3, t3, t4\n",
            "li t4, 0\n",
        )
    };
}

/// The share at offset `$at` of the shares modulo `Q` at the address at offset 36 of the context
/// at `a0` doubled and added to `t3`, modulo `Q` in `t2`. Uses `t1` and `t4`, both cleared before,
/// and `a4`, all cleared after.
#[cfg(all(
    target_arch = "riscv32",
    not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
))]
macro_rules! accumulate3 {
    ($at:literal) => {
        concat!(
            "lw t1, 36(a0)\n",
            "lw t4, ",
            $at,
            "(t1)\n",
            "add t4, t4, t4\n",
            "sub t4, t4, t2\n",
            "srai a4, t4, 31\n",
            "and a4, a4, t2\n",
            "add t4, t4, a4\n",
            "add t4, t4, t3\n",
            "sub t4, t4, t2\n",
            "srai a4, t4, 31\n",
            "and a4, a4, t2\n",
            "add t4, t4, a4\n",
            "li a4, 0\n",
            "sw t4, ",
            $at,
            "(t1)\n",
            "li t4, 0\n",
            "li t1, 0\n",
        )
    };
}

riscv! {
/// Whether the conversion to shares modulo `Q` runs in assembly: it does.
pub(super) const ASM: bool = true;

/// The sum of `x` and `y` modulo 2^32, two Boolean shares each, with 31 random words from `rng`:
/// the ripple of carries of the gadget in Rust, with the registers of `mask::arm::add`. The
/// shares 0, `x0`, `y0`, the propagated and generated carries and the carries, go through `a4`,
/// `a6` and `t1`, the shares 1 through `a5`, `a7` and `t2`, and each AND meets its random word in
/// `t0` before its second cross product, in `t3` and `t4`, both cleared after.
#[inline(always)]
pub(super) fn add(x: &[u32], y: &[u32], rng: &mut impl FnMut() -> u64) -> Option<[u32; 2]> {
    debug_assert!(x.len() >= 2 && y.len() >= 2);
    let mut words = [0u32; 31];
    for w in &mut words {
        *w = rng() as u32;
    }
    let mut out = [0u32; 2];
    // SAFETY: the block reads two words at `x` and at `y` and the 31 words at `words`, writes two
    // at `out`, all valid, and declares every register it changes.
    unsafe {
        core::arch::asm!(
            "li a4, 0",
            "li a5, 0",
            "li a6, 0",
            "li a7, 0",
            "li t0, 0",
            "li t1, 0",
            "li t2, 0",
            "li t3, 0",
            "li t4, 0",
            // The shares: x0 in a4, x1 in a5, y0 in a6, y1 in a7.
            "lw a4, 0(a0)",
            "lw a5, 4(a0)",
            "lw a6, 0(a1)",
            "lw a7, 4(a1)",
            // The generated carries g = x AND y: g0 in t1, the cross term in t3, g1 in t2.
            "lw t0, 0(a2)",
            "addi a2, a2, 4",
            "and t1, a4, a6",
            "xor t1, t1, t0",
            "and t3, a4, a7",
            "xor t3, t3, t0",
            "li t0, 0",
            "and t4, a5, a6",
            "xor t3, t3, t4",
            "and t2, a5, a7",
            "xor t2, t2, t3",
            "li t3, 0",
            "li t4, 0",
            // The propagated carries p = x XOR y: p0 in a4, p1 in a5.
            "xor a4, a4, a6",
            "xor a5, a5, a7",
            // g0 to a6 and g1 to a7, and the carries c = g << 1 in t1 and t2.
            "mv a6, t1",
            "mv a7, t2",
            "slli t1, t1, 1",
            "slli t2, t2, 1",
            // 30 rounds: c = ((c AND p) ^ g) << 1, the AND with a random word of its own.
            "2:",
            "lw t0, 0(a2)",
            "addi a2, a2, 4",
            "and t3, t1, a5",
            "xor t3, t3, t0",
            "and t1, t1, a4",
            "xor t1, t1, t0",
            "li t0, 0",
            "and t4, t2, a4",
            "xor t3, t3, t4",
            "and t2, t2, a5",
            "xor t2, t2, t3",
            "li t3, 0",
            "li t4, 0",
            "xor t1, t1, a6",
            "slli t1, t1, 1",
            "xor t2, t2, a7",
            "slli t2, t2, 1",
            "addi t5, t5, -1",
            "bnez t5, 2b",
            // The sum z = p ^ c, stored.
            "xor t1, t1, a4",
            "xor t2, t2, a5",
            "sw t1, 0(a3)",
            "sw t2, 4(a3)",
            "li a4, 0",
            "li a5, 0",
            "li a6, 0",
            "li a7, 0",
            "li t1, 0",
            "li t2, 0",
            inout("a0") x.as_ptr() => _,
            inout("a1") y.as_ptr() => _,
            inout("a2") words.as_ptr() => _,
            in("a3") out.as_mut_ptr(),
            inout("t5") 30u32 => _,
            out("a4") _,
            out("a5") _,
            out("a6") _,
            out("a7") _,
            out("t0") _,
            out("t1") _,
            out("t2") _,
            out("t3") _,
            out("t4") _,
            options(nostack),
        );
    }
    Some(out)
}

/// The AND of `a` and `b`, three shares each, with three random words from `rng`, one for each
/// pair of shares, as `mask::arm::and3`: each share loaded where it is used, into a register
/// cleared before. In Rust, two shares met in a register at |t| 231 in the test of pairs.
#[inline(always)]
pub(super) fn and3(a: &[u32], b: &[u32], rng: &mut impl FnMut() -> u64) -> Option<[u32; 3]> {
    debug_assert!(a.len() >= 3 && b.len() >= 3);
    let r = [rng() as u32, rng() as u32, rng() as u32];
    let mut out = [0u32; 3];
    // SAFETY: the block reads three words at `a`, at `b` and at `r` and writes three at `out`, all
    // valid, and declares every register it changes.
    unsafe {
        core::arch::asm!(
            "li t3, 0",
            "li t4, 0",
            "li t5, 0",
            "li t6, 0",
            "li a4, 0",
            and3!(),
            in("a0") a.as_ptr(),
            in("a1") b.as_ptr(),
            in("a2") r.as_ptr(),
            in("a3") out.as_mut_ptr(),
            out("t3") _,
            out("t4") _,
            out("t5") _,
            out("t6") _,
            out("a4") _,
            options(nostack),
        );
    }
    Some(out)
}

/// The sum of `x` and `y` modulo 2^32, three Boolean shares each, with 93 random words from `rng`,
/// as `mask::arm::add3`: the propagated carries, the generated ones, the carries and the product of
/// each round stay in `state`, which only the assembly reads and writes, one block for the start,
/// one for each of the 30 rounds, the code between them moving pointers only, and one for the sum.
#[inline(always)]
pub(super) fn add3(x: &[u32], y: &[u32], rng: &mut impl FnMut() -> u64) -> Option<[u32; 3]> {
    debug_assert!(x.len() >= 3 && y.len() >= 3);
    let mut words = [0u32; 93];
    for w in &mut words {
        *w = rng() as u32;
    }
    // Three shares each: p = x ^ y at word 0, g = x AND y at 3, the carries at 6, a product at 9.
    let mut state = [0u32; 12];
    let mut out = [0u32; 3];
    let base = state.as_mut_ptr();
    // SAFETY: each block reads and writes words within `x`, `y`, `words`, `state` and `out`, all
    // valid, and declares every register it changes.
    unsafe {
        // g = x AND y, then p = x ^ y and the carries g << 1, share by share.
        core::arch::asm!(
            "li t3, 0",
            "li t4, 0",
            "li t5, 0",
            "li t6, 0",
            "li a4, 0",
            and3!(),
            "lw t4, 0(a0)",
            "lw t5, 0(a1)",
            "xor t4, t4, t5",
            "li t5, 0",
            "sw t4, 0(a5)",
            "li t4, 0",
            "lw t4, 4(a0)",
            "lw t5, 4(a1)",
            "xor t4, t4, t5",
            "li t5, 0",
            "sw t4, 4(a5)",
            "li t4, 0",
            "lw t4, 8(a0)",
            "lw t5, 8(a1)",
            "xor t4, t4, t5",
            "li t5, 0",
            "sw t4, 8(a5)",
            "li t4, 0",
            "lw t4, 12(a5)",
            "slli t4, t4, 1",
            "sw t4, 24(a5)",
            "li t4, 0",
            "lw t4, 16(a5)",
            "slli t4, t4, 1",
            "sw t4, 28(a5)",
            "li t4, 0",
            "lw t4, 20(a5)",
            "slli t4, t4, 1",
            "sw t4, 32(a5)",
            "li t4, 0",
            in("a0") x.as_ptr(),
            in("a1") y.as_ptr(),
            in("a2") words.as_ptr(),
            in("a3") base.add(3),
            in("a5") base,
            out("t3") _,
            out("t4") _,
            out("t5") _,
            out("t6") _,
            out("a4") _,
            options(nostack),
        );
        // 30 rounds: the carries become ((carries AND p) ^ g) << 1, each AND with three random
        // words of its own, its product at word 9.
        for round in 0..30 {
            core::arch::asm!(
                "li t3, 0",
                "li t4, 0",
                "li t5, 0",
                "li t6, 0",
                "li a4, 0",
                and3!(),
                "lw t4, 0(a3)",
                "lw t5, 12(a1)",
                "xor t4, t4, t5",
                "li t5, 0",
                "slli t4, t4, 1",
                "sw t4, 0(a0)",
                "li t4, 0",
                "lw t4, 4(a3)",
                "lw t5, 16(a1)",
                "xor t4, t4, t5",
                "li t5, 0",
                "slli t4, t4, 1",
                "sw t4, 4(a0)",
                "li t4, 0",
                "lw t4, 8(a3)",
                "lw t5, 20(a1)",
                "xor t4, t4, t5",
                "li t5, 0",
                "slli t4, t4, 1",
                "sw t4, 8(a0)",
                "li t4, 0",
                in("a0") base.add(6),
                in("a1") base,
                in("a2") words.as_ptr().add(3 + 3 * round),
                in("a3") base.add(9),
                out("t3") _,
                out("t4") _,
                out("t5") _,
                out("t6") _,
                out("a4") _,
                options(nostack),
            );
        }
        // The sum p ^ carries.
        core::arch::asm!(
            "li t2, 0",
            "li t3, 0",
            "lw t2, 0(a0)",
            "lw t3, 24(a0)",
            "xor t2, t2, t3",
            "li t3, 0",
            "sw t2, 0(a1)",
            "li t2, 0",
            "lw t2, 4(a0)",
            "lw t3, 28(a0)",
            "xor t2, t2, t3",
            "li t3, 0",
            "sw t2, 4(a1)",
            "li t2, 0",
            "lw t2, 8(a0)",
            "lw t3, 32(a0)",
            "xor t2, t2, t3",
            "li t3, 0",
            "sw t2, 8(a1)",
            "li t2, 0",
            in("a0") base,
            in("a1") out.as_mut_ptr(),
            out("t2") _,
            out("t3") _,
            options(nostack),
        );
    }
    if crate::wipe::ENABLED {
        zeroize::Zeroize::zeroize(&mut state);
    }
    Some(out)
}

/// The word at `x`, a share modulo `Q`, expanded into three Boolean shares and refreshed as
/// `gadget::refresh_bool` refreshes `[x, 0, 0]`, with its three random words in its order:
/// `[x ^ r01 ^ r02, r01 ^ r12, r02 ^ r12]`. The share is read where it is into a register cleared
/// before and masked there: with the extensions of bit manipulation, rustc loaded two shares into
/// one register in turn, at |t| 85 in the test of pairs with three shares.
#[inline(always)]
pub(super) fn expand3(x: &u32, rng: &mut impl FnMut() -> u64) -> Option<[u32; 3]> {
    let r = [rng() as u32, rng() as u32, rng() as u32];
    let mut out = [0u32; 3];
    // SAFETY: the block reads the word at `x` and three at `r`, writes three at `out`, all valid,
    // and declares every register it changes.
    unsafe {
        core::arch::asm!(
            "li t0, 0",
            "li t1, 0",
            "li t2, 0",
            "lw t0, 0(a0)",
            "lw t1, 0(a1)",
            "xor t0, t0, t1",
            "lw t2, 4(a1)",
            "xor t0, t0, t2",
            "sw t0, 0(a2)",
            "li t0, 0",
            "lw t0, 8(a1)",
            "xor t1, t1, t0",
            "sw t1, 4(a2)",
            "xor t2, t2, t0",
            "sw t2, 8(a2)",
            "li t0, 0",
            "li t1, 0",
            "li t2, 0",
            in("a0") x as *const u32,
            in("a1") r.as_ptr(),
            in("a2") out.as_mut_ptr(),
            out("t0") _,
            out("t1") _,
            out("t2") _,
            options(nostack),
        );
    }
    Some(out)
}

/// Arithmetic shares of the value of the Boolean shares `x`, by the method of Goubin (CHES 2001)
/// with one random word, in the order and with the registers of `mask::arm::bool_to_arith`: `A`
/// with `x0 ^ x1 = A + x1`, and `x1` itself as the other share. In Rust, the register of the
/// random word went from it to its XOR with both shares, at |t| 401.
#[inline(always)]
pub(super) fn bool_to_arith(x: &[u32], rng: &mut impl FnMut() -> u64) -> Option<[u32; 2]> {
    debug_assert!(x.len() >= 2);
    let gamma = rng() as u32;
    let mut out = [0u32; 2];
    // SAFETY: the block reads two words at `x` and writes two at `out`, both valid, and declares
    // every register it changes.
    unsafe {
        core::arch::asm!(
            // x0 in a3 and x1 in a4, each register cleared first.
            "li a3, 0",
            "lw a3, 0(a0)",
            "li a4, 0",
            "lw a4, 4(a0)",
            // T = ((x0 ^ gamma) - gamma) ^ x0, in a5.
            "li a5, 0",
            "xor a5, a3, a1",
            "sub a5, a5, a1",
            "xor a5, a5, a3",
            // gamma ^ x1, in a1, then A = ((x0 ^ gamma ^ x1) - (gamma ^ x1)) ^ T, in a3.
            "xor a1, a1, a4",
            "xor a3, a3, a1",
            "sub a3, a3, a1",
            "xor a3, a3, a5",
            "sw a3, 0(a2)",
            "sw a4, 4(a2)",
            "li a1, 0",
            "li a3, 0",
            "li a4, 0",
            "li a5, 0",
            in("a0") x.as_ptr(),
            inout("a1") gamma => _,
            in("a2") out.as_mut_ptr(),
            out("a3") _,
            out("a4") _,
            out("a5") _,
            options(nostack),
        );
    }
    Some(out)
}

/// One step of the conversion of two Boolean shares to shares modulo `Q`, for bit `bit` of the
/// bytes at `x0` and `x1`, with the random value `r` modulo `Q`, as `mask::arm::bit_to_mod_step`
/// computes it: `a0 = b0 + r` and `a1 = -r`, each negated where `b1` is 1, `b1` added to `a1`, and
/// each added to twice the share in `acc`. The part of share 0 runs first, with only the mask of
/// `b1` from the other, in `t2`, and every register it used is cleared before the part of share 1.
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
    // words at `acc`, which it writes, valid by the caller's promise, and declares every register
    // it changes.
    unsafe {
        core::arch::asm!(
            "li t0, 0",
            "li t1, 0",
            "li t2, 0",
            "li t3, 0",
            "li t4, 0",
            "li t5, 0",
            // b1 in t1, and its mask m1 = -b1 in t2.
            "lbu t1, 0(a2)",
            "lw t0, 8(a0)",
            "srl t1, t1, t0",
            "andi t1, t1, 1",
            "sub t2, zero, t1",
            // a0 = b0 + r modulo Q, in t3, with Q in t0 from here on.
            "lbu t3, 0(a1)",
            "srl t3, t3, t0",
            "andi t3, t3, 1",
            "lw t0, 4(a0)",
            "add t3, t3, t0",
            "lw t0, 0(a0)",
            "sub t3, t3, t0",
            "srai t4, t3, 31",
            "and t4, t4, t0",
            "add t3, t3, t4",
            // a0, negated where b1 is 1: a0 ^ ((a0 ^ (-a0 mod Q)) & m1).
            "sub t4, zero, t3",
            "srai t5, t4, 31",
            "and t5, t5, t0",
            "add t4, t4, t5",
            "xor t4, t4, t3",
            "and t4, t4, t2",
            "xor t3, t3, t4",
            // acc0 = 2 acc0 + a0 modulo Q.
            "lw t4, 0(a3)",
            "add t4, t4, t4",
            "sub t4, t4, t0",
            "srai t5, t4, 31",
            "and t5, t5, t0",
            "add t4, t4, t5",
            "add t4, t4, t3",
            "sub t4, t4, t0",
            "srai t5, t4, 31",
            "and t5, t5, t0",
            "add t4, t4, t5",
            "sw t4, 0(a3)",
            "li t3, 0",
            "li t4, 0",
            "li t5, 0",
            // a1 = -r modulo Q, in t4, negated where b1 is 1, plus b1.
            "lw t3, 4(a0)",
            "sub t4, zero, t3",
            "srai t5, t4, 31",
            "and t5, t5, t0",
            "add t4, t4, t5",
            "li t3, 0",
            "sub t3, zero, t4",
            "srai t5, t3, 31",
            "and t5, t5, t0",
            "add t3, t3, t5",
            "xor t3, t3, t4",
            "and t3, t3, t2",
            "xor t4, t4, t3",
            "add t4, t4, t1",
            "sub t4, t4, t0",
            "srai t5, t4, 31",
            "and t5, t5, t0",
            "add t4, t4, t5",
            // acc1 = 2 acc1 + a1 modulo Q.
            "lw t3, 4(a3)",
            "add t3, t3, t3",
            "sub t3, t3, t0",
            "srai t5, t3, 31",
            "and t5, t5, t0",
            "add t3, t3, t5",
            "add t3, t3, t4",
            "sub t3, t3, t0",
            "srai t5, t3, 31",
            "and t5, t5, t0",
            "add t3, t3, t5",
            "sw t3, 4(a3)",
            "li t0, 0",
            "li t1, 0",
            "li t2, 0",
            "li t3, 0",
            "li t4, 0",
            "li t5, 0",
            in("a0") context.as_ptr(),
            in("a1") x0,
            in("a2") x1,
            in("a3") acc,
            out("t0") _,
            out("t1") _,
            out("t2") _,
            out("t3") _,
            out("t4") _,
            out("t5") _,
            options(nostack),
        );
    }
    true
}

/// One step of the conversion of three Boolean shares to shares modulo `Q`, for bit `bit` of the
/// bytes at `x0`, `x1` and `x2`, with the four random values `r` modulo `Q`, each share then added
/// to twice the share in `acc`: the computation of `mask::arm::bit_to_mod_step3`, with `t1` to `t6`
/// and `a4` for its `r1` to `r7`. Each share runs in a part of its own, with only the masks of the
/// other shares, and every register a part used is cleared before the next. In Rust, two shares
/// met in a register at |t| 287 in the test of pairs.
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
    // three words at `acc`, which it writes, valid by the caller's promise, and declares every
    // register it changes.
    unsafe {
        core::arch::asm!(
            "li t1, 0",
            "li t2, 0",
            "li t3, 0",
            "li t4, 0",
            "li t5, 0",
            "li t6, 0",
            "li a4, 0",
            "lw t2, 0(a0)",
            // The masks -b1 in t5 and -b2 in t6.
            bit3!("28"),
            "sub t5, zero, t1",
            "li t1, 0",
            bit3!("32"),
            "sub t6, zero, t1",
            "li t1, 0",
            // a0 = ((b0 + r1) s1 + r2 + r3) s2, in t3.
            bit3!("24"),
            "mv t3, t1",
            "li t1, 0",
            "lw t4, 4(a0)",
            "add t3, t3, t4",
            "li t4, 0",
            reduce3!(),
            negate_where!("t5"),
            "lw t4, 8(a0)",
            "add t3, t3, t4",
            "li t4, 0",
            reduce3!(),
            "lw t4, 12(a0)",
            "add t3, t3, t4",
            "li t4, 0",
            reduce3!(),
            negate_where!("t6"),
            accumulate3!("0"),
            "li t3, 0",
            "li t5, 0",
            // a1 = (-r1 s1 + b1 - r2 + r4) s2, in t3, with b1 in t1 and its mask again in t5.
            bit3!("28"),
            "sub t5, zero, t1",
            "lw t4, 4(a0)",
            "sub t3, t3, t4",
            "li t4, 0",
            lift3!(),
            negate_where!("t5"),
            "add t3, t3, t1",
            "li t1, 0",
            reduce3!(),
            "lw t4, 8(a0)",
            "sub t3, t3, t4",
            "li t4, 0",
            lift3!(),
            "lw t4, 16(a0)",
            "add t3, t3, t4",
            "li t4, 0",
            reduce3!(),
            negate_where!("t6"),
            accumulate3!("4"),
            "li t3, 0",
            "li t5, 0",
            // a2 = (-r3 - r4) s2 + b2, in t3, with b2 in t1.
            "lw t4, 12(a0)",
            "sub t3, t3, t4",
            "li t4, 0",
            lift3!(),
            "lw t4, 16(a0)",
            "sub t3, t3, t4",
            "li t4, 0",
            lift3!(),
            negate_where!("t6"),
            "li t6, 0",
            bit3!("32"),
            "add t3, t3, t1",
            "li t1, 0",
            reduce3!(),
            accumulate3!("8"),
            "li t3, 0",
            "li t2, 0",
            in("a0") context.as_ptr(),
            out("t1") _,
            out("t2") _,
            out("t3") _,
            out("t4") _,
            out("t5") _,
            out("t6") _,
            out("a4") _,
            options(nostack),
        );
    }
    true
}
}

/// The product modulo `Q` of the share at offset `$a` of the shares at `a1` and the share at
/// offset `$b` of those at `a2`, into `t0`, with `Q` and `MU` at offsets 0 and 4 of the context at
/// `a0`: the reduction of Barrett of `Residue::reduce`, its shifts in the operands `slo`
/// (`BITS - 1`), `shi` (`33 - BITS`), `sh` (`SHIFT`) and `shc` (`32 - SHIFT`). Leaves `Q` in `t6`.
/// Every register it uses but the context must be cleared before.
#[cfg(all(
    target_arch = "riscv32",
    target_feature = "m",
    not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
))]
macro_rules! modmul {
    ($a:literal, $b:literal) => {
        concat!(
            "lw t1, ",
            $a,
            "(a1)\n",
            "lw t2, ",
            $b,
            "(a2)\n",
            // x = a b, below Q^2, in t4 (high) and t3 (low).
            "mul t3, t1, t2\n",
            "mulhu t4, t1, t2\n",
            // q1 = x >> (BITS - 1), in t5.
            "srli t5, t3, {slo}\n",
            "slli t6, t4, {shi}\n",
            "or t5, t5, t6\n",
            // q3 = (q1 MU) >> SHIFT, in t5.
            "lw t6, 4(a0)\n",
            "mulhu a4, t5, t6\n",
            "mul t5, t5, t6\n",
            "srli t5, t5, {sh}\n",
            "slli a4, a4, {shc}\n",
            "or t5, t5, a4\n",
            // r = x - q3 Q, below 3 Q, folded twice.
            "lw t6, 0(a0)\n",
            "mul t5, t5, t6\n",
            "sub t0, t3, t5\n",
            "sub t0, t0, t6\n",
            "srai a4, t0, 31\n",
            "and a4, a4, t6\n",
            "add t0, t0, a4\n",
            "sub t0, t0, t6\n",
            "srai a4, t0, 31\n",
            "and a4, a4, t6\n",
            "add t0, t0, a4\n",
        )
    };
}

/// `t0` plus the word at `$at` of the base `$base`, modulo `Q` in `t6`, for both below `Q`.
#[cfg(all(
    target_arch = "riscv32",
    target_feature = "m",
    not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
))]
macro_rules! plus {
    ($at:literal, $base:literal) => {
        concat!(
            "lw t1, ",
            $at,
            "(",
            $base,
            ")\n",
            "add t0, t0, t1\n",
            "sub t0, t0, t6\n",
            "srai a4, t0, 31\n",
            "and a4, a4, t6\n",
            "add t0, t0, a4\n",
        )
    };
}

/// `t0` minus the word at `$at` of the base `$base`, modulo `Q` in `t6`, for both below `Q`.
#[cfg(all(
    target_arch = "riscv32",
    target_feature = "m",
    not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
))]
macro_rules! minus {
    ($at:literal, $base:literal) => {
        concat!(
            "lw t1, ",
            $at,
            "(",
            $base,
            ")\n",
            "sub t0, t0, t1\n",
            "srai a4, t0, 31\n",
            "and a4, a4, t6\n",
            "add t0, t0, a4\n",
        )
    };
}

/// Every register of the product modulo `Q` but the context and the pointers, cleared.
#[cfg(all(
    target_arch = "riscv32",
    target_feature = "m",
    not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
))]
macro_rules! clear {
    () => {
        concat!(
            "li t0, 0\n",
            "li t1, 0\n",
            "li t2, 0\n",
            "li t3, 0\n",
            "li t4, 0\n",
            "li t5, 0\n",
            "li t6, 0\n",
            "li a4, 0\n",
        )
    };
}

/// The caller-saved registers that a block of one share uses or may find a share in, cleared: the
/// temporaries, and the argument registers from `a3` on.
#[cfg(all(
    target_arch = "riscv32",
    not(any(miri, side_channel_toolkit_msan, side_channel_toolkit_portable))
))]
macro_rules! clear_caller_saved {
    () => {
        concat!(
            "li t0, 0\n",
            "li t1, 0\n",
            "li t2, 0\n",
            "li t3, 0\n",
            "li t4, 0\n",
            "li t5, 0\n",
            "li t6, 0\n",
            "li a3, 0\n",
            "li a4, 0\n",
            "li a5, 0\n",
            "li a6, 0\n",
            "li a7, 0\n",
        )
    };
}

riscv! {
/// The sum modulo `Q` of the residues at `x` and `y`, or with `SUB` their difference, into `out`,
/// as `mask::arm::mod_add`: on the words where they are, in registers of their own, cleared before
/// and after with every other caller-saved register, where the caller may have left a share. The
/// sums and differences of `Modular` and its refresh call it for each share in turn. In Rust they
/// corrected the shares one after the other in one register: a pair of three shares at |t| 7.85 at
/// 20,000 runs a class, and with two shares |t| 5.98 at 5,000 once the reduction cleared more
/// registers.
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

/// The last step of the Boolean addition modulo `q` of two shares, `gadget::add_mod_bool`, as the
/// last block of `mask::arm::mod_to_bool`: `t ^ ((s ^ t) & m)` for the Boolean shares `s` of a sum
/// and `t` of the sum minus `q`, and the sign `m` of `t` spread over the word, refreshed with one
/// random word, by the AND with another, which keeps `s` where it is below `q`. Every value goes
/// into a register of its own, cleared before, and the cross products of the AND meet its random
/// word before each other. Compiled for the Hazard3, the AND in Rust put its second result into
/// the register of its first, a write whose flipped bits were `(s ^ t) & m` in the clear (|t| 72
/// in the model of the transitions).
#[inline(always)]
pub(super) fn select_sign(s: &[u32], t: &[u32], rng: &mut impl FnMut() -> u64) -> Option<[u32; 2]> {
    debug_assert!(s.len() >= 2 && t.len() >= 2);
    let context: [u32; 2] = [rng() as u32, rng() as u32];
    let mut out = [0u32; 2];
    // SAFETY: the block reads the two words of the context and two words at `s` and at `t`, writes
    // two at `out`, all valid, and declares every register it changes.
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
            "li a6, 0",
            "li a7, 0",
            // Share 0: t0 in t0, m0 = sign(t0) ^ refresh in t1, d0 = s0 ^ t0 in t3.
            "lw t0, 0(a2)",
            "srai t1, t0, 31",
            "lw t2, 0(a0)",
            "xor t1, t1, t2",
            "lw t3, 0(a1)",
            "xor t3, t3, t0",
            // Share 1: t1 in t4, m1 in t5, d1 in t6.
            "lw t4, 4(a2)",
            "srai t5, t4, 31",
            "xor t5, t5, t2",
            "lw t6, 4(a1)",
            "xor t6, t6, t4",
            "li t2, 0",
            // The cross term r ^ d0 m1 ^ d1 m0 in a5, the random word first.
            "lw a4, 4(a0)",
            "and a5, t3, t5",
            "xor a5, a5, a4",
            "and a6, t6, t1",
            "xor a5, a5, a6",
            "li a6, 0",
            // z0 = d0 m0 ^ r in a7, z1 = d1 m1 ^ cross in a6, then out = t ^ z.
            "and a7, t3, t1",
            "xor a7, a7, a4",
            "and a6, t6, t5",
            "xor a6, a6, a5",
            "xor a7, a7, t0",
            "xor a6, a6, t4",
            "sw a7, 0(a3)",
            "sw a6, 4(a3)",
            clear_caller_saved!(),
            in("a0") context.as_ptr(),
            in("a1") s.as_ptr(),
            in("a2") t.as_ptr(),
            inout("a3") out.as_mut_ptr() => _,
            out("t0") _,
            out("t1") _,
            out("t2") _,
            out("t3") _,
            out("t4") _,
            out("t5") _,
            out("t6") _,
            out("a4") _,
            out("a5") _,
            out("a6") _,
            out("a7") _,
            options(nostack),
        );
    }
    Some(out)
}

/// [`mod_add`] on pointers, for residues below `Q`: `x + y - Q`, or `x - y`, with `Q` added back
/// where it is negative.
///
/// # Safety
/// `x` and `y` are valid for a read of a word, and `out` for a write.
#[inline(always)]
unsafe fn mod_add_raw<const Q: u32, const SUB: bool>(x: *const u32, y: *const u32, out: *mut u32) {
    // SAFETY: the blocks read the words at `x` and `y` and write the word at `out`, valid by the
    // caller's promise, and declare every register they change.
    unsafe {
        if SUB {
            core::arch::asm!(
                clear_caller_saved!(),
                "lw t0, 0(a0)",
                "lw t1, 0(a1)",
                "sub t0, t0, t1",
                "li t1, {q}",
                "srai t2, t0, 31",
                "and t2, t2, t1",
                "add t0, t0, t2",
                "sw t0, 0(a2)",
                clear_caller_saved!(),
                q = const Q,
                in("a0") x,
                in("a1") y,
                in("a2") out,
                out("t0") _,
                out("t1") _,
                out("t2") _,
                out("t3") _,
                out("t4") _,
                out("t5") _,
                out("t6") _,
                out("a3") _,
                out("a4") _,
                out("a5") _,
                out("a6") _,
                out("a7") _,
                options(nostack),
            );
        } else {
            core::arch::asm!(
                clear_caller_saved!(),
                "lw t0, 0(a0)",
                "lw t1, 0(a1)",
                "add t0, t0, t1",
                "li t1, {q}",
                "sub t0, t0, t1",
                "srai t2, t0, 31",
                "and t2, t2, t1",
                "add t0, t0, t2",
                "sw t0, 0(a2)",
                clear_caller_saved!(),
                q = const Q,
                in("a0") x,
                in("a1") y,
                in("a2") out,
                out("t0") _,
                out("t1") _,
                out("t2") _,
                out("t3") _,
                out("t4") _,
                out("t5") _,
                out("t6") _,
                out("a3") _,
                out("a4") _,
                out("a5") _,
                out("a6") _,
                out("a7") _,
                options(nostack),
            );
        }
    }
}
}

multiply! {
/// `x` modulo `Q`, into `out`: the reduction of Barrett of `Residue::reduce`, on the word where it
/// is, in registers of its own, every one cleared before and after, as `mask::arm::mod_reduce`.
/// The reductions of the shares of `Modular::from_shares` in Rust shared registers between the
/// shares, at |t| 137 in the test of pairs with three shares. The block also clears the
/// caller-saved registers that it does not use: built for the Hazard3, `from_shares` left a share
/// of its input in `a6` across the block, dead, and then moved the other share, reduced, into it
/// (|t| 50 in the model of the transitions).
#[inline(always)]
pub(super) fn mod_reduce<const Q: u32>(x: &u32, out: &mut u32) -> bool {
    type R<const Q: u32> = super::modular::Residue<Q>;
    let context: [u32; 2] = [Q, R::<Q>::MU as u32];
    // SAFETY: the block reads the two words of the context and the word at `x`, writes the word at
    // `out`, all valid, and declares every register it changes.
    unsafe {
        core::arch::asm!(
            "li t0, 0",
            "li t1, 0",
            "li t2, 0",
            "li t3, 0",
            "li t4, 0",
            "li t5, 0",
            // q1 = x >> (BITS - 1), the high word of the input being zero.
            "lw t1, 0(a1)",
            "srli t2, t1, {slo}",
            // q3 = (q1 MU) >> SHIFT.
            "lw t3, 4(a0)",
            "mulhu t4, t2, t3",
            "mul t2, t2, t3",
            "srli t2, t2, {sh}",
            "slli t4, t4, {shc}",
            "or t2, t2, t4",
            // r = x - q3 Q, below 3 Q, folded twice.
            "lw t3, 0(a0)",
            "mul t2, t2, t3",
            "sub t0, t1, t2",
            "sub t0, t0, t3",
            "srai t5, t0, 31",
            "and t5, t5, t3",
            "add t0, t0, t5",
            "sub t0, t0, t3",
            "srai t5, t0, 31",
            "and t5, t5, t3",
            "add t0, t0, t5",
            "sw t0, 0(a2)",
            "li t0, 0",
            "li t1, 0",
            "li t2, 0",
            "li t3, 0",
            "li t4, 0",
            "li t5, 0",
            // The registers that the block does not use, where the caller may have left a share.
            "li t6, 0",
            "li a3, 0",
            "li a4, 0",
            "li a5, 0",
            "li a6, 0",
            "li a7, 0",
            slo = const R::<Q>::BITS - 1,
            sh = const R::<Q>::SHIFT,
            shc = const 32 - R::<Q>::SHIFT,
            in("a0") context.as_ptr(),
            in("a1") x as *const u32,
            in("a2") out as *mut u32,
            out("t0") _,
            out("t1") _,
            out("t2") _,
            out("t3") _,
            out("t4") _,
            out("t5") _,
            out("t6") _,
            out("a3") _,
            out("a4") _,
            out("a5") _,
            out("a6") _,
            out("a7") _,
            options(nostack),
        );
    }
    true
}

/// The product modulo `Q` of `a` and `b`, two shares each, with one random value from `rng`, in the
/// order and with the sums in memory of `mask::arm::mod_mul`: the cross term `(r + a0 b1) + a1 b0`
/// in `out[1]`, then `a0 b0 - r` in `out[0]`, and `a1 b1` added to `out[1]`, every register cleared
/// between the products. In Rust, the cross products shared a register at |t| 24.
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
    // writes two at `out`, all valid, and declares every register it changes.
    unsafe {
        core::arch::asm!(
            clear!(),
            // c = r + a0 b1, then c + a1 b0, in out[1].
            modmul!("0", "4"),
            plus!("8", "a0"),
            "sw t0, 4(a3)",
            clear!(),
            modmul!("4", "0"),
            plus!("4", "a3"),
            "sw t0, 4(a3)",
            clear!(),
            // a0 b0 - r, in out[0].
            modmul!("0", "0"),
            minus!("8", "a0"),
            "sw t0, 0(a3)",
            clear!(),
            // a1 b1 + c, in out[1].
            modmul!("4", "4"),
            plus!("4", "a3"),
            "sw t0, 4(a3)",
            clear!(),
            slo = const R::<Q>::BITS - 1,
            shi = const 33 - R::<Q>::BITS,
            sh = const R::<Q>::SHIFT,
            shc = const 32 - R::<Q>::SHIFT,
            in("a0") context.as_ptr(),
            in("a1") a.as_ptr(),
            in("a2") b.as_ptr(),
            in("a3") out.as_mut_ptr(),
            out("t0") _,
            out("t1") _,
            out("t2") _,
            out("t3") _,
            out("t4") _,
            out("t5") _,
            out("t6") _,
            out("a4") _,
            options(nostack),
        );
    }
    Some(out)
}

/// The product modulo `Q` of `a` and `b`, three shares each, with three random values modulo `Q`
/// from `rng`, in the order and with the sums in memory of `mask::arm::mod_mul3`: each of the nine
/// products is made from shares loaded into cleared registers, meets the random value or the sum
/// that masks it, goes to memory, and every register is cleared before the next. The sum of the
/// shares 1 and 2 waits in the last word of the context.
#[inline(always)]
pub(super) fn mod_mul3<const Q: u32>(
    a: &[u32],
    b: &[u32],
    rng: &mut impl FnMut() -> u64,
) -> Option<[u32; 3]> {
    use super::gadget::Zq;
    type R<const Q: u32> = super::modular::Residue<Q>;
    debug_assert!(a.len() >= 3 && b.len() >= 3);
    let r: [u32; 3] = core::array::from_fn(|_| R::<Q>::zq_random(rng).0);
    let mut out = [0u32; 3];
    let mut context: [u32; 6] = [Q, R::<Q>::MU as u32, r[0], r[1], r[2], 0];
    // SAFETY: the block reads and writes the six words of the context, reads three words at `a`
    // and at `b`, writes three at `out`, all valid, and declares every register it changes.
    unsafe {
        core::arch::asm!(
            clear!(),
            // c01 = (r01 + a0 b1) + a1 b0, in out[1].
            modmul!("0", "4"),
            plus!("8", "a0"),
            "sw t0, 4(a3)",
            clear!(),
            modmul!("4", "0"),
            plus!("4", "a3"),
            "sw t0, 4(a3)",
            clear!(),
            // c02 = (r02 + a0 b2) + a2 b0, in out[2].
            modmul!("0", "8"),
            plus!("12", "a0"),
            "sw t0, 8(a3)",
            clear!(),
            modmul!("8", "0"),
            plus!("8", "a3"),
            "sw t0, 8(a3)",
            clear!(),
            // out[0] = a0 b0 - r01 - r02.
            modmul!("0", "0"),
            minus!("8", "a0"),
            minus!("12", "a0"),
            "sw t0, 0(a3)",
            clear!(),
            // out[1] = a1 b1 + c01 - r12.
            modmul!("4", "4"),
            plus!("4", "a3"),
            minus!("16", "a0"),
            "sw t0, 4(a3)",
            clear!(),
            // c12 = (r12 + a1 b2) + a2 b1, in the last word of the context.
            modmul!("4", "8"),
            plus!("16", "a0"),
            "sw t0, 20(a0)",
            clear!(),
            modmul!("8", "4"),
            plus!("20", "a0"),
            "sw t0, 20(a0)",
            clear!(),
            // out[2] = a2 b2 + c02 + c12.
            modmul!("8", "8"),
            plus!("8", "a3"),
            plus!("20", "a0"),
            "sw t0, 8(a3)",
            clear!(),
            slo = const R::<Q>::BITS - 1,
            shi = const 33 - R::<Q>::BITS,
            sh = const R::<Q>::SHIFT,
            shc = const 32 - R::<Q>::SHIFT,
            in("a0") context.as_mut_ptr(),
            in("a1") a.as_ptr(),
            in("a2") b.as_ptr(),
            in("a3") out.as_mut_ptr(),
            out("t0") _,
            out("t1") _,
            out("t2") _,
            out("t3") _,
            out("t4") _,
            out("t5") _,
            out("t6") _,
            out("a4") _,
            options(nostack),
        );
    }
    if crate::wipe::ENABLED {
        zeroize::Zeroize::zeroize(&mut context);
    }
    Some(out)
}
}

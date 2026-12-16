//! Hides a word from the optimizer without moving it out of its register, as the portable back
//! end of `ct` does: the barrier of the gadgets of `mask` and of the redundant computations of
//! `fault`, so that the compiler computes each value as written and cannot merge two computations
//! of the same value into one.

#[cfg(all(
    not(any(miri, side_channel_toolkit_msan)),
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "riscv32",
        target_arch = "riscv64",
        target_arch = "loongarch64",
        target_arch = "s390x",
    )
))]
#[inline(always)]
pub(crate) fn usize(mut x: usize) -> usize {
    // SAFETY: the block holds no instruction, only a comment that names the register, and
    // leaves the register, memory, the stack and the flags as they were.
    unsafe {
        core::arch::asm!(
            "/* {0} */",
            inout(reg) x,
            options(pure, nomem, nostack, preserves_flags),
        );
    }
    x
}

/// Elsewhere, and under Miri and MemorySanitizer, which see through it.
#[cfg(not(all(
    not(any(miri, side_channel_toolkit_msan)),
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "riscv32",
        target_arch = "riscv64",
        target_arch = "loongarch64",
        target_arch = "s390x",
    )
)))]
#[inline(always)]
pub(crate) fn usize(x: usize) -> usize {
    core::hint::black_box(x)
}

#[inline(always)]
pub(crate) fn u32(x: u32) -> u32 {
    usize(x as usize) as u32
}

#[cfg(target_pointer_width = "64")]
#[inline(always)]
pub(crate) fn u64(x: u64) -> u64 {
    usize(x as usize) as u64
}

/// A 64-bit word on a target with 32-bit registers: each half in a register of its own.
#[cfg(not(target_pointer_width = "64"))]
#[inline(always)]
pub(crate) fn u64(x: u64) -> u64 {
    (u64::from(u32((x >> 32) as u32)) << 32) | u64::from(u32(x as u32))
}

#[inline(always)]
pub(crate) fn u128(x: u128) -> u128 {
    (u128::from(u64((x >> 64) as u64)) << 64) | u128::from(u64(x as u64))
}

/// A barrier that the compiler must also keep apart from every other: not `pure`, so it may not
/// merge two of them on the same input nor remove one whose result it could predict. Redundant
/// computations need it, since two computations of the same value that the compiler merges are no
/// longer two. `pure` lets the compiler merge, which the gadgets of `mask` do not mind.
#[cfg(all(
    not(any(miri, side_channel_toolkit_msan)),
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "riscv32",
        target_arch = "riscv64",
        target_arch = "loongarch64",
        target_arch = "s390x",
    )
))]
#[inline(always)]
pub(crate) fn opaque(mut x: usize) -> usize {
    // SAFETY: the block holds no instruction, only a comment that names the register, and leaves
    // the register, memory, the stack and the flags as they were.
    unsafe {
        core::arch::asm!(
            "/* {0} */",
            inout(reg) x,
            options(nomem, nostack, preserves_flags),
        );
    }
    x
}

/// Elsewhere, and under Miri and MemorySanitizer.
#[cfg(not(all(
    not(any(miri, side_channel_toolkit_msan)),
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "riscv32",
        target_arch = "riscv64",
        target_arch = "loongarch64",
        target_arch = "s390x",
    )
)))]
#[inline(always)]
pub(crate) fn opaque(x: usize) -> usize {
    core::hint::black_box(x)
}

/// [`opaque`] for a 32-bit word.
#[inline(always)]
pub(crate) fn opaque_u32(x: u32) -> u32 {
    opaque(x as usize) as u32
}

/// Whether [`written`] keeps the writes before it: on the targets above, and not under Miri,
/// which runs no assembly, or MemorySanitizer. Elsewhere `wipe` writes volatile.
pub(crate) const KEEPS_WRITES: bool = cfg!(all(
    not(any(miri, side_channel_toolkit_msan)),
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "riscv32",
        target_arch = "riscv64",
        target_arch = "loongarch64",
        target_arch = "s390x",
    )
));

/// Hands `ptr` to a block that the compiler must take as reading the memory behind it, so that it
/// makes every write to that memory before the block, and keeps it, even when nothing reads the
/// memory afterwards, as before a free or at the end of a frame.
#[cfg(all(
    not(any(miri, side_channel_toolkit_msan)),
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "riscv32",
        target_arch = "riscv64",
        target_arch = "loongarch64",
        target_arch = "s390x",
    )
))]
#[inline(always)]
pub(crate) fn written(ptr: *mut u8) {
    // SAFETY: the block holds no instruction, only a comment that names the register, and leaves
    // the registers, memory, the stack and the flags as they were. Without `nomem` or `readonly`,
    // the compiler must assume that it reads and writes memory, that behind `ptr` among it.
    unsafe {
        core::arch::asm!("/* {0} */", in(reg) ptr, options(nostack, preserves_flags));
    }
}

/// Elsewhere nothing: there `KEEPS_WRITES` is false.
#[cfg(not(all(
    not(any(miri, side_channel_toolkit_msan)),
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "riscv32",
        target_arch = "riscv64",
        target_arch = "loongarch64",
        target_arch = "s390x",
    )
)))]
#[inline(always)]
pub(crate) fn written(_: *mut u8) {}

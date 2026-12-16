//! RISC-V's Zkt: instructions whose latency does not depend on their data.
//!
//! A RISC-V processor that has Zkt promises that a list of instructions, where it implements
//! them, takes a time that does not depend on the data they work on ("Data Independent Execution
//! Latency Subset: Zkt", in the RISC-V scalar cryptography extensions): the integer arithmetic,
//! logic, shifts and comparisons of the base set (`add`, `sub`, `and`, `or`, `xor`, `slt`,
//! `sltu`, the shifts, their forms with an immediate and their 32-bit forms on RV64), the
//! multiplications of M but not division or remainder, the compressed forms of these, and the
//! instructions of the cryptography extensions. Loads, stores, branches, division, floating point
//! and accesses to control registers are not on the list, so the program must still keep secrets
//! out of addresses, branches and divisors. Unlike Arm's DIT, Zkt is not a mode to set: the
//! processor has it or does not.
//!
//! The primitives of [`ct`](crate::ct) use instructions on the list on RISC-V, in their assembly
//! and in the portable back end alike: a check of the code that rustc 1.100 makes for riscv64gc
//! and riscv32imc, with either back end, found only those, loads and stores at public addresses,
//! and branches on public lengths. On a processor with Zkt, their time does not depend on their
//! secrets, as far as the processor keeps its promise.
//!
//! [`is_supported`] tells whether the processor has Zkt: at compile time where the target enables
//! the feature `zkt`, otherwise at run time on Linux, which reports it through the system call
//! `riscv_hwprobe` (key `RISCV_HWPROBE_KEY_IMA_EXT_0`, bit `RISCV_HWPROBE_EXT_ZKT`). A kernel too
//! old to know that bit reports no Zkt even where the processor has it.

/// Whether the processor has Zkt. `false` off RISC-V, and on RISC-V without Linux unless the
/// target enables the feature `zkt`.
#[inline]
pub fn is_supported() -> bool {
    imp::is_supported()
}

#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
mod imp {
    #[inline]
    pub(super) fn is_supported() -> bool {
        cfg!(target_feature = "zkt") || detected()
    }

    /// Zkt as Linux reports it.
    #[cfg(target_os = "linux")]
    fn detected() -> bool {
        /// `__NR_riscv_hwprobe`: `__NR_arch_specific_syscall` (244) + 14, on RV32 and RV64.
        const RISCV_HWPROBE: usize = 258;
        /// `RISCV_HWPROBE_KEY_IMA_EXT_0`.
        const KEY_IMA_EXT_0: i64 = 4;
        /// `RISCV_HWPROBE_EXT_ZKT`.
        const EXT_ZKT: u64 = 1 << 16;

        /// `struct riscv_hwprobe`.
        #[repr(C)]
        struct Pair {
            key: i64,
            value: u64,
        }

        let mut pair = Pair {
            key: KEY_IMA_EXT_0,
            value: 0,
        };
        let result: usize;
        // SAFETY: the system call reads and writes the one pair that it is given, for all CPUs
        // (no CPU set, no flags), and changes no register but `a0`, its result.
        unsafe {
            core::arch::asm!(
                "ecall",
                inlateout("a0") (&raw mut pair) as usize => result,
                in("a1") 1usize,
                in("a2") 0usize,
                in("a3") 0usize,
                in("a4") 0usize,
                in("a7") RISCV_HWPROBE,
                options(nostack),
            );
        }
        // A kernel that does not know the key sets it to -1.
        result == 0 && pair.key == KEY_IMA_EXT_0 && pair.value & EXT_ZKT != 0
    }

    #[cfg(not(target_os = "linux"))]
    fn detected() -> bool {
        false
    }
}

#[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
mod imp {
    #[inline(always)]
    pub(super) fn is_supported() -> bool {
        false
    }
}

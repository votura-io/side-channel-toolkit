//! Functions for `ct-asmcheck`, built as a `cdylib`: every primitive of `ct` on every integer type,
//! which must have no finding (`ct_probe_`), and functions with a leak planted, which must each have
//! one (`ct_leaky_`). Each takes public pointers and reads its secrets through them, as the checker
//! assumes.
//!
//! ```text
//! cargo build --release --features asmcheck --bin ct-asmcheck --example asmcheck_probes
//! target/release/ct-asmcheck target/release/examples/libasmcheck_probes.so \
//!     --clean ct_probe_ --leaky ct_leaky_
//! ```

// The probes are exported by their symbol names, which say what each checks.
#![allow(missing_docs, unreachable_pub)]

use std::hint::black_box;

use side_channel_toolkit::ct::{self, Mask};

/// The probes of one integer type, in a module of their own, exported as `ct_probe_<op>_<type>`.
macro_rules! probes {
    ($($m:ident: $t:ident),* $(,)?) => {$(
        mod $m {
            use super::{Mask, ct};
            type T = $t;
            const ONE: T = 1;
            const ZERO: T = 0;

            #[unsafe(export_name = concat!("ct_probe_nonzero_", stringify!($t)))]
            pub extern "C" fn nonzero(i: &[T; 1], o: &mut T) {
                *o = Mask::nonzero(i[0]).select(ONE, ZERO);
            }

            #[unsafe(export_name = concat!("ct_probe_lsb_", stringify!($t)))]
            pub extern "C" fn lsb(i: &[T; 1], o: &mut T) {
                *o = Mask::lsb(i[0]).select(ONE, ZERO);
            }

            #[unsafe(export_name = concat!("ct_probe_eq_", stringify!($t)))]
            pub extern "C" fn eq(i: &[T; 2], o: &mut T) {
                *o = Mask::eq(i[0], i[1]).select(ONE, ZERO);
            }

            #[unsafe(export_name = concat!("ct_probe_ne_", stringify!($t)))]
            pub extern "C" fn ne(i: &[T; 2], o: &mut T) {
                *o = Mask::ne(i[0], i[1]).select(ONE, ZERO);
            }

            #[unsafe(export_name = concat!("ct_probe_lt_", stringify!($t)))]
            pub extern "C" fn lt(i: &[T; 2], o: &mut T) {
                *o = Mask::lt(i[0], i[1]).select(ONE, ZERO);
            }

            #[unsafe(export_name = concat!("ct_probe_le_", stringify!($t)))]
            pub extern "C" fn le(i: &[T; 2], o: &mut T) {
                *o = Mask::le(i[0], i[1]).select(ONE, ZERO);
            }

            #[unsafe(export_name = concat!("ct_probe_gt_", stringify!($t)))]
            pub extern "C" fn gt(i: &[T; 2], o: &mut T) {
                *o = Mask::gt(i[0], i[1]).select(ONE, ZERO);
            }

            #[unsafe(export_name = concat!("ct_probe_ge_", stringify!($t)))]
            pub extern "C" fn ge(i: &[T; 2], o: &mut T) {
                *o = Mask::ge(i[0], i[1]).select(ONE, ZERO);
            }

            #[unsafe(export_name = concat!("ct_probe_select_", stringify!($t)))]
            pub extern "C" fn select(m: &Mask, i: &[T; 2], o: &mut T) {
                *o = m.select(i[0], i[1]);
            }

            #[unsafe(export_name = concat!("ct_probe_assign_", stringify!($t)))]
            pub extern "C" fn assign(m: &Mask, i: &[T; 1], o: &mut T) {
                m.assign(o, i[0]);
            }

            #[unsafe(export_name = concat!("ct_probe_swap_", stringify!($t)))]
            pub extern "C" fn swap(m: &Mask, a: &mut T, b: &mut T) {
                m.swap(a, b);
            }

            #[unsafe(export_name = concat!("ct_probe_eq_slices_", stringify!($t)))]
            pub extern "C" fn eq_slices(a: &[T; 33], b: &[T; 33], o: &mut T) {
                *o = Mask::eq_slices(a, b).select(ONE, ZERO);
            }

            #[unsafe(export_name = concat!("ct_probe_lt_slices_", stringify!($t)))]
            pub extern "C" fn lt_slices(a: &[T; 33], b: &[T; 33], o: &mut T) {
                *o = Mask::lt_slices(a, b).select(ONE, ZERO);
            }

            #[unsafe(export_name = concat!("ct_probe_le_slices_", stringify!($t)))]
            pub extern "C" fn le_slices(a: &[T; 33], b: &[T; 33], o: &mut T) {
                *o = Mask::le_slices(a, b).select(ONE, ZERO);
            }

            #[unsafe(export_name = concat!("ct_probe_gt_slices_", stringify!($t)))]
            pub extern "C" fn gt_slices(a: &[T; 33], b: &[T; 33], o: &mut T) {
                *o = Mask::gt_slices(a, b).select(ONE, ZERO);
            }

            #[unsafe(export_name = concat!("ct_probe_ge_slices_", stringify!($t)))]
            pub extern "C" fn ge_slices(a: &[T; 33], b: &[T; 33], o: &mut T) {
                *o = Mask::ge_slices(a, b).select(ONE, ZERO);
            }

            #[unsafe(export_name = concat!("ct_probe_assign_slice_", stringify!($t)))]
            pub extern "C" fn assign_slice(m: &Mask, src: &[T; 33], dst: &mut [T; 33]) {
                m.assign_slice(dst, src);
            }

            #[unsafe(export_name = concat!("ct_probe_swap_slices_", stringify!($t)))]
            pub extern "C" fn swap_slices(m: &Mask, a: &mut [T; 33], b: &mut [T; 33]) {
                m.swap_slices(a, b);
            }

            #[unsafe(export_name = concat!("ct_probe_lookup_", stringify!($t)))]
            pub extern "C" fn lookup(table: &[T; 37], index: &usize, o: &mut T) {
                *o = ct::lookup(table, *index);
            }

            #[unsafe(export_name = concat!("ct_probe_lookup_into_", stringify!($t)))]
            pub extern "C" fn lookup_into(table: &[[T; 3]; 9], index: &usize, o: &mut [T; 3]) {
                ct::lookup_into(table.as_flattened(), *index, o);
            }
        }
    )*};
}

probes! {
    m_u8: u8, m_u16: u16, m_u32: u32, m_u64: u64, m_u128: u128, m_usize: usize,
    m_i8: i8, m_i16: i16, m_i32: i32, m_i64: i64, m_i128: i128, m_isize: isize,
}

#[unsafe(no_mangle)]
pub extern "C" fn ct_probe_from_bool(b: &bool, o: &mut u8) {
    *o = Mask::from_bool(*b).select(1, 0);
}

/// `spec::index` on a secret index: the clamp has no branch and no address that depends on it.
/// `spec::barrier` has no probe: it handles no secret, and on Linux it asks the standard library
/// for FEAT_SB, whose detection the checker follows and, taking every load as secret, flags.
#[unsafe(no_mangle)]
pub extern "C" fn ct_probe_spec_index(index: &usize, len: &usize, o: &mut usize) {
    *o = side_channel_toolkit::spec::index(*index, *len);
}

#[unsafe(no_mangle)]
pub extern "C" fn ct_probe_combine(m: &[Mask; 2], o: &mut u32) {
    *o = ((m[0] & m[1]) | (m[0] ^ !m[1])).select(7, 9);
}

#[unsafe(no_mangle)]
pub extern "C" fn ct_probe_lookup_long(table: &[u32; 300], index: &usize, o: &mut u32) {
    *o = ct::lookup(table, *index);
}

/// A selection in a function that the probe calls, which the checker follows: no finding.
#[inline(never)]
fn select_through(x: &u64) -> u64 {
    Mask::nonzero(*x).select(7, 9)
}

#[unsafe(no_mangle)]
pub extern "C" fn ct_probe_in_callee(i: &u64, o: &mut u64) {
    *o = select_through(i);
}

/// A branch on a secret in a function that the probe calls, which the checker follows.
#[inline(never)]
fn branch_through(x: &u64) -> u64 {
    if *x & 1 == 1 { black_box(7) } else { 9 }
}

#[unsafe(no_mangle)]
pub extern "C" fn ct_leaky_in_callee(i: &u64, o: &mut u64) {
    *o = branch_through(i);
}

/// A function out of line that writes a secret into an array on its caller's stack.
#[inline(never)]
fn put_secret(slot: &mut [u64; 4], a: &u64) {
    slot[1] = *a;
}

/// A load at an index that a callee wrote into an array on the stack: the checker places the
/// writes of the callee through the address that it got.
#[unsafe(no_mangle)]
pub extern "C" fn ct_leaky_index_from_callee(table: &[u64; 16], a: &u64, o: &mut u64) {
    let mut slot = [0u64; 4];
    put_secret(&mut slot, a);
    *o = table[(slot[1] & 15) as usize];
}

/// A load at an index in a word of the same array that the callee does not write: no finding,
/// where the checker took the whole stack from the array up as written by the callee up to 0.2.4.
#[unsafe(no_mangle)]
pub extern "C" fn ct_probe_index_beside_callee(table: &[u64; 16], a: &u64, o: &mut u64) {
    let mut slot = [0u64; 4];
    put_secret(&mut slot, a);
    *o = table[(slot[2] & 15) as usize] ^ slot[1];
}

/// A branch on a secret.
#[unsafe(no_mangle)]
pub extern "C" fn ct_leaky_branch(i: &[u64; 3], o: &mut u64) {
    if i[0] & 1 == 1 {
        *o = black_box(i[1]);
    } else {
        *o = i[2];
    }
}

/// A loop as long as a secret.
#[unsafe(no_mangle)]
pub extern "C" fn ct_leaky_loop(i: &u8, o: &mut u64) {
    let mut acc = 0u64;
    for k in 0..(*i & 15) {
        acc = black_box(acc + u64::from(k));
    }
    *o = acc;
}

/// A comparison that returns at the first difference. The side effect on the way out keeps the
/// compiler from turning the loop into the branch-free comparison that it makes of `a == b` on
/// short arrays.
#[unsafe(no_mangle)]
pub extern "C" fn ct_leaky_early_exit(a: &[u8; 64], b: &[u8; 64], o: &mut usize) {
    for i in 0..64 {
        if a[i] != b[i] {
            *o = black_box(i);
            return;
        }
    }
    *o = 64;
}

/// A load at a secret index.
#[unsafe(no_mangle)]
pub extern "C" fn ct_leaky_index(table: &[u64; 16], index: &usize, o: &mut u64) {
    *o = table[*index & 15];
}

/// A division by a secret.
#[unsafe(no_mangle)]
pub extern "C" fn ct_leaky_division(i: &[u64; 2], o: &mut u64) {
    *o = i[0] / (i[1] | 1);
}

/// The sequence that rustc 1.100 made of a mask selection on x86-64, verbatim: a test of the
/// secret's top bit, a conditional move of an address, and a load from it.
#[cfg(target_arch = "x86_64")]
#[unsafe(no_mangle)]
pub extern "C" fn ct_leaky_cmov_address(secret: &u8, a: &u64, b: &u64, o: &mut u64) {
    let value: u64;
    // SAFETY: the block reads the byte at `secret` and the eight bytes at `a` or `b`, all valid for
    // reads, and changes only the registers that it declares and the flags.
    unsafe {
        core::arch::asm!(
            "mov dl, byte ptr [{secret}]",
            "test dl, dl",
            "cmovs rcx, rax",
            "mov rax, qword ptr [rcx]",
            secret = in(reg) secret,
            inout("rax") a => value,
            inout("rcx") b => _,
            out("rdx") _,
            options(nostack, readonly),
        );
    }
    *o = value;
}

/// The AArch64 form of the same sequence: a test of the secret's top bit, a conditional select of
/// an address, and a load from it.
#[cfg(target_arch = "aarch64")]
#[unsafe(no_mangle)]
pub extern "C" fn ct_leaky_cmov_address(secret: &u8, a: &u64, b: &u64, o: &mut u64) {
    let value: u64;
    // SAFETY: the block reads the byte at `secret` and the eight bytes at `a` or `b`, all valid for
    // reads, and changes only the registers that it declares and the flags. `t` and `p` are written
    // before the inputs are all read, so they are `out`.
    unsafe {
        core::arch::asm!(
            "ldrb {t:w}, [{secret}]",
            "tst {t:w}, #0x80",
            "csel {p}, {a}, {b}, ne",
            "ldr {v}, [{p}]",
            secret = in(reg) secret,
            a = in(reg) a,
            b = in(reg) b,
            t = out(reg) _,
            p = out(reg) _,
            v = lateout(reg) value,
            options(nostack, readonly),
        );
    }
    *o = value;
}

/// The masking gadgets of `mask`, on shares and random words that the probes read through their
/// arguments, which the checker takes as secret: the gadgets must neither branch on them nor use
/// them as addresses. Exported as `ct_probe_mask_<gadget>_<type>_<shares>`.
macro_rules! mask_probes {
    ($($m:ident: $t:ident, $n:literal),* $(,)?) => {$(
        mod $m {
            use side_channel_toolkit::mask::{Arithmetic, Boolean};
            type T = $t;
            const N: usize = $n;

            /// Random words from `r`, in turn, then zeros.
            fn words(r: &[u64; 64]) -> impl FnMut() -> u64 + '_ {
                let mut i = 0;
                move || {
                    let word = r[i % 64];
                    i += 1;
                    word
                }
            }

            #[unsafe(export_name = concat!("ct_probe_mask_and_", stringify!($t), "_", $n))]
            pub extern "C" fn and(a: &[T; N], b: &[T; N], r: &[u64; 64], o: &mut [T; N]) {
                let (a, b) = (Boolean::from_shares(*a), Boolean::from_shares(*b));
                *o = *a.and(&b, &mut words(r)).shares();
            }

            #[unsafe(export_name = concat!("ct_probe_mask_add_", stringify!($t), "_", $n))]
            pub extern "C" fn add(a: &[T; N], b: &[T; N], r: &[u64; 64], o: &mut [T; N]) {
                let (a, b) = (Boolean::from_shares(*a), Boolean::from_shares(*b));
                *o = *a.add(&b, &mut words(r)).shares();
            }

            #[unsafe(export_name = concat!("ct_probe_mask_refresh_", stringify!($t), "_", $n))]
            pub extern "C" fn refresh(a: &[T; N], r: &[u64; 64], o: &mut [T; N]) {
                *o = *Boolean::from_shares(*a).refresh(&mut words(r)).shares();
            }

            #[unsafe(export_name = concat!("ct_probe_mask_to_arithmetic_", stringify!($t), "_", $n))]
            pub extern "C" fn to_arithmetic(a: &[T; N], r: &[u64; 64], o: &mut [T; N]) {
                *o = *Boolean::from_shares(*a).to_arithmetic(&mut words(r)).shares();
            }

            #[unsafe(export_name = concat!("ct_probe_mask_to_boolean_", stringify!($t), "_", $n))]
            pub extern "C" fn to_boolean(a: &[T; N], r: &[u64; 64], o: &mut [T; N]) {
                *o = *Arithmetic::from_shares(*a).to_boolean(&mut words(r)).shares();
            }
        }
    )*};
}

mask_probes! {
    mask_u32_2: u32, 2,
    mask_u32_3: u32, 3,
    mask_u64_2: u64, 2,
    mask_u64_3: u64, 3,
}

/// The gadgets modulo `Q` of `mask`, likewise, and the conversion of a Boolean masking of `u32`
/// to one modulo `Q`. Exported as `ct_probe_mask_mod_<gadget>_<modulus>_<shares>`.
macro_rules! modular_probes {
    ($($m:ident: $q:literal, $n:literal),* $(,)?) => {$(
        mod $m {
            use side_channel_toolkit::mask::{Boolean, Modular};
            const Q: u32 = $q;
            const N: usize = $n;

            /// Random words from `r`, in turn, then again from the first.
            fn words(r: &[u64; 64]) -> impl FnMut() -> u64 + '_ {
                let mut i = 0;
                move || {
                    let word = r[i % 64];
                    i += 1;
                    word
                }
            }

            #[unsafe(export_name = concat!("ct_probe_mask_mod_mul_", $q, "_", $n))]
            pub extern "C" fn mul(a: &[u32; N], b: &[u32; N], r: &[u64; 64], o: &mut [u32; N]) {
                let (a, b) = (Modular::<Q, N>::from_shares(*a), Modular::<Q, N>::from_shares(*b));
                *o = *a.mul(&b, &mut words(r)).shares();
            }

            #[unsafe(export_name = concat!("ct_probe_mask_mod_linear_", $q, "_", $n))]
            pub extern "C" fn linear(a: &[u32; N], b: &[u32; N], c: &u32, o: &mut [u32; N]) {
                let (a, b) = (Modular::<Q, N>::from_shares(*a), Modular::<Q, N>::from_shares(*b));
                *o = *a.add(&b).sub(&b).neg().add_public(*c).mul_public(*c).shares();
            }

            #[unsafe(export_name = concat!("ct_probe_mask_mod_refresh_", $q, "_", $n))]
            pub extern "C" fn refresh(a: &[u32; N], r: &[u64; 64], o: &mut [u32; N]) {
                *o = *Modular::<Q, N>::from_shares(*a).refresh(&mut words(r)).shares();
            }

            #[unsafe(export_name = concat!("ct_probe_mask_mod_to_boolean_", $q, "_", $n))]
            pub extern "C" fn to_boolean(a: &[u32; N], r: &[u64; 64], o: &mut [u32; N]) {
                *o = *Modular::<Q, N>::from_shares(*a).to_boolean(&mut words(r)).shares();
            }

            #[unsafe(export_name = concat!("ct_probe_mask_mod_from_boolean_", $q, "_", $n))]
            pub extern "C" fn from_boolean(a: &[u32; N], r: &[u64; 64], o: &mut [u32; N]) {
                let b = Boolean::<u32, N>::from_shares(*a);
                *o = *b.to_modular::<Q>(&mut words(r)).shares();
            }
        }
    )*};
}

modular_probes! {
    mask_mod_3329_2: 3329, 2,
    mask_mod_3329_3: 3329, 3,
    mask_mod_8380417_2: 8380417, 2,
    mask_mod_8380417_3: 8380417, 3,
}

/// A product of shares modulo an odd modulus read at run time, by the remainder operator, which compiles
/// to a division: the checker must report it. A constant modulus would not do, since the compiler
/// turns the remainder by a constant into multiplications on x86-64 and AArch64.
#[unsafe(no_mangle)]
pub extern "C" fn ct_leaky_mask_mod_remainder(a: &[u32; 2], q: &u32, o: &mut u32) {
    *o = (u64::from(a[0]) * u64::from(a[1]) % u64::from(*q | 1)) as u32;
}

/// A branch on the comparison of two secrets that `ctgrind::declassify` reveals, which the checker
/// takes as public in a build with `--cfg side_channel_toolkit_asmcheck`, where the hook leaves a
/// mark. In other builds it is a branch on a secret, so the probe exists in that build alone.
#[cfg(side_channel_toolkit_asmcheck)]
#[unsafe(no_mangle)]
pub extern "C" fn ct_probe_declassified_branch(a: &[u8; 16], b: &[u8; 16], o: &mut u64) {
    let same = side_channel_toolkit::ctgrind::declassify(
        side_channel_toolkit::ct::Mask::eq_slices(a, b).declassify(),
    );
    if same {
        // SAFETY: a write through a mutable reference.
        unsafe { core::ptr::write_volatile(o, 1) };
    }
}

/// A branch on one share, which the checker must report: a store that only one value of the share
/// makes, which the compiler cannot turn into a selection. Up to 0.2.5 the twin selected one of
/// two values, which LLVM made `moveq` and `movne` on 32-bit Arm: no branch there to report.
#[unsafe(no_mangle)]
pub extern "C" fn ct_leaky_mask_branch_on_share(a: &[u64; 2], o: &mut u64) {
    let m = side_channel_toolkit::mask::Boolean::<u64, 2>::from_shares(*a);
    if m.shares()[0] & 1 == 1 {
        // SAFETY: a write through a mutable reference.
        unsafe { core::ptr::write_volatile(o, 1) };
    }
}

/// The masked drawing of a shuffled order of 16, its 2,896 random words from a generator seeded by
/// a secret read through the argument. Not the words themselves through the argument: the drawing
/// calls the closure from code that spills the closure's state, and the pointer to the words that
/// it would keep there, reloaded, is memory away from the stack, secret in the eyes of the checker.
#[unsafe(no_mangle)]
pub extern "C" fn ct_probe_shuffle_random_16(seed: &u64, o: &mut [usize; 16]) {
    let mut state = *seed;
    let mut rng = move || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        state
    };
    let order = side_channel_toolkit::shuffle::Permutation::<16>::random(&mut rng);
    for (out, i) in o.iter_mut().zip(order.iter()) {
        *out = i;
    }
}

/// The masked drawing of shuffled orders of 64 and 128, whose inner loops walk the whole order
/// once for each position: up to 0.2.4 the checker lost the end of the walk and found what the
/// drawing writes on its stack anywhere. The order of 128 needs the passes of the walk joined, as
/// they are too many to keep apart, and the comparison that ends the walk narrowing them.
macro_rules! shuffle_probes {
    ($($name:ident: $n:literal),* $(,)?) => {$(
        #[unsafe(no_mangle)]
        pub extern "C" fn $name(seed: &u64, o: &mut [usize; $n]) {
            let mut state = *seed;
            let mut rng = move || {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                state
            };
            let order = side_channel_toolkit::shuffle::Permutation::<$n>::random(&mut rng);
            for (out, i) in o.iter_mut().zip(order.iter()) {
                *out = i;
            }
        }
    )*};
}

shuffle_probes!(ct_probe_shuffle_random_64: 64, ct_probe_shuffle_random_128: 128);

/// A copy of a public length that the compiler leaves to `memcpy`, which a library calls through
/// its stubs (Mach-O) or its PLT (ELF): the checker knows the helper by the name of the import.
#[unsafe(no_mangle)]
pub extern "C" fn ct_probe_copy_through_libc(i: &[u8; 4096], o: &mut [u8; 4096], n: usize) {
    let n = n.min(4096);
    o[..n].copy_from_slice(&i[..n]);
}

/// A fill of a public length, by `memset` or `bzero`.
#[unsafe(no_mangle)]
pub extern "C" fn ct_probe_fill_through_libc(o: &mut [u8; 4096], n: usize) {
    o[..n.min(4096)].fill(0);
}

/// The copy of a secret length, which `memcpy` takes the time of.
#[unsafe(no_mangle)]
pub extern "C" fn ct_leaky_copy_of_secret_length(i: &[u8; 4096], o: &mut [u8; 4096], n: &usize) {
    let n = *n % 4096;
    o[..n].copy_from_slice(&i[..n]);
}

/// The fill of a secret length.
#[unsafe(no_mangle)]
pub extern "C" fn ct_leaky_fill_of_secret_length(o: &mut [u8; 4096], n: &usize) {
    o[..*n % 4096].fill(0);
}

/// The same shuffle with a direct swap at the random index, an address that depends on it.
#[unsafe(no_mangle)]
pub extern "C" fn ct_leaky_shuffle_direct_swap(r: &[u64; 15], o: &mut [usize; 16]) {
    let mut order: [usize; 16] = core::array::from_fn(|i| i);
    for i in (1..16).rev() {
        let j = ((u128::from(r[15 - i]) * (i as u128 + 1)) >> 64) as usize;
        order.swap(i, j);
    }
    *o = order;
}

/// The comparison of `fault`, which must not branch on the bytes or use them as addresses.
#[unsafe(no_mangle)]
pub extern "C" fn ct_probe_fault_eq_slices_16(a: &[u8; 16], b: &[u8; 16], o: &mut u32) {
    *o = side_channel_toolkit::fault::eq_slices(a, b).code();
}

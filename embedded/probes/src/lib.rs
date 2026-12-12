//! Probes of the primitives of `ct`, of `spec::index`, of the masking gadgets of `mask` and of the
//! shuffle: each an exported function that the compiler keeps, so that scripts/probe-branches.sh
//! can read its assembly. The arguments are
//! pointers, so that the values come from memory, as secrets do. The leaky twins (`l_`) are for
//! `ct-asmcheck`, which must report each of them, while it reports none of the probes (`p_`).

#![no_std]

use side_channel_toolkit::{
    ct::{self, Mask},
    spec,
};

macro_rules! probes {
    ($($t:ty: $nz:ident $eq:ident $lt:ident $ge:ident $sel:ident $swap:ident;)*) => {$(
        #[unsafe(no_mangle)]
        pub extern "C" fn $nz(x: &$t, out: &mut $t) {
            *out = Mask::nonzero(*x).select(1 as $t, 2 as $t);
        }
        #[unsafe(no_mangle)]
        pub extern "C" fn $eq(a: &$t, b: &$t, out: &mut $t) {
            *out = Mask::eq(*a, *b).select(1 as $t, 2 as $t);
        }
        #[unsafe(no_mangle)]
        pub extern "C" fn $lt(a: &$t, b: &$t, out: &mut $t) {
            *out = Mask::lt(*a, *b).select(1 as $t, 2 as $t);
        }
        #[unsafe(no_mangle)]
        pub extern "C" fn $ge(a: &$t, b: &$t, out: &mut $t) {
            *out = Mask::ge(*a, *b).select(1 as $t, 2 as $t);
        }
        #[unsafe(no_mangle)]
        pub extern "C" fn $sel(c: &u8, a: &$t, b: &$t, out: &mut $t) {
            *out = Mask::nonzero(*c).select(*a, *b);
        }
        #[unsafe(no_mangle)]
        pub extern "C" fn $swap(c: &u8, a: &mut $t, b: &mut $t) {
            Mask::nonzero(*c).swap(a, b);
        }
    )*};
}

probes! {
    u8: p_nz_u8 p_eq_u8 p_lt_u8 p_ge_u8 p_sel_u8 p_swap_u8;
    u32: p_nz_u32 p_eq_u32 p_lt_u32 p_ge_u32 p_sel_u32 p_swap_u32;
    u64: p_nz_u64 p_eq_u64 p_lt_u64 p_ge_u64 p_sel_u64 p_swap_u64;
    u128: p_nz_u128 p_eq_u128 p_lt_u128 p_ge_u128 p_sel_u128 p_swap_u128;
    i64: p_nz_i64 p_eq_i64 p_lt_i64 p_ge_i64 p_sel_i64 p_swap_i64;
    i128: p_nz_i128 p_eq_i128 p_lt_i128 p_ge_i128 p_sel_i128 p_swap_i128;
}

#[unsafe(no_mangle)]
pub extern "C" fn p_eq_slices(a: &[u8; 32], b: &[u8; 32]) -> u8 {
    Mask::eq_slices(a, b).select(1u8, 2u8)
}

#[unsafe(no_mangle)]
pub extern "C" fn p_lt_slices(a: &[u32; 8], b: &[u32; 8]) -> u8 {
    Mask::lt_slices(a, b).select(1u8, 2u8)
}

#[unsafe(no_mangle)]
pub extern "C" fn p_swap_slices(c: &u8, a: &mut [u8; 32], b: &mut [u8; 32]) {
    Mask::nonzero(*c).swap_slices(a, b)
}

#[unsafe(no_mangle)]
pub extern "C" fn p_lookup(t: &[u64; 16], i: &usize) -> u64 {
    ct::lookup(t, *i)
}

#[unsafe(no_mangle)]
pub extern "C" fn p_lookup_into(t: &[u32; 64], i: &usize, out: &mut [u32; 4]) {
    ct::lookup_into(t, *i, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn p_spec_index(i: &usize, len: &usize) -> usize {
    spec::index(*i, *len)
}

/// The gadgets of `mask` modulo `Q`, on shares and random words read through pointers. Not on
/// 32-bit Arm, where the masking modulo `Q` keeps the functions that build a masking out of line
/// (`from_shares` and the operations on each share): an object file leaves calls to the linker,
/// and ct-asmcheck reports every call into code that it does not have. There `modular_users`
/// below makes those functions, which ct-asmcheck reads by their names.
#[cfg(not(target_arch = "arm"))]
mod modular {
    use side_channel_toolkit::mask::{Boolean, Modular};

    /// Random words from `r`, in turn, then again from the first.
    fn words(r: &[u64; 64]) -> impl FnMut() -> u64 + '_ {
        let mut i = 0;
        move || {
            let word = r[i & 63];
            i += 1;
            word
        }
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn p_mod_mul(a: &[u32; 3], b: &[u32; 3], r: &[u64; 64], o: &mut [u32; 3]) {
        let a = Modular::<8380417, 3>::from_shares(*a);
        let b = Modular::<8380417, 3>::from_shares(*b);
        *o = *a.mul(&b, &mut words(r)).shares();
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn p_mod_linear(a: &[u32; 2], b: &[u32; 2], c: &u32, o: &mut [u32; 2]) {
        let a = Modular::<3329, 2>::from_shares(*a);
        let b = Modular::<3329, 2>::from_shares(*b);
        *o = *a
            .add(&b)
            .sub(&b)
            .neg()
            .add_public(*c)
            .mul_public(*c)
            .shares();
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn p_mod_to_boolean(a: &[u32; 2], r: &[u64; 64], o: &mut [u32; 2]) {
        *o = *Modular::<3329, 2>::from_shares(*a)
            .to_boolean(&mut words(r))
            .shares();
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn p_mod_from_boolean(a: &[u16; 2], r: &[u64; 64], o: &mut [u32; 2]) {
        let b = Boolean::<u16, 2>::from_shares(*a);
        *o = *b.to_modular::<3329>(&mut words(r)).shares();
    }
}

/// Random words from a seed read through an argument, so that they are secret, with the state held
/// by value: a generator that kept a pointer to the words would have it spilled and reloaded by a
/// gadget that does not inline the closure, and the checker takes a pointer loaded from memory
/// away from the stack as secret. Xorshift, of shifts and XOR only, so that it calls no helper for
/// a 64-bit product on ARMv6-M.
fn generator(seed: &u64) -> impl FnMut() -> u64 {
    let mut state = *seed | 1;
    move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    }
}

/// The Boolean and arithmetic masking gadgets of `mask` on shares read through the arguments, on
/// 32-bit Arm the assembly of AND, the addition and both conversions of two shares of `u32`.
/// Exported as `p_mask_<gadget>_<type>_<shares>`.
macro_rules! mask_probes {
    ($($m:ident: $t:ident, $n:literal),* $(,)?) => {$(
        mod $m {
            use side_channel_toolkit::mask::{Arithmetic, Boolean};
            type T = $t;
            const N: usize = $n;

            #[unsafe(export_name = concat!("p_mask_and_", stringify!($t), "_", $n))]
            pub extern "C" fn and(a: &[T; N], b: &[T; N], seed: &u64, o: &mut [T; N]) {
                let (a, b) = (Boolean::from_shares(*a), Boolean::from_shares(*b));
                *o = *a.and(&b, &mut super::generator(seed)).shares();
            }

            #[unsafe(export_name = concat!("p_mask_add_", stringify!($t), "_", $n))]
            pub extern "C" fn add(a: &[T; N], b: &[T; N], seed: &u64, o: &mut [T; N]) {
                let (a, b) = (Boolean::from_shares(*a), Boolean::from_shares(*b));
                *o = *a.add(&b, &mut super::generator(seed)).shares();
            }

            #[unsafe(export_name = concat!("p_mask_refresh_", stringify!($t), "_", $n))]
            pub extern "C" fn refresh(a: &[T; N], seed: &u64, o: &mut [T; N]) {
                *o = *Boolean::from_shares(*a).refresh(&mut super::generator(seed)).shares();
            }

            #[unsafe(export_name = concat!("p_mask_to_arithmetic_", stringify!($t), "_", $n))]
            pub extern "C" fn to_arithmetic(a: &[T; N], seed: &u64, o: &mut [T; N]) {
                let a = Boolean::from_shares(*a);
                *o = *a.to_arithmetic(&mut super::generator(seed)).shares();
            }

            #[unsafe(export_name = concat!("p_mask_to_boolean_", stringify!($t), "_", $n))]
            pub extern "C" fn to_boolean(a: &[T; N], seed: &u64, o: &mut [T; N]) {
                let a = Arithmetic::from_shares(*a);
                *o = *a.to_boolean(&mut super::generator(seed)).shares();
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

/// Users of the masking modulo `Q` on 32-bit Arm, which keeps the functions that build a masking
/// out of line there: ct-asmcheck reads those functions themselves (scripts/asmcheck-probes.sh),
/// the assembly of `mask::arm` in them, not these users, whose calls of them an object file leaves
/// to the linker.
#[cfg(target_arch = "arm")]
mod modular_users {
    use side_channel_toolkit::mask::{Boolean, Modular};

    #[unsafe(no_mangle)]
    pub extern "C" fn u_mod_mul_2(a: &[u32; 2], b: &[u32; 2], seed: &u64, o: &mut [u32; 2]) {
        let a = Modular::<3329, 2>::from_shares(*a);
        let b = Modular::<3329, 2>::from_shares(*b);
        *o = *a.mul(&b, &mut super::generator(seed)).shares();
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn u_mod_linear_2(
        a: &[u32; 2],
        b: &[u32; 2],
        c: &u32,
        seed: &u64,
        o: &mut [u32; 2],
    ) {
        let a = Modular::<3329, 2>::from_shares(*a);
        let b = Modular::<3329, 2>::from_shares(*b);
        let x = a.add(&b).sub(&b).neg().add_public(*c).mul_public(*c);
        *o = *x.refresh(&mut super::generator(seed)).shares();
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn u_mod_to_boolean_2(a: &[u32; 2], seed: &u64, o: &mut [u32; 2]) {
        let a = Modular::<3329, 2>::from_shares(*a);
        *o = *a.to_boolean(&mut super::generator(seed)).shares();
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn u_mod_from_boolean_2(a: &[u16; 2], seed: &u64, o: &mut [u32; 2]) {
        let b = Boolean::<u16, 2>::from_shares(*a);
        *o = *b.to_modular::<3329>(&mut super::generator(seed)).shares();
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn u_mod_mul_3(a: &[u32; 3], b: &[u32; 3], seed: &u64, o: &mut [u32; 3]) {
        let a = Modular::<8380417, 3>::from_shares(*a);
        let b = Modular::<8380417, 3>::from_shares(*b);
        *o = *a.mul(&b, &mut super::generator(seed)).shares();
    }

    // The product and the conversion to Boolean shares of two shares are inlined: probes of
    // their own, on maskings that they get by reference, so that they call nothing out of line.
    // With three shares the product stays out of line, and the script reads it by its name.

    // With the portable back end the product of two shares is Rust, out of line, and read by its
    // name.
    #[cfg(not(side_channel_toolkit_portable))]
    #[allow(improper_ctypes_definitions)]
    #[unsafe(no_mangle)]
    pub extern "C" fn p_mod_arm_mul_2(
        a: &Modular<3329, 2>,
        b: &Modular<3329, 2>,
        seed: &u64,
        o: &mut [u32; 2],
    ) {
        *o = *a.mul(b, &mut super::generator(seed)).shares();
    }

    #[allow(improper_ctypes_definitions)]
    #[unsafe(no_mangle)]
    pub extern "C" fn p_mod_arm_to_boolean_2(a: &Modular<3329, 2>, seed: &u64, o: &mut [u32; 2]) {
        *o = *a.to_boolean(&mut super::generator(seed)).shares();
    }
}

/// The masked drawing of a shuffled order of 16 from the generator above. It walks arrays on the
/// stack in nested loops with pointers whose ends change from one pass of the outer loop to the
/// next, which ct-asmcheck follows pass by pass.
#[unsafe(no_mangle)]
pub extern "C" fn p_shuffle_random_16(seed: &u64, o: &mut [usize; 16]) {
    let order = side_channel_toolkit::shuffle::Permutation::<16>::random(&mut generator(seed));
    for (out, i) in o.iter_mut().zip(order.iter()) {
        *out = i;
    }
}

/// A loop as long as the low bits of one share of a Boolean masking: a branch on it, which no
/// compiler makes a selection.
#[unsafe(no_mangle)]
pub extern "C" fn l_mask_branch_on_share(a: &[u32; 2], o: &mut u32) {
    let m = side_channel_toolkit::mask::Boolean::<u32, 2>::from_shares(*a);
    let mut acc = 0u32;
    for k in 0..(m.shares()[0] & 7) {
        acc = core::hint::black_box(acc + k);
    }
    *o = acc;
}

/// A shuffle that swaps at a random index directly, an address that depends on it.
#[unsafe(no_mangle)]
pub extern "C" fn l_shuffle_direct_swap(r: &[u32; 15], o: &mut [usize; 16]) {
    let mut order: [usize; 16] = core::array::from_fn(|i| i);
    for i in (1..16).rev() {
        order.swap(i, r[15 - i] as usize & 15);
    }
    *o = order;
}

/// A branch on a secret.
#[unsafe(no_mangle)]
pub extern "C" fn l_branch(i: &[u32; 3], o: &mut u32) {
    if i[0] & 1 == 1 {
        *o = core::hint::black_box(i[1]);
    } else {
        *o = i[2];
    }
}

/// A loop as long as a secret.
#[unsafe(no_mangle)]
pub extern "C" fn l_loop(i: &u8, o: &mut u32) {
    let mut acc = 0u32;
    for k in 0..(*i & 15) {
        acc = core::hint::black_box(acc + u32::from(k));
    }
    *o = acc;
}

/// A comparison that returns at the first difference. The side effect on the way out keeps the
/// compiler from making it branch-free.
#[unsafe(no_mangle)]
pub extern "C" fn l_early_exit(a: &[u8; 64], b: &[u8; 64], o: &mut usize) {
    for i in 0..64 {
        if a[i] != b[i] {
            *o = core::hint::black_box(i);
            return;
        }
    }
    *o = 64;
}

/// A load at a secret index.
#[unsafe(no_mangle)]
pub extern "C" fn l_index(table: &[u32; 16], index: &usize, o: &mut u32) {
    *o = table[*index & 15];
}

/// A division by a secret: an instruction where the processor has one, a call where it does not.
#[unsafe(no_mangle)]
pub extern "C" fn l_division(i: &[u32; 2], o: &mut u32) {
    *o = i[0] / (i[1] | 1);
}

/// A product of secrets modulo an odd modulus read at run time, by the remainder operator: a
/// division where the processor has one, a call where it does not.
#[unsafe(no_mangle)]
pub extern "C" fn l_mod_remainder(a: &[u32; 2], q: &u32, o: &mut u32) {
    *o = (u64::from(a[0]) * u64::from(a[1]) % u64::from(*q | 1)) as u32;
}

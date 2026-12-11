//! Probes of the primitives of `ct` and of `spec::index`: each an exported function that the
//! compiler keeps, so that scripts/probe-branches.sh can read its assembly. The arguments are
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

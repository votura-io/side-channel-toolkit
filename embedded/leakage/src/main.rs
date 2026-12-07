//! Functions of `side_channel_toolkit::mask`, `shuffle` and `fault` and their unmasked twins,
//! exported with the C ABI so that the leakage simulation can call them by name. Each reads its secrets, shares and random
//! words through pointers, as a real program reads them from memory.

#![no_std]
#![no_main]

use side_channel_toolkit::{
    ct::Mask,
    fault,
    mask::{Arithmetic, Boolean},
    shuffle::Permutation,
};

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}

/// The entry that the linker asks for. The simulation calls the probes directly.
#[unsafe(no_mangle)]
pub extern "C" fn leakage_entry() -> ! {
    loop {}
}

/// The random words a probe gets: enough for the largest, a conversion of 32-bit words, which
/// draws 34. Each is used once: a probe that ran out would panic, which ends the simulation as an
/// error, rather than reuse one, which would leak.
const WORDS: usize = 128;

/// Random 64-bit words from `r`, in turn.
fn words(r: &[u32; WORDS]) -> impl FnMut() -> u64 + '_ {
    let mut i = 0;
    move || {
        let w = u64::from(r[i]) | (u64::from(r[i + 1]) << 32);
        i += 2;
        w
    }
}

/// The AND of two secrets in two shares each.
#[unsafe(no_mangle)]
pub extern "C" fn leak_mask_and_u32_2(a: &[u32; 2], b: &[u32; 2], r: &[u32; WORDS], out: &mut [u32; 2]) {
    let (a, b) = (Boolean::from_shares(*a), Boolean::from_shares(*b));
    *out = *a.and(&b, &mut words(r)).shares();
}

/// The same AND on the secrets in the clear: the twin that leaks.
#[unsafe(no_mangle)]
pub extern "C" fn leak_plain_and_u32(a: &u32, b: &u32, out: &mut u32) {
    *out = *a & *b;
}

/// The sum of two secrets in two Boolean shares each.
#[unsafe(no_mangle)]
pub extern "C" fn leak_mask_add_u32_2(a: &[u32; 2], b: &[u32; 2], r: &[u32; WORDS], out: &mut [u32; 2]) {
    let (a, b) = (Boolean::from_shares(*a), Boolean::from_shares(*b));
    *out = *a.add(&b, &mut words(r)).shares();
}

/// The conversion of a secret in two Boolean shares to arithmetic ones.
#[unsafe(no_mangle)]
pub extern "C" fn leak_mask_to_arithmetic_u32_2(a: &[u32; 2], r: &[u32; WORDS], out: &mut [u32; 2]) {
    *out = *Boolean::from_shares(*a).to_arithmetic(&mut words(r)).shares();
}

/// The conversion of a secret in two arithmetic shares to Boolean ones.
#[unsafe(no_mangle)]
pub extern "C" fn leak_mask_to_boolean_u32_2(a: &[u32; 2], r: &[u32; WORDS], out: &mut [u32; 2]) {
    *out = *Arithmetic::from_shares(*a).to_boolean(&mut words(r)).shares();
}

/// The comparison of `len` bytes at `a` and `b` that a single fault cannot turn into a pass: the
/// code of its verdict.
#[unsafe(no_mangle)]
pub extern "C" fn fault_eq_hardened(a: *const u8, b: *const u8, len: usize) -> u32 {
    // SAFETY: the simulation passes `len` readable bytes at each pointer.
    let (a, b) = unsafe { (core::slice::from_raw_parts(a, len), core::slice::from_raw_parts(b, len)) };
    fault::eq_slices(a, b).code()
}

/// The plain constant-time comparison: 1 if equal, else 0.
#[unsafe(no_mangle)]
pub extern "C" fn fault_eq_plain(a: *const u8, b: *const u8, len: usize) -> u32 {
    // SAFETY: as above.
    let (a, b) = unsafe { (core::slice::from_raw_parts(a, len), core::slice::from_raw_parts(b, len)) };
    u32::from(Mask::eq_slices(a, b).declassify())
}

/// The random words of a drawing of a shuffle of 4, two 32-bit halves each: 6 for the choices
/// and 196 for the masks, as `shuffle` documents, and a margin.
const SHUFFLE_WORDS: usize = 2 * 208;

/// The random words of a drawing of a shuffle of 16, 2,896, and a margin.
const SHUFFLE16_WORDS: usize = 2 * 2900;

/// Random 64-bit words from the words of a shuffle, in turn.
fn shuffle_words<const M: usize>(r: &[u32; M]) -> impl FnMut() -> u64 + '_ {
    let mut i = 0;
    move || {
        let w = u64::from(r[i]) | (u64::from(r[i + 1]) << 32);
        i += 2;
        w
    }
}

/// The masked drawing of a shuffle of 4, kept in its shares and wiped: the drawing alone.
#[unsafe(no_mangle)]
pub extern "C" fn leak_shuffle_masked_4(r: &[u32; SHUFFLE_WORDS]) {
    let p = Permutation::<4>::random(&mut shuffle_words(r));
    core::hint::black_box(&p);
}

/// The same drawing, with the order unmasked into `out`, for the check of its values.
#[unsafe(no_mangle)]
pub extern "C" fn shuffle_order_4(r: &[u32; SHUFFLE_WORDS], out: &mut [u32; 4]) {
    let p = Permutation::<4>::random(&mut shuffle_words(r));
    for (o, i) in out.iter_mut().zip(p.iter()) {
        *o = i as u32;
    }
}

/// A drawing of a shuffle of 16, unmasked into `out`, for its values and its count of
/// instructions.
#[unsafe(no_mangle)]
pub extern "C" fn shuffle_order_16(r: &[u32; SHUFFLE16_WORDS], out: &mut [u32; 16]) {
    let p = Permutation::<16>::random(&mut shuffle_words(r));
    for (o, i) in out.iter_mut().zip(p.iter()) {
        *o = i as u32;
    }
}

/// The twin: the same choices summed in the clear, and each step swapping by `ct::Mask` on the
/// order in the clear, as the drawing of 0.1.8 did before its release. Constant time, and the
/// masks of the swap are all ones at the chosen entry and zero elsewhere.
#[unsafe(no_mangle)]
pub extern "C" fn leak_shuffle_plain_4(r: &[u32; SHUFFLE_WORDS]) {
    let mut rng = shuffle_words(r);
    let pick = |word: u64, i: usize| ((u128::from(word) * (i as u128 + 1)) >> 64) as usize;
    let mut choices = [0usize; 4];
    for (i, choice) in choices.iter_mut().enumerate().skip(1).rev() {
        let sum = pick(rng(), i) + pick(rng(), i);
        // The sum modulo i + 1 without a division, which the Cortex-M0 runs in software in a
        // time that depends on the operands.
        *choice = Mask::gt(sum, i).select(sum.wrapping_sub(i + 1), sum);
    }
    let mut order: [usize; 4] = core::array::from_fn(|k| k);
    for i in (1..4).rev() {
        let last = order[i];
        let mut picked = last;
        for (k, entry) in order[..=i].iter_mut().enumerate() {
            let here = Mask::eq(k, choices[i]);
            picked = here.select(*entry, picked);
            *entry = here.select(last, *entry);
        }
        order[i] = picked;
    }
    core::hint::black_box(&order);
}

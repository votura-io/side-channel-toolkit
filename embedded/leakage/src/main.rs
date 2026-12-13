//! Functions of `side_channel_toolkit::mask`, `shuffle` and `fault` and their unmasked twins,
//! exported with the C ABI so that the leakage simulation can call them by name. Each reads its secrets, shares and random
//! words through pointers, as a real program reads them from memory.

#![no_std]
#![no_main]

mod isa;

use side_channel_toolkit::{
    ct::Mask,
    fault,
    mask::{Arithmetic, Boolean, Modular},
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

/// The random 32-bit words a probe gets, two for each 64-bit word it draws: enough for the
/// largest, the conversion of a masking modulo 3329 to Boolean shares, which draws 66. Each is
/// used once: a probe that ran out would panic, which ends the simulation as an error, rather
/// than reuse one, which would leak.
const WORDS: usize = 160;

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
pub extern "C" fn leak_mask_and_u32_2(
    a: &[u32; 2],
    b: &[u32; 2],
    r: &[u32; WORDS],
    out: &mut [u32; 2],
) {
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
pub extern "C" fn leak_mask_add_u32_2(
    a: &[u32; 2],
    b: &[u32; 2],
    r: &[u32; WORDS],
    out: &mut [u32; 2],
) {
    let (a, b) = (Boolean::from_shares(*a), Boolean::from_shares(*b));
    *out = *a.add(&b, &mut words(r)).shares();
}

/// The conversion of a secret in two Boolean shares to arithmetic ones.
#[unsafe(no_mangle)]
pub extern "C" fn leak_mask_to_arithmetic_u32_2(
    a: &[u32; 2],
    r: &[u32; WORDS],
    out: &mut [u32; 2],
) {
    *out = *Boolean::from_shares(*a)
        .to_arithmetic(&mut words(r))
        .shares();
}

/// The conversion of a secret in two arithmetic shares to Boolean ones.
#[unsafe(no_mangle)]
pub extern "C" fn leak_mask_to_boolean_u32_2(a: &[u32; 2], r: &[u32; WORDS], out: &mut [u32; 2]) {
    *out = *Arithmetic::from_shares(*a)
        .to_boolean(&mut words(r))
        .shares();
}

/// The product of two secrets modulo 3329 in two shares each.
#[unsafe(no_mangle)]
pub extern "C" fn leak_mask_mod_mul_3329_2(
    a: &[u32; 2],
    b: &[u32; 2],
    r: &[u32; WORDS],
    out: &mut [u32; 2],
) {
    let a = Modular::<3329, 2>::from_shares(*a);
    let b = Modular::<3329, 2>::from_shares(*b);
    *out = *a.mul(&b, &mut words(r)).shares();
}

/// The conversion of a secret modulo 3329 in two shares to Boolean ones.
#[unsafe(no_mangle)]
pub extern "C" fn leak_mask_mod_to_boolean_3329_2(
    a: &[u32; 2],
    r: &[u32; WORDS],
    out: &mut [u32; 2],
) {
    *out = *Modular::<3329, 2>::from_shares(*a)
        .to_boolean(&mut words(r))
        .shares();
}

/// The conversion of a secret in two Boolean shares of 16 bits to shares modulo 3329.
#[unsafe(no_mangle)]
pub extern "C" fn leak_mask_mod_from_boolean_3329_2(
    a: &[u32; 2],
    r: &[u32; WORDS],
    out: &mut [u32; 2],
) {
    let b = Boolean::<u16, 2>::from_shares([a[0] as u16, a[1] as u16]);
    *out = *b.to_modular::<3329>(&mut words(r)).shares();
}

/// The product of a secret modulo 3329 in two shares with a public value.
#[unsafe(no_mangle)]
pub extern "C" fn leak_mask_mod_mul_public_3329_2(a: &[u32; 2], c: &u32, out: &mut [u32; 2]) {
    let a = Modular::<3329, 2>::from_shares(*a);
    *out = *a.mul_public(*c).shares();
}

/// The operations on each share modulo 3329, in a chain, and a refresh.
#[unsafe(no_mangle)]
pub extern "C" fn leak_mask_mod_linear_3329_2(
    a: &[u32; 2],
    b: &[u32; 2],
    r: &[u32; WORDS],
    out: &mut [u32; 2],
) {
    let a = Modular::<3329, 2>::from_shares(*a);
    let b = Modular::<3329, 2>::from_shares(*b);
    *out = *a
        .add(&b)
        .sub(&b)
        .neg()
        .add_public(5)
        .refresh(&mut words(r))
        .shares();
}

/// The product of the same secrets in the clear, before its reduction: the twin that leaks.
#[unsafe(no_mangle)]
pub extern "C" fn leak_plain_mod_mul_3329(a: &u32, b: &u32, out: &mut u32) {
    *out = a.wrapping_mul(*b);
}

/// The random 32-bit words of a probe with three shares: the conversions of Boolean shares draw
/// many more than with two.
const WORDS3: usize = 2048;

/// Random 64-bit words from `r`, in turn, for a probe with three shares.
fn words3(r: &[u32; WORDS3]) -> impl FnMut() -> u64 + '_ {
    let mut i = 0;
    move || {
        let w = u64::from(r[i]) | (u64::from(r[i + 1]) << 32);
        i += 2;
        w
    }
}

/// The product of two secrets modulo 3329 in three shares each.
#[unsafe(no_mangle)]
pub extern "C" fn leak_mask_mod_mul_3329_3(
    a: &[u32; 3],
    b: &[u32; 3],
    r: &[u32; WORDS3],
    out: &mut [u32; 3],
) {
    let a = Modular::<3329, 3>::from_shares(*a);
    let b = Modular::<3329, 3>::from_shares(*b);
    *out = *a.mul(&b, &mut words3(r)).shares();
}

/// The conversion of a secret modulo 3329 in three shares to Boolean ones.
#[unsafe(no_mangle)]
pub extern "C" fn leak_mask_mod_to_boolean_3329_3(
    a: &[u32; 3],
    r: &[u32; WORDS3],
    out: &mut [u32; 3],
) {
    *out = *Modular::<3329, 3>::from_shares(*a)
        .to_boolean(&mut words3(r))
        .shares();
}

/// The conversion of a secret in three Boolean shares of 16 bits to shares modulo 3329.
#[unsafe(no_mangle)]
pub extern "C" fn leak_mask_mod_from_boolean_3329_3(
    a: &[u32; 3],
    r: &[u32; WORDS3],
    out: &mut [u32; 3],
) {
    // Each share loaded into a register of its own: rustc loaded two of them into one register in
    // turn to cut them to 16 bits, and the bits that flipped there were those of their XOR, a leak
    // of the probe rather than of the conversion.
    let (s0, s1, s2): (u32, u32, u32);
    // SAFETY: the block reads three words at `a`, valid, and writes only its outputs.
    #[cfg(target_arch = "arm")]
    unsafe {
        core::arch::asm!(
            "ldr {0}, [{a}]",
            "ldr {1}, [{a}, #4]",
            "ldr {2}, [{a}, #8]",
            out(reg) s0,
            out(reg) s1,
            out(reg) s2,
            a = in(reg) a.as_ptr(),
            options(nostack, readonly, preserves_flags),
        );
    }
    // SAFETY: as above.
    #[cfg(target_arch = "riscv32")]
    unsafe {
        core::arch::asm!(
            "lw {0}, 0({a})",
            "lw {1}, 4({a})",
            "lw {2}, 8({a})",
            out(reg) s0,
            out(reg) s1,
            out(reg) s2,
            a = in(reg) a.as_ptr(),
            options(nostack, readonly, preserves_flags),
        );
    }
    let b = Boolean::<u16, 3>::from_shares([s0 as u16, s1 as u16, s2 as u16]);
    *out = *b.to_modular::<3329>(&mut words3(r)).shares();
}

/// The operations on each share modulo 3329 with three shares, a product with a public value,
/// and a refresh.
#[unsafe(no_mangle)]
pub extern "C" fn leak_mask_mod_linear_3329_3(
    a: &[u32; 3],
    b: &[u32; 3],
    r: &[u32; WORDS3],
    out: &mut [u32; 3],
) {
    let a = Modular::<3329, 3>::from_shares(*a);
    let b = Modular::<3329, 3>::from_shares(*b);
    *out = *a
        .add(&b)
        .sub(&b)
        .neg()
        .add_public(5)
        .mul_public(1234)
        .refresh(&mut words3(r))
        .shares();
}

/// The AND of two secrets in three Boolean shares each.
#[unsafe(no_mangle)]
pub extern "C" fn leak_mask_and_u32_3(
    a: &[u32; 3],
    b: &[u32; 3],
    r: &[u32; WORDS3],
    out: &mut [u32; 3],
) {
    let (a, b) = (Boolean::from_shares(*a), Boolean::from_shares(*b));
    *out = *a.and(&b, &mut words3(r)).shares();
}

/// The sum of two secrets in three Boolean shares each.
#[unsafe(no_mangle)]
pub extern "C" fn leak_mask_add_u32_3(
    a: &[u32; 3],
    b: &[u32; 3],
    r: &[u32; WORDS3],
    out: &mut [u32; 3],
) {
    let (a, b) = (Boolean::from_shares(*a), Boolean::from_shares(*b));
    *out = *a.add(&b, &mut words3(r)).shares();
}

/// The conversion of three Boolean shares to arithmetic ones.
#[unsafe(no_mangle)]
pub extern "C" fn leak_mask_to_arithmetic_u32_3(
    a: &[u32; 3],
    r: &[u32; WORDS3],
    out: &mut [u32; 3],
) {
    *out = *Boolean::from_shares(*a)
        .to_arithmetic(&mut words3(r))
        .shares();
}

/// The conversion of three arithmetic shares to Boolean ones.
#[unsafe(no_mangle)]
pub extern "C" fn leak_mask_to_boolean_u32_3(a: &[u32; 3], r: &[u32; WORDS3], out: &mut [u32; 3]) {
    *out = *Arithmetic::from_shares(*a)
        .to_boolean(&mut words3(r))
        .shares();
}

/// The sum of the first two of three shares modulo 3329, in one register: no single instruction
/// depends on the secret, but this one depends on two shares at once, the twin that the test of
/// pairs of shares must find.
#[unsafe(no_mangle)]
pub extern "C" fn leak_pair_mod_3329_3(a: &[u32; 3], out: &mut [u32; 2]) {
    let pair = core::hint::black_box(a[0] + a[1]);
    *out = [pair, a[2]];
}

/// The comparison of `len` bytes at `a` and `b` that a single fault cannot turn into a pass: the
/// code of its verdict.
#[unsafe(no_mangle)]
pub extern "C" fn fault_eq_hardened(a: *const u8, b: *const u8, len: usize) -> u32 {
    // SAFETY: the simulation passes `len` readable bytes at each pointer.
    let (a, b) = unsafe {
        (
            core::slice::from_raw_parts(a, len),
            core::slice::from_raw_parts(b, len),
        )
    };
    fault::eq_slices(a, b).code()
}

/// The verdicts of two comparisons of 16 bytes, of the first two strings of `strings` and of the
/// last two, combined: the code.
#[unsafe(no_mangle)]
pub extern "C" fn fault_and(strings: &[u8; 64]) -> u32 {
    let first = fault::eq_slices(&strings[..16], &strings[16..32]);
    let second = fault::eq_slices(&strings[32..48], &strings[48..]);
    first.and(second).code()
}

/// The release of 16 secret bytes into `out` on the verdict of a comparison of `a` and `b`.
#[unsafe(no_mangle)]
pub extern "C" fn fault_release(a: &[u8; 16], b: &[u8; 16], secret: &[u8; 16], out: &mut [u8; 16]) {
    fault::release(fault::eq_slices(a, b), secret, out);
}

/// The plain constant-time comparison: 1 if equal, else 0.
#[unsafe(no_mangle)]
pub extern "C" fn fault_eq_plain(a: *const u8, b: *const u8, len: usize) -> u32 {
    // SAFETY: as above.
    let (a, b) = unsafe {
        (
            core::slice::from_raw_parts(a, len),
            core::slice::from_raw_parts(b, len),
        )
    };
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

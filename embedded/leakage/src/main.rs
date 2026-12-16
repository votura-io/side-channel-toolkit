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
    let (a, b) = (Boolean::from_shares_ref(a), Boolean::from_shares_ref(b));
    a.and_into(b, &mut words(r), Boolean::from_shares_mut(out));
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
    let (a, b) = (Boolean::from_shares_ref(a), Boolean::from_shares_ref(b));
    a.add_into(b, &mut words(r), Boolean::from_shares_mut(out));
}

/// The conversion of a secret in two Boolean shares to arithmetic ones.
#[unsafe(no_mangle)]
pub extern "C" fn leak_mask_to_arithmetic_u32_2(
    a: &[u32; 2],
    r: &[u32; WORDS],
    out: &mut [u32; 2],
) {
    Boolean::from_shares_ref(a).to_arithmetic_into(&mut words(r), Arithmetic::from_shares_mut(out));
}

/// The conversion of a secret in two arithmetic shares to Boolean ones.
#[unsafe(no_mangle)]
pub extern "C" fn leak_mask_to_boolean_u32_2(a: &[u32; 2], r: &[u32; WORDS], out: &mut [u32; 2]) {
    Arithmetic::from_shares_ref(a).to_boolean_into(&mut words(r), Boolean::from_shares_mut(out));
}

/// The product of two secrets modulo 3329 in two shares each.
#[unsafe(no_mangle)]
pub extern "C" fn leak_mask_mod_mul_3329_2(
    a: &[u32; 2],
    b: &[u32; 2],
    r: &[u32; WORDS],
    out: &mut [u32; 2],
) {
    let a = Modular::<3329, 2>::from_shares_ref(a);
    let b = Modular::<3329, 2>::from_shares_ref(b);
    a.mul_into(b, &mut words(r), Modular::from_shares_mut(out));
}

/// The conversion of a secret modulo 3329 in two shares to Boolean ones.
#[unsafe(no_mangle)]
pub extern "C" fn leak_mask_mod_to_boolean_3329_2(
    a: &[u32; 2],
    r: &[u32; WORDS],
    out: &mut [u32; 2],
) {
    Modular::<3329, 2>::from_shares_ref(a)
        .to_boolean_into(&mut words(r), Boolean::from_shares_mut(out));
}

/// The conversion of a secret in two Boolean shares of 16 bits to shares modulo 3329.
#[unsafe(no_mangle)]
pub extern "C" fn leak_mask_mod_from_boolean_3329_2(
    a: &[u16; 2],
    r: &[u32; WORDS],
    out: &mut [u32; 2],
) {
    Boolean::from_shares_ref(a)
        .to_modular_into::<3329>(&mut words(r), Modular::from_shares_mut(out));
}

/// The product of a secret modulo 3329 in two shares with a public value.
#[unsafe(no_mangle)]
pub extern "C" fn leak_mask_mod_mul_public_3329_2(a: &[u32; 2], c: &u32, out: &mut [u32; 2]) {
    Modular::<3329, 2>::from_shares_ref(a).mul_public_into(*c, Modular::from_shares_mut(out));
}

/// The operations on each share modulo 3329, in a chain, and a refresh.
#[unsafe(no_mangle)]
pub extern "C" fn leak_mask_mod_linear_3329_2(
    a: &[u32; 2],
    b: &[u32; 2],
    r: &[u32; WORDS],
    out: &mut [u32; 2],
) {
    let a = Modular::<3329, 2>::from_shares_ref(a);
    let b = Modular::<3329, 2>::from_shares_ref(b);
    let (mut t, mut u) = ([0u32; 2], [0u32; 2]);
    a.add_into(b, Modular::from_shares_mut(&mut t));
    Modular::from_shares_ref(&t).sub_into(b, Modular::from_shares_mut(&mut u));
    Modular::<3329, 2>::from_shares_ref(&u).neg_into(Modular::from_shares_mut(&mut t));
    Modular::<3329, 2>::from_shares_ref(&t).add_public_into(5, Modular::from_shares_mut(&mut u));
    Modular::<3329, 2>::from_shares_ref(&u)
        .refresh_into(&mut words(r), Modular::from_shares_mut(out));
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
    let a = Modular::<3329, 3>::from_shares_ref(a);
    let b = Modular::<3329, 3>::from_shares_ref(b);
    a.mul_into(b, &mut words3(r), Modular::from_shares_mut(out));
}

/// The conversion of a secret modulo 3329 in three shares to Boolean ones.
#[unsafe(no_mangle)]
pub extern "C" fn leak_mask_mod_to_boolean_3329_3(
    a: &[u32; 3],
    r: &[u32; WORDS3],
    out: &mut [u32; 3],
) {
    Modular::<3329, 3>::from_shares_ref(a)
        .to_boolean_into(&mut words3(r), Boolean::from_shares_mut(out));
}

/// The conversion of a secret in three Boolean shares of 16 bits to shares modulo 3329.
#[unsafe(no_mangle)]
pub extern "C" fn leak_mask_mod_from_boolean_3329_3(
    a: &[u16; 3],
    r: &[u32; WORDS3],
    out: &mut [u32; 3],
) {
    Boolean::from_shares_ref(a)
        .to_modular_into::<3329>(&mut words3(r), Modular::from_shares_mut(out));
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
    let a = Modular::<3329, 3>::from_shares_ref(a);
    let b = Modular::<3329, 3>::from_shares_ref(b);
    let (mut t, mut u) = ([0u32; 3], [0u32; 3]);
    a.add_into(b, Modular::from_shares_mut(&mut t));
    Modular::from_shares_ref(&t).sub_into(b, Modular::from_shares_mut(&mut u));
    Modular::<3329, 3>::from_shares_ref(&u).neg_into(Modular::from_shares_mut(&mut t));
    Modular::<3329, 3>::from_shares_ref(&t).add_public_into(5, Modular::from_shares_mut(&mut u));
    Modular::<3329, 3>::from_shares_ref(&u).mul_public_into(1234, Modular::from_shares_mut(&mut t));
    Modular::<3329, 3>::from_shares_ref(&t)
        .refresh_into(&mut words3(r), Modular::from_shares_mut(out));
}

/// The AND of two secrets in three Boolean shares each.
#[unsafe(no_mangle)]
pub extern "C" fn leak_mask_and_u32_3(
    a: &[u32; 3],
    b: &[u32; 3],
    r: &[u32; WORDS3],
    out: &mut [u32; 3],
) {
    let (a, b) = (Boolean::from_shares_ref(a), Boolean::from_shares_ref(b));
    a.and_into(b, &mut words3(r), Boolean::from_shares_mut(out));
}

/// The sum of two secrets in three Boolean shares each.
#[unsafe(no_mangle)]
pub extern "C" fn leak_mask_add_u32_3(
    a: &[u32; 3],
    b: &[u32; 3],
    r: &[u32; WORDS3],
    out: &mut [u32; 3],
) {
    let (a, b) = (Boolean::from_shares_ref(a), Boolean::from_shares_ref(b));
    a.add_into(b, &mut words3(r), Boolean::from_shares_mut(out));
}

/// The conversion of three Boolean shares to arithmetic ones.
#[unsafe(no_mangle)]
pub extern "C" fn leak_mask_to_arithmetic_u32_3(
    a: &[u32; 3],
    r: &[u32; WORDS3],
    out: &mut [u32; 3],
) {
    Boolean::from_shares_ref(a)
        .to_arithmetic_into(&mut words3(r), Arithmetic::from_shares_mut(out));
}

/// The conversion of three arithmetic shares to Boolean ones.
#[unsafe(no_mangle)]
pub extern "C" fn leak_mask_to_boolean_u32_3(a: &[u32; 3], r: &[u32; WORDS3], out: &mut [u32; 3]) {
    Arithmetic::from_shares_ref(a).to_boolean_into(&mut words3(r), Boolean::from_shares_mut(out));
}

/// The sum of the first two of three shares modulo 3329, in one register: no single instruction
/// depends on the secret, but this one depends on two shares at once, the twin that the test of
/// pairs of shares must find.
#[unsafe(no_mangle)]
pub extern "C" fn leak_pair_mod_3329_3(a: &[u32; 3], out: &mut [u32; 2]) {
    let pair = core::hint::black_box(a[0] + a[1]);
    *out = [pair, a[2]];
}

/// The twin of the memory bus of the bus model: the two shares of a secret loaded one after the
/// other into registers of their own and never combined. No register and no word of memory holds
/// both, so only the memory bus, which carries one share and then the other, shows the secret.
#[unsafe(no_mangle)]
pub extern "C" fn leak_bus_memory_u32_2(a: &[u32; 2]) {
    // SAFETY: two loads from `a`, valid, into registers that the block names as clobbered.
    #[cfg(target_arch = "arm")]
    unsafe {
        core::arch::asm!(
            "ldr r2, [r0]",
            "ldr r3, [r0, #4]",
            in("r0") a.as_ptr(),
            out("r2") _,
            out("r3") _,
            options(nostack, readonly, preserves_flags),
        );
    }
    // SAFETY: as above.
    #[cfg(target_arch = "riscv32")]
    unsafe {
        core::arch::asm!(
            "lw t0, 0(a0)",
            "lw t1, 4(a0)",
            in("a0") a.as_ptr(),
            out("t0") _,
            out("t1") _,
            options(nostack, readonly, preserves_flags),
        );
    }
}

/// The twin of an operand bus of the bus model: the two shares of a secret loaded with the random
/// word `r` between them, so that the memory bus never carries one share right after the other,
/// then moved one after the other, which reads them onto the same operand bus in a row. No
/// register and no word of memory holds both.
#[unsafe(no_mangle)]
pub extern "C" fn leak_bus_operand_u32_2(a: &[u32; 2], r: &u32) {
    // SAFETY: three loads from `a` and `r`, valid, and moves between registers that the block
    // names as clobbered.
    #[cfg(target_arch = "arm")]
    unsafe {
        core::arch::asm!(
            "ldr r2, [r0]",
            "ldr r3, [r1]",
            "ldr r0, [r0, #4]",
            "movs r1, r2",
            "movs r3, r0",
            inout("r0") a.as_ptr() => _,
            inout("r1") r as *const u32 => _,
            out("r2") _,
            out("r3") _,
            options(nostack, readonly),
        );
    }
    // SAFETY: as above.
    #[cfg(target_arch = "riscv32")]
    unsafe {
        core::arch::asm!(
            "lw t0, 0(a0)",
            "lw t1, 0(a1)",
            "lw t2, 4(a0)",
            "addi t3, t0, 0",
            "addi t4, t2, 0",
            in("a0") a.as_ptr(),
            in("a1") r as *const u32,
            out("t0") _,
            out("t1") _,
            out("t2") _,
            out("t3") _,
            out("t4") _,
            options(nostack, readonly, preserves_flags),
        );
    }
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

/// The same comparison of `a_len` bytes at `a` and `b_len` bytes at `b`, lengths that may differ:
/// the code of its verdict.
#[unsafe(no_mangle)]
pub extern "C" fn fault_eq_lengths(a: *const u8, a_len: usize, b: *const u8, b_len: usize) -> u32 {
    // SAFETY: the simulation passes `a_len` readable bytes at `a` and `b_len` at `b`.
    let (a, b) = unsafe {
        (
            core::slice::from_raw_parts(a, a_len),
            core::slice::from_raw_parts(b, b_len),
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
    let mut p = Permutation::<4>::identity();
    Permutation::random_into(&mut shuffle_words(r), &mut p);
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

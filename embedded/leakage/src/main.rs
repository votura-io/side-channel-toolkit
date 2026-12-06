//! Functions of `side_channel_toolkit::mask` and their unmasked twins, exported with the C ABI so
//! that the leakage simulation can call them by name. Each reads its secrets, shares and random
//! words through pointers, as a real program reads them from memory.

#![no_std]
#![no_main]

use side_channel_toolkit::{
    ct::Mask,
    fault,
    mask::{Arithmetic, Boolean},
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

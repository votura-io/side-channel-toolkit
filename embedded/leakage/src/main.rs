//! Functions of `side_channel_toolkit::mask` and their unmasked twins, exported with the C ABI so
//! that the leakage simulation can call them by name. Each reads its secrets, shares and random
//! words through pointers, as a real program reads them from memory.

#![no_std]
#![no_main]

use side_channel_toolkit::mask::Boolean;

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

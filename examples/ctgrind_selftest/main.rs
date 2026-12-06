//! The self-test of the `ctgrind` hooks and of the constant-time primitives of `ct`, which
//! `scripts/ctgrind-selftest.sh` runs under Valgrind's Memcheck: the cases `clean` and
//! `declassify` must run without a report, the cases `branch`, `address` and `register` must each
//! be reported, the cases `ct-clean` and `ct-leaky` check the primitives (`ct_cases`), and the
//! cases `mask-clean` and `mask-leaky` the masking gadgets (`mask_cases`).
//!
//! ```text
//! cargo build --release --features ctgrind,subtle,ctutils --example ctgrind_selftest
//! scripts/ctgrind-selftest.sh target/release/examples/ctgrind_selftest
//! ```
//!
//! Built for MemorySanitizer (`--cfg side_channel_toolkit_msan`), `scripts/msan-selftest.sh` runs
//! the same cases. A case that must be reported runs in a window where MemorySanitizer expects a
//! report (`__msan_set_expect_umr`) and ends the program if none came, and the case `teeth` puts
//! clean code in such a window, which must end the program.

use std::hint::black_box;

use side_channel_toolkit::ctgrind;

mod ct_cases;
mod mask_cases;

fn main() {
    let case = std::env::args().nth(1).unwrap_or_default();
    if !ctgrind::running_on_valgrind() && !ctgrind::MSAN {
        eprintln!("ctgrind_selftest: not under Valgrind, or built without the feature ctgrind");
        std::process::exit(2);
    }
    // A key that the compiler cannot know, marked as secret.
    let mut key = [0u8; 32];
    for (i, b) in key.iter_mut().enumerate() {
        *b = black_box(i as u8).wrapping_mul(37) ^ 0x5a;
    }
    ctgrind::secret(&mut key[..]);
    match case.as_str() {
        "clean" => clean(&key),
        "declassify" => declassified(&key),
        "branch" => expect_report("branch", || branch(&key)),
        "address" => expect_report("address", || address(&key)),
        "register" => expect_report("register", register),
        "ct-clean" => ct_cases::run(true),
        "ct-leaky" => ct_cases::run(false),
        "mask-clean" => mask_cases::clean(),
        "mask-leaky" => expect_report("mask-leaky", mask_cases::leaky),
        "teeth" if ctgrind::MSAN => expect_report("teeth: clean code", || clean(&key)),
        _ => {
            eprintln!(
                "usage: ctgrind_selftest \
                 clean|declassify|branch|address|register|ct-clean|ct-leaky|mask-clean|\
                 mask-leaky|teeth"
            );
            std::process::exit(2);
        }
    }
}

/// Runs `case`, which must be reported. Under Valgrind the script reads Memcheck's verdict. In a
/// MemorySanitizer build the case runs in a window where a report is expected, and the program
/// ends, naming the case, if none came.
pub(crate) fn expect_report(name: &str, case: impl FnOnce()) {
    #[cfg(side_channel_toolkit_msan)]
    {
        msan::expect_report(name, case);
    }
    #[cfg(not(side_channel_toolkit_msan))]
    {
        let _ = name;
        case();
    }
}

#[cfg(side_channel_toolkit_msan)]
mod msan {
    use std::sync::Mutex;

    // The interface of MemorySanitizer's runtime (`sanitizer/msan_interface.h`).
    unsafe extern "C" {
        fn __msan_set_expect_umr(expect_umr: i32);
        fn __msan_set_death_callback(callback: extern "C" fn());
    }

    /// The case in the window, for the message when the program ends.
    static CASE: Mutex<String> = Mutex::new(String::new());

    extern "C" fn on_death() {
        if let Ok(case) = CASE.lock() {
            if !case.is_empty() {
                eprintln!("ctgrind_selftest: MemorySanitizer reported nothing in {case}");
            }
        }
    }

    pub(crate) fn expect_report(name: &str, case: impl FnOnce()) {
        *CASE.lock().expect("the name of the case") = name.to_string();
        // SAFETY: the runtime keeps the callback and the flag, and the case runs between the
        // two calls, which is what the window is for.
        unsafe {
            __msan_set_death_callback(on_death);
            __msan_set_expect_umr(1);
        }
        case();
        // SAFETY: as above. This ends the program if the case caused no report.
        unsafe { __msan_set_expect_umr(0) };
        CASE.lock().expect("the name of the case").clear();
    }
}

/// A branch on a value that was computed in a register and marked after: Memcheck must report
/// it, which it does only if the code uses the marked bytes and not a copy made before the mark.
#[inline(never)]
fn register() {
    let mut value = black_box(0x5au8).wrapping_mul(3);
    ctgrind::secret(&mut value);
    if value & 1 == 1 {
        black_box(1);
    } else {
        black_box(2);
    }
}

/// Arithmetic on the key with no branch or address that depends on it: no report.
///
/// The mask of the selection goes through `black_box`, so that the compiler cannot see that it
/// is 0 or all ones. Without it, rustc 1.100 on x86-64 compiled `b ^ (mask & (a ^ b))`, with `a`
/// and `b` in memory, to a conditional move between their addresses and a load from the one
/// selected, an address that depends on the key, which Memcheck rightly reported.
#[inline(never)]
fn clean(key: &[u8; 32]) {
    let mut acc = 0u8;
    for &b in key {
        acc |= b ^ 0x33;
    }
    let mask = black_box(0u64.wrapping_sub(u64::from(acc >> 7)));
    let (a, b) = (7u64, 9u64);
    black_box(b ^ (mask & (a ^ b)));
}

/// A branch on a value that the code marks as public: no report.
#[inline(never)]
fn declassified(key: &[u8; 32]) {
    let odd = key.iter().fold(0u8, |acc, &b| acc ^ b) & 1 == 1;
    if ctgrind::declassify(odd) {
        black_box(1);
    } else {
        black_box(2);
    }
}

/// A loop whose length depends on the key: Memcheck must report a conditional jump.
#[inline(never)]
fn branch(key: &[u8; 32]) {
    let mut acc = 0u64;
    for i in 0..(key[0] & 15) {
        acc = black_box(acc + u64::from(i));
    }
    black_box(acc);
}

/// A load at an address that depends on the key: Memcheck must report the use of an undefined
/// value as an address.
#[inline(never)]
fn address(key: &[u8; 32]) {
    let table: [u64; 256] = core::array::from_fn(|i| i as u64 * 3);
    let table = black_box(table);
    black_box(table[usize::from(key[1])]);
}

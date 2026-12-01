//! The self-test of the `ctgrind` hooks and of the constant-time primitives of `ct`, which
//! `scripts/ctgrind-selftest.sh` runs under Valgrind's Memcheck: the cases `clean` and
//! `declassify` must run without a report, the cases `branch`, `address` and `register` must each
//! be reported, and the cases `ct-clean` and `ct-leaky` check the primitives (`ct_cases`).
//!
//! ```text
//! cargo build --release --features ctgrind,subtle,ctutils --example ctgrind_selftest
//! scripts/ctgrind-selftest.sh target/release/examples/ctgrind_selftest
//! ```

use std::hint::black_box;

use side_channel_toolkit::ctgrind;

mod ct_cases;

fn main() {
    let case = std::env::args().nth(1).unwrap_or_default();
    if !ctgrind::running_on_valgrind() {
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
        "branch" => branch(&key),
        "address" => address(&key),
        "register" => register(),
        "ct-clean" => ct_cases::run(true),
        "ct-leaky" => ct_cases::run(false),
        _ => {
            eprintln!(
                "usage: ctgrind_selftest clean|declassify|branch|address|register|ct-clean|ct-leaky"
            );
            std::process::exit(2);
        }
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

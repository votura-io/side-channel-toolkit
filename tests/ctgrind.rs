//! Outside Valgrind the hooks change nothing, with or without the feature `ctgrind`. With it,
//! on x86-64, AArch64, x86, RISC-V 64, s390x, PowerPC 64 and 32-bit Arm Linux, this runs
//! Valgrind's client requests natively, where they must do nothing. CI runs it on the last five
//! under QEMU.

use side_channel_toolkit::ctgrind::{self, Plain};

#[test]
fn the_hooks_leave_values_as_they_are() {
    let mut key = [3u8, 1, 4, 1, 5];
    ctgrind::secret(&mut key[..]);
    ctgrind::public(&mut key);
    assert_eq!(key, [3, 1, 4, 1, 5]);
    assert_eq!(ctgrind::declassify(0x1234_5678u32), 0x1234_5678);
    assert!(ctgrind::declassify(true));
    assert_eq!(ctgrind::declassify(-2.5f64), -2.5);
    let mut text = String::from("a string");
    ctgrind::secret(text.as_mut_str());
    assert_eq!(text, "a string");
    let mut nested = [[1u64; 2]; 3];
    ctgrind::secret(&mut nested);
    assert_eq!(nested, [[1; 2]; 3]);
    ctgrind::secret(&mut core::num::Wrapping(5u16));
    ctgrind::secret(&mut [0u8; 0][..]);
}

#[test]
fn outside_valgrind_the_requests_say_so() {
    assert!(!ctgrind::running_on_valgrind());
    assert_eq!(ctgrind::error_count(), 0);
    assert_eq!(
        ctgrind::ENABLED,
        cfg!(all(
            feature = "ctgrind",
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "s390x",
                target_arch = "powerpc64",
                all(target_arch = "arm", target_os = "linux"),
            )
        ))
    );
    assert_eq!(ctgrind::MSAN, cfg!(side_channel_toolkit_msan));
}

/// The requests return their default outside Valgrind, many times over, so that a sequence that
/// changed a register it should not would show in the values around it.
#[test]
fn the_requests_keep_the_registers_around_them() {
    let mut acc = 0u64;
    for i in 0..1000u64 {
        let mut x = [i as u8; 3];
        ctgrind::secret(&mut x);
        acc = acc.wrapping_mul(31).wrapping_add(u64::from(x[0]) + i);
        assert!(!ctgrind::running_on_valgrind());
        ctgrind::public(&mut x);
        assert_eq!(x, [i as u8; 3]);
    }
    let expected = (0..1000u64).fold(0u64, |acc, i| {
        acc.wrapping_mul(31).wrapping_add(u64::from(i as u8) + i)
    });
    assert_eq!(acc, expected);
}

/// A type of the caller's whose bytes are all values can be marked.
#[test]
fn a_plain_type_of_the_callers() {
    #[derive(Clone, Copy, PartialEq, Debug)]
    struct Pair {
        a: u64,
        b: u32,
    }
    impl Plain for Pair {}
    let mut p = Pair { a: 1, b: 2 };
    ctgrind::secret(&mut p);
    assert_eq!(ctgrind::declassify(p), Pair { a: 1, b: 2 });
}

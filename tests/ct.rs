//! The primitives of `ct` against Rust's own operators: every pair of 8-bit values, edge values and
//! random ones for the wider types, slices of every length up to a bound, and conditions other than
//! 0 and 1, which every back end must read the same way.

use core::fmt::Debug;

use side_channel_toolkit::ct::{self, Mask, Word};

/// SplitMix64: inputs that look random and are the same in every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn wide(&mut self) -> u128 {
        (u128::from(self.next()) << 64) | u128::from(self.next())
    }
}

/// Every operation on one pair, against Rust's operators.
fn check_pair<T: Word + PartialOrd + Debug>(a: T, b: T) {
    assert_eq!(Mask::eq(a, b).declassify(), a == b, "eq {a:?} {b:?}");
    assert_eq!(Mask::ne(a, b).declassify(), a != b, "ne {a:?} {b:?}");
    assert_eq!(Mask::lt(a, b).declassify(), a < b, "lt {a:?} {b:?}");
    assert_eq!(Mask::le(a, b).declassify(), a <= b, "le {a:?} {b:?}");
    assert_eq!(Mask::gt(a, b).declassify(), a > b, "gt {a:?} {b:?}");
    assert_eq!(Mask::ge(a, b).declassify(), a >= b, "ge {a:?} {b:?}");

    let below = Mask::lt(a, b);
    assert_eq!(
        below.select(a, b),
        if a < b { a } else { b },
        "select {a:?} {b:?}"
    );
    let mut dst = a;
    below.assign(&mut dst, b);
    assert_eq!(dst, if a < b { b } else { a }, "assign {a:?} {b:?}");
    let (mut x, mut y) = (a, b);
    below.swap(&mut x, &mut y);
    assert_eq!(
        (x, y),
        if a < b { (b, a) } else { (a, b) },
        "swap {a:?} {b:?}"
    );
}

/// The operations on one value.
fn check_one<T: Word + PartialOrd + Debug>(x: T, zero: T, one: T) {
    assert_eq!(Mask::nonzero(x).declassify(), x != zero, "nonzero {x:?}");
    assert_eq!(Mask::lsb(x).declassify(), x & one == one, "lsb {x:?}");
    assert_eq!(Mask::TRUE.select(x, zero), x);
    assert_eq!(Mask::FALSE.select(x, zero), zero);
    assert_eq!(
        Mask::nonzero(x).select(one, zero),
        if x != zero { one } else { zero }
    );
}

#[test]
fn every_pair_of_8_bit_values() {
    for a in 0..=u8::MAX {
        check_one(a, 0, 1);
        check_one(a as i8, 0, 1);
        for b in 0..=u8::MAX {
            check_pair(a, b);
            check_pair(a as i8, b as i8);
        }
    }
}

macro_rules! wide {
    ($($name:ident: $t:ty;)*) => {$(
        #[test]
        fn $name() {
            let mut rng = Rng(<$t>::BITS.into());
            let mut values: Vec<$t> = vec![0, 1, 2, 3, <$t>::MAX, <$t>::MAX - 1, <$t>::MIN, <$t>::MIN + 1];
            for k in 0..<$t>::BITS {
                let p = (1 as $t) << k;
                values.extend([p, p.wrapping_sub(1), p.wrapping_add(1), !p]);
            }
            for _ in 0..64 {
                let r = rng.wide() as $t;
                values.extend([r, r.wrapping_add(1), r.wrapping_sub(1)]);
            }
            for &a in &values {
                check_one(a, 0, 1);
                for &b in &values {
                    check_pair(a, b);
                }
            }
        }
    )*};
}

wide! {
    pairs_of_u16: u16;
    pairs_of_u32: u32;
    pairs_of_u64: u64;
    pairs_of_u128: u128;
    pairs_of_usize: usize;
    pairs_of_i16: i16;
    pairs_of_i32: i32;
    pairs_of_i64: i64;
    pairs_of_i128: i128;
    pairs_of_isize: isize;
}

/// Raw conditions other than 0 and 1 enter through named rules, which read them the same way on
/// every back end. A condition of 2 selects the first value whole, where mask arithmetic on the
/// raw condition would mix the two (0x55 ^ (0xfe & (0xaa ^ 0x55)) is 0xab).
#[test]
fn conditions_other_than_0_and_1() {
    for c in [1u8, 2, 3, 0x40, 0x7f, 0x80, 0xfe, 0xff] {
        assert!(Mask::nonzero(c).declassify(), "{c}");
        assert_eq!(Mask::nonzero(c).select(0xaau8, 0x55), 0xaa, "{c}");
        assert_eq!(Mask::nonzero(c as i8).select(-1i8, 1), -1, "{c}");
        assert_eq!(Mask::lsb(c).declassify(), c & 1 == 1, "{c}");
    }
    assert_eq!(Mask::nonzero(0u8).select(0xaau8, 0x55), 0x55);
    for c in [2u128, 1 << 63, 1 << 64, 1 << 127, u128::MAX] {
        assert!(Mask::nonzero(c).declassify(), "{c:#x}");
        assert_eq!(Mask::nonzero(c).select(u128::MAX, 0), u128::MAX, "{c:#x}");
    }
    assert!(Mask::nonzero(usize::MAX).declassify());
    assert!(Mask::nonzero(isize::MIN).declassify());
}

#[test]
fn masks_combine_as_booleans() {
    for p in [false, true] {
        for q in [false, true] {
            let (m, n) = (Mask::from_bool(p), Mask::from_bool(q));
            assert_eq!((m & n).declassify(), p & q);
            assert_eq!((m | n).declassify(), p | q);
            assert_eq!((m ^ n).declassify(), p ^ q);
            assert_eq!((!m).declassify(), !p);
            let mut k = m;
            k &= n;
            assert_eq!(k.declassify(), p & q);
            let mut k = m;
            k |= n;
            assert_eq!(k.declassify(), p | q);
            let mut k = m;
            k ^= n;
            assert_eq!(k.declassify(), p ^ q);
        }
    }
    assert!(Mask::TRUE.declassify());
    assert!(!Mask::FALSE.declassify());
    assert!(!Mask::default().declassify());
}

#[test]
fn a_mask_does_not_show_itself() {
    assert_eq!(format!("{:?}", Mask::TRUE), "Mask(<redacted>)");
    assert_eq!(format!("{:?}", Mask::FALSE), "Mask(<redacted>)");
}

/// The order of slices is the order of Rust's slices, with equal elements and prefixes common: a
/// small alphabet and every pair of lengths up to 9.
#[test]
fn slices_compare_as_rust_slices() {
    fn check<T: Word + Ord + Debug>(a: &[T], b: &[T]) {
        assert_eq!(Mask::eq_slices(a, b).declassify(), a == b, "eq {a:?} {b:?}");
        assert_eq!(Mask::lt_slices(a, b).declassify(), a < b, "lt {a:?} {b:?}");
        assert_eq!(Mask::le_slices(a, b).declassify(), a <= b, "le {a:?} {b:?}");
        assert_eq!(Mask::gt_slices(a, b).declassify(), a > b, "gt {a:?} {b:?}");
        assert_eq!(Mask::ge_slices(a, b).declassify(), a >= b, "ge {a:?} {b:?}");
    }
    let mut rng = Rng(9);
    for len_a in 0..10 {
        for len_b in 0..10 {
            for _ in 0..40 {
                let a: Vec<u8> = (0..len_a).map(|_| (rng.next() % 3) as u8).collect();
                let b: Vec<u8> = (0..len_b).map(|_| (rng.next() % 3) as u8).collect();
                check(&a, &b);
                let a: Vec<i32> = a.iter().map(|&x| i32::from(x) - 1).collect();
                let b: Vec<i32> = b.iter().map(|&x| i32::from(x) - 1).collect();
                check(&a, &b);
                let a: Vec<u128> = a.iter().map(|&x| (x as u128) << 100).collect();
                let b: Vec<u128> = b.iter().map(|&x| (x as u128) << 100).collect();
                check(&a, &b);
            }
        }
    }
    let long: Vec<u64> = (0..1000).collect();
    let mut other = long.clone();
    check(&long, &other);
    other[999] = 0;
    check(&long, &other);
    other[0] = 1;
    check(&long, &other);
}

#[test]
fn slices_assign_and_swap() {
    let a: Vec<u16> = (0..37).collect();
    let b: Vec<u16> = (100..137).collect();
    let mut dst = a.clone();
    Mask::FALSE.assign_slice(&mut dst, &b);
    assert_eq!(dst, a);
    Mask::TRUE.assign_slice(&mut dst, &b);
    assert_eq!(dst, b);
    let (mut x, mut y) = (a.clone(), b.clone());
    Mask::FALSE.swap_slices(&mut x, &mut y);
    assert_eq!((&x, &y), (&a, &b));
    Mask::TRUE.swap_slices(&mut x, &mut y);
    assert_eq!((&x, &y), (&b, &a));
    Mask::TRUE.assign_slice::<u8>(&mut [], &[]);
}

#[test]
#[should_panic(expected = "assign_slice: the slices differ in length")]
fn assign_slice_refuses_slices_of_different_lengths() {
    Mask::TRUE.assign_slice(&mut [0u8; 3], &[1, 2]);
}

#[test]
#[should_panic(expected = "swap_slices: the slices differ in length")]
fn swap_slices_refuses_slices_of_different_lengths() {
    Mask::TRUE.swap_slices(&mut [0u8; 3], &mut [1, 2]);
}

#[test]
fn lookup_reads_the_entry_at_the_index() {
    let table: Vec<u64> = (0..37).map(|i| i * 1000 + 7).collect();
    for (i, &entry) in table.iter().enumerate() {
        assert_eq!(ct::lookup(&table, i), entry);
    }
    assert_eq!(ct::lookup(&table, table.len()), 0);
    assert_eq!(ct::lookup(&table, usize::MAX), 0);
    assert_eq!(ct::lookup::<u8>(&[], 0), 0);
    let signed = [-5i8, -1, 0, 7];
    assert_eq!(ct::lookup(&signed, 1), -1);
}

#[test]
fn lookup_into_copies_a_row() {
    let rows: [[u32; 5]; 9] =
        core::array::from_fn(|r| core::array::from_fn(|c| (r * 10 + c) as u32));
    let mut out = [0u32; 5];
    for (r, row) in rows.iter().enumerate() {
        ct::lookup_into(rows.as_flattened(), r, &mut out);
        assert_eq!(&out, row);
    }
    ct::lookup_into(rows.as_flattened(), rows.len(), &mut out);
    assert_eq!(out, [0; 5]);
    ct::lookup_into::<u32>(&[1, 2, 3], 0, &mut []);
}

#[test]
#[should_panic(expected = "lookup_into: the table does not hold whole rows")]
fn lookup_into_refuses_a_partial_row() {
    ct::lookup_into(&[1u8, 2, 3], 0, &mut [0u8; 2]);
}

#[test]
fn the_back_end_is_the_expected_one() {
    let expected = if cfg!(any(
        miri,
        side_channel_toolkit_portable,
        side_channel_toolkit_msan
    )) {
        "portable"
    } else if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else if cfg!(target_arch = "arm") {
        "arm"
    } else if cfg!(any(target_arch = "riscv32", target_arch = "riscv64")) {
        "riscv"
    } else {
        "portable"
    };
    assert_eq!(ct::BACKEND, expected);
}

#[cfg(feature = "subtle")]
#[test]
fn subtle_choices_convert_both_ways() {
    for b in [0u8, 1] {
        let m = Mask::from(subtle::Choice::from(b));
        assert_eq!(m.declassify(), b == 1);
        assert_eq!(subtle::Choice::from(m).unwrap_u8(), b);
    }
    assert_eq!(subtle::Choice::from(Mask::TRUE).unwrap_u8(), 1);
    assert_eq!(subtle::Choice::from(Mask::FALSE).unwrap_u8(), 0);
}

/// `subtle` checks that a `Choice` holds 0 or 1 only in debug builds, so a release build can hand
/// over 2, which the conversion reads as true.
#[cfg(all(feature = "subtle", not(debug_assertions)))]
#[test]
fn a_subtle_choice_of_2_is_true() {
    let m = Mask::from(subtle::Choice::from(2));
    assert!(m.declassify());
    assert_eq!(m.select(0xaau8, 0x55), 0xaa);
}

#[cfg(feature = "ctutils")]
#[test]
fn ctutils_choices_convert_both_ways() {
    assert!(Mask::from(ctutils::Choice::TRUE).declassify());
    assert!(!Mask::from(ctutils::Choice::FALSE).declassify());
    assert_eq!(ctutils::Choice::from(Mask::TRUE).to_u8(), 1);
    assert_eq!(ctutils::Choice::from(Mask::FALSE).to_u8(), 0);
}

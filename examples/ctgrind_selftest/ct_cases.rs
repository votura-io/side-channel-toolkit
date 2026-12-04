//! The cases of the constant-time primitives of `side_channel_toolkit::ct`.
//!
//! `ct-clean` runs every primitive, on every integer type, on secret inputs, and Memcheck must
//! report nothing. `ct-leaky` runs a leaky twin of each, a variable-time version of the same
//! operation on the same kind of secrets, and Memcheck must report every one, which shows that the
//! clean run would see a leak in that place. The self-test counts Memcheck's errors before and after
//! each case (`ctgrind::error_count`), so that a report is tied to its case without reading
//! Valgrind's log. Each twin is a function of its own and runs once, so the count grows for it even
//! if Valgrind does not count a repeat of an error again. In a MemorySanitizer build each twin runs
//! in a window where a report is expected instead (`crate::expect_report`).

use std::any::type_name;
use std::fmt::Debug;
use std::hint::black_box;

use side_channel_toolkit::ct::{self, Mask, Word};
use side_channel_toolkit::ctgrind::{self, Plain};

/// Patterns that the values of the cases come from, truncated to each type.
const A: u128 = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210;
const B: u128 = 0xf0e1_d2c3_b4a5_9687_7869_5a4b_3c2d_1e0f;

/// The integer types of the primitives.
trait Int: Word + Plain + PartialOrd + Debug + 'static {
    /// `pattern`, truncated to the type.
    fn of(pattern: u128) -> Self;
}

macro_rules! int {
    ($($t:ty),*) => {$(
        impl Int for $t {
            fn of(pattern: u128) -> Self {
                pattern as $t
            }
        }
    )*};
}

int!(
    u8, u16, u32, u64, u128, usize, i8, i16, i32, i64, i128, isize
);

/// `x`, unknown to the compiler and marked as secret.
fn secret<T: Plain>(x: T) -> T {
    let mut x = black_box(x);
    ctgrind::secret(&mut x);
    x
}

/// A copy of `values`, marked as secret.
fn secrets<T: Int>(values: &[T]) -> Vec<T> {
    let mut copy = values.to_vec();
    ctgrind::secret(&mut copy[..]);
    copy
}

/// The cases of a run and those that failed.
struct Run {
    clean: bool,
    cases: usize,
    failed: usize,
}

impl Run {
    /// Runs `case` and checks the reports that it caused: none in the clean run, at least one in
    /// the leaky run.
    fn case(&mut self, op: &str, ty: &str, case: impl FnOnce()) {
        if ctgrind::MSAN {
            // MemorySanitizer ends the program at a report in the clean run, and at a window
            // without one in the leaky run (`crate::expect_report`).
            self.cases += 1;
            if self.clean {
                case();
            } else {
                crate::expect_report(&format!("leaky {op} on {ty}"), case);
            }
            return;
        }
        let before = ctgrind::error_count();
        case();
        let reports = ctgrind::error_count().saturating_sub(before);
        self.cases += 1;
        if (reports == 0) != self.clean {
            self.failed += 1;
            let run = if self.clean { "clean" } else { "leaky" };
            println!("FAIL: {run} {op} on {ty}: {reports} reports");
        }
    }
}

/// Runs the clean cases or the leaky twins, prints a summary, and exits with status 1 if a case
/// failed.
pub(crate) fn run(clean: bool) {
    let mut run = Run {
        clean,
        cases: 0,
        failed: 0,
    };
    macro_rules! each_type {
        ($($f:ident),*) => {$(
            $f::<u8>(&mut run);
            $f::<u16>(&mut run);
            $f::<u32>(&mut run);
            $f::<u64>(&mut run);
            $f::<u128>(&mut run);
            $f::<usize>(&mut run);
            $f::<i8>(&mut run);
            $f::<i16>(&mut run);
            $f::<i32>(&mut run);
            $f::<i64>(&mut run);
            $f::<i128>(&mut run);
            $f::<isize>(&mut run);
        )*};
    }
    if clean {
        each_type!(clean_scalars, clean_slices, clean_tables);
        clean_masks(&mut run);
    } else {
        each_type!(leaky_scalars, leaky_slices, leaky_tables);
        leaky_masks(&mut run);
    }
    let kind = if clean { "clean" } else { "leaky" };
    println!(
        "{kind}: {} cases on the back end {}, {} failed",
        run.cases,
        ct::BACKEND,
        run.failed
    );
    if run.failed > 0 {
        std::process::exit(1);
    }
}

fn clean_scalars<T: Int>(run: &mut Run) {
    let ty = type_name::<T>();
    let zero = T::of(0);
    for (a, b) in [
        (T::of(A), T::of(B)),
        (T::of(B), T::of(B)),
        (T::of(2), T::of(A)),
    ] {
        run.case("nonzero", ty, || {
            assert_eq!(clean::nonzero(secret(a)).declassify(), a != zero);
        });
        run.case("lsb", ty, || {
            assert_eq!(clean::lsb(secret(a)).declassify(), a & T::of(1) != zero);
        });
        run.case("eq", ty, || {
            assert_eq!(clean::eq(secret(a), secret(b)).declassify(), a == b);
        });
        run.case("ne", ty, || {
            assert_eq!(clean::ne(secret(a), secret(b)).declassify(), a != b);
        });
        run.case("lt", ty, || {
            assert_eq!(clean::lt(secret(a), secret(b)).declassify(), a < b);
        });
        run.case("le", ty, || {
            assert_eq!(clean::le(secret(a), secret(b)).declassify(), a <= b);
        });
        run.case("gt", ty, || {
            assert_eq!(clean::gt(secret(a), secret(b)).declassify(), a > b);
        });
        run.case("ge", ty, || {
            assert_eq!(clean::ge(secret(a), secret(b)).declassify(), a >= b);
        });
        let (below, m) = (a < b, Mask::lt(a, b));
        run.case("select", ty, || {
            let got = clean::select(secret(m), secret(a), secret(b));
            assert_eq!(ctgrind::declassify(got), if below { a } else { b });
        });
        run.case("assign", ty, || {
            let mut dst = secret(a);
            clean::assign(secret(m), &mut dst, secret(b));
            assert_eq!(ctgrind::declassify(dst), if below { b } else { a });
        });
        run.case("swap", ty, || {
            let (mut x, mut y) = (secret(a), secret(b));
            clean::swap(secret(m), &mut x, &mut y);
            let got = (ctgrind::declassify(x), ctgrind::declassify(y));
            assert_eq!(got, if below { (b, a) } else { (a, b) });
        });
    }
}

fn clean_slices<T: Int>(run: &mut Run) {
    let ty = type_name::<T>();
    // Lengths that reach the scalar ends and the vector middles of the compiled loops.
    for len in [1u32, 7, 16, 33] {
        let a: Vec<T> = (0..len).map(|i| T::of(A.rotate_left(8 * i))).collect();
        let mut b = a.clone();
        b[len as usize / 2] = T::of(B);
        for (x, y) in [(&a, &b), (&a, &a), (&b, &a), (&a, &a[1..].to_vec())] {
            run.case("eq_slices", ty, || {
                let got = clean::eq_slices(&secrets(x), &secrets(y));
                assert_eq!(got.declassify(), x == y);
            });
            run.case("lt_slices", ty, || {
                let got = clean::lt_slices(&secrets(x), &secrets(y));
                assert_eq!(got.declassify(), x < y);
            });
            run.case("le_slices", ty, || {
                let got = clean::le_slices(&secrets(x), &secrets(y));
                assert_eq!(got.declassify(), x <= y);
            });
            run.case("gt_slices", ty, || {
                let got = clean::gt_slices(&secrets(x), &secrets(y));
                assert_eq!(got.declassify(), x > y);
            });
            run.case("ge_slices", ty, || {
                let got = clean::ge_slices(&secrets(x), &secrets(y));
                assert_eq!(got.declassify(), x >= y);
            });
        }
        for (m, holds) in [(Mask::TRUE, true), (Mask::FALSE, false)] {
            run.case("assign_slice", ty, || {
                let mut dst = secrets(&a);
                clean::assign_slice(secret(m), &mut dst, &secrets(&b));
                ctgrind::public(&mut dst[..]);
                assert_eq!(&dst, if holds { &b } else { &a });
            });
            run.case("swap_slices", ty, || {
                let (mut x, mut y) = (secrets(&a), secrets(&b));
                clean::swap_slices(secret(m), &mut x, &mut y);
                ctgrind::public(&mut x[..]);
                ctgrind::public(&mut y[..]);
                assert_eq!((&x, &y), if holds { (&b, &a) } else { (&a, &b) });
            });
        }
    }
}

fn clean_tables<T: Int>(run: &mut Run) {
    let ty = type_name::<T>();
    let table: Vec<T> = (0..37).map(|i| T::of(A.rotate_left(3 * i))).collect();
    for index in [0usize, 11, 36, 37] {
        run.case("lookup", ty, || {
            let got = clean::lookup(&secrets(&table), secret(index));
            let expected = table.get(index).copied().unwrap_or(T::of(0));
            assert_eq!(ctgrind::declassify(got), expected);
        });
    }
    let width = 5;
    for index in [0usize, 4, 6, 7] {
        run.case("lookup_into", ty, || {
            let mut out = vec![T::of(B); width];
            clean::lookup_into(&secrets(&table[..35]), secret(index), &mut out);
            ctgrind::public(&mut out[..]);
            let expected = match table[..35].get(index * width..(index + 1) * width) {
                Some(row) => row.to_vec(),
                None => vec![T::of(0); width],
            };
            assert_eq!(out, expected);
        });
    }
}

fn clean_masks(run: &mut Run) {
    for (p, q) in [(false, true), (true, true), (true, false)] {
        run.case("from_bool", "bool", || {
            assert_eq!(clean::from_bool(secret(p)).declassify(), p);
        });
        run.case("and, or, xor and not", "Mask", || {
            let got = clean::combine(secret(Mask::from_bool(p)), secret(Mask::from_bool(q)));
            assert_eq!(got.declassify(), (p & q) | (p ^ !q));
        });
        run.case("a branch on declassify", "Mask", || {
            clean::declassified(secret(Mask::from_bool(p)));
        });
    }
    #[cfg(feature = "subtle")]
    for v in [0u8, 1] {
        run.case("from subtle::Choice", "Mask", || {
            let got = clean::from_subtle(subtle::Choice::from(secret(v)));
            assert_eq!(got.declassify(), v == 1);
        });
        run.case("into subtle::Choice", "Mask", || {
            let got = clean::into_subtle(secret(Mask::from_bool(v == 1)));
            assert_eq!(ctgrind::declassify(got.unwrap_u8()), v);
        });
    }
    #[cfg(feature = "ctutils")]
    for v in [0u8, 1] {
        run.case("from ctutils::Choice", "Mask", || {
            let got = clean::from_ctutils(ctutils::Choice::from_u8_lsb(secret(v)));
            assert_eq!(got.declassify(), v == 1);
        });
        run.case("into ctutils::Choice", "Mask", || {
            let got = clean::into_ctutils(secret(Mask::from_bool(v == 1)));
            assert_eq!(ctgrind::declassify(got.to_u8()), v);
        });
    }
}

fn leaky_scalars<T: Int>(run: &mut Run) {
    let ty = type_name::<T>();
    let (a, b, c) = (T::of(A), T::of(B), T::of(2));
    run.case("nonzero", ty, || leaky::nonzero(secret(a)));
    run.case("lsb", ty, || leaky::lsb(secret(a)));
    run.case("eq", ty, || leaky::eq(secret(a), secret(b)));
    run.case("ne", ty, || leaky::ne(secret(a), secret(b)));
    run.case("lt", ty, || leaky::lt(secret(a), secret(b)));
    run.case("le", ty, || leaky::le(secret(a), secret(b)));
    run.case("gt", ty, || leaky::gt(secret(a), secret(b)));
    run.case("ge", ty, || leaky::ge(secret(a), secret(b)));
    run.case("select", ty, || {
        black_box(leaky::select(secret(c), secret(a), secret(b)));
    });
    run.case("assign", ty, || {
        let mut dst = secret(a);
        leaky::assign(secret(c), &mut dst, secret(b));
        black_box(dst);
    });
    run.case("swap", ty, || {
        let (mut x, mut y) = (secret(a), secret(b));
        leaky::swap(secret(c), &mut x, &mut y);
        black_box((x, y));
    });
}

fn leaky_slices<T: Int>(run: &mut Run) {
    let ty = type_name::<T>();
    let a: Vec<T> = (0..7).map(|i| T::of(A.rotate_left(8 * i))).collect();
    let mut b = a.clone();
    b[3] = T::of(B);
    run.case("eq_slices", ty, || {
        leaky::eq_slices(&secrets(&a), &secrets(&b))
    });
    run.case("lt_slices", ty, || {
        leaky::lt_slices(&secrets(&a), &secrets(&b))
    });
    run.case("le_slices", ty, || {
        leaky::le_slices(&secrets(&a), &secrets(&b))
    });
    run.case("gt_slices", ty, || {
        leaky::gt_slices(&secrets(&a), &secrets(&b))
    });
    run.case("ge_slices", ty, || {
        leaky::ge_slices(&secrets(&a), &secrets(&b))
    });
    run.case("assign_slice", ty, || {
        let mut dst = secrets(&a);
        leaky::assign_slice(secret(T::of(2)), &mut dst, &secrets(&b));
        black_box(&dst);
    });
    run.case("swap_slices", ty, || {
        let (mut x, mut y) = (secrets(&a), secrets(&b));
        leaky::swap_slices(secret(T::of(2)), &mut x, &mut y);
        black_box((&x, &y));
    });
}

fn leaky_tables<T: Int>(run: &mut Run) {
    let ty = type_name::<T>();
    let table: Vec<T> = (0..35).map(|i| T::of(A.rotate_left(3 * i))).collect();
    run.case("lookup", ty, || {
        black_box(leaky::lookup(&secrets(&table), secret(11)));
    });
    run.case("lookup_into", ty, || {
        let mut out = vec![T::of(0); 5];
        leaky::lookup_into(&secrets(&table), secret(4), &mut out);
        black_box(&out);
    });
}

fn leaky_masks(run: &mut Run) {
    run.case("from_bool", "bool", || leaky::from_bool(secret(true)));
    run.case("and, or, xor and not", "Mask", || {
        leaky::combine(secret(true), secret(false));
    });
    run.case("a branch on declassify", "Mask", || {
        leaky::undeclassified(secret(true));
    });
    #[cfg(feature = "subtle")]
    {
        run.case("from subtle::Choice", "Mask", || {
            leaky::from_subtle(subtle::Choice::from(secret(1u8)));
        });
        run.case("into subtle::Choice", "Mask", || {
            leaky::into_subtle(secret(Mask::TRUE));
        });
    }
    #[cfg(feature = "ctutils")]
    {
        run.case("from ctutils::Choice", "Mask", || {
            leaky::from_ctutils(ctutils::Choice::from_u8_lsb(secret(1u8)));
        });
        run.case("into ctutils::Choice", "Mask", || {
            leaky::into_ctutils(secret(Mask::TRUE));
        });
    }
}

/// Each primitive in a function of its own, which the compiler compiles as it would for a caller
/// that it cannot see into.
mod clean {
    use super::{Mask, Word, black_box, ct};

    #[inline(never)]
    pub(super) fn nonzero<T: Word>(x: T) -> Mask {
        Mask::nonzero(x)
    }

    #[inline(never)]
    pub(super) fn lsb<T: Word>(x: T) -> Mask {
        Mask::lsb(x)
    }

    #[inline(never)]
    pub(super) fn eq<T: Word>(a: T, b: T) -> Mask {
        Mask::eq(a, b)
    }

    #[inline(never)]
    pub(super) fn ne<T: Word>(a: T, b: T) -> Mask {
        Mask::ne(a, b)
    }

    #[inline(never)]
    pub(super) fn lt<T: Word>(a: T, b: T) -> Mask {
        Mask::lt(a, b)
    }

    #[inline(never)]
    pub(super) fn le<T: Word>(a: T, b: T) -> Mask {
        Mask::le(a, b)
    }

    #[inline(never)]
    pub(super) fn gt<T: Word>(a: T, b: T) -> Mask {
        Mask::gt(a, b)
    }

    #[inline(never)]
    pub(super) fn ge<T: Word>(a: T, b: T) -> Mask {
        Mask::ge(a, b)
    }

    #[inline(never)]
    pub(super) fn select<T: Word>(m: Mask, a: T, b: T) -> T {
        m.select(a, b)
    }

    #[inline(never)]
    pub(super) fn assign<T: Word>(m: Mask, dst: &mut T, src: T) {
        m.assign(dst, src);
    }

    #[inline(never)]
    pub(super) fn swap<T: Word>(m: Mask, a: &mut T, b: &mut T) {
        m.swap(a, b);
    }

    #[inline(never)]
    pub(super) fn eq_slices<T: Word>(a: &[T], b: &[T]) -> Mask {
        Mask::eq_slices(a, b)
    }

    #[inline(never)]
    pub(super) fn lt_slices<T: Word>(a: &[T], b: &[T]) -> Mask {
        Mask::lt_slices(a, b)
    }

    #[inline(never)]
    pub(super) fn le_slices<T: Word>(a: &[T], b: &[T]) -> Mask {
        Mask::le_slices(a, b)
    }

    #[inline(never)]
    pub(super) fn gt_slices<T: Word>(a: &[T], b: &[T]) -> Mask {
        Mask::gt_slices(a, b)
    }

    #[inline(never)]
    pub(super) fn ge_slices<T: Word>(a: &[T], b: &[T]) -> Mask {
        Mask::ge_slices(a, b)
    }

    #[inline(never)]
    pub(super) fn assign_slice<T: Word>(m: Mask, dst: &mut [T], src: &[T]) {
        m.assign_slice(dst, src);
    }

    #[inline(never)]
    pub(super) fn swap_slices<T: Word>(m: Mask, a: &mut [T], b: &mut [T]) {
        m.swap_slices(a, b);
    }

    #[inline(never)]
    pub(super) fn lookup<T: Word>(table: &[T], index: usize) -> T {
        ct::lookup(table, index)
    }

    #[inline(never)]
    pub(super) fn lookup_into<T: Word>(table: &[T], index: usize, out: &mut [T]) {
        ct::lookup_into(table, index, out);
    }

    #[inline(never)]
    pub(super) fn from_bool(condition: bool) -> Mask {
        Mask::from_bool(condition)
    }

    #[inline(never)]
    pub(super) fn combine(m: Mask, n: Mask) -> Mask {
        (m & n) | (m ^ !n)
    }

    /// A branch on a declassified mask, which Memcheck must not report.
    #[inline(never)]
    pub(super) fn declassified(m: Mask) {
        if m.declassify() {
            black_box(1u8);
        }
    }

    #[cfg(feature = "subtle")]
    #[inline(never)]
    pub(super) fn from_subtle(choice: subtle::Choice) -> Mask {
        Mask::from(choice)
    }

    #[cfg(feature = "subtle")]
    #[inline(never)]
    pub(super) fn into_subtle(m: Mask) -> subtle::Choice {
        m.into()
    }

    #[cfg(feature = "ctutils")]
    #[inline(never)]
    pub(super) fn from_ctutils(choice: ctutils::Choice) -> Mask {
        Mask::from(choice)
    }

    #[cfg(feature = "ctutils")]
    #[inline(never)]
    pub(super) fn into_ctutils(m: Mask) -> ctutils::Choice {
        m.into()
    }
}

/// The leaky twins: each decides with a branch, or reads at a secret address, where its primitive
/// does neither.
mod leaky {
    use super::{Int, Mask, black_box, type_name};

    /// The side effect of a taken branch. The compiler cannot run it on the other side, so it keeps
    /// the branch, and the name of the operation and of `T` keeps every twin apart, so that the
    /// compiler folds no two of them into one function.
    #[inline(always)]
    fn taken<T: 'static>(op: &'static str) {
        black_box((op, type_name::<T>()));
    }

    #[inline(never)]
    pub(super) fn nonzero<T: Int>(x: T) {
        if x != T::of(0) {
            taken::<T>("nonzero");
        }
    }

    #[inline(never)]
    pub(super) fn lsb<T: Int>(x: T) {
        if x & T::of(1) != T::of(0) {
            taken::<T>("lsb");
        }
    }

    #[inline(never)]
    pub(super) fn eq<T: Int>(a: T, b: T) {
        if a == b {
            taken::<T>("eq");
        }
    }

    #[inline(never)]
    pub(super) fn ne<T: Int>(a: T, b: T) {
        if a != b {
            taken::<T>("ne");
        }
    }

    #[inline(never)]
    pub(super) fn lt<T: Int>(a: T, b: T) {
        if a < b {
            taken::<T>("lt");
        }
    }

    #[inline(never)]
    pub(super) fn le<T: Int>(a: T, b: T) {
        if a <= b {
            taken::<T>("le");
        }
    }

    #[inline(never)]
    pub(super) fn gt<T: Int>(a: T, b: T) {
        if a > b {
            taken::<T>("gt");
        }
    }

    #[inline(never)]
    pub(super) fn ge<T: Int>(a: T, b: T) {
        if a >= b {
            taken::<T>("ge");
        }
    }

    #[inline(never)]
    pub(super) fn select<T: Int>(c: T, a: T, b: T) -> T {
        if c != T::of(0) {
            taken::<T>("select");
            a
        } else {
            b
        }
    }

    #[inline(never)]
    pub(super) fn assign<T: Int>(c: T, dst: &mut T, src: T) {
        if c != T::of(0) {
            taken::<T>("assign");
            *dst = src;
        }
    }

    #[inline(never)]
    pub(super) fn swap<T: Int>(c: T, a: &mut T, b: &mut T) {
        if c != T::of(0) {
            taken::<T>("swap");
            core::mem::swap(a, b);
        }
    }

    #[inline(never)]
    pub(super) fn eq_slices<T: Int>(a: &[T], b: &[T]) {
        for (x, y) in a.iter().zip(b) {
            if x != y {
                taken::<T>("eq_slices");
                return;
            }
        }
    }

    #[inline(never)]
    pub(super) fn lt_slices<T: Int>(a: &[T], b: &[T]) {
        for (x, y) in a.iter().zip(b) {
            if x != y {
                if x < y {
                    taken::<T>("lt_slices");
                }
                return;
            }
        }
    }

    #[inline(never)]
    pub(super) fn le_slices<T: Int>(a: &[T], b: &[T]) {
        for (x, y) in a.iter().zip(b) {
            if x != y {
                if x <= y {
                    taken::<T>("le_slices");
                }
                return;
            }
        }
    }

    #[inline(never)]
    pub(super) fn gt_slices<T: Int>(a: &[T], b: &[T]) {
        for (x, y) in a.iter().zip(b) {
            if x != y {
                if x > y {
                    taken::<T>("gt_slices");
                }
                return;
            }
        }
    }

    #[inline(never)]
    pub(super) fn ge_slices<T: Int>(a: &[T], b: &[T]) {
        for (x, y) in a.iter().zip(b) {
            if x != y {
                if x >= y {
                    taken::<T>("ge_slices");
                }
                return;
            }
        }
    }

    #[inline(never)]
    pub(super) fn assign_slice<T: Int>(c: T, dst: &mut [T], src: &[T]) {
        if c != T::of(0) {
            taken::<T>("assign_slice");
            dst.copy_from_slice(src);
        }
    }

    #[inline(never)]
    pub(super) fn swap_slices<T: Int>(c: T, a: &mut [T], b: &mut [T]) {
        if c != T::of(0) {
            taken::<T>("swap_slices");
            a.swap_with_slice(b);
        }
    }

    /// A read at the secret index, which also checks it against the length.
    #[inline(never)]
    pub(super) fn lookup<T: Int>(table: &[T], index: usize) -> T {
        taken::<T>("lookup");
        table[index]
    }

    /// A copy of the row at the secret index, whose bounds depend on it.
    #[inline(never)]
    pub(super) fn lookup_into<T: Int>(table: &[T], index: usize, out: &mut [T]) {
        taken::<T>("lookup_into");
        let width = out.len();
        out.copy_from_slice(&table[index * width..(index + 1) * width]);
    }

    #[inline(never)]
    pub(super) fn from_bool(condition: bool) {
        if condition {
            taken::<bool>("from_bool");
        }
    }

    #[inline(never)]
    pub(super) fn combine(p: bool, q: bool) {
        if (p & q) | (p ^ !q) {
            taken::<(bool, bool)>("combine");
        }
    }

    /// A branch on a secret condition that is not declassified.
    #[inline(never)]
    pub(super) fn undeclassified(condition: bool) {
        if condition {
            taken::<Mask>("declassify");
        }
    }

    #[cfg(feature = "subtle")]
    #[inline(never)]
    pub(super) fn from_subtle(choice: subtle::Choice) {
        if bool::from(choice) {
            taken::<subtle::Choice>("from subtle");
        }
    }

    #[cfg(feature = "subtle")]
    #[inline(never)]
    pub(super) fn into_subtle(m: Mask) {
        if bool::from(subtle::Choice::from(m)) {
            taken::<subtle::Choice>("into subtle");
        }
    }

    #[cfg(feature = "ctutils")]
    #[inline(never)]
    pub(super) fn from_ctutils(choice: ctutils::Choice) {
        if bool::from(choice) {
            taken::<ctutils::Choice>("from ctutils");
        }
    }

    #[cfg(feature = "ctutils")]
    #[inline(never)]
    pub(super) fn into_ctutils(m: Mask) {
        if bool::from(ctutils::Choice::from(m)) {
            taken::<ctutils::Choice>("into ctutils");
        }
    }
}

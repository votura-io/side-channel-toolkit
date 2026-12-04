//! Tests of `spec`: the clamped index on every pair of small values and at the edges of `usize`,
//! and the barrier, which must run where the processor has it.

use side_channel_toolkit::spec;

#[test]
fn the_index_is_kept_in_bounds() {
    for len in 0..70usize {
        for i in 0..80usize {
            let expected = if i < len { i } else { 0 };
            assert_eq!(spec::index(i, len), expected, "index({i}, {len})");
        }
    }
    let edges = [
        0,
        1,
        usize::MAX / 2,
        usize::MAX / 2 + 1,
        usize::MAX - 1,
        usize::MAX,
    ];
    for &i in &edges {
        for &len in &edges {
            let expected = if i < len { i } else { 0 };
            assert_eq!(spec::index(i, len), expected, "index({i}, {len})");
        }
    }
}

#[test]
fn the_barrier_runs() {
    let mut acc = 0u64;
    for i in 0..1000u64 {
        acc = acc.wrapping_add(i);
        spec::barrier();
    }
    assert_eq!(acc, 499_500);
    assert_eq!(
        spec::HAS_BARRIER,
        cfg!(any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            all(target_arch = "x86", target_feature = "sse2"),
        ))
    );
}

#[test]
fn a_guarded_access() {
    let table = [10u64, 20, 30];
    let get = |i: usize| (i < table.len()).then(|| table[spec::index(i, table.len())]);
    assert_eq!(get(0), Some(10));
    assert_eq!(get(2), Some(30));
    assert_eq!(get(3), None);
    assert_eq!(get(usize::MAX), None);
}

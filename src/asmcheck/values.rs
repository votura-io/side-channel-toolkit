//! Small sets of the values that registers and words of the stack may hold, the same for every
//! architecture: constants, and the counters and indices of loops with constant bounds, narrowed at
//! the conditional branches that test them. An index whose values the analysis knows makes an
//! address a few exact places on the stack, where an index of unknown value could point anywhere.

use std::collections::{BTreeMap, BTreeSet};
use std::vec::Vec;

/// The values that a register or a word may hold.
pub(super) type Values = BTreeSet<i64>;

/// The most values kept for a register or a word: with more the analysis knows none. The counter
/// of a loop of 128 passes, whose passes join, keeps its values, up to 0.2.4 those of 64.
pub(super) const MAX_VALUES: usize = 128;

/// The union of two sets of values, unless it grows too large to keep.
pub(super) fn join_values(a: &Values, b: &Values) -> Option<Values> {
    let union: Values = a.union(b).copied().collect();
    (union.len() <= MAX_VALUES).then_some(union)
}

/// Joins `other` into `values`: a register or word keeps values only where both paths know them.
pub(super) fn join_value_maps<K: Ord + Copy>(
    values: &mut BTreeMap<K, Values>,
    other: &BTreeMap<K, Values>,
) {
    *values = values
        .iter()
        .filter_map(|(k, v)| Some((*k, join_values(v, other.get(k)?)?)))
        .collect();
}

/// The one value of a set, if it holds exactly one.
pub(super) fn one(values: Option<&Values>) -> Option<i64> {
    values
        .filter(|v| v.len() == 1)
        .and_then(|v| v.first().copied())
}

/// A set of values of at most [`MAX_VALUES`], or `None`.
pub(super) fn fit(values: Values) -> Option<Values> {
    (values.len() <= MAX_VALUES).then_some(values)
}

/// `f` of each pair of values of `a` and `b`, unless there are too many pairs.
pub(super) fn pairs(a: &Values, b: &Values, f: impl Fn(i64, i64) -> i64) -> Option<Values> {
    if a.len() * b.len() > MAX_VALUES * 4 {
        return None;
    }
    fit(a
        .iter()
        .flat_map(|&x| b.iter().map(move |&y| (x, y)))
        .map(|(x, y)| f(x, y))
        .collect())
}

/// `v` as the low `size` bytes of a register hold it, zero-extended.
pub(super) fn truncate(v: i64, size: usize) -> i64 {
    match size {
        1 => i64::from(v as u8),
        2 => i64::from(v as u16),
        4 => i64::from(v as u32),
        _ => v,
    }
}

/// `v` as the low `size` bytes of a register hold it, sign-extended.
pub(super) fn sign_extend(v: i64, size: usize) -> i64 {
    match size {
        1 => i64::from(v as i8),
        2 => i64::from(v as i16),
        4 => i64::from(v as i32),
        _ => v,
    }
}

/// The registers that hold a copy of another register, while neither changed: each with the
/// register that it copied and the size of the copy, so that it holds `truncate(source, size)`.
pub(super) type Moves<K = u16> = BTreeMap<K, (K, usize)>;

/// Forgets the copies that `r` holds or that hold `r`, as `r` changes.
pub(super) fn forget_moves<K: Ord + Copy>(moves: &mut Moves<K>, r: K) {
    moves.retain(|&copy, &mut (source, _)| copy != r && source != r);
}

/// Narrows along `moves` after a branch narrowed the values of `loc`: a copy of `loc` keeps the
/// values of `loc` as the size of the copy holds them, the register that `loc` copied keeps the
/// values whose copy `loc` may hold, and so on from each register narrowed. The registers
/// narrowed, `loc` first, or `None` if one is left with no value, which only a path that the code
/// never takes can do.
pub(super) fn narrow_moves<K: Ord + Copy>(
    values: &mut BTreeMap<K, Values>,
    moves: &Moves<K>,
    loc: K,
) -> Option<Vec<K>> {
    let mut narrowed = Vec::from([loc]);
    let mut next = 0;
    while let Some(&r) = narrowed.get(next) {
        next += 1;
        let Some(held) = values.get(&r).cloned() else {
            continue;
        };
        for (&copy, &(source, size)) in moves {
            let (other, kept): (K, Values) = if source == r && !narrowed.contains(&copy) {
                let image: Values = held.iter().map(|&x| truncate(x, size)).collect();
                let kept = match values.get(&copy) {
                    Some(old) => old.intersection(&image).copied().collect(),
                    None => image,
                };
                (copy, kept)
            } else if copy == r && !narrowed.contains(&source) {
                let Some(old) = values.get(&source) else {
                    continue;
                };
                let kept = old
                    .iter()
                    .copied()
                    .filter(|&x| held.contains(&truncate(x, size)))
                    .collect();
                (source, kept)
            } else {
                continue;
            };
            if kept.is_empty() {
                return None;
            }
            values.insert(other, kept);
            narrowed.push(other);
        }
    }
    Some(narrowed)
}

/// The condition of a conditional branch on a comparison of a value `a` with `b`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Cond {
    Eq,
    Ne,
    /// Unsigned less than, and so on.
    Ult,
    Uge,
    Ugt,
    Ule,
    /// Signed less than, and so on.
    Slt,
    Sge,
    Sgt,
    Sle,
    /// The difference, or the value itself for a test, is negative or not.
    Neg,
    NonNeg,
}

impl Cond {
    /// Whether `a` and `b`, compared as `size` bytes, meet the condition.
    pub(super) fn holds(self, a: i64, b: i64, size: usize) -> bool {
        let (ua, ub) = (truncate(a, size) as u64, truncate(b, size) as u64);
        let (sa, sb) = (sign_extend(a, size), sign_extend(b, size));
        match self {
            Cond::Eq => ua == ub,
            Cond::Ne => ua != ub,
            Cond::Ult => ua < ub,
            Cond::Uge => ua >= ub,
            Cond::Ugt => ua > ub,
            Cond::Ule => ua <= ub,
            Cond::Slt => sa < sb,
            Cond::Sge => sa >= sb,
            Cond::Sgt => sa > sb,
            Cond::Sle => sa <= sb,
            Cond::Neg => sign_extend(a.wrapping_sub(b), size) < 0,
            Cond::NonNeg => sign_extend(a.wrapping_sub(b), size) >= 0,
        }
    }

    /// The condition with its operands swapped: `b ? a` for `a ? b`.
    pub(super) fn swapped(self) -> Option<Cond> {
        Some(match self {
            Cond::Eq | Cond::Ne => self,
            Cond::Ult => Cond::Ugt,
            Cond::Uge => Cond::Ule,
            Cond::Ugt => Cond::Ult,
            Cond::Ule => Cond::Uge,
            Cond::Slt => Cond::Sgt,
            Cond::Sge => Cond::Sle,
            Cond::Sgt => Cond::Slt,
            Cond::Sle => Cond::Sge,
            Cond::Neg | Cond::NonNeg => return None,
        })
    }
}

/// What the flags hold, or what a branch compares: the value of `loc` plus `delta` with the
/// constant `c`, as `size` bytes. For a test, the AND of the value with `c` with 0. With
/// `zero_only`, the flags of a result rather than of a comparison, which only the conditions on
/// zero and on the sign read rightly. With `swapped`, the constant came first, as in a comparison
/// of a bound of one value with a counter of several, so that a branch holds for the value as for
/// its condition swapped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Comparison<L> {
    pub(super) loc: L,
    pub(super) c: i64,
    pub(super) delta: i64,
    pub(super) size: usize,
    pub(super) test: bool,
    pub(super) zero_only: bool,
    pub(super) swapped: bool,
}

impl<L: Copy> Comparison<L> {
    /// A comparison of the value of `loc` with `c`.
    pub(super) fn with(loc: L, c: i64, size: usize) -> Self {
        Comparison {
            loc,
            c,
            delta: 0,
            size,
            test: false,
            zero_only: false,
            swapped: false,
        }
    }

    /// The values of `values` that let a branch on `cond` go the way `taken` says: `None` if none
    /// does, an edge that the code never takes, and all of them if the comparison does not decide
    /// the condition.
    pub(super) fn narrow(&self, values: &Values, cond: Cond, taken: bool) -> Option<Values> {
        let cond = match (self.swapped, cond.swapped()) {
            (false, _) => cond,
            (true, Some(swapped)) => swapped,
            (true, None) => return Some(values.clone()),
        };
        let decides = match (self.test, self.zero_only) {
            (false, false) => true,
            _ => matches!(cond, Cond::Eq | Cond::Ne | Cond::Neg | Cond::NonNeg),
        };
        if !decides {
            return Some(values.clone());
        }
        let kept: Values = values
            .iter()
            .copied()
            .filter(|&v| {
                let a = v.wrapping_add(self.delta);
                let holds = if self.test {
                    cond.holds(a & self.c, 0, self.size)
                } else if self.zero_only {
                    cond.holds(a, 0, self.size)
                } else {
                    cond.holds(a, self.c, self.size)
                };
                holds == taken
            })
            .collect();
        (!kept.is_empty()).then_some(kept)
    }
}

/// Whether a branch on `cond` holds for two exact addresses on the stack at the offsets `x` and
/// `y`: addresses compare as their offsets do, as the stack does not wrap around, for equality and
/// for unsigned order. `None` for a signed condition, which the analysis leaves open.
pub(super) fn addresses_hold(cond: Cond, x: i64, y: i64) -> Option<bool> {
    Some(match cond {
        Cond::Eq => x == y,
        Cond::Ne => x != y,
        Cond::Ult => x < y,
        Cond::Uge => x >= y,
        Cond::Ugt => x > y,
        Cond::Ule => x <= y,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_loop_bound_narrows_the_counter() {
        let counter: Values = [0, 4, 8, 12].into_iter().collect();
        let cmp = Comparison::with(0u16, 12, 8);
        assert_eq!(
            cmp.narrow(&counter, Cond::Eq, true),
            Some([12].into_iter().collect())
        );
        assert_eq!(
            cmp.narrow(&counter, Cond::Ne, true),
            Some([0, 4, 8].into_iter().collect())
        );
        assert_eq!(
            cmp.narrow(&counter, Cond::Ult, false),
            Some([12].into_iter().collect())
        );
        // A subtraction that set the flags: the register holds the old value less 12.
        let after: Values = [-12, -8, -4, 0].into_iter().collect();
        let subs = Comparison {
            delta: 12,
            ..Comparison::with(0u16, 12, 4)
        };
        assert_eq!(
            subs.narrow(&after, Cond::Ne, true),
            Some([-12, -8, -4].into_iter().collect())
        );
        // A test of bit 0 of a flag that is always 1: the branch on zero is never taken.
        let flag: Values = [1].into_iter().collect();
        let test = Comparison {
            test: true,
            ..Comparison::with(0u16, 1, 1)
        };
        assert_eq!(test.narrow(&flag, Cond::Eq, true), None);
    }

    #[test]
    fn a_branch_narrows_the_copies_of_a_register() {
        let set = |v: &[i64]| -> Values { v.iter().copied().collect() };
        // `mov x16, x12` after a branch left the counter x12 below 16: the copy too.
        let mut values = BTreeMap::from([(12, set(&[1, 2, 15])), (16, set(&[1, 2, 15, 16]))]);
        let moves = Moves::from([(16, (12, 8))]);
        assert_eq!(
            narrow_moves(&mut values, &moves, 12),
            Some(Vec::from([12, 16]))
        );
        assert_eq!(values[&16], set(&[1, 2, 15]));
        // `mov w16, w12` of a register with high bits: the copy holds the low 32 bits, which
        // equal values alone would leave out.
        let high = 0x1_0000_0005;
        let mut values = BTreeMap::from([(12, set(&[high])), (16, set(&[5, 7]))]);
        let moves = Moves::from([(16, (12, 4))]);
        assert_eq!(
            narrow_moves(&mut values, &moves, 12),
            Some(Vec::from([12, 16]))
        );
        assert_eq!(values[&16], set(&[5]));
        // A branch on the copy narrows the register copied, to the values whose low 32 bits the
        // copy may hold, and that register's other copy in turn.
        let mut values = BTreeMap::from([
            (12, set(&[5, high, 9])),
            (16, set(&[5])),
            (17, set(&[5, 9])),
        ]);
        let moves = Moves::from([(16, (12, 4)), (17, (12, 8))]);
        assert_eq!(
            narrow_moves(&mut values, &moves, 16),
            Some(Vec::from([16, 12, 17]))
        );
        assert_eq!(values[&12], set(&[5, high]));
        assert_eq!(values[&17], set(&[5]));
        // A copy left with no value: a path that the code never takes.
        let mut values = BTreeMap::from([(12, set(&[16])), (16, set(&[15]))]);
        let moves = Moves::from([(16, (12, 8))]);
        assert_eq!(narrow_moves(&mut values, &moves, 12), None);
    }

    #[test]
    fn unsigned_and_signed_conditions_differ() {
        assert!(Cond::Ult.holds(1, -1, 8));
        assert!(!Cond::Slt.holds(1, -1, 8));
        assert!(!Cond::Ult.holds(0xffff_ffff, 0, 4));
        assert!(Cond::Slt.holds(0xffff_ffff, 0, 4));
    }
}

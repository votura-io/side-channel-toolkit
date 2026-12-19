//! The fixpoint that every analysis runs over the instructions of a function, with its states kept
//! at the heads of blocks only.
//!
//! A block is a run of instructions that control enters at its head only and that leaves at its
//! end only. Inside one, the state before each instruction follows from the state at the head, so
//! the analysis keeps states at heads and steps through a block again where it reports. Which
//! instructions are heads comes out of the analysis itself, which decodes code only where control
//! reaches: an instruction becomes one when a branch reaches it, or a second instruction falls
//! into it, and the blocks that went through it run again, to stop there.
//!
//! At a head the states stay apart by a [`Key`] of what each knows exactly: the stack addresses
//! and the values of counters. A loop then runs pass by pass, its addresses exact, and a
//! comparison of an address with the end of its array decides where the loop stops. With more
//! than [`MAX_STATES`] states at a head, the parts of their keys that take the most values no
//! longer keep them apart, dropped one by one until the states fit in half of the room: in a loop
//! in a loop, the counter and the addresses of one of the two, whose passes join, while the
//! comparison that ends that loop narrows what they hold. With more than [`MAX_TOTAL_STATES`] in
//! the whole function, every head keeps one state, which bounds the memory of the analysis.

use std::collections::{BTreeMap, BTreeSet};
use std::vec;
use std::vec::Vec;

/// The most states that the analysis keeps apart at one head of a block, by default: enough for the
/// drawing of a shuffled order of 128 on Cortex-M0, whose nested loops run pass by pass (1,024 up
/// to 0.2.4, enough for 32). [`with_states`] sets another number for the analyses of a thread.
pub(super) const MAX_STATES: usize = 4096;

/// The most states that the analysis keeps apart in a whole function, by default: 16 times those of
/// a head.
const MAX_TOTAL_STATES: usize = 16 * MAX_STATES;

std::thread_local! {
    /// The states kept apart at one head in the analyses that this thread runs.
    static STATES: core::cell::Cell<usize> = const { core::cell::Cell::new(MAX_STATES) };
}

/// The states kept apart at one head now.
fn states() -> usize {
    STATES.with(|s| s.get())
}

/// The states kept apart in a whole function now.
fn total_states() -> usize {
    states().saturating_mul(MAX_TOTAL_STATES / MAX_STATES)
}

/// Runs `f` with `n` states kept apart at one head, 2 at least, and 16 times that in a whole
/// function, for the analyses of this thread, and the number of before after it, also if `f`
/// unwinds.
pub(super) fn with_states<R>(n: usize, f: impl FnOnce() -> R) -> R {
    struct Restore(usize);
    impl Drop for Restore {
        fn drop(&mut self) {
            STATES.with(|s| s.set(self.0));
        }
    }
    let _restore = Restore(STATES.with(|s| s.replace(n.max(2))));
    f()
}

/// The most instructions in one block, a bound that no function of a compiler reaches.
const MAX_BLOCK: usize = 1 << 16;

/// What the analysis keeps states apart by.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Key {
    /// The stack pointer and the addresses on the stack, in registers and in spilled words, that
    /// the state knows exactly.
    pub(super) places: Vec<(u8, i64, i64)>,
    /// The registers and spilled words of one known value.
    pub(super) values: Vec<(u8, i64, i64)>,
}

/// What can follow an instruction, as the analysis steps through it.
pub(super) enum Next<S> {
    /// The instruction at this offset, the only one, with the state that the step left.
    One(u64),
    /// The instructions at these offsets, each with the state on its edge: none after a return,
    /// and only the edges that the state lets a branch take.
    Edges(Vec<(u64, S)>),
}

/// A part of a key: an address (`true`) or a value of a register, a spilled word or the stack
/// pointer, by its kind and where it is.
type Part = (bool, u8, i64);

impl Key {
    /// The key of the parts that `keep` keeps.
    fn only(&self, keep: impl Fn(Part) -> bool) -> Key {
        Key {
            places: (self.places.iter())
                .filter(|&&(kind, at, _)| keep((true, kind, at)))
                .copied()
                .collect(),
            values: (self.values.iter())
                .filter(|&&(kind, at, _)| keep((false, kind, at)))
                .copied()
                .collect(),
        }
    }

    /// Each part of the key with what it holds.
    fn parts(&self) -> impl Iterator<Item = (Part, i64)> + '_ {
        let places = (self.places.iter()).map(|&(kind, at, x)| ((true, kind, at), x));
        let values = (self.values.iter()).map(|&(kind, at, x)| ((false, kind, at), x));
        places.chain(values)
    }
}

/// How the states at one head stay apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// By their keys, but for the parts dropped.
    Keys,
    /// Joined into one.
    One,
}

/// The states at one head of a block, and where each is by what it stays apart by.
struct Head<S> {
    mode: Mode,
    /// The parts of keys that the states here no longer stay apart by, as there were too many:
    /// those of the most values. In a loop in a loop, the counter and the addresses of one of the
    /// two, whose passes then join, while the comparison that ends the loop narrows what they
    /// hold.
    dropped: BTreeSet<Part>,
    /// The parts that the states here stayed apart by when the head last dropped some: the first
    /// that it keeps when it drops more, so that parts seen only since go before them.
    kept: BTreeSet<Part>,
    list: Vec<(Key, S)>,
    /// The index in `list` of each key, without its parts dropped, so that a state finds its own
    /// without a pass over all.
    index: BTreeMap<Key, usize>,
}

impl<S> Head<S> {
    /// What a state of `key` stays apart by in this head's mode.
    fn lookup(&self, key: &Key) -> Key {
        match self.mode {
            Mode::Keys if self.dropped.is_empty() => key.clone(),
            Mode::Keys => key.only(|p| !self.dropped.contains(&p)),
            Mode::One => Key::default(),
        }
    }

    /// Drops the parts of keys that the states here stay apart by, but for those kept one by one
    /// while the states that they tell apart fit in half of the room: first those that the head
    /// kept when it last dropped some, then the others, each of the fewest values first. Which
    /// parts go is a choice that keeps the probes of the crate clean, not a rule that always keeps
    /// what matters: with too many states, a head may still lose what it needed.
    fn drop_parts(&mut self) {
        let mut seen: BTreeMap<Part, BTreeSet<i64>> = BTreeMap::new();
        for (k, _) in &self.list {
            for (part, x) in k.parts() {
                if !self.dropped.contains(&part) {
                    seen.entry(part).or_default().insert(x);
                }
            }
        }
        let mut parts: Vec<(bool, usize, Part)> = (seen.iter())
            .map(|(&p, xs)| (!self.kept.contains(&p), xs.len(), p))
            .collect();
        parts.sort_unstable();
        let mut kept: BTreeSet<Part> = BTreeSet::new();
        for (_, n, part) in parts {
            kept.insert(part);
            if n > 1 && self.apart(&kept) > states() / 2 {
                kept.remove(&part);
                self.dropped.insert(part);
            }
        }
        self.kept = kept;
    }

    /// How many of the states here the parts `kept` tell apart, counted up to just over half of
    /// the room.
    fn apart(&self, kept: &BTreeSet<Part>) -> usize {
        let mut keys = BTreeSet::new();
        for (k, _) in &self.list {
            keys.insert(k.only(|p| kept.contains(&p)));
            if keys.len() > states() / 2 {
                break;
            }
        }
        keys.len()
    }

    /// The states joined by what they stay apart by now.
    fn regroup(&mut self, join: &impl Fn(&mut S, &S) -> bool) {
        let mut kept: Vec<(Key, S)> = Vec::new();
        let mut index: BTreeMap<Key, usize> = BTreeMap::new();
        for (k, s) in core::mem::take(&mut self.list) {
            let by = self.lookup(&k);
            match index.get(&by) {
                Some(&i) => {
                    join(&mut kept[i].1, &s);
                }
                None => {
                    index.insert(by, kept.len());
                    kept.push((k, s));
                }
            }
        }
        self.list = kept;
    }

    /// The index of every state again, after the list or the mode changed.
    fn reindex(&mut self) {
        let index = self
            .list
            .iter()
            .enumerate()
            .map(|(i, (k, _))| (self.lookup(k), i))
            .collect();
        self.index = index;
    }
}

/// The states at the heads of the blocks of a function.
struct Partitions<S> {
    heads: BTreeMap<u64, Head<S>>,
    total: usize,
    /// Whether the function had too many states, so that every head keeps one.
    all_joined: bool,
}

impl<S: Clone> Partitions<S> {
    fn new() -> Self {
        Partitions {
            heads: BTreeMap::new(),
            total: 0,
            all_joined: false,
        }
    }

    /// How many states `head` keeps.
    fn len(&self, head: u64) -> usize {
        self.heads.get(&head).map_or(0, |at| at.list.len())
    }

    fn get(&self, head: u64, index: usize) -> Option<&S> {
        self.heads.get(&head)?.list.get(index).map(|(_, s)| s)
    }

    /// Adds `state` of `key` at `head`, and returns the states that changed, to step from again.
    fn add(
        &mut self,
        head: u64,
        key: Key,
        state: S,
        join: &impl Fn(&mut S, &S) -> bool,
    ) -> Vec<(u64, usize)> {
        let mut again = Vec::new();
        if self.total >= total_states() && !self.all_joined {
            // Too many in the function: one state at every head, and every head stepped from
            // again, since its state may now be more than the states that were stepped from.
            self.all_joined = true;
            for (&h, at) in self.heads.iter_mut() {
                at.mode = Mode::One;
                join_all(&mut at.list, join);
                at.reindex();
                again.push((h, 0));
            }
            self.total = self.heads.len();
        }
        let first = if self.all_joined {
            Mode::One
        } else {
            Mode::Keys
        };
        let at = self.heads.entry(head).or_insert(Head {
            mode: first,
            dropped: BTreeSet::new(),
            kept: BTreeSet::new(),
            list: Vec::new(),
            index: BTreeMap::new(),
        });
        let before = at.list.len();
        let found = match at.mode {
            Mode::One => (!at.list.is_empty()).then_some(0),
            Mode::Keys => at.index.get(&at.lookup(&key)).copied(),
        };
        match found {
            Some(i) => {
                if join(&mut at.list[i].1, &state) {
                    again.push((head, i));
                }
            }
            None if at.list.len() < states() => {
                at.index.insert(at.lookup(&key), at.list.len());
                at.list.push((key, state));
                again.push((head, at.list.len() - 1));
            }
            None => {
                // Too many here: they stay apart by fewer parts of their keys, or else join into
                // one. Every state here is stepped from again, as their order changes.
                at.list.push((key, state));
                at.drop_parts();
                at.regroup(join);
                if at.list.len() > states() {
                    at.mode = Mode::One;
                    join_all(&mut at.list, join);
                }
                at.reindex();
                again.extend((0..at.list.len()).map(|i| (head, i)));
            }
        }
        self.total = self.total + at.list.len() - before;
        again
    }

    /// Every head with its states.
    fn all(&self) -> impl Iterator<Item = (u64, &S)> {
        self.heads
            .iter()
            .flat_map(|(&h, at)| at.list.iter().map(move |(_, s)| (h, s)))
    }
}

/// The states of `list` joined into its first.
fn join_all<S>(list: &mut Vec<(Key, S)>, join: &impl Fn(&mut S, &S) -> bool) {
    if list.len() > 1 {
        let rest: Vec<(Key, S)> = list.drain(1..).collect();
        for (_, s) in &rest {
            join(&mut list[0].1, s);
        }
    }
}

/// The states of an analysis at the heads of the blocks of a function.
pub(super) struct Analysis<S> {
    partitions: Partitions<S>,
    heads: BTreeSet<u64>,
}

impl<S: Clone> Analysis<S> {
    /// Runs the analysis from `start` at offset 0 to its fixpoint, stepping each instruction with
    /// `advance`, keeping states apart by `key` and joining them with `join`, which says whether
    /// the state that it joins into changed.
    pub(super) fn run(
        start: S,
        key: impl Fn(&S) -> Key,
        join: impl Fn(&mut S, &S) -> bool,
        mut advance: impl FnMut(u64, &mut S) -> Next<S>,
    ) -> Self {
        let mut partitions = Partitions::new();
        let mut heads = BTreeSet::from([0u64]);
        // The instruction that each one inside a block follows, and the blocks, by their head, that
        // went through it: every state at a head runs through the same instructions, up to the
        // branch that ends its block.
        let mut follows: BTreeMap<u64, u64> = BTreeMap::new();
        let mut through: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
        let mut work = partitions.add(0, key(&start), start, &join);
        while let Some((head, index)) = work.pop() {
            let Some(mut st) = partitions.get(head, index).cloned() else {
                continue;
            };
            let mut at = head;
            let mut steps = 0;
            let edges = loop {
                match advance(at, &mut st) {
                    Next::One(s) => {
                        let inside = !heads.contains(&s)
                            && follows.get(&s).is_none_or(|&f| f == at)
                            && steps < MAX_BLOCK;
                        if !inside {
                            break vec![(s, st)];
                        }
                        follows.insert(s, at);
                        through.entry(s).or_default().insert(head);
                        at = s;
                        steps += 1;
                    }
                    Next::Edges(edges) => break edges,
                }
            };
            for (s, edge) in edges {
                // A new head where blocks went through: they run again from each of their states,
                // to stop there.
                if heads.insert(s)
                    && let Some(blocks) = through.remove(&s)
                {
                    for h in blocks {
                        work.extend((0..partitions.len(h)).map(|i| (h, i)));
                    }
                }
                let k = key(&edge);
                work.extend(partitions.add(s, k, edge, &join));
            }
        }
        Analysis { partitions, heads }
    }

    /// Steps through every block again from each state at its head, with `visit`, which gets
    /// every instruction that the analysis reached with the state before it, and steps it.
    pub(super) fn replay(&self, mut visit: impl FnMut(u64, &mut S) -> Next<S>) {
        for (head, st) in self.partitions.all() {
            let mut st = st.clone();
            let mut at = head;
            let mut steps = 0;
            while let Next::One(s) = visit(at, &mut st) {
                if self.heads.contains(&s) || steps >= MAX_BLOCK {
                    break;
                }
                at = s;
                steps += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A toy analysis: the state is the set of values of a counter, the program a loop that counts
    /// from 0 to 3 at offsets 0 to 2: `0: c += 1`, `1: branch to 0 if c < 3`, `2: return`.
    type Counter = BTreeSet<i64>;

    fn toy(start: Counter) -> (Analysis<Counter>, Vec<(u64, Counter)>) {
        let advance = |at: u64, st: &mut BTreeSet<i64>| -> Next<BTreeSet<i64>> {
            match at {
                0 => {
                    *st = st.iter().map(|c| c + 1).collect();
                    Next::One(1)
                }
                1 => {
                    let back: BTreeSet<i64> = st.iter().copied().filter(|&c| c < 3).collect();
                    let out: BTreeSet<i64> = st.iter().copied().filter(|&c| c >= 3).collect();
                    let mut edges = Vec::new();
                    if !back.is_empty() {
                        edges.push((0, back));
                    }
                    if !out.is_empty() {
                        edges.push((2, out));
                    }
                    Next::Edges(edges)
                }
                _ => Next::Edges(Vec::new()),
            }
        };
        let key = |st: &BTreeSet<i64>| Key {
            places: Vec::new(),
            values: st.iter().map(|&c| (1, 0, c)).collect(),
        };
        let join = |a: &mut BTreeSet<i64>, b: &BTreeSet<i64>| {
            let n = a.len();
            a.extend(b.iter().copied());
            a.len() != n
        };
        let analysis = Analysis::run(start, key, join, advance);
        let mut seen = Vec::new();
        analysis.replay(|at, st| {
            seen.push((at, st.clone()));
            advance(at, st)
        });
        seen.sort();
        (analysis, seen)
    }

    #[test]
    fn a_loop_runs_pass_by_pass_and_its_states_stay_at_heads() {
        let (analysis, seen) = toy(BTreeSet::from([0]));
        // The heads: the entry, which the branch reaches, and the return.
        assert_eq!(analysis.heads, BTreeSet::from([0, 2]));
        // At the head of the loop one state for each pass, and at the return the last.
        let at_head: Vec<BTreeSet<i64>> = seen
            .iter()
            .filter(|(at, _)| *at == 0)
            .map(|(_, s)| s.clone())
            .collect();
        assert_eq!(
            at_head,
            vec![
                BTreeSet::from([0]),
                BTreeSet::from([1]),
                BTreeSet::from([2])
            ]
        );
        assert!(seen.contains(&(1, BTreeSet::from([3]))));
        assert!(seen.contains(&(2, BTreeSet::from([3]))));
    }

    #[test]
    fn too_many_states_at_a_head_join() {
        let mut p: Partitions<i64> = Partitions::new();
        let join = |a: &mut i64, b: &i64| {
            let old = *a;
            *a = (*a).max(*b);
            *a != old
        };
        for v in 0..MAX_STATES as i64 {
            let key = Key {
                places: vec![(0, 0, v % 2)],
                values: vec![(1, 0, v)],
            };
            assert_eq!(p.add(7, key, v, &join), vec![(7, v as usize)]);
        }
        // One more, of a value that none has: the value, of too many, no longer keeps them apart,
        // and their addresses do, two states, both stepped from again.
        let extra = 2 * MAX_STATES as i64;
        let key = Key {
            places: vec![(0, 0, 0)],
            values: vec![(1, 0, extra)],
        };
        assert_eq!(p.add(7, key, extra, &join), vec![(7, 0), (7, 1)]);
        assert_eq!(p.heads[&7].mode, Mode::Keys);
        assert_eq!(p.heads[&7].dropped, BTreeSet::from([(false, 1, 0)]));
        assert_eq!(p.total, 2);
        assert_eq!(p.get(7, 0), Some(&extra));
    }

    #[test]
    fn a_loop_in_a_loop_keeps_the_passes_of_the_one_of_fewer_apart() {
        let mut p: Partitions<i64> = Partitions::new();
        let join = |a: &mut i64, b: &i64| {
            let old = *a;
            *a = (*a).max(*b);
            *a != old
        };
        // An outer loop of 40 passes, an address and a counter, and an inner loop of 128, an
        // address and a counter too, each pair telling the same passes apart.
        let key = |outer: i64, inner: i64| Key {
            places: vec![
                (0, 0, -64),
                (3, 1, -4096 + 8 * outer),
                (3, 2, -2048 + 8 * inner),
            ],
            values: vec![(1, 3, outer), (1, 4, 2 * inner)],
        };
        let mut n = 0;
        'outer: for outer in 0..40 {
            for inner in 0..128 {
                let again = p.add(7, key(outer, inner), n, &join);
                n += 1;
                if again.len() > 1 {
                    break 'outer;
                }
            }
        }
        // The passes of the inner loop join, those of the outer stay apart.
        let at = &p.heads[&7];
        assert_eq!(at.dropped, BTreeSet::from([(false, 1, 4), (true, 3, 2)]));
        assert_eq!(at.list.len(), n as usize / 128 + 1);
    }

    #[test]
    fn too_many_states_in_a_function_join_at_every_head() {
        let mut p: Partitions<i64> = Partitions::new();
        let join = |a: &mut i64, b: &i64| {
            let old = *a;
            *a = (*a).max(*b);
            *a != old
        };
        p.total = MAX_TOTAL_STATES - 2;
        for (h, v) in [(1, 5), (1, 6)] {
            let key = Key {
                places: vec![(0, 0, v)],
                values: Vec::new(),
            };
            p.add(h, key, v, &join);
        }
        let again = p.add(2, Key::default(), 1, &join);
        // Every head is stepped from again, with its states joined.
        assert!(again.contains(&(1, 0)) && again.contains(&(2, 0)));
        assert_eq!(p.get(1, 0), Some(&6));
        assert_eq!(p.get(1, 1), None);
    }
}

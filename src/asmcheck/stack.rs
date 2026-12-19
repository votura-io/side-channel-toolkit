//! The stack as far as secrets go, the same for every architecture: which bytes may hold a
//! secret, which registers and spilled words hold an address on the stack, and where it points.
//!
//! Offsets count from the stack pointer at entry. The frame of the function lies below 0, the
//! caller's frame and the arguments that it passed on the stack above. A function that aligns its
//! stack pointer down to a multiple of a power of two moves it by an amount that the analysis does
//! not know, less than that power: the offsets then count from the aligned stack pointer as if it
//! had not moved, and what the analysis knew of the stack before may lie that much higher.
//!
//! An address on the stack is known exactly, as one of a few exact places (an address plus an
//! index whose values the analysis knows), or from below: one stepped up in a loop by a constant
//! without a known bound, or that of a fill or a copy of a length not known, reaches from its
//! first value up. An address plus an index whose value the analysis does not know may point
//! anywhere, since a compiler indexes an array from its end with a negative index as well as from
//! its start. The model assumes that the function does not write out of the bounds of an object
//! on the stack: no store reaches the words where the function saved the registers that it
//! restores on return. Rust code keeps to this, and so does the code that rustc emits for it.
//!
//! A callee that a call gets exact addresses on the stack, the analysis follows with those
//! addresses moved by the same amount to a region of their own, from [`REGION`] up, far above
//! the callee's frame and the arguments that it gets on the stack, so that the stores of the
//! callee through them land at offsets that the caller can place again ([`Stack::call_with`]).

use std::collections::{BTreeMap, BTreeSet};
use std::vec;
use std::vec::Vec;

use super::values::{Cond, Values, addresses_hold};

/// The most exact places that a range of places keeps: with more it is known from below only. A
/// pointer that walks an array of 128 words in a loop whose passes join stays in a range, up to
/// 0.2.4 one of 64.
const MAX_PLACES: i64 = 256;

/// The longest fill or copy of the runtime that the model places byte by byte: longer ones reach
/// from their start up.
const MAX_COPY: i64 = 4096;

/// Where a callee's analysis puts the lowest of the exact addresses on the stack that its caller
/// passes it, the others above it at their distances from it (module docs). Half of it lies
/// between the callee's own arguments on the stack and the region, which no frame reaches.
pub(super) const REGION: i64 = 1 << 40;

/// The most seeds with which an analysis follows one callee: past them, with the coarse one, so
/// that a caller whose stack changes at each pass of its analysis does not multiply its callees'.
pub(super) const MAX_SEEDS: usize = 16;

/// Far enough above a region to stand for all of the stack above a place in it.
const TOP_OF_REGION: i64 = REGION * 1024;

/// What a caller knows of its stack, moved to a callee's region (module docs): the bytes that may
/// hold a secret and the words that hold an address on the stack, with where they point, all as
/// offsets in the region. Ordered, to key the summaries of a callee by it.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Seed {
    secret: Vec<(i64, i64)>,
    pointers: Vec<(i64, Place)>,
}

impl Seed {
    /// The region all secret or all public, as `secret` says, and no address known in it: for a
    /// callee that its analysis has followed with many seeds already.
    pub(super) fn coarse(secret: bool) -> Seed {
        Seed {
            secret: if secret {
                vec![(REGION / 2, TOP_OF_REGION)]
            } else {
                Vec::new()
            },
            pointers: Vec::new(),
        }
    }
}

/// The bytes by which an AND with `mask` may move an address down, if `mask` is -2^k for k of 1
/// or more, as a function aligns its stack pointer with: 2^k - 1.
pub(super) fn alignment(mask: i64) -> Option<i64> {
    mask.checked_neg()
        .filter(|&a| a > 1 && a.count_ones() == 1)
        .map(|a| a - 1)
}

/// The greatest common divisor, of `0` and `b` too.
fn gcd(a: i64, b: i64) -> i64 {
    let (mut a, mut b) = (a.unsigned_abs(), b.unsigned_abs());
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a as i64
}

/// Where an address on the stack points, by its offset from the stack pointer at entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Place {
    /// Exactly there.
    At(i64),
    /// One of `lo`, `lo + step` and so on up to `hi`: an address plus an index whose values the
    /// analysis knows, or stepped in a loop whose bound it knows.
    Range { lo: i64, hi: i64, step: i64 },
    /// There or above: an address stepped up in a loop by a constant, or one that a path does not
    /// make an address on the stack at all.
    From(i64),
    /// Anywhere on the stack, or away from it.
    Anywhere,
}

impl Place {
    /// The place of one of the `offsets`: exactly one, one of a range with the largest step that
    /// covers them, or from the lowest up if that range would be too long. `None` for no offset.
    pub(super) fn of(offsets: impl IntoIterator<Item = i64>) -> Option<Place> {
        let mut offsets = offsets.into_iter();
        let first = offsets.next()?;
        let (mut lo, mut hi, mut step) = (first, first, 0);
        for o in offsets {
            step = gcd(step, o - first);
            lo = lo.min(o);
            hi = hi.max(o);
        }
        Some(if lo == hi {
            Place::At(lo)
        } else if (hi - lo) / step + 1 > MAX_PLACES {
            Place::From(lo)
        } else {
            Place::Range { lo, hi, step }
        })
    }

    /// The exact places, if the analysis knows them.
    pub(super) fn offsets(self) -> Option<Vec<i64>> {
        match self {
            Place::At(k) => Some(vec![k]),
            Place::Range { lo, hi, step } => {
                Some((0..=(hi - lo) / step).map(|i| lo + i * step).collect())
            }
            Place::From(_) | Place::Anywhere => None,
        }
    }

    /// The lowest place, if the analysis knows one.
    pub(super) fn lowest(self) -> Option<i64> {
        match self {
            Place::At(k) | Place::Range { lo: k, .. } | Place::From(k) => Some(k),
            Place::Anywhere => None,
        }
    }

    /// The place `d` bytes further.
    pub(super) fn offset(self, d: i64) -> Place {
        match self {
            Place::At(k) => Place::At(k + d),
            Place::Range { lo, hi, step } => Place::Range {
                lo: lo + d,
                hi: hi + d,
                step,
            },
            Place::From(k) => Place::From(k + d),
            Place::Anywhere => Place::Anywhere,
        }
    }

    /// The place up to `by` bytes further, by an amount that the analysis does not know. A place
    /// known from below stays so.
    pub(super) fn spread(self, by: i64) -> Place {
        match self.offsets() {
            Some(offsets) => Place::of(
                offsets
                    .into_iter()
                    .flat_map(|o| (0..=by).map(move |d| o + d)),
            )
            .unwrap_or(Place::Anywhere),
            None => self,
        }
    }

    /// The place plus `scale` times an index of one of the `values`.
    pub(super) fn plus_values(self, values: &Values, scale: i64) -> Place {
        let Some(min) = values.iter().map(|&v| v.wrapping_mul(scale)).min() else {
            return Place::Anywhere;
        };
        match self.offsets() {
            Some(offsets) => Place::of(
                offsets
                    .iter()
                    .flat_map(|&o| values.iter().map(move |&v| o + v.wrapping_mul(scale))),
            )
            .unwrap_or(Place::Anywhere),
            None => match self {
                Place::From(k) => Place::From(k + min),
                _ => Place::Anywhere,
            },
        }
    }

    /// The place plus an index whose value and sign the analysis does not know: anywhere, since
    /// the compiler may index an array from its end with a negative index as well as from its
    /// start.
    pub(super) fn plus_index(self) -> Place {
        Place::Anywhere
    }

    /// The place plus an offset that is not negative and that the analysis does not know: the
    /// bytes that a fill or a copy of a length that it does not know reaches from its start.
    pub(super) fn indexed(self) -> Place {
        match self.lowest() {
            Some(k) => Place::From(k),
            None => Place::Anywhere,
        }
    }

    /// The place known from both `self`, of the state so far, and `other`, of another path, or
    /// with `None` of a path where the value is no address on the stack. Exact places join into a
    /// range, which grows until it is too long and then is known from below. A place known from
    /// below that moves down from one pass of a loop to the next becomes `Anywhere`, so that the
    /// analysis ends.
    pub(super) fn join_with(self, other: Option<Place>) -> Place {
        match (self, other) {
            (Place::Anywhere, _) | (_, Some(Place::Anywhere)) => Place::Anywhere,
            (_, None) => self.indexed(),
            (Place::From(a), Some(q)) => match q.lowest() {
                Some(b) if b >= a => Place::From(a),
                _ => Place::Anywhere,
            },
            (p, Some(Place::From(b))) => Place::From(p.lowest().unwrap_or(b).min(b)),
            (p, Some(q)) => match (p.offsets(), q.offsets()) {
                (Some(a), Some(b)) => Place::of(a.into_iter().chain(b)).unwrap_or(Place::Anywhere),
                _ => Place::Anywhere,
            },
        }
    }

    /// The place on the edge of a branch on its comparison with the exact place `other`, as
    /// `cond` with this address first if `first`, that the branch takes or not as `taken` says:
    /// the places that let it go that way, so that the end of a range that a loop reaches drops
    /// out. `None` if none does, an edge that the code never takes. A place that the analysis
    /// knows from below only, or not at all, stays as it is: it may be any address, or one away
    /// from the stack.
    pub(super) fn narrow(self, cond: Cond, other: i64, first: bool, taken: bool) -> Option<Place> {
        let Some(offsets) = self.offsets() else {
            return Some(self);
        };
        Place::of(offsets.into_iter().filter(|&o| {
            let (x, y) = if first { (o, other) } else { (other, o) };
            addresses_hold(cond, x, y).is_none_or(|holds| holds == taken)
        }))
    }
}

/// Joins `other` into `places`, registers or words of the stack that may hold an address on the
/// stack: one that may hold one on either path may hold one after the join.
pub(super) fn join_places<K: Ord + Copy>(
    places: &mut BTreeMap<K, Place>,
    other: &BTreeMap<K, Place>,
) {
    for (k, p) in places.iter_mut() {
        *p = p.join_with(other.get(k).copied());
    }
    for (k, q) in other {
        if !places.contains_key(k) {
            places.insert(*k, q.join_with(None));
        }
    }
}

/// A set of bytes of the stack, as disjoint intervals `[start, end)` that do not touch, so that a
/// state of the analysis stays small however many bytes it marks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Bytes(BTreeMap<i64, i64>);

impl Bytes {
    /// The intervals that start below `hi` and end at or above `lo`, or above it if `touching` is
    /// false: the one that starts below `lo`, if it reaches that far, and those that start from
    /// `lo` on. The intervals do not overlap, so their ends rise with their starts.
    fn reaching(&self, lo: i64, hi: i64, touching: bool) -> Vec<(i64, i64)> {
        let below = self
            .0
            .range(..lo)
            .next_back()
            .filter(|&(_, &end)| end > lo || (touching && end == lo));
        below
            .into_iter()
            .chain(self.0.range(lo..hi))
            .map(|(&s, &e)| (s, e))
            .collect()
    }

    /// Adds the bytes `lo..hi`.
    fn insert(&mut self, mut lo: i64, mut hi: i64) {
        if lo >= hi {
            return;
        }
        // Merge with every interval that overlaps or touches `lo..hi`.
        let touching = self.reaching(lo, hi.saturating_add(1), true);
        for (s, e) in touching {
            self.0.remove(&s);
            lo = lo.min(s);
            hi = hi.max(e);
        }
        self.0.insert(lo, hi);
    }

    /// Removes the bytes `lo..hi`.
    fn remove(&mut self, lo: i64, hi: i64) {
        if lo >= hi {
            return;
        }
        let overlapping = self.reaching(lo, hi, false);
        for (s, e) in overlapping {
            self.0.remove(&s);
            if s < lo {
                self.0.insert(s, lo);
            }
            if e > hi {
                self.0.insert(hi, e);
            }
        }
    }

    /// Whether some byte of `lo..hi` is in the set.
    fn intersects(&self, lo: i64, hi: i64) -> bool {
        lo < hi
            && self
                .0
                .range(..hi)
                .next_back()
                .is_some_and(|(_, &end)| end > lo)
    }

    /// Whether every byte of `lo..hi` is in the set.
    fn covers(&self, lo: i64, hi: i64) -> bool {
        lo >= hi
            || self
                .0
                .range(..=lo)
                .next_back()
                .is_some_and(|(_, &end)| end >= hi)
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Adds the bytes of `other`.
    fn union(&mut self, other: &Bytes) {
        for (&s, &e) in &other.0 {
            self.insert(s, e);
        }
    }

    /// The bytes in both, by one pass over the two lists of intervals in order.
    fn intersection(&self, other: &Bytes) -> Bytes {
        let mut out = Bytes::default();
        let (mut a, mut b) = (self.0.iter().peekable(), other.0.iter().peekable());
        while let (Some(&(&s, &e)), Some(&(&t, &f))) = (a.peek(), b.peek()) {
            let (lo, hi) = (s.max(t), e.min(f));
            if lo < hi {
                out.0.insert(lo, hi);
            }
            // The interval that ends first meets no later one of the other list.
            if e <= f {
                a.next();
            } else {
                b.next();
            }
        }
        out
    }

    /// Adds the bytes of `lo..hi` that are not in `except`.
    fn insert_except(&mut self, lo: i64, hi: i64, except: &Bytes) {
        let mut at = lo;
        for (s, e) in except.reaching(lo, hi, false) {
            if e <= at {
                continue;
            }
            if s > at {
                self.insert(at, s.min(hi));
            }
            at = at.max(e);
            if at >= hi {
                return;
            }
        }
        self.insert(at, hi);
    }
}

/// What the analysis knows of the stack at one point of a function.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Stack {
    /// The bytes that hold a secret.
    secret: Bytes,
    /// The bytes of the frame from this offset up to the stack pointer at entry may hold a
    /// secret, after a store through an address known only from below.
    secret_from: Option<i64>,
    /// Every byte may hold a secret, after a store through an address that may point anywhere,
    /// or a call that may write anywhere.
    secret_all: bool,
    /// The bytes where the function saved a register that it restores: a store that the model
    /// does not place exactly does not reach them.
    saved: Bytes,
    /// The words that hold an address on the stack, a register spilled, and where it points.
    pointers: BTreeMap<i64, Place>,
    /// Whether an address on the stack went where the analysis does not follow it, into memory
    /// away from the stack or to a place on the stack not known exactly: a value loaded from
    /// memory may then be one.
    escaped: bool,
    /// The words that the function itself wrote with a value that is no address, which a load of
    /// the word gives back as none, also after an address escaped: up to 0.2.5 such a load gave
    /// an address that may point anywhere, so that a counter spilled and loaded back made the
    /// address that it indexed point anywhere too.
    plain: BTreeSet<i64>,
    /// Whether the bytes above the stack pointer at entry, from `incoming_from` up, the caller's
    /// frame and the arguments that it passed on the stack, count as secret.
    incoming_secret: bool,
    /// Where those bytes start: 0, or 8 on x86-64, past the return address.
    incoming_from: i64,
    /// How far above 0 the stack pointer at entry may lie, once the function aligned its stack
    /// pointer: the frame ends between 0 and this.
    top: i64,
    /// The bytes that a store reached, secret or not, which a callee's caller takes as changed.
    written: Bytes,
    /// Whether a store or a call may have written above the frame at a place not known exactly,
    /// which a caller cannot place again.
    wild: bool,
    /// Whether an address on the stack went where the analysis does not follow it since the
    /// entry, which `escaped` may say from the start in a callee.
    leaked: bool,
}

impl Stack {
    /// The stack at the entry of a function, with the caller's part secret or not.
    pub(super) fn entry(incoming_secret: bool, incoming_from: i64) -> Self {
        Stack {
            incoming_secret,
            incoming_from,
            ..Stack::default()
        }
    }

    /// Takes an address on the stack as escaped from the start: a callee of a caller whose words
    /// hold addresses on the stack, or one of which escaped, may load one from where it reads.
    pub(super) fn assume_escaped(&mut self) {
        self.escaped = true;
    }

    /// What this stack knows, moved by `shift` to a callee's region: its secret bytes, the frame
    /// up to its top where a secret may lie that the analysis does not place, all of the stack
    /// above it if the caller's part counts as secret, and the words that hold an address on the
    /// stack.
    pub(super) fn seed(&self, shift: i64) -> Seed {
        let mut secret = Bytes::default();
        for (&lo, &hi) in &self.secret.0 {
            secret.insert(lo + shift, hi + shift);
        }
        if let Some(f) = self.secret_from {
            secret.insert(f + shift, self.top + shift);
        }
        if self.incoming_secret {
            secret.insert(self.incoming_from + shift, TOP_OF_REGION);
        }
        if self.secret_all {
            secret.insert(REGION / 2, TOP_OF_REGION);
        }
        Seed {
            secret: secret.0.into_iter().collect(),
            pointers: self
                .pointers
                .iter()
                .map(|(&slot, &p)| (slot + shift, p.offset(shift)))
                .collect(),
        }
    }

    /// Puts what a caller knows into this callee's region.
    pub(super) fn plant(&mut self, seed: &Seed) {
        for &(lo, hi) in &seed.secret {
            self.secret.insert(lo, hi);
        }
        self.pointers.extend(seed.pointers.iter().copied());
    }

    /// Whether a word of the stack holds an address on the stack, or one escaped: a callee may
    /// then load such an address and write through it.
    pub(super) fn holds_addresses(&self) -> bool {
        self.escaped || !self.pointers.is_empty()
    }

    /// The words that hold an address on the stack at an exact place, for the partition of the
    /// states of a function by what the analysis knows exactly.
    pub(super) fn exact_pointers(&self) -> impl Iterator<Item = (i64, i64)> + '_ {
        self.pointers.iter().filter_map(|(&slot, &p)| match p {
            Place::At(k) => Some((slot, k)),
            _ => None,
        })
    }

    /// Whether some byte of the stack may hold a secret, which a callee then gets above its own
    /// frame.
    pub(super) fn any_secret(&self) -> bool {
        self.incoming_secret
            || self.secret_all
            || self.secret_from.is_some()
            || !self.secret.is_empty()
    }

    /// Whether some of the `size` bytes at offset `s` may hold a secret.
    pub(super) fn secret_at(&self, s: i64, size: i64) -> bool {
        let (lo, hi) = (s, s + size);
        if self.secret.intersects(lo, hi)
            || (self.incoming_secret && hi > self.incoming_from && lo < REGION / 2)
        {
            return true;
        }
        // The bytes that a store at a place not known exactly may have reached, apart from saved
        // registers.
        let (t_lo, t_hi) = match (self.secret_all, self.secret_from) {
            (true, _) => (i64::MIN, i64::MAX),
            (false, Some(f)) => (f, self.top),
            (false, None) => return false,
        };
        let (a, b) = (lo.max(t_lo), hi.min(t_hi));
        a < b && !self.saved.covers(a, b)
    }

    /// Whether some byte from offset `k` up, within the frame if `k` lies in it, may hold a
    /// secret.
    fn secret_from_up(&self, k: i64) -> bool {
        let top = if k < 0 { self.top } else { i64::MAX };
        self.secret_all
            || self.secret.intersects(k, top)
            || (k < 0 && self.secret_from.is_some())
            || (self.incoming_secret && top == i64::MAX && k < REGION / 2)
    }

    /// A load of `size` bytes at `place`: whether the value may be secret, and where it points
    /// if it may be an address on the stack. A load away from the stack is `None`, its value
    /// secret unless `constant` says that it is constant data.
    pub(super) fn load(
        &self,
        place: Option<Place>,
        size: i64,
        word: i64,
        constant: bool,
    ) -> (bool, Option<Place>) {
        let escaped = self.escaped.then_some(Place::Anywhere);
        match place {
            Some(Place::At(s)) => {
                let pointer = match self.pointers.get(&s) {
                    Some(&p) if size == word => Some(p),
                    _ if self.overlapping(s, size, word).next().is_some() => Some(Place::Anywhere),
                    _ if size == word && self.plain.contains(&s) => None,
                    _ => escaped,
                };
                (self.secret_at(s, size), pointer)
            }
            // Places that touch or overlap, where no word holds an address: their bytes at once.
            Some(Place::Range { lo, hi, step })
                if step <= size
                    && self
                        .pointers
                        .range(lo - word + 1..hi + size)
                        .next()
                        .is_none() =>
            {
                (self.secret_at(lo, hi + size - lo), escaped)
            }
            Some(p @ Place::Range { .. }) => {
                self.load_any(&p.offsets().unwrap_or_default(), size, word)
            }
            // From `k` up, within the object there: its bytes, and the addresses spilled there.
            Some(Place::From(k)) => {
                let pointer = self.escaped || self.pointers.range(k - word + 1..).next().is_some();
                (self.secret_from_up(k), pointer.then_some(Place::Anywhere))
            }
            Some(Place::Anywhere) => (
                true,
                (self.escaped || !self.pointers.is_empty()).then_some(Place::Anywhere),
            ),
            None => (!constant, escaped),
        }
    }

    /// A store of `size` bytes at `place`, secret or not. `pointer` is where the value points if
    /// it is an address on the stack, and `saves` says that it is a register that the function
    /// saves to restore it. A store away from the stack is `None`. A `conditional` store may not
    /// happen, and leaves the old bytes possible.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn store(
        &mut self,
        place: Option<Place>,
        size: i64,
        secret: bool,
        pointer: Option<Place>,
        word: i64,
        saves: bool,
        conditional: bool,
    ) {
        match place {
            Some(Place::At(s)) => {
                self.written.insert(s, s + size);
                if secret {
                    self.secret.insert(s, s + size);
                } else if !conditional {
                    self.secret.remove(s, s + size);
                }
                if saves && !conditional {
                    self.saved.insert(s, s + size);
                } else {
                    self.saved.remove(s, s + size);
                }
                let old = self.pointer_at(s);
                let reached: Vec<i64> = self.overlapping(s, size, word).collect();
                for k in reached {
                    if conditional {
                        self.pointers.insert(k, Place::Anywhere);
                    } else {
                        self.pointers.remove(&k);
                    }
                }
                match pointer {
                    Some(p) if size == word && !conditional => {
                        self.unplain(s, size, word);
                        self.pointers.insert(s, p);
                    }
                    Some(p) if size == word => {
                        self.unplain(s, size, word);
                        self.pointers.insert(s, p.join_with(old));
                    }
                    Some(_) => {
                        self.unplain(s, size, word);
                        self.leak();
                    }
                    None if size == word && !conditional => {
                        self.plain.insert(s);
                    }
                    None => {}
                }
            }
            // Places that touch or overlap, of a value that is no address: the bytes from the lowest
            // to the end of the highest may each get it or keep their own, at once, apart from the
            // words of saved registers.
            Some(Place::Range { lo, hi, step }) if step <= size && pointer.is_none() => {
                let (a, b) = (lo, hi + size);
                self.written.insert(a, b);
                if secret {
                    let saved = self.saved.clone();
                    self.secret.insert_except(a, b, &saved);
                }
                let reached: Vec<i64> = self.overlapping(a, b - a, word).collect();
                for k in reached {
                    self.pointers.insert(k, Place::Anywhere);
                }
            }
            // Each of the places may get the value or keep its own, apart from the words of saved
            // registers, which a store through an address with an index does not reach.
            Some(p @ Place::Range { .. }) => {
                for o in p.offsets().unwrap_or_default() {
                    self.written.insert(o, o + size);
                    if secret {
                        let saved = self.saved.clone();
                        self.secret.insert_except(o, o + size, &saved);
                    }
                    let old = self.pointer_at(o);
                    let reached: Vec<i64> = self.overlapping(o, size, word).collect();
                    for k in reached {
                        self.pointers.insert(k, Place::Anywhere);
                    }
                    if pointer.is_some() {
                        self.unplain(o, size, word);
                    }
                    match pointer {
                        Some(q) if size == word => {
                            self.pointers.insert(o, q.join_with(old));
                        }
                        Some(_) => self.leak(),
                        None => {}
                    }
                }
            }
            Some(Place::From(k)) => {
                if secret {
                    self.taint(k);
                }
                // From the caller's words up, a place that a caller cannot name.
                if k >= 0 {
                    self.wild = true;
                }
                for p in self.pointers.range_mut(k - word + 1..).map(|(_, p)| p) {
                    *p = Place::Anywhere;
                }
                if pointer.is_some() {
                    self.plain.retain(|&w| w + word <= k);
                    self.leak();
                }
            }
            Some(Place::Anywhere) => {
                if secret {
                    self.secret_all = true;
                }
                self.wild = true;
                for p in self.pointers.values_mut() {
                    *p = Place::Anywhere;
                }
                if pointer.is_some() {
                    self.plain.clear();
                    self.leak();
                }
            }
            None => {
                if pointer.is_some() {
                    self.leak();
                }
            }
        }
        self.forget_implied();
    }

    /// A fill of the runtime (`memset`) of `len` bytes from `dst`, secret or not as the byte that it
    /// writes: exactly those bytes where `dst` is exact and the length known, and from `dst` up
    /// otherwise.
    pub(super) fn fill(&mut self, dst: Option<Place>, len: Option<i64>, secret: bool, word: i64) {
        match (dst, len) {
            (Some(Place::At(d)), Some(n)) if (0..=MAX_COPY).contains(&n) => {
                if n > 0 {
                    self.store(Some(Place::At(d)), n, secret, None, word, false, false);
                }
            }
            (place, _) => {
                let place = place.map(Place::indexed);
                self.store(place, word, secret, None, word, false, false);
            }
        }
    }

    /// A mark of `ctgrind` (`ctgrind::asmcheck_mark`): the `len` bytes at `place` become public if
    /// `public`, where the place is exact and the length known, and secret otherwise, where they
    /// may lie. A mark of public bytes elsewhere, or of bytes that a store through an address not
    /// known exactly made secret with the rest of the frame, changes nothing.
    pub(super) fn mark(&mut self, place: Option<Place>, len: Option<i64>, public: bool, word: i64) {
        match (place, len) {
            (Some(Place::At(s)), Some(n)) if (0..=MAX_COPY).contains(&n) => {
                if public {
                    self.secret.remove(s, s + n);
                } else {
                    self.secret.insert(s, s + n);
                }
            }
            (Some(p), _) if !public => {
                self.store(Some(p.indexed()), word, true, None, word, false, true);
            }
            _ => {}
        }
    }

    /// A copy of the runtime (`memcpy`, `memmove`) of `len` bytes from `src` to `dst`, and whether
    /// a byte that it copies may be secret. Where `dst` is exact and the length known, each byte
    /// keeps its secret and each word the address on the stack that it holds, read before any is
    /// written, as `memmove` reads them: from an exact `src`, or as memory away from the stack,
    /// secret, from a source away from it. Otherwise the copy reaches from `dst` up with what a load
    /// from `src` gives.
    pub(super) fn copy(
        &mut self,
        dst: Option<Place>,
        src: Option<Place>,
        len: Option<i64>,
        word: i64,
    ) -> bool {
        if let (Some(Place::At(d)), Some(n)) = (dst, len)
            && (0..=MAX_COPY).contains(&n)
            && matches!(src, Some(Place::At(_)) | None)
        {
            // An address that only part of the copy holds arrives in pieces: it escapes.
            if let Some(Place::At(s)) = src
                && n > 0
                && (self.overlapping(s, 1, word).any(|k| k < s)
                    || self
                        .overlapping(s + n - 1, 1, word)
                        .any(|k| k + word > s + n))
            {
                self.leak();
            }
            let (secret, pointers): (Vec<bool>, Vec<(i64, Place)>) = match src {
                Some(Place::At(s)) => (
                    (0..n).map(|k| self.secret_at(s + k, 1)).collect(),
                    self.pointers
                        .range(s..s + n)
                        .filter(|&(&k, _)| k + word <= s + n)
                        .map(|(&k, &p)| (k - s, p))
                        .collect(),
                ),
                // Memory away from the stack: secret, and an address on the stack where one
                // escaped.
                _ => (
                    vec![true; n as usize],
                    if self.escaped {
                        (0..n / word).map(|k| (k * word, Place::Anywhere)).collect()
                    } else {
                        Vec::new()
                    },
                ),
            };
            // The words of the source that hold no address give theirs, after every word of the
            // destination lost its own.
            let plain: Vec<i64> = match src {
                Some(Place::At(s)) => self
                    .plain
                    .range(s..s + n - word + 1)
                    .map(|&w| w - s)
                    .collect(),
                _ => Vec::new(),
            };
            if n > 0 {
                self.store(Some(Place::At(d)), n, false, None, word, false, false);
                self.unplain(d, n, word);
            }
            self.plain.extend(plain.into_iter().map(|w| d + w));
            let mut k = 0;
            while k < n {
                if secret[k as usize] {
                    let first = k;
                    while k < n && secret[k as usize] {
                        k += 1;
                    }
                    self.secret.insert(d + first, d + k);
                } else {
                    k += 1;
                }
            }
            for (offset, p) in pointers {
                self.plain.remove(&(d + offset));
                self.pointers.insert(d + offset, p);
            }
            self.forget_implied();
            return secret.contains(&true);
        }
        let (value, pointer) = self.load(src.map(Place::indexed), word, word, false);
        self.store(
            dst.map(Place::indexed),
            word,
            value,
            pointer,
            word,
            false,
            false,
        );
        value
    }

    /// The address on the stack that the word at `offset` holds, narrowed to `place` by a branch
    /// on its comparison: a part of what it held.
    pub(super) fn narrow_pointer(&mut self, offset: i64, place: Place) {
        if let Some(p) = self.pointers.get_mut(&offset) {
            *p = place;
        }
    }

    /// An address on the stack goes where the analysis does not follow it.
    fn leak(&mut self) {
        self.escaped = true;
        self.leaked = true;
    }

    /// Forgets that the words that share a byte with the `size` bytes at `s` hold no address.
    fn unplain(&mut self, s: i64, size: i64, word: i64) {
        let reached: Vec<i64> = self.plain.range(s - word + 1..s + size).copied().collect();
        for w in reached {
            self.plain.remove(&w);
        }
    }

    /// The words that hold an address on the stack and share a byte with the `size` bytes at `s`.
    fn overlapping(&self, s: i64, size: i64, word: i64) -> impl Iterator<Item = i64> + '_ {
        self.pointers.range(s - word + 1..s + size).map(|(&k, _)| k)
    }

    /// Where the word at `s` points, if it may hold an address on the stack: one that the analysis
    /// keeps there, or after an address escaped, anywhere, since a load from the word may then
    /// give one.
    fn pointer_at(&self, s: i64) -> Option<Place> {
        self.pointers
            .get(&s)
            .copied()
            .or(self.escaped.then_some(Place::Anywhere))
    }

    /// Drops the words that may point anywhere once an address escaped: a load from any word not
    /// kept then gives an address that may point anywhere too, so they say nothing more, and a loop
    /// that spills to a new word on each pass would grow the map of them pass by pass.
    fn forget_implied(&mut self) {
        if self.escaped {
            self.pointers.retain(|_, p| *p != Place::Anywhere);
        }
    }

    /// A load of `size` bytes at one of the exact `offsets`, as [`Stack::load`] gives it for one.
    pub(super) fn load_any(&self, offsets: &[i64], size: i64, word: i64) -> (bool, Option<Place>) {
        let loads: Vec<(bool, Option<Place>)> = offsets
            .iter()
            .map(|&o| self.load(Some(Place::At(o)), size, word, false))
            .collect();
        let secret = loads.iter().any(|l| l.0);
        let pointer = match loads.first() {
            Some(&(_, first)) if loads.iter().all(|l| l.1 == first) => first,
            _ => Some(Place::Anywhere),
        };
        (secret, pointer)
    }

    /// Takes the bytes from offset `k` up as secret: the rest of the frame if `k` lies in it,
    /// everything if it lies above.
    fn taint(&mut self, k: i64) {
        if k < 0 {
            self.secret_from = Some(self.secret_from.map_or(k, |f| f.min(k)));
        } else {
            self.secret_all = true;
        }
    }

    /// A call that gets the addresses on the stack at `passed` in its argument registers, and may
    /// write through them, through the addresses spilled to the stack, which it may find among its
    /// arguments on the stack, and through any address that escaped.
    pub(super) fn call(&mut self, passed: &[Place], word: i64) {
        let reach: Vec<Option<i64>> = passed
            .iter()
            .chain(self.pointers.values())
            .copied()
            .chain(self.escaped.then_some(Place::Anywhere))
            .map(Place::lowest)
            .collect();
        if reach.is_empty() {
            return;
        }
        for &k in &reach {
            match k {
                Some(k) => self.taint(k),
                None => self.secret_all = true,
            }
            // A write from the caller's words up, or anywhere, that a caller cannot place.
            if k.is_none_or(|k| k >= 0) {
                self.wild = true;
            }
        }
        // The words that a write through one of the places reaches, all at once: from the lowest
        // up, or every word if one place may be anywhere.
        let lowest = reach
            .into_iter()
            .reduce(|a, b| a.zip(b).map(|(a, b)| a.min(b)))
            .flatten();
        let from = lowest.map_or(i64::MIN, |k| k.saturating_sub(word - 1));
        for q in self.pointers.range_mut(from..).map(|(_, q)| q) {
            *q = Place::Anywhere;
        }
        self.plain.retain(|&w| w < from);
        // The callee may leave an address that it got where the caller loads it from later.
        self.leak();
        self.forget_implied();
    }

    /// A call into a callee that the analysis followed, which got the exact addresses on the stack
    /// at `passed`, the lowest at `base`, and whose analysis moved them by `REGION - base` (module
    /// docs): `exit` is its stack at its returns. What it wrote from `REGION / 2` up lands here,
    /// moved back, the bytes that may hold a secret, the words that it changed and the addresses
    /// that it left in them. Anything else that it may have written above its own frame, through
    /// an address not known exactly, or into the arguments that it got on the stack, leaves the
    /// call as one that the analysis did not follow ([`Stack::call`]).
    pub(super) fn call_with(&mut self, passed: &[Place], base: i64, exit: &Stack, word: i64) {
        let half = REGION / 2;
        if exit.wild
            || exit.secret_all
            || exit.written.intersects(0, half)
            || exit.secret.intersects(0, half)
            || exit.pointers.range(0..half).next().is_some()
        {
            self.call(passed, word);
            return;
        }
        let shift = base - REGION;
        // The words that it changed: what this frame knew of them is gone. Their old secrets stay
        // possible, since a path of the callee may have left them.
        for (&lo, &hi) in exit.written.0.range(half..) {
            let (lo, hi) = (lo + shift, hi + shift);
            let reached: Vec<i64> = self.overlapping(lo, hi - lo, word).collect();
            for k in reached {
                self.pointers.remove(&k);
            }
            self.unplain(lo, hi - lo, word);
        }
        for (&lo, &hi) in exit.secret.0.range(half..) {
            self.secret.insert(lo + shift, hi + shift);
        }
        // The addresses that it left there: in this frame if they point into the region, and
        // anywhere if they point into its own frame, which is gone, or are not known.
        for (&slot, &p) in exit.pointers.range(half..) {
            let q = match p.lowest() {
                Some(k) if k >= half => p.offset(shift),
                _ => Place::Anywhere,
            };
            self.plain.remove(&(slot + shift));
            self.pointers.insert(slot + shift, q);
        }
        if exit.leaked {
            self.leak();
        }
        self.forget_implied();
    }

    /// Joins the stack of another path into this one. A word that one path keeps no address for
    /// may hold none there, or, after an address escaped on that path, one that points anywhere.
    pub(super) fn join(&mut self, other: &Stack) {
        self.secret.union(&other.secret);
        self.secret_from = match (self.secret_from, other.secret_from) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        self.secret_all |= other.secret_all;
        // A word saved on every path stays saved.
        self.saved = self.saved.intersection(&other.saved);
        for (&k, p) in self.pointers.iter_mut() {
            *p = p.join_with(other.pointer_at(k));
        }
        for (&k, &q) in &other.pointers {
            if !self.pointers.contains_key(&k) {
                let p = if self.escaped {
                    Place::Anywhere
                } else {
                    q.join_with(None)
                };
                self.pointers.insert(k, p);
            }
        }
        self.plain = self.plain.intersection(&other.plain).copied().collect();
        self.escaped |= other.escaped;
        self.incoming_secret |= other.incoming_secret;
        self.top = self.top.max(other.top);
        self.written.union(&other.written);
        self.wild |= other.wild;
        self.leaked |= other.leaked;
        self.forget_implied();
    }

    /// The stack after the function aligns its stack pointer down by up to `by` bytes, an amount
    /// that the analysis does not know. Offsets count from the aligned stack pointer as if it had
    /// not moved, so that the words the function addresses from it stay apart, and what the
    /// analysis knew of the stack before may lie up to `by` bytes higher: a secret byte reaches
    /// `by` bytes further up, a saved word stays saved if it does wherever it lies, and the
    /// addresses spilled before go where the analysis does not follow them.
    pub(super) fn realign(&mut self, by: i64) {
        let mut secret = Bytes::default();
        for (&lo, &hi) in &self.secret.0 {
            secret.insert(lo, hi + by);
        }
        self.secret = secret;
        let mut written = Bytes::default();
        for (&lo, &hi) in &self.written.0 {
            written.insert(lo, hi + by);
        }
        self.written = written;
        let mut saved = Bytes::default();
        for (&lo, &hi) in &self.saved.0 {
            saved.insert(lo + by, hi);
        }
        self.saved = saved;
        if !self.pointers.is_empty() {
            self.pointers.clear();
            self.leak();
        }
        self.plain.clear();
        self.top += by;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_merge_split_and_cover() {
        let mut b = Bytes::default();
        b.insert(0, 4);
        b.insert(8, 12);
        b.insert(4, 8);
        assert_eq!(b.0.len(), 1, "touching intervals merge: {b:?}");
        assert!(b.covers(0, 12) && !b.covers(0, 13));
        b.remove(2, 6);
        assert!(b.intersects(0, 2) && !b.intersects(2, 6) && b.intersects(5, 7));
        let mut c = Bytes::default();
        c.insert(1, 10);
        assert_eq!(b.intersection(&c).0, BTreeMap::from([(1, 2), (6, 10)]));
        let mut d = Bytes::default();
        d.insert_except(-8, 8, &b);
        assert_eq!(d.0, BTreeMap::from([(-8, 0), (2, 6)]));
    }

    #[test]
    fn places_join_into_ranges_and_widen() {
        assert_eq!(
            Place::At(-16).join_with(Some(Place::At(-16))),
            Place::At(-16)
        );
        let range = Place::At(-16).join_with(Some(Place::At(-12)));
        assert_eq!(
            range,
            Place::Range {
                lo: -16,
                hi: -12,
                step: 4
            }
        );
        assert_eq!(range.offsets(), Some(vec![-16, -12]));
        // A loop that steps an address up without a known bound ends known from below.
        let mut p = Place::At(-4096);
        for i in 1..=MAX_PLACES {
            p = p.join_with(Some(Place::At(-4096 + 4 * i)));
        }
        assert_eq!(p, Place::From(-4096));
        assert_eq!(
            Place::From(-16).join_with(Some(Place::At(-12))),
            Place::From(-16)
        );
        assert_eq!(
            Place::From(-16).join_with(Some(Place::From(-20))),
            Place::Anywhere
        );
        assert_eq!(Place::At(-16).join_with(None), Place::From(-16));
        assert_eq!(
            Place::Anywhere.join_with(Some(Place::At(0))),
            Place::Anywhere
        );
        assert_eq!(Place::At(-16).indexed().offset(4), Place::From(-12));
        assert_eq!(Place::At(-16).plus_index(), Place::Anywhere);
    }

    #[test]
    fn an_index_of_known_values_makes_exact_places() {
        let index: Values = [0, 1, 2].into_iter().collect();
        assert_eq!(
            Place::At(-64).plus_values(&index, 8),
            Place::Range {
                lo: -64,
                hi: -48,
                step: 8
            }
        );
        let negative: Values = [-2, -1].into_iter().collect();
        assert_eq!(
            Place::At(-16).plus_values(&negative, 4),
            Place::Range {
                lo: -24,
                hi: -20,
                step: 4
            }
        );
        // A loop that reaches its end leaves the end out of the range of the body.
        let walk = Place::Range {
            lo: -64,
            hi: -32,
            step: 8,
        };
        assert_eq!(
            walk.narrow(Cond::Eq, -32, true, false),
            Some(Place::Range {
                lo: -64,
                hi: -40,
                step: 8
            })
        );
        assert_eq!(
            walk.narrow(Cond::Ne, -32, true, false),
            Some(Place::At(-32))
        );
        assert_eq!(
            walk.narrow(Cond::Ult, -48, true, true),
            Some(Place::Range {
                lo: -64,
                hi: -56,
                step: 8
            })
        );
        assert_eq!(
            walk.narrow(Cond::Ugt, -40, false, true),
            Some(Place::Range {
                lo: -64,
                hi: -48,
                step: 8
            })
        );
        assert_eq!(walk.narrow(Cond::Eq, -60, true, true), None);
        // A place known from below only, or not at all, may be the other address or not.
        for p in [Place::From(-64), Place::Anywhere] {
            for (cond, taken) in [(Cond::Eq, true), (Cond::Eq, false), (Cond::Ult, true)] {
                assert_eq!(p.narrow(cond, -32, true, taken), Some(p));
            }
        }
        assert_eq!(walk.narrow(Cond::Eq, -30, true, true), None);
    }

    #[test]
    fn a_store_through_an_address_of_the_stack_reaches_its_bytes() {
        let mut st = Stack::entry(false, 0);
        // A secret through an exact address, a public value through another.
        st.store(Some(Place::At(-24)), 4, true, None, 8, false, false);
        st.store(Some(Place::At(-32)), 8, false, None, 8, false, false);
        assert!(st.secret_at(-24, 4));
        assert!(!st.secret_at(-32, 8));
        // A saved register, then a secret through an address known from below.
        st.store(Some(Place::At(-8)), 8, false, None, 8, true, false);
        st.store(Some(Place::From(-24)), 4, true, None, 8, false, false);
        assert!(st.secret_at(-20, 4));
        assert!(st.secret_at(-28, 8), "a word that reaches into the array");
        assert!(!st.secret_at(-32, 8), "below the array");
        assert!(!st.secret_at(-8, 8), "a saved register");
        // A secret through an address that may point anywhere.
        st.store(Some(Place::Anywhere), 4, true, None, 8, false, false);
        assert!(st.secret_at(-32, 8));
        assert!(st.secret_at(16, 8));
        assert!(!st.secret_at(-8, 8), "a saved register");
    }

    #[test]
    fn a_spilled_address_comes_back_until_something_may_overwrite_it() {
        let mut st = Stack::entry(false, 0);
        st.store(
            Some(Place::At(-40)),
            8,
            false,
            Some(Place::At(-16)),
            8,
            false,
            false,
        );
        assert_eq!(
            st.load(Some(Place::At(-40)), 8, 8, false),
            (false, Some(Place::At(-16)))
        );
        // A store below it leaves it alone, one that may reach it does not.
        st.store(Some(Place::From(-32)), 4, true, None, 8, false, false);
        assert_eq!(
            st.load(Some(Place::At(-40)), 8, 8, false).1,
            Some(Place::At(-16))
        );
        st.store(Some(Place::From(-48)), 4, false, None, 8, false, false);
        assert_eq!(
            st.load(Some(Place::At(-40)), 8, 8, false).1,
            Some(Place::Anywhere)
        );
    }

    /// After an address escaped, a word with no entry may hold one, but a word that the function
    /// wrote with a value that is no address gives none back, until something may have written an
    /// address there: a store of one, a call that gets an address below it, or a join with a path
    /// that did not write it.
    #[test]
    fn a_word_written_with_no_address_gives_none_back() {
        let mut st = Stack::entry(false, 0);
        st.store(Some(Place::At(-16)), 8, false, None, 8, false, false);
        st.assume_escaped();
        assert_eq!(st.load(Some(Place::At(-16)), 8, 8, false).1, None);
        assert_eq!(
            st.load(Some(Place::At(-24)), 8, 8, false).1,
            Some(Place::Anywhere)
        );
        // a byte of the word, written with no address, leaves it so
        let mut byte = st.clone();
        byte.store(Some(Place::At(-12)), 1, false, None, 8, false, false);
        assert_eq!(byte.load(Some(Place::At(-16)), 8, 8, false).1, None);
        // an address stored over it
        let mut over = st.clone();
        over.store(
            Some(Place::At(-16)),
            8,
            false,
            Some(Place::At(-64)),
            8,
            false,
            false,
        );
        assert_eq!(
            over.load(Some(Place::At(-16)), 8, 8, false).1,
            Some(Place::At(-64))
        );
        // an address stored at a place not known exactly that may be the word
        let mut range = st.clone();
        range.store(
            Some(Place::Range {
                lo: -24,
                hi: -16,
                step: 8,
            }),
            8,
            false,
            Some(Place::At(-64)),
            8,
            false,
            false,
        );
        assert_ne!(range.load(Some(Place::At(-16)), 8, 8, false).1, None);
        // a call that gets an address below it
        let mut call = st.clone();
        call.call(&[Place::At(-32)], 8);
        assert_eq!(
            call.load(Some(Place::At(-16)), 8, 8, false).1,
            Some(Place::Anywhere)
        );
        // a join with a path that did not write it
        let mut other = Stack::entry(false, 0);
        other.assume_escaped();
        let mut joined = st.clone();
        joined.join(&other);
        assert_eq!(
            joined.load(Some(Place::At(-16)), 8, 8, false).1,
            Some(Place::Anywhere)
        );
    }

    #[test]
    fn a_call_writes_through_the_addresses_that_it_gets() {
        let mut st = Stack::entry(false, 0);
        st.store(Some(Place::At(-48)), 8, false, None, 8, false, false);
        st.call(&[Place::At(-32)], 8);
        assert!(st.secret_at(-24, 8));
        assert!(!st.secret_at(-48, 8), "below what the callee got");
        let mut st = Stack::entry(false, 0);
        st.call(&[], 8);
        assert!(!st.any_secret(), "a call that gets no address on the stack");
        // Each spilled address lets the callee write from its place up, over the words that
        // hold the others, and an address above the frame lets it write everywhere.
        let mut st = Stack::entry(false, 0);
        st.store(
            Some(Place::At(-40)),
            8,
            false,
            Some(Place::At(-16)),
            8,
            false,
            false,
        );
        st.store(
            Some(Place::At(-8)),
            8,
            false,
            Some(Place::At(-48)),
            8,
            false,
            false,
        );
        st.call(&[], 8);
        assert!(st.secret_at(-48, 8) && !st.secret_at(-56, 8));
        for slot in [-40, -8] {
            assert_eq!(
                st.load(Some(Place::At(slot)), 8, 8, false).1,
                Some(Place::Anywhere)
            );
        }
        st.call(&[Place::At(16)], 8);
        assert!(st.secret_at(-56, 8));
    }

    #[test]
    fn a_followed_call_writes_only_where_its_callee_did() {
        // The caller passes the address -32 (the base) and keeps an address at -40 and one at -8,
        // the second inside what it passed.
        let mut caller = Stack::entry(false, 0);
        caller.store(
            Some(Place::At(-40)),
            8,
            false,
            Some(Place::At(-64)),
            8,
            false,
            false,
        );
        caller.store(
            Some(Place::At(-8)),
            8,
            false,
            Some(Place::At(-64)),
            8,
            false,
            false,
        );
        // The callee's analysis: the address at REGION, a secret written 8 bytes above it, and a
        // public word over the address that the caller kept at -8.
        let mut exit = Stack::entry(false, 0);
        exit.store(Some(Place::At(REGION + 8)), 8, true, None, 8, false, false);
        exit.store(
            Some(Place::At(REGION + 24)),
            8,
            false,
            None,
            8,
            false,
            false,
        );
        let mut after = caller.clone();
        after.call_with(&[Place::At(-32)], -32, &exit, 8);
        assert!(
            after.secret_at(-24, 8),
            "the word that the callee wrote with a secret"
        );
        assert!(
            !after.secret_at(-32, 8) && !after.secret_at(-16, 8),
            "words it did not write"
        );
        assert!(!after.secret_at(-40, 8), "below what it got");
        assert_eq!(
            after.load(Some(Place::At(-40)), 8, 8, false).1,
            Some(Place::At(-64))
        );
        assert_eq!(
            after.load(Some(Place::At(-8)), 8, 8, false).1,
            None,
            "overwritten"
        );
        // A store that the callee did not place exactly, or into the arguments that it got on
        // the stack, leaves the call as one not followed: from -32 up.
        for wild in [Place::From(REGION), Place::Anywhere, Place::At(16)] {
            let mut exit = Stack::entry(false, 0);
            exit.store(Some(wild), 8, true, None, 8, false, false);
            let mut after = caller.clone();
            after.call_with(&[Place::At(-32)], -32, &exit, 8);
            assert!(after.secret_at(-16, 8), "{wild:?}");
        }
        // An address that it left: into what it got, placed again, into its own frame, anywhere.
        let mut exit = Stack::entry(false, 0);
        exit.store(
            Some(Place::At(REGION)),
            8,
            false,
            Some(Place::At(REGION + 16)),
            8,
            false,
            false,
        );
        exit.store(
            Some(Place::At(REGION + 8)),
            8,
            false,
            Some(Place::At(-16)),
            8,
            false,
            false,
        );
        let mut after = caller.clone();
        after.call_with(&[Place::At(-32)], -32, &exit, 8);
        assert_eq!(
            after.load(Some(Place::At(-32)), 8, 8, false).1,
            Some(Place::At(-16))
        );
        assert_eq!(
            after.load(Some(Place::At(-24)), 8, 8, false).1,
            Some(Place::Anywhere)
        );
        // An address that it let escape escapes in the caller too.
        let mut exit = Stack::entry(false, 0);
        exit.store(None, 8, false, Some(Place::At(REGION)), 8, false, false);
        let mut after = caller.clone();
        after.call_with(&[Place::At(-32)], -32, &exit, 8);
        assert!(after.holds_addresses() && after.escaped);
    }

    #[test]
    fn a_seed_gives_the_callee_what_the_caller_knows() {
        let mut caller = Stack::entry(false, 0);
        caller.store(Some(Place::At(-24)), 8, true, None, 8, false, false);
        caller.store(
            Some(Place::At(-16)),
            8,
            false,
            Some(Place::At(-48)),
            8,
            false,
            false,
        );
        let shift = REGION + 32;
        let mut callee = Stack::entry(true, 0);
        callee.plant(&caller.seed(shift));
        // The region holds the caller's secret and its address, moved, and its other bytes are
        // public, though the caller's part of the stack counts as secret below the region.
        assert!(callee.secret_at(REGION + 8, 8));
        assert!(!callee.secret_at(REGION + 16, 8) && !callee.secret_at(REGION, 8));
        assert!(callee.secret_at(16, 8), "the arguments on the stack");
        assert_eq!(
            callee.load(Some(Place::At(REGION + 16)), 8, 8, false).1,
            Some(Place::At(REGION - 16))
        );
        // A caller whose frame holds a secret from -40 up, or above it, seeds that much.
        let mut caller = Stack::entry(true, 0);
        caller.taint(-40);
        let mut callee = Stack::entry(false, 0);
        callee.plant(&caller.seed(shift));
        assert!(callee.secret_at(REGION - 8, 8) && callee.secret_at(REGION + 64, 8));
        assert!(!callee.secret_at(REGION - 16, 8));
    }

    #[test]
    fn a_realigned_stack_moves_what_it_knew_up() {
        assert_eq!(
            Place::At(-8).spread(31),
            Place::Range {
                lo: -8,
                hi: 23,
                step: 1
            }
        );
        assert_eq!(Place::From(-16).spread(31), Place::From(-16));
        assert_eq!(
            Place::At(0).spread(MAX_PLACES),
            Place::From(0),
            "too many places"
        );
        // A secret word may lie up to 31 bytes higher, and nowhere lower.
        let mut st = Stack::entry(false, 8);
        st.store(Some(Place::At(-16)), 8, true, None, 8, false, false);
        st.store(Some(Place::At(-48)), 32, false, None, 8, true, false);
        st.store(
            Some(Place::At(-88)),
            8,
            false,
            Some(Place::At(-8)),
            8,
            false,
            false,
        );
        st.realign(31);
        assert!(st.secret_at(-16, 8) && st.secret_at(15, 8));
        assert!(!st.secret_at(23, 8) && !st.secret_at(-24, 8));
        // A store through an address known from below reaches the saved words that may have
        // moved, but not a byte saved wherever it lies.
        st.store(Some(Place::From(-64)), 4, true, None, 8, false, false);
        assert!(st.secret_at(-20, 4) && !st.secret_at(-17, 1));
        // The address spilled before goes where the analysis does not follow it.
        assert_eq!(
            st.load(Some(Place::At(-88)), 8, 8, false).1,
            Some(Place::Anywhere)
        );
        // The frame may now reach up to 31: a store from below reaches that far, and no further.
        let mut st = Stack::entry(false, 8);
        st.store(Some(Place::From(-80)), 4, true, None, 8, false, false);
        assert!(!st.secret_at(0, 4));
        st.realign(31);
        assert!(st.secret_at(24, 4) && !st.secret_at(31, 4));
    }
}

//! The analysis of AArch64 code, on yaxpeax-arm's decoder.
//!
//! yaxpeax-arm gives an opcode and its operands but not which of them an instruction reads or
//! writes, so this module classes the opcodes: loads write the registers before their memory
//! operand, stores read them, branches read theirs, and the rest write their first operand and read
//! the others. The flags are tracked as one secret or not.

use std::collections::{BTreeMap, BTreeSet};
use std::format;
use std::string::ToString;
use std::vec;
use std::vec::Vec;

use yaxpeax_arch::{Decoder, U8Reader};
use yaxpeax_arm::armv8::a64::{
    InstDecoder, Instruction, Opcode, Operand, SIMDSizeCode, ShiftStyle, SizeCode,
};

use super::blocks::{Analysis, Key, Next};
use super::stack::{self, Place, Stack, join_places};
use super::values::{
    self, Comparison, Cond, Moves, Values, join_value_maps, sign_extend, truncate,
};
use super::{Callee, Finding, Helper, Helpers, Kind, Site, Summary};

/// The registers that carry arguments in the AAPCS64, those that carry results, and those that a
/// callee may change apart from the results.
const ARGUMENTS: [u16; 17] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 32, 33, 34, 35, 36, 37, 38, 39];
const RESULTS: [u16; 6] = [0, 1, 32, 33, 34, 35];
const CLOBBERED: [u16; 38] = [
    2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 30, 36, 37, 38, 39, 48, 49, 50, 51,
    52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63,
];

/// Register ids: 0 to 30 the general registers, [`SP`] the stack pointer, 32 to 63 the vector
/// registers.
const SP: u16 = 31;
/// A register of the analysis alone: the values that the flags compared, once the register that
/// held them changed.
const COMPARED: u16 = 99;
/// The frame pointer, `x29`.
const FP: u16 = 29;
/// The registers that a function must restore before it returns, `x19` to `x28`, the frame
/// pointer and the return address, and `d8` to `d15`.
const SAVED: [u16; 20] = [
    19, 20, 21, 22, 23, 24, 25, 26, 27, 28, FP, 30, 40, 41, 42, 43, 44, 45, 46, 47,
];

/// What the analysis knows at one point of a function.
#[derive(Clone, PartialEq, Eq, Default)]
struct State {
    regs: BTreeSet<u16>,
    flags: bool,
    /// The stack pointer relative to the stack pointer at entry, while known.
    sp: Option<i64>,
    /// The registers other than the stack pointer that may hold an address on the stack, the
    /// frame pointer among them, and where it points.
    places: BTreeMap<u16, Place>,
    /// The bytes of the stack that may hold a secret, and the addresses spilled there.
    stack: Stack,
    /// The registers that the function must restore and that still hold their value from entry:
    /// a store of one of them to the stack saves it.
    unchanged: BTreeSet<u16>,
    /// The registers that hold an address of constant data, from `adrp` or `adr`.
    constant: BTreeSet<u16>,
    /// The values that registers may hold, where the analysis knows a few, as 64 bits.
    values: BTreeMap<u16, Values>,
    /// The values of words spilled to the stack, by offset, with their size.
    slot_values: BTreeMap<i64, (i64, Values)>,
    /// What the flags hold the comparison of, while they hold one with a constant.
    compared: Option<Comparison<u16>>,
    /// The offsets of two exact addresses on the stack, while the flags hold their comparison.
    addresses: Option<(i64, i64)>,
    /// A register that holds an address on the stack of several, while the flags hold its comparison
    /// with an exact one and it has not changed: the register, the offset of the exact one, and
    /// whether the register came first, so that a branch on the flags narrows it.
    ranged: Option<(u16, i64, bool)>,
    /// The registers that hold the word that they were loaded from, by its offset, while neither
    /// changed: a branch that narrows the values of one narrows those of the other.
    copies: BTreeMap<u16, i64>,
    /// The registers that `mov` copied another register into, while neither changed: a branch
    /// that narrows the values of one narrows those of the other.
    moves: Moves,
}

impl State {
    fn entry(incoming_secret: bool) -> Self {
        State {
            sp: Some(0),
            stack: Stack::entry(incoming_secret, 0),
            unchanged: SAVED.iter().copied().collect(),
            ..State::default()
        }
    }

    fn join(&mut self, other: &State) -> bool {
        let before = self.clone();
        self.regs.extend(other.regs.iter().copied());
        self.flags |= other.flags;
        if self.sp != other.sp {
            self.sp = None;
        }
        join_places(&mut self.places, &other.places);
        self.stack.join(&other.stack);
        self.unchanged = self
            .unchanged
            .intersection(&other.unchanged)
            .copied()
            .collect();
        self.constant = self
            .constant
            .intersection(&other.constant)
            .copied()
            .collect();
        join_value_maps(&mut self.values, &other.values);
        self.slot_values = self
            .slot_values
            .iter()
            .filter_map(|(o, (size, v))| {
                let (other_size, w) = other.slot_values.get(o)?;
                (size == other_size).then_some(())?;
                Some((*o, (*size, values::join_values(v, w)?)))
            })
            .collect();
        if self.compared != other.compared {
            self.compared = None;
        }
        if self.addresses != other.addresses {
            self.addresses = None;
        }
        if self.ranged != other.ranged {
            self.ranged = None;
        }
        self.copies.retain(|r, o| other.copies.get(r) == Some(o));
        self.moves.retain(|r, m| other.moves.get(r) == Some(m));
        *self != before
    }

    fn secret(&self, r: u16) -> bool {
        r != SP && self.regs.contains(&r)
    }

    /// Where `r` points on the stack, if it may hold an address on it.
    fn place(&self, r: u16) -> Option<Place> {
        if r == SP {
            Some(self.sp.map_or(Place::Anywhere, Place::At))
        } else {
            self.places.get(&r).copied()
        }
    }

    /// What the state knows exactly, by which the analysis keeps states apart: the stack pointer,
    /// the registers and spilled words of one value, and the addresses at an exact place.
    fn key(&self) -> Key {
        let one = |v: &Values| (v.len() == 1).then(|| v.first().copied()).flatten();
        let mut places = vec![(0, 0, self.sp.unwrap_or(i64::MIN))];
        places.extend(self.places.iter().filter_map(|(&r, p)| match p {
            Place::At(k) => Some((3, i64::from(r), *k)),
            _ => None,
        }));
        places.extend(self.stack.exact_pointers().map(|(slot, k)| (4, slot, k)));
        let mut values: Vec<(u8, i64, i64)> = self
            .values
            .iter()
            .filter_map(|(&r, v)| Some((1, i64::from(r), one(v)?)))
            .collect();
        values.extend(
            self.slot_values
                .iter()
                .filter_map(|(&o, (_, v))| Some((2, o, one(v)?))),
        );
        Key { places, values }
    }

    /// Forgets the values of the words that a store of `size` bytes at `place` may change.
    fn forget_slots(&mut self, place: Option<Place>, size: i64) {
        let (lo, hi) = match place {
            Some(Place::At(o)) => (o, o + size),
            Some(Place::Range { lo, hi, .. }) => (lo, hi + size),
            Some(Place::From(k)) => (k, i64::MAX),
            Some(Place::Anywhere) => (i64::MIN, i64::MAX),
            None => return,
        };
        self.slot_values
            .retain(|&o, (s, _)| o + *s <= lo || o >= hi);
        self.copies.retain(|_, &mut o| o + 8 <= lo || o >= hi);
    }

    /// Forgets what the analysis knows of the value of `r`, written. Where the flags hold a
    /// comparison of its values, those values move to [`COMPARED`], which the comparison then
    /// names, so that a branch on the flags still goes the one way that they allow.
    fn forget_value(&mut self, r: u16) {
        if let Some(c) = self.compared.as_mut().filter(|c| c.loc == r) {
            match self.values.get(&r).cloned() {
                Some(v) => {
                    self.values.insert(COMPARED, v);
                    c.loc = COMPARED;
                }
                None => self.compared = None,
            }
        }
        self.values.remove(&r);
        self.copies.remove(&r);
        self.moves
            .retain(|&copy, &mut (source, _)| copy != r && source != r);
    }

    /// Forgets what the flags held, as they change.
    fn forget_flags(&mut self) {
        self.compared = None;
        self.addresses = None;
        self.ranged = None;
        self.values.remove(&COMPARED);
    }

    /// The state after the function aligns the address at `offset` on the stack down by up to
    /// `by` bytes, an amount that it does not know, into `r`. The offsets count from the aligned
    /// address from then on, as if it had not moved: what the analysis knew of the stack before,
    /// the addresses that other registers hold among it, may lie up to `by` bytes higher, and the
    /// values of the words spilled before are no longer known by their offset.
    fn realign(&mut self, r: u16, offset: i64, by: i64) {
        for p in self.places.values_mut() {
            *p = p.spread(by);
        }
        if r != SP {
            self.sp = None;
        }
        self.stack.realign(by);
        self.slot_values.clear();
        self.copies.clear();
        self.addresses = None;
        self.ranged = None;
        self.set_place(r, Some(Place::At(offset)));
    }

    /// Records where `r` points on the stack.
    fn set_place(&mut self, r: u16, place: Option<Place>) {
        if r == SP {
            self.sp = match place {
                Some(Place::At(s)) => Some(s),
                _ => None,
            };
        } else {
            match place {
                Some(p) => self.places.insert(r, p),
                None => self.places.remove(&r),
            };
            if self.ranged.is_some_and(|(c, ..)| c == r) {
                self.ranged = None;
            }
        }
    }
}

/// The registers that an operand names. Register 31 is the zero register in `Register` and
/// `RegShift`, which holds no secret, and the stack pointer in `RegisterOrSP`.
fn registers(op: &Operand) -> Vec<u16> {
    match *op {
        Operand::Register(_, n) | Operand::RegShift(_, _, _, n) if n < 31 => vec![n],
        Operand::RegisterOrSP(_, n) => vec![n],
        Operand::RegisterPair(_, n) if n < 31 => vec![n, n + 1],
        Operand::SIMDRegister(_, n)
        | Operand::SIMDRegisterElements(_, n, _)
        | Operand::SIMDRegisterElementsLane(_, n, _, _)
        | Operand::SIMDRegisterElementsMultipleLane(_, n, _, _, _) => vec![32 + n],
        Operand::SIMDRegisterGroup(_, n, _, k) => {
            (0..u16::from(k)).map(|i| 32 + (n + i) % 32).collect()
        }
        Operand::SIMDRegisterGroupLane(n, _, _, k) => {
            (0..u16::from(k)).map(|i| 32 + (n + i) % 32).collect()
        }
        _ => vec![],
    }
}

fn memory(op: &Operand) -> bool {
    matches!(
        op,
        Operand::RegPreIndex(..)
            | Operand::RegPostIndex(..)
            | Operand::RegRegOffset(..)
            | Operand::RegPostIndexReg(..)
    )
}

/// The bytes that a register operand of a load or store moves.
fn width(op: &Operand) -> i64 {
    match *op {
        Operand::Register(SizeCode::W, _) => 4,
        Operand::SIMDRegister(size, _) | Operand::SIMDRegisterElements(size, _, _) => match size {
            SIMDSizeCode::B => 1,
            SIMDSizeCode::H => 2,
            SIMDSizeCode::S => 4,
            SIMDSizeCode::D => 8,
            SIMDSizeCode::Q => 16,
        },
        Operand::SIMDRegisterGroup(size, _, _, k) => {
            i64::from(k)
                * if matches!(size, SIMDSizeCode::Q) {
                    16
                } else {
                    8
                }
        }
        _ => 8,
    }
}

#[derive(PartialEq, Eq)]
enum Class {
    Load,
    Store,
    Branch,
    Other,
}

fn class(name: &str) -> Class {
    match name {
        "B" | "BL" | "BR" | "BLR" | "RET" | "CBZ" | "CBNZ" | "TBZ" | "TBNZ" => Class::Branch,
        _ if name.starts_with("Bcc")
            || name.starts_with("BLRA")
            || name.starts_with("BRA")
            || name.starts_with("RETA") =>
        {
            Class::Branch
        }
        _ if name.starts_with("LD") => Class::Load,
        _ if name.starts_with("ST") => Class::Store,
        _ => Class::Other,
    }
}

fn sets_flags(name: &str) -> bool {
    matches!(
        name,
        "ADDS"
            | "SUBS"
            | "ANDS"
            | "BICS"
            | "ADCS"
            | "SBCS"
            | "CCMP"
            | "CCMN"
            | "FCMP"
            | "FCMPE"
            | "FCCMP"
            | "FCCMPE"
            | "SETF8"
            | "SETF16"
            | "RMIF"
            | "CFINV"
            | "AXFLAG"
            | "XAFLAG"
    )
}

fn reads_flags(name: &str) -> bool {
    matches!(
        name,
        "CSEL"
            | "CSINC"
            | "CSINV"
            | "CSNEG"
            | "FCSEL"
            | "ADC"
            | "ADCS"
            | "SBC"
            | "SBCS"
            | "CCMP"
            | "CCMN"
            | "FCCMP"
            | "FCCMPE"
            | "CFINV"
            | "RMIF"
            | "AXFLAG"
            | "XAFLAG"
    ) || name.starts_with("Bcc")
}

/// Opcodes without a destination register.
fn writes_nothing(name: &str) -> bool {
    matches!(
        name,
        "MSR"
            | "CCMP"
            | "CCMN"
            | "FCMP"
            | "FCMPE"
            | "FCCMP"
            | "FCCMPE"
            | "PRFM"
            | "PRFUM"
            | "NOP"
            | "HINT"
            | "YIELD"
            | "DSB"
            | "DMB"
            | "ISB"
            | "SB"
            | "CLREX"
            | "SETF8"
            | "SETF16"
            | "RMIF"
            | "CFINV"
            | "AXFLAG"
            | "XAFLAG"
            | "BTI"
            | "PACIASP"
            | "AUTIASP"
            | "PACIBSP"
            | "AUTIBSP"
    )
}

/// Writes that keep part of the destination, whose old secret stays.
fn merges(name: &str, dst: &Operand) -> bool {
    matches!(
        name,
        "MOVK"
            | "BFM"
            | "INS"
            | "BSL"
            | "BIT"
            | "BIF"
            | "FMLA"
            | "FMLS"
            | "MLA"
            | "MLS"
            | "SLI"
            | "SRI"
    ) || matches!(
        dst,
        Operand::SIMDRegisterElementsLane(..) | Operand::SIMDRegisterGroupLane(..)
    )
}

/// Runs `inst`, at `pc`, on `st`, and returns what it may reveal, with what the functions that it
/// calls reveal where the analysis reports, as `report` says. `bounds` are the addresses of the
/// function, to tell a jump out of it, a tail call.
fn step(
    inst: &Instruction,
    pc: u64,
    st: &mut State,
    calls: &mut Calls<'_, '_>,
    bounds: (u64, u64),
    report: bool,
) -> (Vec<Kind>, Vec<Finding>) {
    let ops = &inst.operands;
    let name = format!("{:?}", inst.opcode);
    let name = name.as_str();
    let class = class(name);
    let mut found = Vec::new();
    let mut inherited = Vec::new();
    // The constant addresses before this instruction, which may overwrite its own source.
    let constant = st.constant.clone();
    let at = ops.iter().position(memory);

    let (dsts, srcs): (Vec<&Operand>, Vec<&Operand>) = match class {
        Class::Load => (ops[..at.unwrap_or(1)].iter().collect(), Vec::new()),
        Class::Store => {
            let n = at.unwrap_or(1);
            if name.starts_with("STX") || name.starts_with("STLX") {
                (vec![&ops[0]], ops[1..n].iter().collect())
            } else {
                (Vec::new(), ops[..n].iter().collect())
            }
        }
        Class::Branch => (Vec::new(), ops.iter().collect()),
        Class::Other if writes_nothing(name) => (Vec::new(), ops.iter().collect()),
        Class::Other => (vec![&ops[0]], ops[1..].iter().collect()),
    };
    let mut secret = reads_flags(name) && st.flags;
    secret |= srcs
        .iter()
        .any(|s| !memory(s) && registers(s).iter().any(|&r| st.secret(r)));

    // Where the result points on the stack, for an instruction that computes an address, and
    // the values that it holds, and the comparison that it leaves in the flags.
    let computed = if class == Class::Other {
        computed_place(st, name, ops, &srcs)
    } else {
        None
    };
    let computed_values = if class == Class::Other {
        computed_values(st, inst, name)
    } else {
        None
    };
    let comparison = comparison(st, inst, name);
    // `and` of an exact address on the stack with -2^k aligns it down, as a function with an
    // object aligned above 16 bytes aligns its stack pointer: `and sp, x9, #-64`.
    let aligned = match (name, ops[0], ops[1], ops[2]) {
        (
            "AND",
            Operand::RegisterOrSP(SizeCode::X, d) | Operand::Register(SizeCode::X, d),
            Operand::Register(SizeCode::X, s),
            Operand::Imm64(mask),
        ) if d < 31 || matches!(ops[0], Operand::RegisterOrSP(..)) => {
            match (st.place(s), stack::alignment(mask as i64)) {
                (Some(Place::At(o)), Some(by)) if s < 31 => Some((d, o, by)),
                _ => None,
            }
        }
        _ => None,
    };
    // `subs` and `cmp` of two registers that hold addresses on the stack: two exact ones, or one
    // of several and an exact one.
    let operands = match (name, inst.operands[1], inst.operands[2]) {
        (
            "SUBS",
            Operand::Register(SizeCode::X, a) | Operand::RegisterOrSP(SizeCode::X, a),
            Operand::Register(SizeCode::X, b)
            | Operand::RegShift(ShiftStyle::LSL, 0, SizeCode::X, b),
        ) if b < 31 => Some((a, st.place(a), b, st.place(b))),
        _ => None,
    };
    let (addresses, ranged) = match operands {
        Some((_, Some(Place::At(x)), _, Some(Place::At(y)))) => (Some((x, y)), None),
        Some((a, Some(Place::Range { .. }), _, Some(Place::At(y)))) if a != SP => {
            (None, Some((a, y, true)))
        }
        Some((_, Some(Place::At(x)), b, Some(Place::Range { .. }))) => (None, Some((b, x, false))),
        _ => (None, None),
    };
    let mut loaded_values: Vec<(u16, Values, i64)> = Vec::new();

    // Memory.
    let mut load_parts: Option<Vec<LoadPart>> = None;
    let mut writeback: Option<(u16, i64, Option<u16>)> = None;
    if let Some(i) = at {
        let (base, offset, index, pre, update) = match ops[i] {
            Operand::RegPreIndex(b, o, w) => (b, i64::from(o), None, true, w),
            Operand::RegPostIndex(b, o) => (b, i64::from(o), None, false, true),
            Operand::RegRegOffset(b, x, ..) => (b, 0, Some(x), true, false),
            Operand::RegPostIndexReg(b, x) => (b, 0, Some(x), false, true),
            _ => unreachable!("not a memory operand"),
        };
        // The values of the index as the access adds it: extended, then shifted.
        let index_values = match ops[i] {
            Operand::RegRegOffset(_, x, size, extend, amount) if x < 31 => st
                .values
                .get(&x)
                .and_then(|v| extended(v, size, extend, u32::from(amount))),
            _ => None,
        };
        let index = index.filter(|&x| x < 31);
        if st.secret(base) || index.is_some_and(|x| st.secret(x)) {
            found.push(Kind::Address);
        }
        // The status register of an exclusive store is not stored.
        let exclusive = name.starts_with("STX") || name.starts_with("STLX");
        let moved: Vec<&Operand> = ops[usize::from(exclusive)..i]
            .iter()
            .filter(|o| !registers(o).is_empty())
            .collect();
        let size = if name.ends_with("SB") || name.ends_with('B') && !name.ends_with("AB") {
            1
        } else if name.ends_with("SH") || name.ends_with('H') {
            2
        } else if name.ends_with("SW") {
            4
        } else {
            moved.iter().map(|o| width(o)).sum::<i64>().max(1)
        };
        // Where the access lands on the stack, if its base may point there.
        let place = st.place(base).map(|p| match (index, pre) {
            (Some(x), true) if st.place(x).is_none() => match &index_values {
                Some(v) => p.plus_values(v, 1),
                None => p.plus_index(),
            },
            (Some(_), true) => Place::Anywhere,
            (_, false) => p,
            (None, true) => p.offset(offset),
        });
        // The registers of a pair, each with the bytes that it moves, one after the other: a
        // public word next to a secret one on the stack stays public.
        let parts: Vec<(i64, i64, Vec<u16>)> = if moved.len() >= 2 {
            let mut at = 0;
            moved
                .iter()
                .map(|o| {
                    let w = if name == "LDPSW" { 4 } else { width(o) };
                    at += w;
                    (at - w, w, registers(o))
                })
                .collect()
        } else {
            vec![(0, size, moved.iter().flat_map(|o| registers(o)).collect())]
        };
        match class {
            Class::Load => {
                let constant_base =
                    st.constant.contains(&base) && !index.is_some_and(|x| st.secret(x));
                let loaded: Vec<LoadPart> = parts
                    .iter()
                    .map(|(at, w, regs)| {
                        let (value, pointer) =
                            st.stack
                                .load(place.map(|p| p.offset(*at)), *w, 8, constant_base);
                        (regs.clone(), value, pointer)
                    })
                    .collect();
                secret |= loaded.iter().any(|p| p.1);
                load_parts = Some(loaded);
                // Words spilled whole and loaded back keep their values.
                if name == "LDR" || name == "LDP" {
                    for (at, w, regs) in &parts {
                        if let (Some(Place::At(o)), [r]) =
                            (place.map(|p| p.offset(*at)), regs.as_slice())
                            && let Some((size, v)) = st.slot_values.get(&o)
                            && size == w
                        {
                            loaded_values.push((*r, v.clone(), o));
                        }
                    }
                }
            }
            Class::Store => {
                st.forget_slots(place, size);
                if name == "STR" || name == "STP" {
                    for (at, w, regs) in &parts {
                        if let (Some(Place::At(o)), [r]) =
                            (place.map(|p| p.offset(*at)), regs.as_slice())
                            && let Some(v) = st.values.get(r)
                        {
                            st.slot_values.insert(o, (*w, v.clone()));
                            st.copies.insert(*r, o);
                        }
                    }
                }
                for (at, w, regs) in &parts {
                    let value = regs.iter().any(|&r| st.secret(r)) || (regs.is_empty() && secret);
                    let pointer = regs.iter().find_map(|&r| st.place(r));
                    let saves = *w == 8 && regs.iter().all(|&r| st.unchanged.contains(&r));
                    st.stack.store(
                        place.map(|p| p.offset(*at)),
                        *w,
                        value,
                        pointer,
                        8,
                        saves,
                        false,
                    );
                }
            }
            _ => {}
        }
        if update {
            writeback = Some((base, offset, index));
        }
    }

    // What the instruction reveals.
    let target = ops.iter().find_map(|o| match *o {
        Operand::PCOffset(x) => Some(pc.wrapping_add(x as u64)),
        _ => None,
    });
    let outside = target.filter(|t| !(bounds.0..bounds.1).contains(t));
    let mut call: Option<u64> = None;
    match name {
        _ if name.starts_with("Bcc") && st.flags => found.push(Kind::Branch),
        "CBZ" | "CBNZ" | "TBZ" | "TBNZ" if registers(&ops[0]).iter().any(|&r| st.secret(r)) => {
            found.push(Kind::Branch)
        }
        _ if name.starts_with("BLR") => found.push(Kind::Call),
        _ if name == "BR" || name.starts_with("BRA") => found.push(Kind::IndirectJump),
        "UDIV" | "SDIV" if secret => found.push(Kind::Division),
        _ => {}
    }
    if name == "BL" {
        call = target;
    } else if class == Class::Branch && outside.is_some() {
        call = outside;
    }
    // The addresses on the stack that a callee gets in its argument registers, at a call.
    let passed: Vec<Place> = if call.is_some() || name.starts_with("BLR") {
        ARGUMENTS.iter().filter_map(|&r| st.place(r)).collect()
    } else {
        Vec::new()
    };
    // The exact addresses on the stack among them, by argument and from the lowest, which the
    // callee's analysis gets in a region of their own, when every one is exact (stack::REGION).
    let exact: Vec<(u8, i64)> = ARGUMENTS
        .iter()
        .enumerate()
        .filter_map(|(i, &r)| match st.place(r) {
            Some(Place::At(k)) => Some((i as u8, k)),
            _ => None,
        })
        .collect();
    let base = exact.iter().map(|&(_, k)| k).min().unwrap_or(0);
    let all_exact = exact.len() == passed.len();
    // What the callee leaves on the stack above its frame, where its analysis says all of it.
    let mut effect: Option<Stack> = None;
    let mut returns_secret = true;
    let site = call.and_then(|target| (calls.helper)(pc, target));
    let helper = site.and_then(Site::helper);
    if let Some(h) = helper {
        found.extend(h.findings(&|i| st.secret(ARGUMENTS[i])));
    } else if let Some(target) = call {
        let entry = Entry {
            regs: ARGUMENTS
                .iter()
                .copied()
                .filter(|&r| st.secret(r))
                .collect(),
            incoming_secret: st.stack.any_secret(),
            stack_args: if all_exact {
                exact.iter().map(|&(i, k)| (i, k - base)).collect()
            } else {
                Vec::new()
            },
            seed: (all_exact && !exact.is_empty()).then(|| st.stack.seed(stack::REGION - base)),
            escaped: st.stack.holds_addresses(),
        };
        // A relocation names the function that an object file calls: one of the file, which the
        // analysis follows at the address that it gives it, or one out of the file.
        let mut diverging = matches!(site, Some(Site::Diverges));
        let followed = match site {
            Some(Site::Function(t, _)) => calls.follow(t, entry),
            Some(Site::Outside | Site::Diverges) => None,
            _ => calls.follow(target, entry),
        };
        match followed {
            Some(summary) if summary.diverges => diverging = true,
            Some(summary) => {
                returns_secret = summary.returns_secret;
                if all_exact {
                    effect = summary.effect().cloned();
                }

                // Only where the analysis reports: its passes to the fixed point follow the call
                // again for every state, and would copy every finding of the callee each time.
                if report {
                    inherited.extend(summary.findings.values().cloned());
                }
            }
            None if diverging => {}
            None => found.push(Kind::Call),
        }
        if diverging {
            calls.diverged = true;
        }
    }

    // Results.
    if sets_flags(name) {
        st.flags = secret;
    }
    for d in &dsts {
        for r in registers(d) {
            st.unchanged.remove(&r);
            let part = load_parts
                .as_ref()
                .and_then(|parts| parts.iter().find(|(regs, ..)| regs.contains(&r)));
            // Where the register points: a spilled address loaded back, or a computed one.
            let place = match part {
                Some(&(_, _, pointer)) => pointer,
                None if class == Class::Other && merges(name, d) && st.place(r).is_some() => {
                    Some(Place::Anywhere)
                }
                None if class == Class::Other => computed,
                None => None,
            };
            st.set_place(r, place);
            st.forget_value(r);
            match loaded_values.iter().find(|(reg, ..)| *reg == r) {
                Some((_, v, o)) => {
                    st.values.insert(r, v.clone());
                    st.copies.insert(r, *o);
                }
                None if class == Class::Other => {
                    if let Some(v) = computed_values.clone() {
                        st.values.insert(r, v);
                    }
                    if let Some(source) = moved_from(name, ops).filter(|&s| s != r) {
                        st.moves.insert(r, (source, size_of(d)));
                    }
                }
                None => {}
            }
            if r == SP {
                continue;
            }
            st.constant.remove(&r);
            let secret = part.map_or(secret, |&(_, s, _)| s);
            if secret {
                st.regs.insert(r);
            } else if !merges(name, d) {
                st.regs.remove(&r);
            }
        }
    }
    if let Some((r, offset, by)) = aligned {
        st.realign(r, offset, by);
    }
    if let Some(h) = helper {
        call_helper(st, h);
    } else if call.is_some() || name.starts_with("BLR") {
        // The results are secret if the callee may return a secret, or if it was not followed.
        // The registers that it may change hold what it left there.
        for r in RESULTS {
            if returns_secret {
                st.regs.insert(r);
            } else {
                st.regs.remove(&r);
            }
        }
        st.regs.extend(CLOBBERED);
        // The callee may leave anything in the registers that it may change, and an address on
        // the stack that it got in its results.
        let result = (!passed.is_empty()).then_some(Place::Anywhere);
        for r in CLOBBERED {
            st.unchanged.remove(&r);
            st.set_place(r, None);
            st.forget_value(r);
        }
        for r in [0, 1] {
            st.set_place(r, result);
            st.forget_value(r);
        }
        // A callee that gets an address on the stack may change the words there.
        if !passed.is_empty() {
            st.slot_values.clear();
            st.copies.clear();
        }
        match &effect {
            Some(exit) => st.stack.call_with(&passed, base, exit, 8),
            None => st.stack.call(&passed, 8),
        }
        st.forget_flags();
    }
    // The flags: a comparison with a constant, of two exact addresses on the stack, or nothing
    // that the analysis follows. `msr` may write them, to `nzcv`.
    if sets_flags(name) || name == "MSR" {
        st.forget_flags();
    }
    if sets_flags(name) {
        st.compared = comparison;
        st.addresses = addresses;
        st.ranged = ranged;
    }
    if let Some((base, offset, index)) = writeback {
        // The base moves by the offset, or by an index whose value the analysis does not know.
        let moved = st.place(base).map(|p| match index {
            Some(_) => Place::Anywhere,
            None => p.offset(offset),
        });
        st.set_place(base, moved);
        st.unchanged.remove(&base);
        st.forget_value(base);
        if base != SP && index.is_some_and(|x| st.secret(x)) {
            st.regs.insert(base);
        }
    }

    // Addresses of constant data.
    let immediate = |o: &Operand| match *o {
        Operand::Immediate(i) => Some(i64::from(i)),
        _ => None,
    };
    match (name, &ops[0], &ops[1]) {
        ("ADRP" | "ADR", Operand::Register(_, d), _) => {
            st.constant.insert(*d);
        }
        ("ADD", Operand::RegisterOrSP(_, d), Operand::RegisterOrSP(_, s))
            if constant.contains(s) && immediate(&ops[2]).is_some() =>
        {
            st.constant.insert(*d);
        }
        _ => {}
    }
    (found, inherited)
}

/// The values of a register of `size` as an operand extended or shifted by `style` and `amount`
/// adds them.
fn extended(values: &Values, size: SizeCode, style: ShiftStyle, amount: u32) -> Option<Values> {
    let width = if size == SizeCode::W { 4 } else { 8 };
    let extend = |v: i64| -> Option<i64> {
        Some(match style {
            ShiftStyle::LSL | ShiftStyle::UXTX | ShiftStyle::SXTX => truncate(v, width),
            ShiftStyle::UXTW => truncate(v, 4),
            ShiftStyle::SXTW => sign_extend(v, 4),
            ShiftStyle::UXTB => truncate(v, 1),
            ShiftStyle::UXTH => truncate(v, 2),
            ShiftStyle::SXTB => sign_extend(v, 1),
            ShiftStyle::SXTH => sign_extend(v, 2),
            _ => return None,
        })
    };
    values::fit(
        values
            .iter()
            .map(|&v| extend(v).map(|x| x.wrapping_shl(amount)))
            .collect::<Option<Values>>()?,
    )
}

/// The width in bytes of a register operand, 8 for an X register and 4 for a W one.
fn size_of(op: &Operand) -> usize {
    match *op {
        Operand::Register(SizeCode::W, _) | Operand::RegisterOrSP(SizeCode::W, _) => 4,
        _ => 8,
    }
}

/// The values of a source operand: a register, the zero register, an immediate, or a register
/// shifted or extended.
fn operand_values(st: &State, op: &Operand) -> Option<Values> {
    match *op {
        // The zero register, also shifted or extended, as yaxpeax-arm gives the second source of
        // `orr`, `add` and the like: `mov xd, xzr` is `orr xd, xzr, xzr, lsl #0`.
        Operand::Register(_, 31) | Operand::RegShift(_, _, _, 31) => Some(Values::from([0])),
        Operand::Register(size, n) | Operand::RegisterOrSP(size, n) if n < 31 => {
            st.values.get(&n).map(|v| {
                v.iter()
                    .map(|&x| truncate(x, if size == SizeCode::W { 4 } else { 8 }))
                    .collect()
            })
        }
        Operand::Immediate(i) => Some(Values::from([i64::from(i)])),
        Operand::Imm16(i) => Some(Values::from([i64::from(i)])),
        Operand::Imm64(i) => Some(Values::from([i as i64])),
        Operand::ImmShift(i, s) => Some(Values::from([i64::from(i) << s])),
        Operand::RegShift(style, amount, size, n) if n < 31 => {
            let v = st.values.get(&n)?;
            let width = if size == SizeCode::W { 4 } else { 8 };
            match style {
                ShiftStyle::LSR => values::fit(
                    v.iter()
                        .map(|&x| {
                            (truncate(x, width) as u64).wrapping_shr(u32::from(amount)) as i64
                        })
                        .collect(),
                ),
                ShiftStyle::ASR => values::fit(
                    v.iter()
                        .map(|&x| sign_extend(x, width).wrapping_shr(u32::from(amount)))
                        .collect(),
                ),
                _ => extended(v, size, style, u32::from(amount)),
            }
        }
        _ => None,
    }
}

/// The values of the result of `inst`, for an instruction other than a load or a store, where the
/// analysis follows them: moves, additions, subtractions, logic, shifts and selections of known
/// values, as the destination's width holds them.
fn computed_values(st: &State, inst: &Instruction, name: &str) -> Option<Values> {
    let ops = &inst.operands;
    let width = size_of(&ops[0]);
    let fit = |v: Values| values::fit(v.into_iter().map(|x| truncate(x, width)).collect());
    let operand = |i: usize| operand_values(st, &ops[i]);
    let both = |f: fn(i64, i64) -> i64| -> Option<Values> {
        values::pairs(&operand(1)?, &operand(2)?, |x, y| truncate(f(x, y), width))
    };
    match name {
        "MOVZ" => operand(1).and_then(fit),
        "MOVN" => operand(1).and_then(|v| fit(v.iter().map(|&x| !x).collect())),
        "ORR" if matches!(ops[1], Operand::Register(_, 31)) => operand(2).and_then(fit),
        "ADD" | "ADDS" => both(i64::wrapping_add),
        "SUB" | "SUBS" => both(i64::wrapping_sub),
        "AND" | "ANDS" => both(|x, y| x & y),
        "ORR" => both(|x, y| x | y),
        "EOR" => both(|x, y| x ^ y),
        "NEG" => operand(1).and_then(|v| fit(v.iter().map(|&x| x.wrapping_neg()).collect())),
        "CSEL" => values::join_values(&operand(1)?, &operand(2)?).and_then(fit),
        "CSINC" => {
            let b: Values = operand(2)?.iter().map(|&x| x.wrapping_add(1)).collect();
            values::join_values(&operand(1)?, &b).and_then(fit)
        }
        "UBFM" | "SBFM" => {
            let (Operand::Immediate(immr), Operand::Immediate(imms)) = (ops[2], ops[3]) else {
                return None;
            };
            let bits = width as u32 * 8;
            let v = operand(1)?;
            let field = |x: i64| -> i64 {
                let x = truncate(x, width) as u64;
                let (immr, imms) = (immr, imms);
                let r = if imms >= immr {
                    let len = imms - immr + 1;
                    let f = (x >> immr)
                        & if len >= 64 {
                            u64::MAX
                        } else {
                            (1u64 << len) - 1
                        };
                    if name == "SBFM" && len < 64 && (f >> (len - 1)) & 1 == 1 {
                        f | !((1u64 << len) - 1)
                    } else {
                        f
                    }
                } else {
                    let len = imms + 1;
                    let f = x & ((1u64 << len) - 1);
                    let f = if name == "SBFM" && (f >> imms) & 1 == 1 {
                        f | !((1u64 << len) - 1)
                    } else {
                        f
                    };
                    f << (bits - immr)
                };
                r as i64
            };
            fit(v.iter().map(|&x| field(x)).collect())
        }
        _ => None,
    }
}

/// The comparison that `inst` leaves in the flags, if the analysis can narrow values by it: `cmp`
/// with a constant or a register of one known value, `tst`, and a subtraction that sets the
/// flags, as a comparison of its source, or of its result plus the constant when it overwrites
/// its source. Other instructions that set the flags give those of their result.
fn comparison(st: &State, inst: &Instruction, name: &str) -> Option<Comparison<u16>> {
    let ops = &inst.operands;
    let reg = |i: usize| match ops[i] {
        Operand::Register(_, n) | Operand::RegisterOrSP(_, n) if n < 31 => Some(n),
        _ => None,
    };
    let zero = matches!(ops[0], Operand::Register(_, 31));
    let constant = || {
        let v = operand_values(st, &ops[2])?;
        (v.len() == 1).then(|| v.first().copied()).flatten()
    };
    let width = size_of(&ops[1]);
    match name {
        "SUBS" => {
            let Some(c) = constant() else {
                // `cmp` of a bound of one value with a register of several.
                let first = operand_values(st, &ops[1])?;
                let first = (first.len() == 1)
                    .then(|| first.first().copied())
                    .flatten()?;
                return match (zero, ops[2]) {
                    (
                        true,
                        Operand::Register(_, n) | Operand::RegShift(ShiftStyle::LSL, 0, _, n),
                    ) if n < 31 => Some(Comparison {
                        swapped: true,
                        ..Comparison::with(n, first, width)
                    }),
                    _ => None,
                };
            };
            let rn = reg(1)?;
            Some(match reg(0) {
                Some(rd) if rd == rn => Comparison {
                    delta: c,
                    ..Comparison::with(rd, c, width)
                },
                _ => Comparison::with(rn, c, width),
            })
        }
        "ANDS" if zero => Some(Comparison {
            test: true,
            ..Comparison::with(reg(1)?, constant()?, width)
        }),
        // `cmn`, `adds` into the zero register: the flags of `rn + c`, whose zero and sign the
        // comparison decides.
        "ADDS" if zero => Some(Comparison {
            delta: constant()?,
            zero_only: true,
            ..Comparison::with(reg(1)?, 0, width)
        }),
        _ if sets_flags(name) && !zero => reg(0).map(|rd| Comparison {
            zero_only: true,
            ..Comparison::with(rd, 0, size_of(&ops[0]))
        }),
        _ => None,
    }
}

/// The condition of `b.cond`, from its code, as the analysis narrows values by it.
fn branch_condition(code: u8) -> Option<Cond> {
    Some(match code {
        0 => Cond::Eq,
        1 => Cond::Ne,
        2 => Cond::Uge,
        3 => Cond::Ult,
        4 => Cond::Neg,
        5 => Cond::NonNeg,
        8 => Cond::Ugt,
        9 => Cond::Ule,
        10 => Cond::Sge,
        11 => Cond::Slt,
        12 => Cond::Sgt,
        13 => Cond::Sle,
        _ => return None,
    })
}

/// The state on the edge of the branch `inst` that is `taken` or not: the values of what the
/// flags compared, or of the register of `cbz`, `cbnz`, `tbz` and `tbnz`, kept where they let the
/// branch go that way. `None` if none does, an edge that the code never takes.
fn refine(st: &State, inst: &Instruction, taken: bool) -> Option<State> {
    let ops = &inst.operands;
    let mut narrowed;
    let mut st = st;
    let (cmp, cond) = match inst.opcode {
        Opcode::Bcc(code) => {
            let cond = branch_condition(code);
            if let Some(holds) = st
                .addresses
                .zip(cond)
                .and_then(|((x, y), cond)| values::addresses_hold(cond, x, y))
            {
                return (holds == taken).then(|| st.clone());
            }
            if let (Some((r, other, first)), Some(cond)) = (st.ranged, cond)
                && let Some(p) = st.place(r)
            {
                // An address on the stack of several, compared with an exact one, keeps those that
                // let the branch go this way.
                narrowed = st.clone();
                narrowed.set_place(r, Some(p.narrow(cond, other, first, taken)?));
                st = &narrowed;
            }
            match (st.compared, cond) {
                (Some(cmp), Some(cond)) => (cmp, cond),
                _ => return Some(st.clone()),
            }
        }
        Opcode::CBZ | Opcode::CBNZ => match ops[0] {
            Operand::Register(size, n) if n < 31 => (
                Comparison::with(n, 0, if size == SizeCode::W { 4 } else { 8 }),
                if inst.opcode == Opcode::CBZ {
                    Cond::Eq
                } else {
                    Cond::Ne
                },
            ),
            _ => return Some(st.clone()),
        },
        Opcode::TBZ | Opcode::TBNZ => match (ops[0], ops[1]) {
            (Operand::Register(_, n), Operand::Imm16(bit)) if n < 31 => (
                Comparison {
                    test: true,
                    ..Comparison::with(n, 1i64 << bit, 8)
                },
                if inst.opcode == Opcode::TBZ {
                    Cond::Eq
                } else {
                    Cond::Ne
                },
            ),
            _ => return Some(st.clone()),
        },
        _ => return Some(st.clone()),
    };
    let Some(values) = st.values.get(&cmp.loc) else {
        return Some(st.clone());
    };
    let kept = cmp.narrow(values, cond, taken)?;
    let mut out = st.clone();
    out.values.insert(cmp.loc, kept);
    // The registers that copy it or that it copies, and the words that they were loaded from.
    for r in values::narrow_moves(&mut out.values, &out.moves, cmp.loc)? {
        if let (Some(&o), Some(v)) = (out.copies.get(&r), out.values.get(&r))
            && let Some(entry) = out.slot_values.get_mut(&o)
        {
            entry.1 = v.clone();
        }
    }
    Some(out)
}

/// The register that `mov xd, xn` copies, which yaxpeax-arm gives as `orr xd, xzr, xn, lsl #0`.
fn moved_from(name: &str, ops: &[Operand]) -> Option<u16> {
    match (name, ops.get(1)?, ops.get(2)?) {
        (
            "ORR",
            Operand::Register(_, 31),
            Operand::Register(_, s) | Operand::RegShift(ShiftStyle::LSL, 0, _, s),
        ) if *s < 31 => Some(*s),
        _ => None,
    }
}

/// Where the result of `name` on `ops` points on the stack, for an instruction other than a load
/// or a store: a move or an addition of an immediate keeps the place of its source, an addition of
/// an index to an address points from that address up, and anything else computed from an
/// address on the stack may point anywhere.
fn computed_place(st: &State, name: &str, ops: &[Operand], srcs: &[&Operand]) -> Option<Place> {
    // A register as it is: yaxpeax-arm gives `mov x19, x0` as `orr x19, xzr, x0, lsl #0`, a
    // shifted register that the shift leaves as it is. Up to 0.2.4 such a move of an address on
    // the stack made it one that may lie anywhere.
    let plain = |o: &Operand| match *o {
        Operand::RegisterOrSP(_, n) => Some(n),
        Operand::Register(_, n) | Operand::RegShift(ShiftStyle::LSL, 0, _, n) if n < 31 => Some(n),
        _ => None,
    };
    let immediate = |o: &Operand| match *o {
        Operand::Immediate(i) => Some(i64::from(i)),
        Operand::Imm16(i) => Some(i64::from(i)),
        Operand::ImmShift(i, s) => Some(i64::from(i) << s),
        _ => None,
    };
    let anywhere = || {
        srcs.iter()
            .any(|o| registers(o).iter().any(|&r| st.place(r).is_some()))
            .then_some(Place::Anywhere)
    };
    // The operands given: an instruction has four places for them, the rest `Nothing`.
    let n = ops
        .iter()
        .take_while(|o| !matches!(o, Operand::Nothing))
        .count();
    match (name, n) {
        ("ADD" | "SUB", 3) => match (ops[1], immediate(&ops[2])) {
            (b, Some(i)) => plain(&b)
                .and_then(|b| st.place(b))
                .map(|p| p.offset(if name == "SUB" { -i } else { i })),
            (b, None) => {
                // An address plus or minus an index, shifted or extended or not: a few exact
                // places where the analysis knows the values of the index, anywhere otherwise.
                let sign = if name == "SUB" { -1 } else { 1 };
                let plus = |p: Place, index: &Operand| match operand_values(st, index) {
                    Some(v) => p.plus_values(&v.iter().map(|x| x.wrapping_mul(sign)).collect(), 1),
                    None => p.plus_index(),
                };
                let index_place = registers(&ops[2]).iter().any(|&r| st.place(r).is_some());
                match (plain(&b).and_then(|b| st.place(b)), index_place) {
                    (Some(p), false) => Some(plus(p, &ops[2])),
                    (None, false) => None,
                    (None, true) if name == "ADD" && plain(&ops[2]).is_some() => plain(&ops[2])
                        .and_then(|r| st.place(r))
                        .map(|p| plus(p, &b)),
                    _ => Some(Place::Anywhere),
                }
            }
        },
        ("MOV", 2) if plain(&ops[1]).is_some() => plain(&ops[1]).and_then(|r| st.place(r)),
        ("ORR", 3) if matches!(ops[1], Operand::Register(_, 31)) && plain(&ops[2]).is_some() => {
            plain(&ops[2]).and_then(|r| st.place(r))
        }
        _ => anywhere(),
    }
}

/// The registers that a load fills from one part of memory, whether the part may be secret, and
/// where it points if it is a spilled address on the stack.
type LoadPart = (Vec<u16>, bool, Option<Place>);

/// A call of a helper of the runtime: its effect on memory and on the registers, by what it does.
fn call_helper(st: &mut State, h: Helper) {
    // A probe of the stack keeps every register but x16 and x17: the size in x15 stays for the
    // subtraction from sp after it.
    if h == Helper::Probe {
        for r in [16, 17] {
            st.regs.remove(&r);
            st.unchanged.remove(&r);
            st.set_place(r, None);
            st.values.remove(&r);
        }
        st.forget_flags();
        return;
    }
    let arg = |i: usize| ARGUMENTS[i];
    if let Helper::Fill { dst, len, .. } | Helper::Copy { dst, len, .. } = h {
        match (st.place(arg(dst)), values::one(st.values.get(&arg(len)))) {
            (Some(Place::At(d)), Some(n)) => st.forget_slots(Some(Place::At(d)), n),
            (place, _) => st.forget_slots(place.map(Place::indexed), 8),
        }
    }
    st.forget_flags();
    let inputs = (0..4).any(|i| st.secret(arg(i)));
    // A mark of `ctgrind`: its bytes on the stack public or secret, and no secret left.
    if let Helper::Mark {
        address,
        len,
        public,
    } = h
    {
        let n = values::one(st.values.get(&arg(len)));
        let public = values::one(st.values.get(&arg(public))) == Some(1);
        st.stack.mark(st.place(arg(address)), n, public, 8);
    }
    // The secret that the helper may leave in its results and scratch registers.
    let data = match h {
        Helper::Fill { dst, len, fill } => {
            let value = fill.is_some_and(|f| st.secret(arg(f)));
            let n = values::one(st.values.get(&arg(len)));
            st.stack.fill(st.place(arg(dst)), n, value, 8);
            value
        }
        Helper::Copy { dst, src, len } => {
            let n = values::one(st.values.get(&arg(len)));
            st.stack.copy(st.place(arg(dst)), st.place(arg(src)), n, 8)
        }
        Helper::Mark { .. } => false,
        _ => inputs,
    };
    // A fill or a copy returns its destination in the first argument register.
    let fills = matches!(h, Helper::Fill { .. } | Helper::Copy { .. });
    let results = RESULTS.into_iter().filter(|&r| !(fills && r == arg(0)));
    for r in CLOBBERED.into_iter().chain(results) {
        if data {
            st.regs.insert(r);
        } else {
            st.regs.remove(&r);
        }
        st.unchanged.remove(&r);
        st.set_place(r, None);
        st.forget_value(r);
    }
}

/// The calls that an analysis follows, and the summaries of the functions already analyzed.
pub(super) struct Calls<'r, 'a> {
    resolve: &'r dyn Fn(u64) -> Option<Callee<'a>>,
    helper: &'r Helpers<'r>,
    done: BTreeMap<(u64, Entry), Summary>,
    active: Vec<u64>,
    /// The seeds with which the analysis followed each callee ([`stack::MAX_SEEDS`]).
    seeds: BTreeMap<u64, usize>,
    /// Whether the call that the step just made never returns ([`super::diverges`]), which ends
    /// the path there.
    diverged: bool,
}

/// What a function receives secret: its argument registers that hold one, and whether the stack
/// above it does.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Default)]
pub(super) struct Entry {
    regs: BTreeSet<u16>,
    incoming_secret: bool,
    /// The arguments that hold an exact address on the stack, by their index, with their offsets
    /// from the lowest of them, which the analysis puts at `stack::REGION`.
    stack_args: Vec<(u8, i64)>,
    /// What the caller knows of its stack, moved to the region, for those arguments.
    seed: Option<stack::Seed>,
    /// Whether the caller's words hold an address on the stack, or one escaped, which a load of
    /// the callee may then give.
    escaped: bool,
}

impl<'r, 'a> Calls<'r, 'a> {
    pub(super) fn new(
        resolve: &'r dyn Fn(u64) -> Option<Callee<'a>>,
        helper: &'r Helpers<'r>,
    ) -> Self {
        Calls {
            resolve,
            helper,
            done: BTreeMap::new(),
            active: Vec::new(),
            seeds: BTreeMap::new(),
            diverged: false,
        }
    }

    /// The summary of the function at `target` when it receives `entry`, if the file has a
    /// function there that this analysis is not already inside of.
    fn follow(&mut self, target: u64, mut entry: Entry) -> Option<&Summary> {
        // Past `MAX_SEEDS` seeds for one callee, the coarse one.
        if entry.seed.is_some() && !self.done.contains_key(&(target, entry.clone())) {
            let n = self.seeds.entry(target).or_insert(0);
            if *n >= stack::MAX_SEEDS {
                entry.seed = Some(stack::Seed::coarse(entry.incoming_secret));
            } else {
                *n += 1;
            }
        }
        let key = (target, entry);
        if !self.done.contains_key(&key) {
            if self.active.contains(&target) || self.active.len() >= 16 {
                return None;
            }
            let callee = (self.resolve)(target)?;
            if super::diverges(callee.name) {
                let summary = Summary {
                    diverges: true,
                    ..Summary::default()
                };
                self.done.insert(key.clone(), summary);
                return self.done.get(&key);
            }
            self.active.push(target);
            let mut summary = analyze(callee.code, callee.address, self, &key.1);
            self.active.pop();
            for f in summary.findings.values_mut() {
                f.instruction = format!("{} (in {})", f.instruction, super::demangle(callee.name));
            }
            self.done.insert(key.clone(), summary);
        }
        self.done.get(&key)
    }
}

/// Analyzes the function at `address`, which receives `entry`, following its calls through
/// `calls`.
pub(super) fn analyze(
    code: &[u8],
    address: u64,
    calls: &mut Calls<'_, '_>,
    entry: &Entry,
) -> Summary {
    let decoder = InstDecoder::default();
    let insts: Vec<Option<Instruction>> = code
        .chunks(4)
        .map(|word| decoder.decode(&mut U8Reader::new(word)).ok())
        .collect();
    let n = insts.len();
    if n == 0 {
        return Summary::default();
    }
    let bounds = (address, address + code.len() as u64);
    let target = |i: usize, inst: &Instruction| -> Option<usize> {
        let offset = inst.operands.iter().find_map(|o| match *o {
            Operand::PCOffset(x) => Some(x),
            _ => None,
        })?;
        let t = i as i64 + offset / 4;
        (0..n as i64).contains(&t).then_some(t as usize)
    };
    let successors = |i: usize| -> Vec<usize> {
        let Some(inst) = &insts[i] else { return vec![] };
        let next = (i + 1 < n).then_some(i + 1);
        match inst.opcode {
            Opcode::RET | Opcode::BR => vec![],
            Opcode::B => target(i, inst).into_iter().collect(),
            Opcode::Bcc(_) | Opcode::CBZ | Opcode::CBNZ | Opcode::TBZ | Opcode::TBNZ => {
                target(i, inst).into_iter().chain(next).collect()
            }
            _ => {
                let name = format!("{:?}", inst.opcode);
                if name.starts_with("RETA") || name.starts_with("BRA") {
                    vec![]
                } else {
                    next.into_iter().collect()
                }
            }
        }
    };

    let mut start = State::entry(entry.incoming_secret);
    start.regs.extend(entry.regs.iter().copied());
    for &(i, k) in &entry.stack_args {
        start.set_place(ARGUMENTS[i as usize], Some(Place::At(stack::REGION + k)));
    }
    if let Some(seed) = &entry.seed {
        start.stack.plant(seed);
    }
    if entry.escaped {
        start.stack.assume_escaped();
    }
    // Steps the instruction at index `i`, with what it finds there, and says what follows it: a
    // conditional branch narrows the values that it tests, on each edge.
    let mut advance =
        |i: u64, st: &mut State, report: bool| -> (Next<State>, Vec<Kind>, Vec<Finding>) {
            let i = i as usize;
            let Some(inst) = &insts[i] else {
                return (Next::Edges(Vec::new()), vec![Kind::Undecodable], Vec::new());
            };
            let (kinds, inherited) = step(inst, address + 4 * i as u64, st, calls, bounds, report);
            // A call that never returns ends the path.
            if std::mem::take(&mut calls.diverged) {
                return (Next::Edges(Vec::new()), kinds, inherited);
            }
            let branch = matches!(
                inst.opcode,
                Opcode::Bcc(_) | Opcode::CBZ | Opcode::CBNZ | Opcode::TBZ | Opcode::TBNZ
            );
            let taken_to = if branch { target(i, inst) } else { None };
            let after = successors(i);
            let next = match after.as_slice() {
                [s] if !branch => Next::One(*s as u64),
                _ => Next::Edges(
                    after
                        .iter()
                        .filter_map(|&s| {
                            let edge = match taken_to {
                                Some(t) if t != i + 1 => refine(st, inst, s == t),
                                _ => Some(st.clone()),
                            };
                            Some((s as u64, edge?))
                        })
                        .collect(),
                ),
            };
            (next, kinds, inherited)
        };
    let analysis = Analysis::run(start, State::key, State::join, |i, st| {
        advance(i, st, false).0
    });

    let mut summary = Summary::default();
    analysis.replay(|i, st| {
        let pc = address + 4 * i;
        let mut ends = false;
        if let Some(inst) = &insts[i as usize] {
            let name = format!("{:?}", inst.opcode);
            if name == "RET" || name.starts_with("RETA") {
                summary.returns_secret |= RESULTS.iter().any(|&r| st.secret(r));
                ends = true;
            }
            // A tail call returns what its callee returns: secret, to be safe.
            let tail = inst.operands.iter().any(|o| match *o {
                Operand::PCOffset(x) => !(bounds.0..bounds.1).contains(&pc.wrapping_add(x as u64)),
                _ => false,
            });
            if name == "B" && tail {
                summary.returns_secret = true;
                ends = true;
            }
        }
        let (next, kinds, inherited) = advance(i, st, true);
        // The stack where the function leaves: at a return, or at a tail call, whose callee the
        // step placed.
        if ends {
            summary.exit(&st.stack);
        }
        if kinds.contains(&Kind::IndirectJump) {
            summary.unplaced = true;
        }
        let instruction = || {
            insts[i as usize]
                .as_ref()
                .map(|inst| inst.to_string())
                .unwrap_or_default()
        };
        for kind in kinds {
            summary.add(pc, kind, instruction);
        }
        summary.inherit(inherited);
        next
    });
    summary
}

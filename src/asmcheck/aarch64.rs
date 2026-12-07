//! The analysis of AArch64 code, on yaxpeax-arm's decoder.
//!
//! yaxpeax-arm gives an opcode and its operands but not which of them an instruction reads or
//! writes, so this module classes the opcodes: loads write the registers before their memory
//! operand, stores read them, branches read theirs, and the rest write their first operand and read
//! the others. The flags are tracked as one secret or not.

use std::collections::{BTreeMap, BTreeSet};
use std::format;
use std::string::{String, ToString};
use std::vec;
use std::vec::Vec;

use yaxpeax_arch::{Decoder, U8Reader};
use yaxpeax_arm::armv8::a64::{InstDecoder, Instruction, Opcode, Operand, SIMDSizeCode, SizeCode};

use super::{Callee, Finding, Kind, Summary};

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
/// The frame pointer, `x29`.
const FP: u16 = 29;

/// What the analysis knows at one point of a function.
#[derive(Clone, PartialEq, Eq, Default)]
struct State {
    regs: BTreeSet<u16>,
    flags: bool,
    /// The stack pointer and the frame pointer relative to the stack pointer at entry, while known.
    sp: Option<i64>,
    fp: Option<i64>,
    /// The bytes of the stack that hold a secret, by their offset from the stack pointer at entry.
    stack: BTreeSet<i64>,
    /// The registers that hold an address of constant data, from `adrp` or `adr`.
    constant: BTreeSet<u16>,
    /// Whether an address on the stack went into another register, where a callee may write
    /// through it.
    escaped: bool,
    /// Whether the whole stack counts as secret, after a call that may have written to it.
    stack_secret: bool,
    /// Whether what lies above the stack pointer at entry, the caller's frame and the arguments
    /// that it passed on the stack, counts as secret.
    incoming_secret: bool,
}

impl State {
    fn entry() -> Self {
        State {
            sp: Some(0),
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
        if self.fp != other.fp {
            self.fp = None;
        }
        self.stack.extend(other.stack.iter().copied());
        self.constant = self
            .constant
            .intersection(&other.constant)
            .copied()
            .collect();
        self.escaped |= other.escaped;
        self.stack_secret |= other.stack_secret;
        self.incoming_secret |= other.incoming_secret;
        *self != before
    }

    fn secret(&self, r: u16) -> bool {
        r != SP && self.regs.contains(&r)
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
/// calls reveal. `bounds` are the addresses of the function, to tell a jump out of it, a tail call.
fn step(
    inst: &Instruction,
    pc: u64,
    st: &mut State,
    calls: &mut Calls<'_, '_>,
    bounds: (u64, u64),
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

    // Memory.
    let mut stack_write: Option<Vec<(i64, i64, bool)>> = None;
    let mut load_parts: Option<Vec<(Vec<u16>, bool)>> = None;
    let mut writeback: Option<(u16, i64, Option<u16>)> = None;
    if let Some(i) = at {
        let (base, offset, index, pre, update) = match ops[i] {
            Operand::RegPreIndex(b, o, w) => (b, i64::from(o), None, true, w),
            Operand::RegPostIndex(b, o) => (b, i64::from(o), None, false, true),
            Operand::RegRegOffset(b, x, ..) => (b, 0, Some(x), true, false),
            Operand::RegPostIndexReg(b, x) => (b, 0, Some(x), false, true),
            _ => unreachable!("not a memory operand"),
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
        let address = |s: i64| if pre { s + offset } else { s };
        let slot = match (base, index) {
            (SP, None) => st.sp.map(address),
            (FP, None) => st.fp.map(address),
            _ => None,
        };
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
            Vec::new()
        };
        let stack_secret = |s: i64, size: i64| {
            st.stack_secret
                || (st.incoming_secret && s + size > 0)
                || (s..s + size).any(|b| st.stack.contains(&b))
        };
        match class {
            Class::Load => {
                secret |= match slot {
                    Some(s) => stack_secret(s, size),
                    None => !(st.constant.contains(&base) && !index.is_some_and(|x| st.secret(x))),
                };
                if let (Some(s), false) = (slot, parts.is_empty()) {
                    load_parts = Some(
                        parts
                            .iter()
                            .map(|(at, w, regs)| (regs.clone(), stack_secret(s + at, *w)))
                            .collect(),
                    );
                }
            }
            Class::Store => {
                stack_write = slot.map(|s| {
                    if parts.is_empty() {
                        std::vec![(s, size, secret)]
                    } else {
                        parts
                            .iter()
                            .map(|(at, w, regs)| (s + at, *w, regs.iter().any(|&r| st.secret(r))))
                            .collect()
                    }
                })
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
    let mut returns_secret = true;
    if let Some(target) = call {
        let entry = Entry {
            regs: ARGUMENTS
                .iter()
                .copied()
                .filter(|&r| st.secret(r))
                .collect(),
            incoming_secret: st.stack_secret || st.incoming_secret || !st.stack.is_empty(),
        };
        match calls.follow(target, entry) {
            Some(summary) => {
                returns_secret = summary.returns_secret;
                inherited.extend(summary.findings.iter().cloned());
            }
            None => found.push(Kind::Call),
        }
    }

    // Results.
    if sets_flags(name) {
        st.flags = secret;
    }
    for d in &dsts {
        for r in registers(d) {
            if r == SP {
                continue;
            }
            st.constant.remove(&r);
            let secret = load_parts
                .as_ref()
                .and_then(|parts| parts.iter().find(|(regs, _)| regs.contains(&r)))
                .map_or(secret, |&(_, s)| s);
            if secret {
                st.regs.insert(r);
            } else if !merges(name, d) {
                st.regs.remove(&r);
            }
        }
    }
    if call.is_some() || name.starts_with("BLR") {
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
        if st.escaped {
            st.stack_secret = true;
        }
    }
    for (s, size, secret) in stack_write.into_iter().flatten() {
        for b in s..s + size {
            if secret {
                st.stack.insert(b);
            } else {
                st.stack.remove(&b);
            }
        }
    }
    if let Some((base, offset, index)) = writeback {
        if base == SP {
            st.sp = if index.is_some() {
                None
            } else {
                st.sp.map(|s| s + offset)
            };
        } else if index.is_some_and(|x| st.secret(x)) {
            st.regs.insert(base);
        }
    }

    // The stack and frame pointers, and addresses of constant data.
    let immediate = |o: &Operand| match *o {
        Operand::Immediate(i) => Some(i64::from(i)),
        _ => None,
    };
    match (name, &ops[0], &ops[1]) {
        ("SUB" | "ADD", Operand::RegisterOrSP(_, SP), Operand::RegisterOrSP(_, SP)) => {
            st.sp = match (st.sp, immediate(&ops[2])) {
                (Some(s), Some(i)) if name == "SUB" => Some(s - i),
                (Some(s), Some(i)) => Some(s + i),
                _ => None,
            };
        }
        ("ADD", Operand::RegisterOrSP(_, FP), Operand::RegisterOrSP(_, SP)) => {
            st.fp = st.sp.zip(immediate(&ops[2])).map(|(s, i)| s + i);
        }
        ("ADD" | "SUB", Operand::RegisterOrSP(_, _), Operand::RegisterOrSP(_, SP)) => {
            // An address on the stack in another register.
            st.escaped = true;
        }
        ("ADD", Operand::RegisterOrSP(_, SP), Operand::RegisterOrSP(_, FP)) => {
            st.sp = st.fp.zip(immediate(&ops[2])).map(|(s, i)| s + i);
        }
        ("ADRP" | "ADR", Operand::Register(_, d), _) => {
            st.constant.insert(*d);
        }
        ("ADD", Operand::RegisterOrSP(_, d), Operand::RegisterOrSP(_, s))
            if constant.contains(s) && immediate(&ops[2]).is_some() =>
        {
            st.constant.insert(*d);
        }
        _ => {
            if dsts
                .iter()
                .any(|d| matches!(d, Operand::RegisterOrSP(_, SP)))
            {
                st.sp = None;
            }
            if dsts.iter().any(|d| registers(d).contains(&FP)) {
                st.fp = None;
            }
        }
    }
    (found, inherited)
}

/// The calls that an analysis follows, and the summaries of the functions already analyzed.
pub(super) struct Calls<'r, 'a> {
    resolve: &'r dyn Fn(u64) -> Option<Callee<'a>>,
    done: BTreeMap<(u64, Entry), Summary>,
    active: Vec<u64>,
}

/// What a function receives secret: its argument registers that hold one, and whether the stack
/// above it does.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Default)]
pub(super) struct Entry {
    regs: BTreeSet<u16>,
    incoming_secret: bool,
}

impl<'r, 'a> Calls<'r, 'a> {
    pub(super) fn new(resolve: &'r dyn Fn(u64) -> Option<Callee<'a>>) -> Self {
        Calls {
            resolve,
            done: BTreeMap::new(),
            active: Vec::new(),
        }
    }

    /// The summary of the function at `target` when it receives `entry`, if the file has a
    /// function there that this analysis is not already inside of.
    fn follow(&mut self, target: u64, entry: Entry) -> Option<&Summary> {
        let key = (target, entry);
        if !self.done.contains_key(&key) {
            if self.active.contains(&target) || self.active.len() >= 16 {
                return None;
            }
            let callee = (self.resolve)(target)?;
            self.active.push(target);
            let mut summary = analyze(callee.code, callee.address, self, &key.1);
            self.active.pop();
            for f in &mut summary.findings {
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

    let mut states: Vec<Option<State>> = vec![None; n];
    let mut start = State::entry();
    start.regs.extend(entry.regs.iter().copied());
    start.incoming_secret = entry.incoming_secret;
    states[0] = Some(start);
    let mut work = vec![0];
    while let Some(i) = work.pop() {
        let Some(mut st) = states[i].clone() else {
            continue;
        };
        if let Some(inst) = &insts[i] {
            step(inst, address + 4 * i as u64, &mut st, calls, bounds);
        }
        for s in successors(i) {
            let changed = match &mut states[s] {
                Some(old) => old.join(&st),
                empty => {
                    *empty = Some(st.clone());
                    true
                }
            };
            if changed {
                work.push(s);
            }
        }
    }

    let mut summary = Summary::default();
    for (i, (inst, st)) in insts.iter().zip(&states).enumerate() {
        let Some(st) = st else { continue };
        let pc = address + 4 * i as u64;
        match inst {
            Some(inst) => {
                let name = format!("{:?}", inst.opcode);
                if name == "RET" || name.starts_with("RETA") {
                    summary.returns_secret |= RESULTS.iter().any(|&r| st.secret(r));
                }
                // A tail call returns what its callee returns: secret, to be safe.
                let tail = inst.operands.iter().any(|o| match *o {
                    Operand::PCOffset(x) => {
                        !(bounds.0..bounds.1).contains(&pc.wrapping_add(x as u64))
                    }
                    _ => false,
                });
                if name == "B" && tail {
                    summary.returns_secret = true;
                }
                let (kinds, inherited) = step(inst, pc, &mut st.clone(), calls, bounds);
                for kind in kinds {
                    summary.findings.push(Finding {
                        address: pc,
                        instruction: inst.to_string(),
                        kind,
                    });
                }
                summary.findings.extend(inherited);
            }
            None => summary.findings.push(Finding {
                address: pc,
                instruction: String::new(),
                kind: Kind::Undecodable,
            }),
        }
    }
    summary
}

//! The analysis of x86-64 code, on iced-x86's decoder and its information about the registers,
//! flags and memory that each instruction uses.

use std::collections::{BTreeMap, BTreeSet};
use std::string::String;
use std::vec;
use std::vec::Vec;

use iced_x86::{
    Decoder, DecoderOptions, EncodingKind, FlowControl, Formatter, Instruction,
    InstructionInfoFactory, IntelFormatter, Mnemonic, OpAccess, OpKind, Register, RflagsBits,
};

use super::{Callee, Finding, Kind, Summary};

/// The registers that carry arguments in the System V ABI, and those that carry results.
const ARGUMENTS: [Register; 14] = [
    Register::RDI,
    Register::RSI,
    Register::RDX,
    Register::RCX,
    Register::R8,
    Register::R9,
    Register::XMM0,
    Register::XMM1,
    Register::XMM2,
    Register::XMM3,
    Register::XMM4,
    Register::XMM5,
    Register::XMM6,
    Register::XMM7,
];
const RESULTS: [Register; 4] = [Register::RAX, Register::RDX, Register::XMM0, Register::XMM1];
/// The registers that a callee may change, apart from the results.
const CLOBBERED: [Register; 21] = [
    Register::RCX,
    Register::RSI,
    Register::RDI,
    Register::R8,
    Register::R9,
    Register::R10,
    Register::R11,
    Register::XMM2,
    Register::XMM3,
    Register::XMM4,
    Register::XMM5,
    Register::XMM6,
    Register::XMM7,
    Register::XMM8,
    Register::XMM9,
    Register::XMM10,
    Register::XMM11,
    Register::XMM12,
    Register::XMM13,
    Register::XMM14,
    Register::XMM15,
];

/// The flags that arithmetic sets, each tracked on its own.
const FLAGS: u32 = RflagsBits::CF
    | RflagsBits::PF
    | RflagsBits::AF
    | RflagsBits::ZF
    | RflagsBits::SF
    | RflagsBits::OF;

/// What the analysis knows at one point of a function.
#[derive(Clone, PartialEq, Eq, Default)]
struct State {
    /// The full registers that hold a secret.
    regs: BTreeSet<Register>,
    /// For a full register that holds a secret, how many of its low bytes hold a public value
    /// written since, as `mov cl, 1` leaves in `rcx`: a read of those bytes alone is public.
    clean_low: BTreeMap<Register, usize>,
    /// The flags that hold a secret, as `RflagsBits`.
    flags: u32,
    /// The stack pointer and the frame pointer relative to the stack pointer at entry, while known.
    rsp: Option<i64>,
    rbp: Option<i64>,
    /// The bytes of the stack that hold a secret, by their offset from the stack pointer at entry.
    stack: BTreeSet<i64>,
    /// The registers that hold an address of constant data, from `lea` relative to `rip`.
    constant: BTreeSet<Register>,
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
            rsp: Some(0),
            ..State::default()
        }
    }

    /// Joins `other` into `self`, and says whether `self` changed.
    fn join(&mut self, other: &State) -> bool {
        let before = self.clone();
        // The low bytes of a register are public after the join if they are in both states, a
        // register without a secret counting as public throughout.
        let clean = |st: &State, r: Register| {
            if st.regs.contains(&r) {
                st.clean_low.get(&r).copied().unwrap_or(0)
            } else {
                usize::MAX
            }
        };
        let joined: BTreeMap<Register, usize> = self
            .regs
            .union(&other.regs)
            .map(|&r| (r, clean(self, r).min(clean(other, r))))
            .filter(|&(_, n)| n > 0 && n < usize::MAX)
            .collect();
        self.clean_low = joined;
        self.regs.extend(other.regs.iter().copied());
        self.flags |= other.flags;
        if self.rsp != other.rsp {
            self.rsp = None;
        }
        if self.rbp != other.rbp {
            self.rbp = None;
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

    fn secret(&self, r: Register) -> bool {
        let full = r.full_register();
        r != Register::None
            && self.regs.contains(&full)
            && !(low_part(r) && self.clean_low.get(&full).is_some_and(|&n| r.size() <= n))
    }

    /// The offset of a memory operand from the stack pointer at entry, when it is on the stack.
    fn stack_offset(&self, base: Register, index: Register, displacement: u64) -> Option<i64> {
        if index != Register::None {
            return None;
        }
        let d = displacement as i64;
        match base {
            Register::RSP => self.rsp.map(|s| s + d),
            Register::RBP => self.rbp.map(|s| s + d),
            _ => None,
        }
    }
}

/// Whether `r` is the low 8 or 16 bits of a general register, such as `cl` or `cx`, and not the
/// second byte, such as `ch`.
fn low_part(r: Register) -> bool {
    r.is_gpr()
        && r.size() < 4
        && !matches!(r, Register::AH | Register::BH | Register::CH | Register::DH)
}

fn reads(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Read | OpAccess::CondRead | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

fn writes(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

fn same_registers(instr: &Instruction, a: u32, b: u32) -> bool {
    instr.op_kind(a) == OpKind::Register
        && instr.op_kind(b) == OpKind::Register
        && instr.op_register(a) == instr.op_register(b)
}

/// Whether the result does not depend on the registers read: `xor` or `sub` of a register with
/// itself, and their vector kin.
fn zeroes(instr: &Instruction) -> bool {
    use Mnemonic::*;
    match instr.mnemonic() {
        Xor | Sub | Pxor | Xorps | Xorpd | Psubb | Psubw | Psubd | Psubq => {
            same_registers(instr, 0, 1)
        }
        Vpxor | Vxorps | Vxorpd | Vpsubb | Vpsubw | Vpsubd | Vpsubq | Vpxord | Vpxorq => {
            same_registers(instr, 1, 2)
        }
        _ => false,
    }
}

/// Whether a write to vector register keeps part of its old value: the scalar instructions of SSE
/// write only the low element, and the inserts one element.
fn merges_vector(instr: &Instruction) -> bool {
    if instr.encoding() != EncodingKind::Legacy {
        return false;
    }
    let name = std::format!("{:?}", instr.mnemonic());
    name.ends_with("ss")
        || name.ends_with("sd")
        || name.starts_with("Pinsr")
        || matches!(
            name.as_str(),
            "Insertps" | "Movlps" | "Movhps" | "Movlpd" | "Movhpd"
        )
}

/// Runs `instr` on `st`, and returns what it may reveal, with what the functions that it calls
/// reveal. `bounds` are the addresses of the function, to tell a jump out of it, a tail call.
fn step(
    instr: &Instruction,
    st: &mut State,
    infos: &mut InstructionInfoFactory,
    calls: &mut Calls<'_, '_>,
    bounds: (u64, u64),
) -> (Vec<Kind>, Vec<Finding>) {
    let info = infos.info(instr);
    let mut found = Vec::new();
    let mut inherited = Vec::new();

    // Memory: addresses, values loaded, stack written.
    let mut loaded = false;
    let mut stack_writes: Vec<(i64, i64)> = Vec::new();
    for m in info.used_memory() {
        if m.access() == OpAccess::NoMemAccess {
            continue;
        }
        if m.base() != Register::RIP && (st.secret(m.base()) || st.secret(m.index())) {
            found.push(Kind::Address);
        }
        let size = m.memory_size().size().max(1) as i64;
        let offset = st.stack_offset(m.base(), m.index(), m.displacement());
        // iced gives a `rip`-relative operand as its absolute address, without base or index:
        // constant data at a fixed address.
        let fixed = m.base() == Register::None && m.index() == Register::None;
        if reads(m.access()) {
            loaded |= match offset {
                _ if fixed => false,
                _ if st.constant.contains(&m.base()) && !st.secret(m.index()) => false,
                Some(o) => {
                    st.stack_secret
                        || (st.incoming_secret && o + size > 8)
                        || (o..o + size).any(|b| st.stack.contains(&b))
                }
                None => true,
            };
        }
        if writes(m.access()) {
            if let Some(o) = offset {
                stack_writes.push((o, size));
            }
        }
    }

    // The secret that flows into the results.
    let flags_read = instr.rflags_read() & FLAGS;
    let mut secret = loaded || st.flags & flags_read != 0;
    let sbb_self = instr.mnemonic() == Mnemonic::Sbb && same_registers(instr, 0, 1);
    if !zeroes(instr) && !sbb_self {
        secret |= info.used_registers().iter().any(|r| {
            (reads(r.access()) || r.access() == OpAccess::CondWrite) && st.secret(r.register())
        });
    }

    // What the instruction reveals.
    let outside = |target: u64| !(bounds.0..bounds.1).contains(&target);
    let mut call: Option<u64> = None;
    match instr.flow_control() {
        FlowControl::ConditionalBranch => {
            let counts = matches!(
                instr.mnemonic(),
                Mnemonic::Jrcxz
                    | Mnemonic::Jecxz
                    | Mnemonic::Jcxz
                    | Mnemonic::Loop
                    | Mnemonic::Loope
                    | Mnemonic::Loopne
            );
            if st.flags & flags_read != 0 || (counts && secret) {
                found.push(Kind::Branch);
            }
            if outside(instr.near_branch_target()) {
                call = Some(instr.near_branch_target());
            }
        }
        FlowControl::UnconditionalBranch if outside(instr.near_branch_target()) => {
            call = Some(instr.near_branch_target());
        }
        FlowControl::IndirectBranch => match pointer_target(instr, calls) {
            // A tail call through the global offset table.
            Some(target) if outside(target) => call = Some(target),
            _ => found.push(Kind::IndirectJump),
        },
        FlowControl::Call => call = Some(instr.near_branch_target()),
        FlowControl::IndirectCall => match pointer_target(instr, calls) {
            Some(target) => call = Some(target),
            None => found.push(Kind::Call),
        },
        _ => {}
    }
    let mut returns_secret = true;
    if let Some(target) = call {
        let entry = Entry {
            regs: ARGUMENTS
                .iter()
                .copied()
                .filter(|&r| st.secret(r))
                .map(|r| r.full_register())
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
    if matches!(instr.mnemonic(), Mnemonic::Div | Mnemonic::Idiv) && secret {
        found.push(Kind::Division);
    }

    // Registers and flags written.
    for r in info.used_registers() {
        let reg = r.register();
        let full = reg.full_register();
        if matches!(full, Register::RSP | Register::RIP) || !writes(r.access()) {
            continue;
        }
        st.constant.remove(&full);
        let replaces = match r.access() {
            OpAccess::Write | OpAccess::ReadWrite if reg.is_gpr() => reg.size() >= 4,
            OpAccess::Write | OpAccess::ReadWrite => !merges_vector(instr),
            _ => false,
        };
        if secret {
            st.regs.insert(full);
            st.clean_low.remove(&full);
        } else if replaces {
            st.regs.remove(&full);
            st.clean_low.remove(&full);
        } else if low_part(reg)
            && matches!(r.access(), OpAccess::Write | OpAccess::ReadWrite)
            && st.regs.contains(&full)
        {
            // A public value in the low bytes of a register that holds a secret above them.
            let n = st.clean_low.entry(full).or_insert(0);
            *n = (*n).max(reg.size());
        }
    }
    if call.is_some() || instr.flow_control() == FlowControl::IndirectCall {
        // The results are secret if the callee may return a secret, or if it was not followed.
        // The registers that it may change hold what it left there.
        for r in RESULTS {
            st.clean_low.remove(&r.full_register());
            if returns_secret {
                st.regs.insert(r.full_register());
            } else {
                st.regs.remove(&r.full_register());
            }
        }
        for r in CLOBBERED {
            st.clean_low.remove(&r.full_register());
            st.regs.insert(r.full_register());
        }
        if st.escaped {
            st.stack_secret = true;
        }
    }
    let written = instr.rflags_written() & FLAGS;
    let undefined = instr.rflags_undefined() & FLAGS;
    if secret {
        st.flags |= written | undefined;
    } else {
        st.flags &= !(written | undefined);
    }
    st.flags &= !((instr.rflags_cleared() | instr.rflags_set()) & FLAGS);
    for (o, size) in stack_writes {
        for b in o..o + size {
            if secret {
                st.stack.insert(b);
            } else {
                st.stack.remove(&b);
            }
        }
    }

    // Constant addresses, the stack pointer and the frame pointer.
    let rip_relative = instr.op_count() == 2
        && instr.op_kind(1) == OpKind::Memory
        && instr.memory_base() == Register::RIP;
    let immediate = |i: u32| match instr.op_kind(i) {
        OpKind::Immediate8
        | OpKind::Immediate16
        | OpKind::Immediate32
        | OpKind::Immediate8to16
        | OpKind::Immediate8to32
        | OpKind::Immediate8to64
        | OpKind::Immediate32to64 => Some(instr.immediate(i) as i64),
        _ => None,
    };
    let op0 = instr.op0_register();
    let stack_base = matches!(instr.memory_base(), Register::RSP | Register::RBP);
    let into_other = !matches!(op0.full_register(), Register::RSP | Register::RBP);
    if into_other
        && ((instr.mnemonic() == Mnemonic::Lea && stack_base)
            || (instr.mnemonic() == Mnemonic::Mov && instr.op1_register() == Register::RSP))
    {
        st.escaped = true;
    }
    match instr.mnemonic() {
        Mnemonic::Lea if rip_relative => {
            st.constant.insert(op0.full_register());
        }
        Mnemonic::Lea if op0 == Register::RSP => {
            st.rsp = st.stack_offset(
                instr.memory_base(),
                instr.memory_index(),
                instr.memory_displacement64(),
            );
        }
        Mnemonic::Push => {
            st.rsp = st
                .rsp
                .map(|s| s - i64::from(instr.stack_pointer_increment().unsigned_abs()))
        }
        Mnemonic::Pop => {
            st.rsp = st
                .rsp
                .map(|s| s + i64::from(instr.stack_pointer_increment().unsigned_abs()));
            if op0 == Register::RBP {
                st.rbp = None;
            }
        }
        Mnemonic::Sub | Mnemonic::Add if op0 == Register::RSP => {
            st.rsp = match (st.rsp, immediate(1)) {
                (Some(s), Some(i)) if instr.mnemonic() == Mnemonic::Sub => Some(s - i),
                (Some(s), Some(i)) => Some(s + i),
                _ => None,
            };
        }
        Mnemonic::Mov if op0 == Register::RBP && instr.op1_register() == Register::RSP => {
            st.rbp = st.rsp
        }
        Mnemonic::Mov if op0 == Register::RSP && instr.op1_register() == Register::RBP => {
            st.rsp = st.rbp
        }
        Mnemonic::Leave => {
            st.rsp = st.rbp.map(|s| s + 8);
            st.rbp = None;
        }
        _ => {
            let written = |target: Register| {
                info.used_registers()
                    .iter()
                    .any(|r| r.register().full_register() == target && writes(r.access()))
            };
            if !matches!(
                instr.flow_control(),
                FlowControl::Call | FlowControl::IndirectCall | FlowControl::Return
            ) && written(Register::RSP)
            {
                st.rsp = None;
            }
            if written(Register::RBP) {
                st.rbp = None;
            }
        }
    }
    (found, inherited)
}

/// The target of a call or jump through a pointer at a fixed address, `call [rip + slot]`, when the
/// file says what the pointer holds: the global offset table of a shared library, where x86-64
/// Linux calls a function of another crate.
fn pointer_target(instr: &Instruction, calls: &Calls<'_, '_>) -> Option<u64> {
    (instr.op_count() == 1
        && instr.op_kind(0) == OpKind::Memory
        && instr.memory_base() == Register::RIP
        && instr.memory_index() == Register::None)
        .then(|| (calls.pointer)(instr.memory_displacement64()))
        .flatten()
}

/// The calls that an analysis follows, and the summaries of the functions already analyzed.
pub(super) struct Calls<'r, 'a> {
    resolve: &'r dyn Fn(u64) -> Option<Callee<'a>>,
    /// The value of a pointer at an address in the file, where the file gives it.
    pointer: &'r dyn Fn(u64) -> Option<u64>,
    done: BTreeMap<(u64, Entry), Summary>,
    active: Vec<u64>,
}

/// What a function receives secret: its argument registers that hold one, and whether the stack
/// above it does.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Default)]
pub(super) struct Entry {
    regs: BTreeSet<Register>,
    incoming_secret: bool,
}

impl<'r, 'a> Calls<'r, 'a> {
    pub(super) fn new(
        resolve: &'r dyn Fn(u64) -> Option<Callee<'a>>,
        pointer: &'r dyn Fn(u64) -> Option<u64>,
    ) -> Self {
        Calls {
            resolve,
            pointer,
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
                f.instruction =
                    std::format!("{} (in {})", f.instruction, super::demangle(callee.name));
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
    let mut decoder = Decoder::with_ip(64, code, address, DecoderOptions::NONE);
    let instrs: Vec<Instruction> = decoder.iter().collect();
    if instrs.is_empty() {
        return Summary::default();
    }
    let bounds = (address, address + code.len() as u64);
    let at: BTreeMap<u64, usize> = instrs
        .iter()
        .enumerate()
        .map(|(i, x)| (x.ip(), i))
        .collect();
    let successors = |i: usize| -> Vec<usize> {
        let x = &instrs[i];
        let next = (i + 1 < instrs.len()).then_some(i + 1);
        let target = at.get(&x.near_branch_target()).copied();
        if x.is_invalid() {
            return vec![];
        }
        match x.flow_control() {
            FlowControl::Return
            | FlowControl::Interrupt
            | FlowControl::Exception
            | FlowControl::IndirectBranch => vec![],
            FlowControl::UnconditionalBranch => target.into_iter().collect(),
            FlowControl::ConditionalBranch => target.into_iter().chain(next).collect(),
            _ => next.into_iter().collect(),
        }
    };

    let mut infos = InstructionInfoFactory::new();
    let mut states: Vec<Option<State>> = vec![None; instrs.len()];
    let mut start = State::entry();
    start.regs.extend(entry.regs.iter().copied());
    start.incoming_secret = entry.incoming_secret;
    states[0] = Some(start);
    let mut work = vec![0];
    while let Some(i) = work.pop() {
        let Some(mut st) = states[i].clone() else {
            continue;
        };
        if !instrs[i].is_invalid() {
            step(&instrs[i], &mut st, &mut infos, calls, bounds);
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

    let mut formatter = IntelFormatter::new();
    let mut summary = Summary::default();
    for (x, st) in instrs.iter().zip(&states) {
        let Some(st) = st else { continue };
        if x.flow_control() == FlowControl::Return {
            summary.returns_secret |= RESULTS.iter().any(|&r| st.secret(r));
        }
        // A tail call returns what its callee returns: secret, to be safe.
        if x.flow_control() == FlowControl::UnconditionalBranch
            && !(bounds.0..bounds.1).contains(&x.near_branch_target())
        {
            summary.returns_secret = true;
        }
        let (kinds, inherited) = if x.is_invalid() {
            (vec![Kind::Undecodable], Vec::new())
        } else {
            step(x, &mut st.clone(), &mut infos, calls, bounds)
        };
        for kind in kinds {
            let mut instruction = String::new();
            formatter.format(x, &mut instruction);
            summary.findings.push(Finding {
                address: x.ip(),
                instruction,
                kind,
            });
        }
        summary.findings.extend(inherited);
    }
    summary
}

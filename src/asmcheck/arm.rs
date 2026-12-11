//! The analysis of 32-bit Arm code, A32 and T32 (Thumb), on yaxpeax-arm's decoder.
//!
//! As for AArch64, yaxpeax gives an opcode and its operands but not which of them an instruction
//! reads or writes, so this module classes the opcodes. Thumb's `IT` makes up to four following
//! instructions conditional, which the decoder does not mark, so the analysis counts them. A
//! conditional instruction on secret flags is a finding when it is a branch or a memory access,
//! whose execution or not shows in time, and a selection otherwise. The instructions of the
//! floating-point and vector unit (VFP and Advanced SIMD), which yaxpeax-arm reads only in part,
//! are classed here from their encodings, and its registers are tracked as one secret or not.

use std::collections::{BTreeMap, BTreeSet};
use std::format;
use std::string::{String, ToString};
use std::vec;
use std::vec::Vec;

use yaxpeax_arch::{Decoder, LengthedInstruction, U8Reader};
use yaxpeax_arm::armv7::{
    ConditionCode, InstDecoder, Instruction, Opcode, Operand, Reg, RegShiftStyle,
};

use super::{Callee, Finding, Kind, Summary};

/// Register ids: 0 to 15 the core registers, with [`SP`], [`LR`] and [`PC`] among them, and
/// [`VFP`] the registers of the floating-point and vector unit as one.
const SP: u16 = 13;
const LR: u16 = 14;
const PC: u16 = 15;
const VFP: u16 = 16;

/// The registers that carry arguments in the AAPCS, those that carry results, and those that a
/// callee may change apart from the results.
const ARGUMENTS: [u16; 5] = [0, 1, 2, 3, VFP];
const RESULTS: [u16; 3] = [0, 1, VFP];
const CLOBBERED: [u16; 4] = [2, 3, 12, LR];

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
    /// The registers that hold an address of constant data: a word of a literal pool, `adr`, an
    /// address made of immediates (`movw`, `movt`) or of the program counter.
    constant: BTreeSet<u16>,
    /// Whether an address on the stack went into another register, where a callee may write
    /// through it.
    escaped: bool,
    /// Whether the whole stack counts as secret, after a call that may have written to it.
    stack_secret: bool,
    /// Whether what lies above the stack pointer at entry counts as secret.
    incoming_secret: bool,
    /// The instructions of an `IT` block still to come, which are conditional.
    it: u8,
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
        self.it = self.it.max(other.it);
        *self != before
    }

    fn secret(&self, r: u16) -> bool {
        r != SP && r != PC && self.regs.contains(&r)
    }
}

/// The registers that an operand names, apart from a memory operand's.
fn registers(op: &Operand) -> Vec<u16> {
    match *op {
        Operand::Reg(r) | Operand::RegWBack(r, _) => vec![u16::from(r.number())],
        Operand::RegList(mask) => (0..16).filter(|i| mask & (1 << i) != 0).collect(),
        Operand::RegShift(shift) => shifted(shift),
        _ => vec![],
    }
}

/// The registers of a shifted register: the shifted one and the one that gives the shift.
fn shifted(shift: yaxpeax_arm::armv7::RegShift) -> Vec<u16> {
    match shift.into_shift() {
        RegShiftStyle::RegImm(s) => vec![u16::from(s.shiftee().number())],
        RegShiftStyle::RegReg(s) => vec![
            u16::from(s.shiftee().number()),
            u16::from(s.shifter().number()),
        ],
    }
}

/// A memory operand: its base, its offset or index registers, whether it adds the offset before
/// the access, and whether it writes the address back.
struct Memory {
    base: u16,
    offset: i64,
    index: Vec<u16>,
    pre: bool,
    update: bool,
}

fn memory(op: &Operand) -> Option<Memory> {
    let signed = |o: u16, add: bool| {
        if add { i64::from(o) } else { -i64::from(o) }
    };
    let m = |base: yaxpeax_arm::armv7::Reg, offset, index, pre, update| Memory {
        base: u16::from(base.number()),
        offset,
        index,
        pre,
        update,
    };
    Some(match *op {
        Operand::RegDeref(b) => m(b, 0, vec![], true, false),
        Operand::RegDerefPreindexOffset(b, o, add, w) => m(b, signed(o, add), vec![], true, w),
        Operand::RegDerefPostindexOffset(b, o, add, _) => m(b, signed(o, add), vec![], false, true),
        Operand::RegDerefPreindexReg(b, x, _, w) => m(b, 0, vec![u16::from(x.number())], true, w),
        Operand::RegDerefPostindexReg(b, x, _, _) => {
            m(b, 0, vec![u16::from(x.number())], false, true)
        }
        Operand::RegDerefPreindexRegShift(b, s, _, w) => m(b, 0, shifted(s), true, w),
        Operand::RegDerefPostindexRegShift(b, s, _, _) => m(b, 0, shifted(s), false, true),
        _ => return None,
    })
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum Class {
    /// One or two registers from memory (`LDR`, `LDRD`, `LDREX`, ...).
    Load,
    /// One or two registers to memory.
    Store,
    /// A list of registers from or to memory (`LDM`, `STM`, `PUSH`, `POP`).
    Multiple {
        load: bool,
    },
    Branch,
    Other,
}

/// The name of an opcode without its fields: `LDM` of `LDM(true, false, true, false)`.
fn base_name(opcode: &Opcode) -> String {
    let name = format!("{opcode:?}");
    match name.find('(') {
        Some(i) => name[..i].to_string(),
        None => name,
    }
}

fn class(name: &str, ops: &[Operand]) -> Class {
    match name {
        "B" | "BL" | "BLX" | "BX" | "BXJ" | "CBZ" | "CBNZ" | "TBB" | "TBH" => Class::Branch,
        "LDM" | "POP" => Class::Multiple { load: true },
        "STM" | "PUSH" => Class::Multiple { load: false },
        _ if ops.iter().any(|o| memory(o).is_some()) && name.starts_with("LD") => Class::Load,
        _ if ops.iter().any(|o| memory(o).is_some()) && name.starts_with("ST") => Class::Store,
        _ => Class::Other,
    }
}

fn sets_flags(inst: &Instruction, name: &str) -> bool {
    inst.s
        || matches!(name, "CMP" | "CMN" | "TST" | "TEQ")
        || (name == "MSR" && inst.operands.iter().any(|o| matches!(o, Operand::APSR)))
}

fn reads_flags(name: &str) -> bool {
    matches!(name, "ADC" | "SBC" | "RSC" | "RRX" | "MRS")
}

/// Opcodes without a destination register.
fn writes_nothing(name: &str) -> bool {
    matches!(
        name,
        "CMP"
            | "CMN"
            | "TST"
            | "TEQ"
            | "NOP"
            | "YIELD"
            | "WFE"
            | "WFI"
            | "SEV"
            | "DMB"
            | "DSB"
            | "ISB"
            | "CSDB"
            | "PLD"
            | "PLI"
            | "CLREX"
            | "BKPT"
            | "SVC"
            | "UDF"
            | "IT"
            | "HINT"
            | "DBG"
            | "MSR"
            | "CPS"
            | "CPS_"
            | "SETEND"
            | "BTI"
            | "ESB"
            | "MCR"
            | "MCRR"
            | "CDP"
    )
}

/// Operations of two registers, which the 16-bit encodings of Thumb write into their first
/// operand: `eors r2, r4` is `r2 = r2 ^ r4`.
fn binary(name: &str) -> bool {
    matches!(
        name,
        "AND"
            | "EOR"
            | "SUB"
            | "RSB"
            | "ADD"
            | "ADC"
            | "SBC"
            | "RSC"
            | "ORR"
            | "ORN"
            | "BIC"
            | "LSL"
            | "LSR"
            | "ASR"
            | "ROR"
            | "MUL"
    )
}

/// Writes that keep part of the destination, whose old secret stays.
fn merges(name: &str) -> bool {
    matches!(name, "MOVT" | "BFI" | "BFC")
}

/// The multiplications that write two registers, `RdLo` and `RdHi`, and those of them that also
/// add the two.
fn long_multiply(name: &str) -> Option<bool> {
    match name {
        "UMULL" | "SMULL" => Some(false),
        "UMLAL" | "SMLAL" | "UMAAL" | "SMLALD" | "SMLSLD" | "SMLAL_" => Some(true),
        _ => None,
    }
}

/// The target of a branch at `pc`, `len` bytes long. yaxpeax-arm counts the offset of a Thumb
/// branch from the end of the instruction, and that of an A32 branch from its start, the program
/// counter's bias included.
fn branch_target(inst: &Instruction, pc: u64, len: u64) -> Option<u64> {
    inst.operands.iter().find_map(|o| match *o {
        Operand::BranchOffset(x) => Some(pc.wrapping_add((i64::from(x) * 4) as u64)),
        Operand::BranchThumbOffset(x) => {
            Some(pc.wrapping_add(len).wrapping_add((i64::from(x) * 2) as u64))
        }
        _ => None,
    })
}

/// How an instruction leaves the function or moves within it.
#[derive(PartialEq, Eq, Clone, Copy)]
enum Flow {
    /// On to the next instruction.
    Next,
    /// A return to the caller.
    Return,
    /// A jump whose target the analysis does not know.
    Indirect,
    /// A jump to a known address, conditional or not.
    Jump(u64),
}

/// How `inst` moves control, given its class and whether it writes the program counter.
fn flow(inst: &Instruction, name: &str, pc: u64, len: u64) -> Flow {
    let ops = &inst.operands;
    let writes_pc = |dsts: &[u16]| dsts.contains(&PC);
    match name {
        "B" => branch_target(inst, pc, len).map_or(Flow::Indirect, Flow::Jump),
        "CBZ" | "CBNZ" => branch_target(inst, pc, len).map_or(Flow::Indirect, Flow::Jump),
        "BX" if registers(&ops[0]) == [LR] => Flow::Return,
        "BX" | "BXJ" | "TBB" | "TBH" => Flow::Indirect,
        "POP" | "LDM"
            if ops
                .iter()
                .any(|o| matches!(o, Operand::RegList(m) if m & (1 << 15) != 0)) =>
        {
            match ops[0] {
                Operand::RegWBack(r, _) if u16::from(r.number()) != SP => Flow::Indirect,
                _ => Flow::Return,
            }
        }
        "LDR" if writes_pc(&registers(&ops[0])) => {
            // `pop {pc}` is `ldr pc, [sp], #4`.
            match memory(&ops[1]) {
                Some(m) if m.base == SP => Flow::Return,
                _ => Flow::Indirect,
            }
        }
        "MOV" if writes_pc(&registers(&ops[0])) => {
            if registers(&ops[1]) == [LR] {
                Flow::Return
            } else {
                Flow::Indirect
            }
        }
        _ if !matches!(
            class(name, ops),
            Class::Branch | Class::Store | Class::Multiple { load: false }
        ) && !writes_nothing(name)
            && writes_pc(&registers(&ops[0])) =>
        {
            Flow::Indirect
        }
        _ => Flow::Next,
    }
}

/// Runs `inst`, at `pc` and `len` bytes long, on `st`, and returns what it may reveal, with what
/// the functions that it calls reveal. `bounds` are the addresses of the function, to tell a jump
/// out of it, a tail call. `thumb` is the instruction set of the function.
fn step(
    inst: &Instruction,
    pc: u64,
    len: u64,
    st: &mut State,
    calls: &mut Calls<'_, '_>,
    bounds: (u64, u64),
    thumb: bool,
) -> (Vec<Kind>, Vec<Finding>) {
    let ops: Vec<&Operand> = inst
        .operands
        .iter()
        .filter(|o| !matches!(o, Operand::Nothing))
        .collect();
    let name = base_name(&inst.opcode);
    let name = name.as_str();
    let class = class(name, &inst.operands);
    let mut found = Vec::new();
    let mut inherited = Vec::new();
    let fp_reg = if thumb { 7 } else { 11 };

    // Conditional execution: an instruction of an `IT` block, or an A32 instruction with a
    // condition. The condition of a branch is its own, read below.
    let in_it = st.it > 0;
    if name == "IT" {
        let mask = match inst.operands[1] {
            Operand::Imm32(m) => m & 0xf,
            _ => 0,
        };
        st.it = if mask == 0 {
            0
        } else {
            4 - mask.trailing_zeros() as u8
        };
    } else if in_it {
        st.it -= 1;
    }
    let conditional = in_it || inst.condition != ConditionCode::AL;
    let on_secret = conditional && st.flags;
    let flow = flow(inst, name, pc, len);

    let constant = st.constant.clone();
    let at = ops.iter().position(|o| memory(o).is_some());

    // Destinations and sources.
    let (dsts, srcs): (Vec<u16>, Vec<u16>) = match class {
        Class::Load => (
            ops[..at.unwrap_or(1)]
                .iter()
                .flat_map(|o| registers(o))
                .collect(),
            vec![],
        ),
        Class::Store => {
            let n = at.unwrap_or(1);
            if name.starts_with("STREX") || name.starts_with("STLEX") {
                (
                    registers(ops[0]),
                    ops[1..n].iter().flat_map(|o| registers(o)).collect(),
                )
            } else {
                (vec![], ops[..n].iter().flat_map(|o| registers(o)).collect())
            }
        }
        Class::Multiple { load } => {
            let list: Vec<u16> = ops
                .iter()
                .filter(|o| matches!(o, Operand::RegList(_)))
                .flat_map(|o| registers(o))
                .collect();
            if load { (list, vec![]) } else { (vec![], list) }
        }
        Class::Branch => (vec![], ops.iter().flat_map(|o| registers(o)).collect()),
        Class::Other => match name {
            _ if writes_nothing(name) => (vec![], ops.iter().flat_map(|o| registers(o)).collect()),
            "MRC" | "MRRC" => (
                ops.iter()
                    .take(if name == "MRC" { 1 } else { 2 })
                    .flat_map(|o| registers(o))
                    .collect(),
                vec![],
            ),
            _ => match long_multiply(name) {
                Some(accumulates) => {
                    let d: Vec<u16> = ops.iter().take(2).flat_map(|o| registers(o)).collect();
                    let mut s: Vec<u16> = ops.iter().skip(2).flat_map(|o| registers(o)).collect();
                    if accumulates {
                        s.extend(d.iter().copied());
                    }
                    (d, s)
                }
                None => {
                    let d = ops.first().map(|o| registers(o)).unwrap_or_default();
                    // yaxpeax-arm gives A32 `mov` and `mvn` the field Rn, which they ignore, as
                    // an operand: `mvn r1, #63` comes as `mvn r1, r0, 0x3f`.
                    let skip = if matches!(name, "MOV" | "MVN") && ops.len() == 3 {
                        2
                    } else {
                        usize::from(!(ops.len() == 2 && binary(name)))
                    };
                    let s = ops.iter().skip(skip).flat_map(|o| registers(o)).collect();
                    (d, s)
                }
            },
        },
    };

    let mut secret = reads_flags(name) && st.flags;
    secret |= srcs.iter().any(|&r| st.secret(r));

    // Memory.
    let mut stack_write: Option<Vec<(i64, i64, bool)>> = None;
    let mut load_parts: Option<Vec<(u16, bool)>> = None;
    let mut writeback: Option<(u16, i64, bool)> = None;
    let stack_secret = |st: &State, s: i64, size: i64| {
        st.stack_secret
            || (st.incoming_secret && s + size > 0)
            || (s..s + size).any(|b| st.stack.contains(&b))
    };
    match class {
        Class::Load | Class::Store => {
            if let Some(m) = at.and_then(|i| memory(ops[i])) {
                if st.secret(m.base) || m.index.iter().any(|&x| st.secret(x)) {
                    found.push(Kind::Address);
                }
                // `LDRB`, `LDRSB`, `LDRBT`, `STREXB` move a byte, the `H` forms a halfword and the
                // `D` forms two words.
                let size = if name.ends_with('D') {
                    8
                } else if name.ends_with('B') || name.ends_with("BT") {
                    1
                } else if name.ends_with('H') || name.ends_with("HT") {
                    2
                } else {
                    4
                };
                let address = |s: i64| if m.pre { s + m.offset } else { s };
                let slot = match (m.base, m.index.is_empty()) {
                    (SP, true) => st.sp.map(address),
                    (b, true) if b == fp_reg => st.fp.map(address),
                    _ => None,
                };
                match class {
                    Class::Load => {
                        let constant_base = constant.contains(&m.base) || m.base == PC;
                        secret |= match slot {
                            Some(s) => stack_secret(st, s, size),
                            None => !(constant_base && !m.index.iter().any(|&x| st.secret(x))),
                        };
                        // The two words of `LDRD` from the stack, each with its own secret.
                        if let (Some(s), 2) = (slot, dsts.len()) {
                            load_parts = Some(vec![
                                (dsts[0], stack_secret(st, s, 4)),
                                (dsts[1], stack_secret(st, s + 4, 4)),
                            ]);
                        }
                    }
                    Class::Store => {
                        stack_write = slot.map(|s| {
                            let regs = &srcs;
                            if regs.len() == 2 {
                                vec![(s, 4, st.secret(regs[0])), (s + 4, 4, st.secret(regs[1]))]
                            } else {
                                vec![(s, size, secret)]
                            }
                        });
                    }
                    _ => {}
                }
                if m.update {
                    writeback = Some((m.base, m.offset, m.index.iter().any(|&x| st.secret(x))));
                }
            }
        }
        Class::Multiple { load } => {
            // The base: `RegWBack` in `LDM` and `STM`, the stack pointer in `PUSH` and `POP`.
            let (base, wback) = match ops.first() {
                Some(Operand::RegWBack(r, w)) => (u16::from(r.number()), *w),
                _ => (SP, true),
            };
            if st.secret(base) {
                found.push(Kind::Address);
            }
            let list: Vec<u16> = ops
                .iter()
                .filter(|o| matches!(o, Operand::RegList(_)))
                .flat_map(|o| registers(o))
                .collect();
            let n = list.len() as i64;
            // Where the lowest register goes: increment after (`LDMIA`, `POP`), increment before,
            // decrement after, decrement before (`STMDB`, `PUSH`).
            let (add, pre) = match inst.opcode {
                Opcode::LDM(add, pre, _, _) | Opcode::STM(add, pre, _, _) => (add, pre),
                _ if name == "PUSH" => (false, true),
                _ => (true, false),
            };
            let lowest = match (add, pre) {
                (true, false) => 0,
                (true, true) => 4,
                (false, false) => -4 * n + 4,
                (false, true) => -4 * n,
            };
            let start = match base {
                SP => st.sp.map(|s| s + lowest),
                b if b == fp_reg => st.fp.map(|s| s + lowest),
                _ => None,
            };
            if load {
                let parts: Vec<(u16, bool)> = list
                    .iter()
                    .enumerate()
                    .map(|(k, &r)| {
                        let value = match start {
                            Some(s) => stack_secret(st, s + 4 * k as i64, 4),
                            None => !constant.contains(&base),
                        };
                        (r, value)
                    })
                    .collect();
                load_parts = Some(parts);
            } else if let Some(s) = start {
                stack_write = Some(
                    list.iter()
                        .enumerate()
                        .map(|(k, &r)| (s + 4 * k as i64, 4, st.secret(r)))
                        .collect(),
                );
            }
            if wback {
                let delta = if add { 4 * n } else { -4 * n };
                writeback = Some((base, delta, false));
            }
        }
        _ => {}
    }

    // What the instruction reveals.
    let target = branch_target(inst, pc, len);
    let outside = target.filter(|t| !(bounds.0..bounds.1).contains(t));
    let mut call: Option<(u64, bool)> = None;
    match name {
        "B" if on_secret => found.push(Kind::Branch),
        "CBZ" | "CBNZ" if registers(ops[0]).iter().any(|&r| st.secret(r)) => {
            found.push(Kind::Branch)
        }
        "TBB" | "TBH" => {
            let index = at.and_then(|i| memory(ops[i]));
            if index.is_some_and(|m| m.index.iter().any(|&x| st.secret(x))) {
                found.push(Kind::Address);
                found.push(Kind::Branch);
            }
            found.push(Kind::IndirectJump);
        }
        "BLX" if target.is_none() => found.push(Kind::Call),
        "SDIV" | "UDIV" if secret => found.push(Kind::Division),
        _ => {}
    }
    // A branch, a memory access or a return that runs or not on secret flags.
    if on_secret
        && name != "B"
        && (class != Class::Other || matches!(flow, Flow::Return | Flow::Indirect))
    {
        found.push(Kind::Branch);
    }
    match flow {
        Flow::Indirect if name != "TBB" && name != "TBH" && name != "BLX" => {
            found.push(Kind::IndirectJump)
        }
        _ => {}
    }
    match name {
        // `BL` keeps the instruction set and `BLX` with an offset switches it.
        "BL" => call = target.map(|t| (t, thumb)),
        "BLX" => call = target.map(|t| (t, !thumb)),
        "B" if outside.is_some() => call = outside.map(|t| (t, thumb)),
        _ => {}
    }
    let mut returns_secret = true;
    if let Some((target, callee_thumb)) = call {
        let entry = Entry {
            regs: ARGUMENTS
                .iter()
                .copied()
                .filter(|&r| st.secret(r))
                .collect(),
            incoming_secret: st.stack_secret || st.incoming_secret || !st.stack.is_empty(),
        };
        match calls.follow(target, callee_thumb, entry) {
            Some(summary) => {
                returns_secret = summary.returns_secret;
                inherited.extend(summary.findings.iter().cloned());
            }
            None => found.push(Kind::Call),
        }
    }

    // Results.
    if sets_flags(inst, name) {
        // A conditional instruction that may not run keeps the old secret of the flags.
        st.flags = secret || (conditional && st.flags);
    }
    for &r in &dsts {
        if r == SP || r == PC {
            continue;
        }
        st.constant.remove(&r);
        let value = load_parts
            .as_ref()
            .and_then(|parts| parts.iter().find(|(reg, _)| *reg == r))
            .map_or(secret, |&(_, s)| s);
        // A conditional write may leave the old value: it stays secret if it was. On secret
        // flags the result is secret whichever value it is.
        let value = value || on_secret || ((conditional || merges(name)) && st.regs.contains(&r));
        if value {
            st.regs.insert(r);
        } else {
            st.regs.remove(&r);
        }
    }
    if call.is_some() || (name == "BLX" && target.is_none()) {
        // The results are secret if the callee may return a secret, or if it was not followed.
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
    for (s, size, value) in stack_write.into_iter().flatten() {
        for b in s..s + size {
            if value || on_secret {
                st.stack.insert(b);
            } else if !conditional {
                st.stack.remove(&b);
            }
        }
    }
    if let Some((base, delta, secret_index)) = writeback {
        if base == SP {
            st.sp = if secret_index {
                None
            } else {
                st.sp.map(|s| s + delta)
            };
        } else if base == fp_reg {
            st.fp = st.fp.map(|s| s + delta);
        } else if secret_index {
            st.regs.insert(base);
        }
    }

    // The stack and frame pointers, and addresses of constant data.
    let reg = |i: usize| ops.get(i).map(|o| registers(o)).unwrap_or_default();
    let immediate = |i: usize| match ops.get(i) {
        Some(Operand::Imm32(x)) => Some(i64::from(*x)),
        Some(Operand::Imm12(x)) => Some(i64::from(*x)),
        _ => None,
    };
    let (d, s1) = (reg(0), reg(1));
    match name {
        "SUB" | "ADD" if d == [SP] && (s1 == [SP] || ops.len() == 2) => {
            let i = if ops.len() == 2 {
                immediate(1)
            } else {
                immediate(2)
            };
            st.sp = match (st.sp, i) {
                (Some(s), Some(i)) if name == "SUB" => Some(s - i),
                (Some(s), Some(i)) => Some(s + i),
                _ => None,
            };
        }
        "ADD" | "SUB" if d == [fp_reg] && s1 == [SP] => {
            st.fp = st
                .sp
                .zip(immediate(2))
                .map(|(s, i)| if name == "SUB" { s - i } else { s + i });
        }
        "MOV" if d == [fp_reg] && s1 == [SP] => st.fp = st.sp,
        "MOV" if d == [SP] && s1 == [fp_reg] => st.sp = st.fp,
        "SUB" | "ADD" if d == [SP] && s1 == [fp_reg] => {
            st.sp = st
                .fp
                .zip(immediate(2))
                .map(|(s, i)| if name == "SUB" { s - i } else { s + i });
        }
        "ADD" | "SUB" | "MOV" if s1 == [SP] && d != [SP] => st.escaped = true,
        "ADR" => {
            st.constant.extend(d.iter().copied());
        }
        "LDR"
            if at
                .and_then(|i| memory(ops[i]))
                .is_some_and(|m| m.base == PC) =>
        {
            st.constant.extend(d.iter().copied());
        }
        // A word of a literal pool or an immediate, made an address by the program counter, and
        // the A32 form of `adr`.
        "ADD" if ops.len() == 2 && s1 == [PC] && d.iter().all(|r| constant.contains(r)) => {
            st.constant.extend(d.iter().copied());
        }
        "ADD" | "SUB" if s1 == [PC] && immediate(2).is_some() => {
            st.constant.extend(d.iter().copied());
        }
        "MOV" if immediate(1).is_some() => st.constant.extend(d.iter().copied()),
        "MOVT" if d.iter().all(|r| constant.contains(r)) => st.constant.extend(d.iter().copied()),
        _ => {
            if dsts.contains(&SP) && !matches!(class, Class::Multiple { .. }) {
                st.sp = None;
            }
            if dsts.contains(&fp_reg) {
                st.fp = None;
            }
        }
    }
    (found, inherited)
}

/// The calls that an analysis follows, and the summaries of the functions already analyzed.
pub(super) struct Calls<'r, 'a> {
    resolve: &'r dyn Fn(u64) -> Option<Callee<'a>>,
    done: BTreeMap<(u64, bool, Entry), Summary>,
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

    /// The summary of the function at `target`, in Thumb or A32, when it receives `entry`, if the
    /// file has a function there that this analysis is not already inside of.
    fn follow(&mut self, target: u64, thumb: bool, entry: Entry) -> Option<&Summary> {
        let key = (target, thumb, entry);
        if !self.done.contains_key(&key) {
            if self.active.contains(&target) || self.active.len() >= 16 {
                return None;
            }
            let callee = (self.resolve)(target)?;
            self.active.push(target);
            let mut summary = analyze(callee.code, callee.address, thumb, self, &key.2);
            self.active.pop();
            for f in &mut summary.findings {
                f.instruction = format!("{} (in {})", f.instruction, super::demangle(callee.name));
            }
            self.done.insert(key.clone(), summary);
        }
        self.done.get(&key)
    }
}

/// The condition of an A32 instruction, from its top four bits.
fn condition(bits: u32) -> ConditionCode {
    use ConditionCode::*;
    [EQ, NE, HS, LO, MI, PL, VS, VC, HI, LS, GE, LT, GT, LE][bits as usize % 15..]
        .first()
        .copied()
        .unwrap_or(AL)
}

/// The A32 instructions that yaxpeax-arm 0.5 does not decode: the media instructions (extends,
/// byte reversal, saturation, bit fields, packing, parallel arithmetic, the multiplications of
/// halves, and division) and the barriers. Only their registers matter here, and the names of
/// the parallel and halved arithmetic stand for their groups.
fn a32_fallback(word: u32) -> Option<Instruction> {
    let reg = |shift: u32| Operand::Reg(Reg::from_u8(((word >> shift) & 0xf) as u8));
    let field = |shift: u32| (word >> shift) & 0xf;
    let n = Operand::Nothing;
    let cond = word >> 28;
    let (opcode, operands) = if cond == 0xf {
        match word & 0xffff_fff0 {
            0xf57f_f040 => (Opcode::DSB, [n; 4]),
            0xf57f_f050 => (Opcode::DMB, [n; 4]),
            0xf57f_f060 => (Opcode::ISB, [n; 4]),
            _ => return None,
        }
    } else if (word >> 25) & 0b111 == 0b011 && (word >> 4) & 1 == 1 {
        let op1 = (word >> 20) & 0x1f;
        let op2 = (word >> 5) & 0b111;
        let (rd, rn, rm) = (reg(12), reg(16), reg(0));
        // The multiplications of halves and division: Rd in bits 19 to 16, Ra in 15 to 12, Rm in
        // 11 to 8 and Rn in 3 to 0.
        let (md, ma, mm, mn) = (reg(16), reg(12), reg(8), reg(0));
        match op1 {
            0b00001..=0b00011 => (Opcode::SADD16, [rd, rn, rm, n]),
            0b00101..=0b00111 => (Opcode::UADD16, [rd, rn, rm, n]),
            0b01000 if op2 & 1 == 0 => (Opcode::PKHBT, [rd, rn, rm, n]),
            0b01000 if op2 == 0b101 => (Opcode::SEL, [rd, rn, rm, n]),
            0b01010 | 0b01011 if op2 & 1 == 0 => (Opcode::SSAT, [rd, rm, n, n]),
            0b01110 | 0b01111 if op2 & 1 == 0 => (Opcode::USAT, [rd, rm, n, n]),
            0b01010 if op2 == 0b001 => (Opcode::SSAT16, [rd, rm, n, n]),
            0b01110 if op2 == 0b001 => (Opcode::USAT16, [rd, rm, n, n]),
            0b01000 | 0b01010 | 0b01011 | 0b01100 | 0b01110 | 0b01111 if op2 == 0b011 => {
                let (plain, add) = match op1 {
                    0b01000 => (Opcode::SXTB16, Opcode::SXTAB16),
                    0b01010 => (Opcode::SXTB, Opcode::SXTAB),
                    0b01011 => (Opcode::SXTH, Opcode::SXTAH),
                    0b01100 => (Opcode::UXTB16, Opcode::UXTAB16),
                    0b01110 => (Opcode::UXTB, Opcode::UXTAB),
                    _ => (Opcode::UXTH, Opcode::UXTAH),
                };
                if field(16) == 15 {
                    (plain, [rd, rm, n, n])
                } else {
                    (add, [rd, rn, rm, n])
                }
            }
            0b01011 if op2 == 0b001 => (Opcode::REV, [rd, rm, n, n]),
            0b01011 if op2 == 0b101 => (Opcode::REV16, [rd, rm, n, n]),
            0b01111 if op2 == 0b001 => (Opcode::RBIT, [rd, rm, n, n]),
            0b01111 if op2 == 0b101 => (Opcode::REVSH, [rd, rm, n, n]),
            0b10001 if op2 == 0 => (Opcode::SDIV, [md, mn, mm, n]),
            0b10011 if op2 == 0 => (Opcode::UDIV, [md, mn, mm, n]),
            0b10100 => (Opcode::SMLALD(false), [ma, md, mn, mm]),
            0b10000 | 0b10101 if field(12) == 15 => (Opcode::SMMUL, [md, mn, mm, n]),
            0b10000 | 0b10101 => (Opcode::SMMLA, [md, mn, mm, ma]),
            0b11000 if op2 == 0 && field(12) == 15 => (Opcode::USAD8, [md, mn, mm, n]),
            0b11000 if op2 == 0 => (Opcode::USADA8, [md, mn, mm, ma]),
            0b11010 | 0b11011 if op2 & 0b011 == 0b010 => (Opcode::SBFX, [rd, rm, n, n]),
            0b11110 | 0b11111 if op2 & 0b011 == 0b010 => (Opcode::UBFX, [rd, rm, n, n]),
            0b11100 | 0b11101 if op2 & 0b011 == 0 && field(0) == 15 => (Opcode::BFC, [rd, n, n, n]),
            0b11100 | 0b11101 if op2 & 0b011 == 0 => (Opcode::BFI, [rd, rm, n, n]),
            _ => return None,
        }
    } else {
        return None;
    };
    Some(Instruction {
        condition: condition(cond),
        opcode,
        operands,
        s: false,
        wide: false,
        thumb_w: false,
        thumb: false,
    })
}

/// An instruction of the floating-point and vector unit, as far as the core registers go.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Vector {
    /// Only registers of the unit: arithmetic, comparisons, moves among them.
    Internal,
    /// A load or a store of registers of the unit at `base + offset`, `size` bytes where known,
    /// with an index register and a write-back of the base by `delta` where known.
    Memory {
        load: bool,
        base: u16,
        offset: i64,
        index: Option<u16>,
        size: Option<i64>,
        writeback: Option<Option<i64>>,
    },
    /// A move to core registers, or to the flags (`vmrs APSR_nzcv, fpscr`).
    ToCore { regs: Vec<u16>, flags: bool },
    /// A move from core registers.
    FromCore { regs: Vec<u16> },
}

impl Vector {
    fn text(&self, word: u32) -> String {
        let r = |x: &u16| format!("r{x}");
        match self {
            Vector::Internal => format!("vector operation {word:#010x}"),
            Vector::Memory { load, base, .. } => format!(
                "vector {} at r{base} {word:#010x}",
                if *load { "load" } else { "store" }
            ),
            Vector::ToCore { regs, .. } => format!(
                "vector move to {} {word:#010x}",
                regs.iter().map(r).collect::<Vec<_>>().join(", ")
            ),
            Vector::FromCore { regs } => format!(
                "vector move from {} {word:#010x}",
                regs.iter().map(r).collect::<Vec<_>>().join(", ")
            ),
        }
    }
}

/// The class of a 32-bit instruction of the floating-point and vector unit, `word` with the first
/// halfword on top in Thumb: Advanced SIMD data processing and element or structure loads and
/// stores, and the instructions of coprocessors 10 and 11 (VFP loads and stores, moves to and from
/// core registers, data processing). `None` for every other instruction.
fn vector(word: u32, thumb: bool) -> Option<Vector> {
    let top = word >> 24;
    let simd_data = if thumb {
        top & 0xef == 0xef
    } else {
        word >> 25 == 0b111_1001
    };
    if simd_data {
        return Some(Vector::Internal);
    }
    let simd_memory = (word >> 20) & 0xff1 == if thumb { 0xf90 } else { 0xf40 };
    if simd_memory {
        // `vld1` to `vld4` and `vst1` to `vst4`: the base in bits 19 to 16, and in bits 3 to 0
        // 15 for no write-back, 13 for one by the size, or a register to add.
        let base = ((word >> 16) & 0xf) as u16;
        let rm = (word & 0xf) as u16;
        return Some(Vector::Memory {
            load: (word >> 21) & 1 == 1,
            base,
            offset: 0,
            index: (rm != 13 && rm != 15).then_some(rm),
            size: None,
            writeback: (rm != 15).then_some(None),
        });
    }
    let coprocessor = (word >> 9) & 0b111 == 0b101;
    let conditional_space = if thumb {
        matches!(word >> 28, 0xe | 0xf)
    } else {
        word >> 28 != 0xf
    };
    if !coprocessor || !conditional_space {
        return None;
    }
    let rt = ((word >> 12) & 0xf) as u16;
    let rn = ((word >> 16) & 0xf) as u16;
    let load = (word >> 20) & 1 == 1;
    match (word >> 24) & 0xf {
        0b1100 | 0b1101 => {
            if (word >> 21) & 0x7f == 0b110_0010 {
                // `vmov` between two core registers and a double or two singles.
                let regs = vec![rt, rn];
                return Some(if load {
                    Vector::ToCore { regs, flags: false }
                } else {
                    Vector::FromCore { regs }
                });
            }
            let (p, u, w) = (
                (word >> 24) & 1 == 1,
                (word >> 23) & 1 == 1,
                (word >> 21) & 1 == 1,
            );
            if !p && !u {
                return None;
            }
            let imm = i64::from(word & 0xff) * 4;
            if p && !w {
                // `vldr` and `vstr`: one register at an offset.
                let size = if (word >> 8) & 1 == 1 { 8 } else { 4 };
                return Some(Vector::Memory {
                    load,
                    base: rn,
                    offset: if u { imm } else { -imm },
                    index: None,
                    size: Some(size),
                    writeback: None,
                });
            }
            // `vldm`, `vstm`, `vpush`, `vpop`: `imm` bytes from the base, or below it.
            Some(Vector::Memory {
                load,
                base: rn,
                offset: if u { 0 } else { -imm },
                index: None,
                size: Some(imm),
                writeback: w.then_some(Some(if u { imm } else { -imm })),
            })
        }
        0b1110 if (word >> 4) & 1 == 0 => Some(Vector::Internal),
        0b1110 => {
            // `vmov` of a single or a scalar, `vdup`, `vmrs` and `vmsr`. `vmrs` to register 15
            // writes the flags.
            let a = (word >> 21) & 0b111;
            let single = (word >> 8) & 1 == 0;
            if load && single && a == 0b111 && rt == 15 {
                return Some(Vector::ToCore {
                    regs: vec![],
                    flags: true,
                });
            }
            Some(if load {
                Vector::ToCore {
                    regs: vec![rt],
                    flags: false,
                }
            } else {
                Vector::FromCore { regs: vec![rt] }
            })
        }
        _ => None,
    }
}

/// Runs an instruction of the floating-point and vector unit on `st`, and returns what it may
/// reveal. `fp_reg` is the frame pointer of the instruction set.
fn step_vector(v: &Vector, conditional: bool, st: &mut State, fp_reg: u16) -> Vec<Kind> {
    let mut found = Vec::new();
    let on_secret = conditional && st.flags;
    if st.it > 0 {
        st.it -= 1;
    }
    match v {
        Vector::Internal => {}
        Vector::Memory {
            load,
            base,
            offset,
            index,
            size,
            writeback,
        } => {
            if st.secret(*base) || index.is_some_and(|x| st.secret(x)) {
                found.push(Kind::Address);
            }
            if on_secret {
                found.push(Kind::Branch);
            }
            let slot = match (*base, index) {
                (SP, None) => st.sp.map(|s| s + offset),
                (b, None) if b == fp_reg => st.fp.map(|s| s + offset),
                _ => None,
            };
            if *load {
                let value = match (slot, size) {
                    (Some(s), Some(n)) => {
                        st.stack_secret
                            || (st.incoming_secret && s + n > 0)
                            || (s..s + n).any(|b| st.stack.contains(&b))
                    }
                    (Some(_), None) => true,
                    _ => !st.constant.contains(base) && *base != PC,
                };
                if value || on_secret {
                    st.regs.insert(VFP);
                }
            } else if let Some(s) = slot {
                match size {
                    Some(n) if !conditional => {
                        for b in s..s + n {
                            if st.secret(VFP) {
                                st.stack.insert(b);
                            } else {
                                st.stack.remove(&b);
                            }
                        }
                    }
                    _ if st.secret(VFP) => st.stack_secret = true,
                    _ => {}
                }
            }
            match writeback {
                Some(Some(delta)) if *base == SP => st.sp = st.sp.map(|s| s + delta),
                Some(Some(delta)) if *base == fp_reg => st.fp = st.fp.map(|s| s + delta),
                Some(None) if *base == SP => st.sp = None,
                Some(None) if *base == fp_reg => st.fp = None,
                Some(_) if index.is_some_and(|x| st.secret(x)) => {
                    st.regs.insert(*base);
                }
                _ => {}
            }
        }
        Vector::ToCore { regs, flags } => {
            let value = st.secret(VFP) || on_secret;
            for &r in regs {
                if r == SP || r == PC {
                    continue;
                }
                st.constant.remove(&r);
                if value || (conditional && st.regs.contains(&r)) {
                    st.regs.insert(r);
                } else {
                    st.regs.remove(&r);
                }
            }
            if *flags {
                st.flags = value || (conditional && st.flags);
            }
        }
        Vector::FromCore { regs } => {
            if regs.iter().any(|&r| st.secret(r)) || on_secret {
                st.regs.insert(VFP);
            }
        }
    }
    found
}

/// A decoded instruction: one that yaxpeax-arm reads, or one of the floating-point and vector
/// unit, classed here.
#[derive(Clone)]
enum Decoded {
    Arm(Instruction),
    Vector(Vector, u32),
}

/// The length of the Thumb instruction that starts with the halfword `first`.
fn thumb_length(first: u16) -> u64 {
    if matches!(first >> 11, 0b11101..=0b11111) {
        4
    } else {
        2
    }
}

/// Analyzes the function at `address`, in Thumb or A32, which receives `entry`, following its
/// calls through `calls`. Instructions are decoded where control reaches, so that the data of a
/// literal pool after the code is not read as code.
pub(super) fn analyze(
    code: &[u8],
    address: u64,
    thumb: bool,
    calls: &mut Calls<'_, '_>,
    entry: &Entry,
) -> Summary {
    let decoder = InstDecoder::default().with_thumb_mode(thumb);
    let n = code.len() as u64;
    if n == 0 {
        return Summary::default();
    }
    let bounds = (address, address + n);
    // The instruction at an offset, and its length, or `None` with the length to skip.
    let mut decoded: BTreeMap<u64, (Option<Decoded>, u64)> = BTreeMap::new();
    let mut decode = |offset: u64| -> (Option<Decoded>, u64) {
        decoded
            .entry(offset)
            .or_insert_with(|| {
                let bytes = &code[offset as usize..];
                // A 32-bit instruction as one word, the first halfword on top in Thumb.
                let word = match (thumb, bytes) {
                    (true, [a, b, c, d, ..]) if thumb_length(u16::from_le_bytes([*a, *b])) == 4 => {
                        Some(
                            (u32::from(u16::from_le_bytes([*a, *b])) << 16)
                                | u32::from(u16::from_le_bytes([*c, *d])),
                        )
                    }
                    (false, [a, b, c, d, ..]) => Some(u32::from_le_bytes([*a, *b, *c, *d])),
                    _ => None,
                };
                if let Some(v) = word.and_then(|w| vector(w, thumb)) {
                    return (Some(Decoded::Vector(v, word.unwrap_or_default())), 4);
                }
                match decoder.decode(&mut U8Reader::new(bytes)) {
                    Ok(inst) => {
                        let len = u64::from(inst.len().to_const());
                        (Some(Decoded::Arm(inst)), len)
                    }
                    Err(_) if !thumb && bytes.len() >= 4 => {
                        let word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                        (a32_fallback(word).map(Decoded::Arm), 4)
                    }
                    Err(_) => {
                        let len = if thumb && bytes.len() >= 2 {
                            thumb_length(u16::from_le_bytes([bytes[0], bytes[1]]))
                        } else if thumb {
                            2
                        } else {
                            4
                        };
                        (None, len)
                    }
                }
            })
            .clone()
    };

    let mut states: BTreeMap<u64, State> = BTreeMap::new();
    let mut start = State::entry();
    start.regs.extend(entry.regs.iter().copied());
    start.incoming_secret = entry.incoming_secret;
    states.insert(0, start);
    let mut work = vec![0u64];
    while let Some(offset) = work.pop() {
        let Some(mut st) = states.get(&offset).cloned() else {
            continue;
        };
        let (inst, len) = decode(offset);
        let pc = address + offset;
        let mut successors = Vec::new();
        let next = (offset + len < n).then_some(offset + len);
        if let Some(Decoded::Vector(v, word)) = &inst {
            let conditional = st.it > 0 || (!thumb && word >> 28 != 0xe && word >> 28 != 0xf);
            step_vector(v, conditional, &mut st, if thumb { 7 } else { 11 });
            successors.extend(next);
        }
        if let Some(Decoded::Arm(inst)) = &inst {
            let name = base_name(&inst.opcode);
            let conditional = st.it > 0 || inst.condition != ConditionCode::AL;
            let flow = flow(inst, &name, pc, len);
            step(inst, pc, len, &mut st, calls, bounds, thumb);
            match flow {
                Flow::Next => successors.extend(next),
                Flow::Return | Flow::Indirect => {
                    if conditional {
                        successors.extend(next);
                    }
                }
                Flow::Jump(t) => {
                    if (bounds.0..bounds.1).contains(&t) {
                        successors.push(t - address);
                    }
                    // A conditional branch goes on to the next instruction too. A jump out of the
                    // function is a tail call, which does not.
                    if conditional || matches!(name.as_str(), "CBZ" | "CBNZ") {
                        successors.extend(next);
                    }
                }
            }
        }
        for s in successors {
            if s >= n {
                continue;
            }
            let changed = match states.get_mut(&s) {
                Some(old) => old.join(&st),
                None => {
                    states.insert(s, st.clone());
                    true
                }
            };
            if changed {
                work.push(s);
            }
        }
    }

    let mut summary = Summary::default();
    for (&offset, st) in &states {
        let (inst, len) = decode(offset);
        let pc = address + offset;
        match inst {
            Some(Decoded::Vector(v, word)) => {
                let conditional = st.it > 0 || (!thumb && word >> 28 != 0xe && word >> 28 != 0xf);
                let kinds =
                    step_vector(&v, conditional, &mut st.clone(), if thumb { 7 } else { 11 });
                for kind in kinds {
                    summary.findings.push(Finding {
                        address: pc,
                        instruction: v.text(word),
                        kind,
                    });
                }
            }
            Some(Decoded::Arm(inst)) => {
                let name = base_name(&inst.opcode);
                let conditional = st.it > 0;
                let flow = flow(&inst, &name, pc, len);
                if flow == Flow::Return {
                    summary.returns_secret |= RESULTS.iter().any(|&r| st.secret(r));
                }
                // A tail call returns what its callee returns: secret, to be safe.
                if name == "B"
                    && branch_target(&inst, pc, len)
                        .is_some_and(|t| !(bounds.0..bounds.1).contains(&t))
                {
                    summary.returns_secret = true;
                }
                let (kinds, inherited) =
                    step(&inst, pc, len, &mut st.clone(), calls, bounds, thumb);
                let mut text = inst.to_string();
                if conditional {
                    text.push_str(" (in an IT block)");
                }
                for kind in kinds {
                    summary.findings.push(Finding {
                        address: pc,
                        instruction: text.clone(),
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

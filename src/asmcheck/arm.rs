//! The analysis of 32-bit Arm code, A32 and T32 (Thumb), on yaxpeax-arm's decoder.
//!
//! As for AArch64, yaxpeax gives an opcode and its operands but not which of them an instruction
//! reads or writes, so this module classes the opcodes. Thumb's `IT` makes up to four following
//! instructions conditional, which the decoder does not mark, so the analysis counts them. A
//! conditional instruction on secret flags is a finding when it is a branch or a memory access,
//! whose execution or not shows in time, and a selection otherwise. The instructions of the
//! floating-point and vector unit (VFP and Advanced SIMD), which yaxpeax-arm reads only in part,
//! are classed here from their encodings, and its registers are tracked apart, by halves of 4 bytes
//! (up to 0.2.5 the unit counted as one register, secret or not).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::format;
use std::string::{String, ToString};
use std::vec;
use std::vec::Vec;

use yaxpeax_arch::{Decoder, LengthedInstruction, U8Reader};
use yaxpeax_arm::armv7::{
    ConditionCode, InstDecoder, Instruction, Opcode, Operand, Reg, RegShiftStyle,
};

use super::blocks::{Analysis, Key, Next};
use super::stack::{self, Place, Stack, join_places};
use super::values::{self, Comparison, Cond, Moves, Values, join_value_maps, sign_extend};
use super::{Callee, Finding, Helper, Helpers, Kind, Site, Summary};

/// Register ids: 0 to 15 the core registers, with [`SP`], [`LR`] and [`PC`] among them, [`FP`] and
/// up the registers of the floating-point and vector unit, and [`FP_FLAGS`] its flags.
const SP: u16 = 13;
const LR: u16 = 14;
const PC: u16 = 15;
/// The flags of the floating-point unit, which a comparison sets and `vmrs` copies.
const FP_FLAGS: u16 = 16;
/// The first of the ids of the 64 halves of 4 bytes of d0 to d31, the registers of the floating-
/// point and vector unit: d_n is halves 2n and 2n + 1, s_k half k, and q_n the four from 4n.
const FP: u16 = 32;
/// A register of the analysis alone: the values that the flags compared, once the register that
/// held them changed, so that a branch on the flags still goes the one way that they allow.
const COMPARED: u16 = 17;

/// The core registers that carry arguments in the AAPCS, the registers that carry results, r0 and
/// r1 and d0 to d3 in the variant with floating-point registers, and the core registers that a
/// callee may change apart from the results.
const ARGUMENTS: [u16; 4] = [0, 1, 2, 3];
const RESULTS: [u16; 10] = [
    0,
    1,
    FP,
    FP + 1,
    FP + 2,
    FP + 3,
    FP + 4,
    FP + 5,
    FP + 6,
    FP + 7,
];
const CLOBBERED: [u16; 4] = [2, 3, 12, LR];

/// The halves of the registers of the unit that carry arguments, d0 to d7.
fn fp_arguments() -> impl Iterator<Item = u16> {
    FP..FP + 16
}

/// The halves of the registers of the unit that a callee may change, d0 to d7 and d16 to d31: a
/// callee keeps d8 to d15.
fn fp_clobbered() -> impl Iterator<Item = u16> {
    (FP..FP + 16).chain(FP + 32..FP + 64)
}
/// The registers that a function must restore before it returns, and the return address.
const SAVED: [u16; 9] = [4, 5, 6, 7, 8, 9, 10, 11, LR];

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
    /// The registers that hold an address of constant data: a word of a literal pool, `adr`, an
    /// address made of immediates (`movw`, `movt`) or of the program counter.
    constant: BTreeSet<u16>,
    /// The instructions of an `IT` block still to come, which are conditional.
    it: u8,
    /// The values that registers may hold, where the analysis knows a few: constants, and the
    /// counters and indices of loops with constant bounds, sign-extended from 32 bits.
    values: BTreeMap<u16, Values>,
    /// The values of words spilled to the stack, by offset.
    slot_values: BTreeMap<i64, Values>,
    /// What the flags hold the comparison of, while they hold one with a constant.
    compared: Option<Comparison<u16>>,
    /// The offsets of two exact addresses on the stack, while the flags hold their comparison:
    /// addresses compare as their offsets do, as the stack does not wrap around, so a branch on
    /// the equality or unsigned order of the two goes one way only.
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
    /// A register that the instruction before shifted right by `k` bits from an exact address on
    /// the stack, at `offset`: a shift left by as many in the next aligns that address, as Thumb-1
    /// aligns its stack pointer with `lsrs r4, r4, #k` and `lsls r4, r4, #k`.
    shifted: Option<(u16, i64, u32)>,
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
        self.it = self.it.max(other.it);
        join_value_maps(&mut self.values, &other.values);
        join_value_maps(&mut self.slot_values, &other.slot_values);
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
        if self.shifted != other.shifted {
            self.shifted = None;
        }
        *self != before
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
        self.set_place(r, Some(Place::At(offset)), false);
    }

    /// Forgets what `r` copies, a word of the stack or another register, and the registers that
    /// copy it, as `r` changes.
    fn forget_copies(&mut self, r: u16) {
        self.copies.remove(&r);
        values::forget_moves(&mut self.moves, r);
    }

    fn secret(&self, r: u16) -> bool {
        r != SP && r != PC && self.regs.contains(&r)
    }

    /// Records the values of `r`, or, for a write that may not happen, those that it may hold
    /// after it.
    fn set_values(&mut self, r: u16, values: Option<Values>, conditional: bool) {
        let values = match (conditional, values) {
            (true, Some(v)) => self
                .values
                .get(&r)
                .and_then(|old| values::join_values(old, &v)),
            (true, None) => None,
            (false, v) => v,
        };
        match values {
            Some(v) => self.values.insert(r, v),
            None => self.values.remove(&r),
        };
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
        self.slot_values.retain(|&o, _| o + 4 <= lo || o >= hi);
        self.copies.retain(|_, &mut o| o + 4 <= lo || o >= hi);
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
                .filter_map(|(&o, v)| Some((2, o, one(v)?))),
        );
        Key { places, values }
    }

    /// Where `r` points on the stack, if it may hold an address on it.
    fn place(&self, r: u16) -> Option<Place> {
        if r == SP {
            Some(self.sp.map_or(Place::Anywhere, Place::At))
        } else {
            self.places.get(&r).copied()
        }
    }

    /// Records where `r` points on the stack, or, for a write that may not happen, where it may
    /// point after it.
    fn set_place(&mut self, r: u16, place: Option<Place>, conditional: bool) {
        let place = if conditional {
            match (self.place(r), place) {
                (Some(old), new) => Some(old.join_with(new)),
                (None, Some(new)) => Some(new.join_with(None)),
                (None, None) => None,
            }
        } else {
            place
        };
        if r == SP {
            self.sp = match place {
                Some(Place::At(s)) => Some(s),
                _ => None,
            };
        } else if r != PC {
            match place {
                Some(p) => self.places.insert(r, p),
                None => self.places.remove(&r),
            };
        }
        if self.ranged.is_some_and(|(c, ..)| c == r) {
            self.ranged = None;
        }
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

/// What a register shifted left by a constant is multiplied by, `None` for another shift.
fn shift_scale(shift: yaxpeax_arm::armv7::RegShift) -> Option<i64> {
    match shift.into_shift() {
        RegShiftStyle::RegImm(s) if s.stype() == yaxpeax_arm::armv7::ShiftStyle::LSL => {
            Some(1i64 << s.imm())
        }
        _ => None,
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
    /// Whether the index is subtracted from the base.
    subtract: bool,
    /// What the index is multiplied by, for an index shifted left by a constant or not at all.
    scale: Option<i64>,
    pre: bool,
    update: bool,
}

fn memory(op: &Operand) -> Option<Memory> {
    let signed = |o: u16, add: bool| {
        if add { i64::from(o) } else { -i64::from(o) }
    };
    let m = |base: yaxpeax_arm::armv7::Reg, offset, index, add: bool, pre, update| Memory {
        base: u16::from(base.number()),
        offset,
        index,
        subtract: !add,
        scale: Some(1),
        pre,
        update,
    };
    let scaled = |mut memory: Memory, shift: yaxpeax_arm::armv7::RegShift| {
        memory.scale = shift_scale(shift);
        memory
    };
    Some(match *op {
        Operand::RegDeref(b) => m(b, 0, vec![], true, true, false),
        Operand::RegDerefPreindexOffset(b, o, add, w) => {
            m(b, signed(o, add), vec![], true, true, w)
        }
        Operand::RegDerefPostindexOffset(b, o, add, _) => {
            m(b, signed(o, add), vec![], true, false, true)
        }
        Operand::RegDerefPreindexReg(b, x, add, w) => {
            m(b, 0, vec![u16::from(x.number())], add, true, w)
        }
        Operand::RegDerefPostindexReg(b, x, add, _) => {
            m(b, 0, vec![u16::from(x.number())], add, false, true)
        }
        Operand::RegDerefPreindexRegShift(b, s, add, w) => {
            scaled(m(b, 0, shifted(s), add, true, w), s)
        }
        Operand::RegDerefPostindexRegShift(b, s, add, _) => {
            scaled(m(b, 0, shifted(s), add, false, true), s)
        }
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

/// The target of a branch or call at `pc`, `len` bytes long, in Thumb code or not. yaxpeax-arm
/// 0.5 counts its offsets from different places for different encodings, so the tests check every
/// one against LLVM's disassembly:
///
/// - A32 `b` and `bl` (`BranchOffset`): from the instruction, the 8 of the program counter
///   included in the offset.
/// - A32 `blx` to Thumb code (`BranchThumbOffset`, its halfword bit included): from the program
///   counter, 8 on.
/// - Thumb `blx` to A32 code: from the program counter, 4 on, rounded down to a word.
/// - The 16-bit Thumb `b` without a condition (T2): from the program counter, 4 on.
/// - Every other Thumb branch, of 16 or 32 bits: from the end of the instruction.
fn branch_target(inst: &Instruction, pc: u64, len: u64, thumb: bool) -> Option<u64> {
    inst.operands.iter().find_map(|o| match *o {
        Operand::BranchOffset(x) => Some(pc.wrapping_add((i64::from(x) * 4) as u64)),
        Operand::BranchThumbOffset(x) => {
            let base = if !thumb {
                pc.wrapping_add(8)
            } else if inst.opcode == Opcode::BLX {
                pc.wrapping_add(4) & !3
            } else if len == 2 && inst.opcode == Opcode::B && inst.condition == ConditionCode::AL {
                pc.wrapping_add(4)
            } else {
                pc.wrapping_add(len)
            };
            Some(base.wrapping_add((i64::from(x) * 2) as u64))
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
    /// A permanently undefined instruction, `udf`, which traps: the path ends there, as no code
    /// of the function runs after it (0.2.7).
    Trap,
}

/// How `inst` moves control, given its class and whether it writes the program counter.
fn flow(inst: &Instruction, name: &str, pc: u64, len: u64, thumb: bool, far: bool) -> Flow {
    let ops = &inst.operands;
    let writes_pc = |dsts: &[u16]| dsts.contains(&PC);
    match name {
        "B" => branch_target(inst, pc, len, thumb).map_or(Flow::Indirect, Flow::Jump),
        // ARMv6-M has no wide unconditional branch: LLVM jumps further than 2 KB within a
        // function with `bl`, which writes `lr` and does not return.
        "BL" if far => branch_target(inst, pc, len, thumb).map_or(Flow::Indirect, Flow::Jump),
        "CBZ" | "CBNZ" => branch_target(inst, pc, len, thumb).map_or(Flow::Indirect, Flow::Jump),
        "UDF" => Flow::Trap,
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

/// Whether `inst` at `pc` is a `bl` into its own function, other than to its start: a far branch,
/// not a call. Not one with a relocation, whose target an object file leaves to the linker as the
/// `bl` itself.
fn far_branch(
    inst: &Instruction,
    pc: u64,
    len: u64,
    thumb: bool,
    bounds: (u64, u64),
    calls: &Calls<'_, '_>,
) -> bool {
    base_name(&inst.opcode) == "BL"
        && branch_target(inst, pc, len, thumb).is_some_and(|t| {
            t > bounds.0 && t < bounds.1 && t != pc && (calls.helper)(pc, t).is_none()
        })
}

/// Runs `inst`, at `pc` and `len` bytes long, on `st`, and returns what it may reveal, with what
/// the functions that it calls reveal where the analysis reports, as `report` says. `bounds` are
/// the addresses of the function, to tell a jump out of it, a tail call. `thumb` is the instruction
/// set of the function.
#[allow(clippy::too_many_arguments)]
fn step(
    inst: &Instruction,
    pc: u64,
    len: u64,
    st: &mut State,
    calls: &mut Calls<'_, '_>,
    bounds: (u64, u64),
    thumb: bool,
    report: bool,
    code: &[u8],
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
    let far = far_branch(inst, pc, len, thumb, bounds, calls);
    let flow = flow(inst, name, pc, len, thumb, far);

    let constant = st.constant.clone();
    let at = ops.iter().position(|o| memory(o).is_some());

    // An exact address on the stack aligned down to a multiple of 2^k, as a function with an
    // object aligned above 8 bytes aligns its stack pointer: `bfc rd, #0, #k` (A32 `bfc sp`, or
    // Thumb-2 on a copy that goes back to `sp`), `bic rd, rn, #2^k - 1`, and Thumb-1's `lsrs`
    // then `lsls` of a register by the same `k`.
    let shifted = st.shifted.take();
    let exact = |r: &Operand| match *r {
        Operand::Reg(r) => match st.place(u16::from(r.number())) {
            Some(Place::At(o)) => Some((u16::from(r.number()), o)),
            _ => None,
        },
        _ => None,
    };
    let imm = |o: &Operand| match *o {
        Operand::Imm12(x) => Some(i64::from(x)),
        Operand::Imm32(x) => Some(i64::from(x)),
        _ => None,
    };
    let aligned: Option<(u16, i64, i64)> = match (name, ops.as_slice()) {
        _ if conditional => None,
        ("BFC", [d, _, lsb, msb]) if imm(lsb) == Some(0) => imm(msb)
            .map(|m| m + 1)
            .filter(|&bits| bits < 32)
            .and_then(|bits| exact(d).map(|(r, o)| (r, o, (1 << bits) - 1))),
        ("BIC", [Operand::Reg(d), n, mask]) => imm(mask)
            .filter(|&m| m > 0 && (m + 1).count_ones() == 1)
            .and_then(|m| exact(n).map(|(_, o)| (u16::from(d.number()), o, m))),
        ("AND", [Operand::Reg(d), n, mask]) => imm(mask)
            .and_then(|m| stack::alignment(sign_extend(m, 4)))
            .and_then(|by| exact(n).map(|(_, o)| (u16::from(d.number()), o, by))),
        ("LSL", [Operand::Reg(d), Operand::Reg(n), k]) => match (shifted, imm(k)) {
            (Some((r, o, bits)), Some(k))
                if r == u16::from(n.number()) && i64::from(bits) == k && k > 0 && k < 32 =>
            {
                Some((u16::from(d.number()), o, (1 << k) - 1))
            }
            _ => None,
        },
        _ => None,
    };
    let shifts: Option<(u16, i64, u32)> = match (name, ops.as_slice()) {
        _ if conditional => None,
        ("LSR", [Operand::Reg(d), n, k]) => match (exact(n), imm(k)) {
            (Some((_, o)), Some(k)) if k > 0 && k < 32 => {
                Some((u16::from(d.number()), o, k as u32))
            }
            _ => None,
        },
        _ => None,
    };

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

    // Where the result points on the stack, for an instruction that computes an address: a move,
    // an addition of an immediate, or of an index to an address. Anything else computed from an
    // address on the stack may point anywhere. And the values of the result, where known.
    let computed = if class == Class::Other {
        computed_place(st, name, &ops, &srcs)
    } else {
        None
    };
    let computed_values = if class == Class::Other {
        computed_values(st, name, &ops)
    } else {
        None
    };
    let comparison = comparison(st, inst, name, &ops);
    // `cmp` of two registers that hold addresses on the stack: two exact ones, or one of several
    // and an exact one.
    let (addresses, ranged) = match (name, ops.first(), ops.get(1)) {
        ("CMP", Some(Operand::Reg(a)), Some(Operand::Reg(b))) if ops.len() == 2 => {
            let (a, b) = (u16::from(a.number()), u16::from(b.number()));
            match (st.place(a), st.place(b)) {
                (Some(Place::At(x)), Some(Place::At(y))) => (Some((x, y)), None),
                (Some(Place::Range { .. }), Some(Place::At(y))) if a != SP && a != PC => {
                    (None, Some((a, y, true)))
                }
                (Some(Place::At(x)), Some(Place::Range { .. })) if b != SP && b != PC => {
                    (None, Some((b, x, false)))
                }
                _ => (None, None),
            }
        }
        _ => (None, None),
    };
    let mut loaded_values: Vec<(u16, Values)> = Vec::new();
    let mut loaded_copies: Vec<(u16, i64)> = Vec::new();

    // Memory.
    let mut load_parts: Option<Vec<(u16, bool, Option<Place>)>> = None;
    let mut writeback: Option<(u16, Option<i64>, bool)> = None;
    match class {
        Class::Load | Class::Store => {
            if let Some(m) = at.and_then(|i| memory(ops[i])) {
                let index_secret = m.index.iter().any(|&x| st.secret(x));
                if st.secret(m.base) || index_secret {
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
                // Where the access lands on the stack, if its base may point there.
                let place = st.place(m.base).map(|p| match (m.index.is_empty(), m.pre) {
                    (_, false) => p,
                    (true, true) => p.offset(m.offset),
                    (false, true) => indexed_place(st, p, &m),
                });
                match class {
                    Class::Load => {
                        let constant_base =
                            (constant.contains(&m.base) || m.base == PC) && !index_secret;
                        // Each register its own word, the two of `LDRD` too.
                        let parts: Vec<(u16, bool, Option<Place>)> = if dsts.len() == 2 {
                            (0..2)
                                .map(|k| {
                                    let at = place.map(|p| p.offset(4 * k as i64));
                                    let (value, pointer) = st.stack.load(at, 4, 4, constant_base);
                                    (dsts[k], value, pointer)
                                })
                                .collect()
                        } else {
                            let (value, pointer) = st.stack.load(place, size, 4, constant_base);
                            dsts.iter().map(|&r| (r, value, pointer)).collect()
                        };
                        if size >= 4 {
                            for (k, &(r, ..)) in parts.iter().enumerate() {
                                if let Some(Place::At(o)) = place.map(|p| p.offset(4 * k as i64))
                                    && let Some(v) = st.slot_values.get(&o)
                                {
                                    loaded_values.push((r, v.clone()));
                                    loaded_copies.push((r, o));
                                }
                            }
                            // A word of a literal pool in the function's code, which no relocation
                            // of an object file names: its value, sign-extended. Thumb-1 makes a
                            // frame larger than 508 bytes by adding such a word to `sp`.
                            if m.base == PC && m.index.is_empty() && m.pre && dsts.len() == 1 {
                                let from = if thumb { (pc + 4) & !3 } else { pc + 8 };
                                let at = from.wrapping_add(m.offset as u64);
                                let word = at
                                    .checked_sub(bounds.0)
                                    .and_then(|o| usize::try_from(o).ok())
                                    .and_then(|o| code.get(o..o.checked_add(4)?))
                                    .and_then(|w| <[u8; 4]>::try_from(w).ok());
                                if let Some(w) = word
                                    && (calls.helper)(at, at).is_none()
                                {
                                    let v = i64::from(i32::from_le_bytes(w));
                                    loaded_values.push((dsts[0], Values::from([v])));
                                }
                            }
                        }
                        secret |= parts.iter().any(|p| p.1);
                        load_parts = Some(parts);
                    }
                    Class::Store => {
                        let words: Vec<(u16, i64)> = if srcs.len() == 2 {
                            vec![(srcs[0], 0), (srcs[1], 4)]
                        } else {
                            srcs.first().map(|&r| (r, 0)).into_iter().collect()
                        };
                        let width = if words.len() == 2 { 4 } else { size };
                        st.forget_slots(place, size);
                        for &(r, at) in &words {
                            if let (Some(Place::At(o)), Some(v), 4) =
                                (place.map(|p| p.offset(at)), st.values.get(&r), width)
                                && !conditional
                            {
                                st.slot_values.insert(o, v.clone());
                                st.copies.insert(r, o);
                            }
                        }
                        for (r, at) in words {
                            let value = if width == size { secret } else { st.secret(r) };
                            let pointer = st.place(r);
                            let saves = width == 4 && st.unchanged.contains(&r);
                            st.stack.store(
                                place.map(|p| p.offset(at)),
                                width,
                                value || on_secret,
                                pointer,
                                4,
                                saves,
                                conditional,
                            );
                        }
                    }
                    _ => {}
                }
                if m.update {
                    let delta = if m.index.is_empty() {
                        Some(m.offset)
                    } else {
                        None
                    };
                    writeback = Some((m.base, delta, index_secret));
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
            // decrement after, decrement before (`STMDB`, `PUSH`). The 16-bit `ldm` and `stm` of
            // Thumb increment after, though yaxpeax-arm 0.5 decodes that `stm` as one that
            // increments before.
            let (add, pre) = match inst.opcode {
                Opcode::LDM(..) | Opcode::STM(..) if thumb && len == 2 => (true, false),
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
            let start = st.place(base).map(|p| p.offset(lowest));
            if load {
                let constant_base = constant.contains(&base);
                let parts: Vec<(u16, bool, Option<Place>)> = list
                    .iter()
                    .enumerate()
                    .map(|(k, &r)| {
                        let at = start.map(|p| p.offset(4 * k as i64));
                        let (value, pointer) = st.stack.load(at, 4, 4, constant_base);
                        if let Some(Place::At(o)) = at
                            && let Some(v) = st.slot_values.get(&o)
                        {
                            loaded_values.push((r, v.clone()));
                            loaded_copies.push((r, o));
                        }
                        (r, value, pointer)
                    })
                    .collect();
                load_parts = Some(parts);
            } else {
                let reach = start.map(|p| match p.lowest() {
                    Some(k) if n > 0 => Place::of([k, k + 4 * (n - 1)]).unwrap_or(p),
                    _ => p,
                });
                st.forget_slots(reach, 4);
                for (k, &r) in list.iter().enumerate() {
                    if let (Some(Place::At(o)), Some(v)) =
                        (start.map(|p| p.offset(4 * k as i64)), st.values.get(&r))
                        && !conditional
                    {
                        st.slot_values.insert(o, v.clone());
                    }
                }
                for (k, &r) in list.iter().enumerate() {
                    let (value, pointer) = (st.secret(r) || on_secret, st.place(r));
                    let saves = st.unchanged.contains(&r);
                    let at = start.map(|p| p.offset(4 * k as i64));
                    st.stack.store(at, 4, value, pointer, 4, saves, conditional);
                }
            }
            if wback {
                let delta = if add { 4 * n } else { -4 * n };
                writeback = Some((base, Some(delta), false));
            }
        }
        _ => {}
    }

    // What the instruction reveals.
    let target = branch_target(inst, pc, len, thumb);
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
        "BL" if far => {}
        "BL" => call = target.map(|t| (t, thumb)),
        "BLX" => call = target.map(|t| (t, !thumb)),
        "B" if outside.is_some() => call = outside.map(|t| (t, thumb)),
        _ => {}
    }
    // The addresses on the stack that a callee gets in its argument registers, at a call.
    let passed: Vec<Place> = if call.is_some() || (name == "BLX" && target.is_none()) {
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
    let site = call.and_then(|(target, _)| (calls.helper)(pc, target));
    let helper = site.and_then(Site::helper);
    if let Some(h) = helper {
        found.extend(h.findings(&|i| st.secret(ARGUMENTS[i])));
    } else if let Some((target, callee_thumb)) = call {
        let entry = Entry {
            regs: ARGUMENTS
                .iter()
                .copied()
                .chain(fp_arguments())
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
            Some(Site::Function(t, th)) => calls.follow(t, th, entry),
            Some(Site::Outside | Site::Diverges) => None,
            _ => calls.follow(target, callee_thumb, entry),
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
    if sets_flags(inst, name) {
        // A conditional instruction that may not run keeps the old secret of the flags.
        st.flags = secret || (conditional && st.flags);
    }
    for &r in &dsts {
        st.unchanged.remove(&r);
        let part = load_parts
            .as_ref()
            .and_then(|parts| parts.iter().find(|(reg, ..)| *reg == r));
        // Where the register points: a spilled address loaded back, or a computed one.
        let place = match (part, class) {
            (Some(&(_, _, pointer)), _) => pointer,
            (None, Class::Other) => computed,
            _ => None,
        };
        let changes_place = r != SP || class != Class::Multiple { load: true };
        if changes_place && !(merges(name) && st.place(r).is_some()) {
            st.set_place(r, place, conditional);
        } else if changes_place {
            st.set_place(r, Some(Place::Anywhere), false);
        }
        // The values: of a word loaded from a slot, or computed.
        let values = match part {
            Some(_) => loaded_values
                .iter()
                .find(|(reg, _)| *reg == r)
                .map(|(_, v)| v.clone()),
            None if class == Class::Other => computed_values.clone(),
            None => None,
        };
        keep_compared(st, r);
        st.set_values(r, values, conditional);
        st.forget_copies(r);
        if let Some(&(_, o)) = loaded_copies.iter().find(|(reg, _)| *reg == r)
            && !conditional
        {
            st.copies.insert(r, o);
        }
        // A move of a whole register, which runs, leaves a copy of it.
        if let Some(source) = moved_from(name, &ops).filter(|_| !conditional)
            && ![r, SP, PC].contains(&source)
            && r != SP
            && r != PC
        {
            st.moves.insert(r, (source, 8));
        }
        if r == SP || r == PC {
            continue;
        }
        st.constant.remove(&r);
        let value = part.map_or(secret, |&(_, s, _)| s);
        // A conditional write may leave the old value: it stays secret if it was. On secret
        // flags the result is secret whichever value it is.
        let value = value || on_secret || ((conditional || merges(name)) && st.regs.contains(&r));
        if value {
            st.regs.insert(r);
        } else {
            st.regs.remove(&r);
        }
    }
    if let Some((r, offset, by)) = aligned {
        st.realign(r, offset, by);
    }
    st.shifted = shifts;
    if let Some(h) = helper {
        call_helper(st, h);
    } else if call.is_some() || (name == "BLX" && target.is_none()) {
        // The results are secret if the callee may return a secret, or if it was not followed.
        for r in RESULTS {
            if returns_secret {
                st.regs.insert(r);
            } else {
                st.regs.remove(&r);
            }
        }
        st.regs.extend(CLOBBERED);
        st.regs
            .extend(fp_clobbered().filter(|r| !RESULTS.contains(r)));
        // The callee may leave anything in the registers that it may change, and an address on
        // the stack that it got in its results.
        let result = (!passed.is_empty()).then_some(Place::Anywhere);
        for r in CLOBBERED {
            st.unchanged.remove(&r);
            st.set_place(r, None, false);
            st.values.remove(&r);
            st.forget_copies(r);
        }
        for r in [0, 1] {
            st.set_place(r, result, false);
            st.values.remove(&r);
            st.forget_copies(r);
        }
        // A callee that gets an address on the stack may change the words there.
        if !passed.is_empty() {
            st.slot_values.clear();
            st.copies.clear();
        }
        match &effect {
            Some(exit) => st.stack.call_with(&passed, base, exit, 4),
            None => st.stack.call(&passed, 4),
        }
        forget_flags(st);
    }
    // The flags: a comparison with a constant, of two exact addresses on the stack, or nothing
    // that the analysis follows.
    if sets_flags(inst, name) {
        forget_flags(st);
        if !conditional {
            st.compared = comparison;
            st.addresses = addresses;
            st.ranged = ranged;
        }
    }
    if far {
        // The far branch leaves its return address, public, in `lr`.
        keep_compared(st, LR);
        st.values.remove(&LR);
        st.forget_copies(LR);
        st.regs.remove(&LR);
        st.unchanged.remove(&LR);
        st.set_place(LR, None, false);
    }
    if let Some((base, delta, secret_index)) = writeback {
        // The base moves by the offset, or by an index whose value the analysis does not know.
        let moved = st.place(base).map(|p| match delta {
            Some(d) => p.offset(d),
            None => Place::Anywhere,
        });
        st.set_place(base, moved, conditional);
        st.unchanged.remove(&base);
        keep_compared(st, base);
        st.values.remove(&base);
        st.forget_copies(base);
        if secret_index && base != SP {
            st.regs.insert(base);
        }
    }

    // Addresses of constant data.
    let reg = |i: usize| ops.get(i).map(|o| registers(o)).unwrap_or_default();
    let immediate = |i: usize| match ops.get(i) {
        Some(Operand::Imm32(x)) => Some(i64::from(*x)),
        Some(Operand::Imm12(x)) => Some(i64::from(*x)),
        _ => None,
    };
    let (d, s1) = (reg(0), reg(1));
    match name {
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
        _ => {}
    }
    (found, inherited)
}

/// Where the result of `name` on `ops` points on the stack, for an instruction other than a load
/// or a store: a move or an addition of an immediate keeps the place of its source, an addition of
/// an index to an address points from that address up, and anything else computed from an
/// address on the stack may point anywhere.
fn computed_place(st: &State, name: &str, ops: &[&Operand], srcs: &[u16]) -> Option<Place> {
    let plain = |i: usize| match ops.get(i) {
        Some(Operand::Reg(r)) => Some(u16::from(r.number())),
        _ => None,
    };
    let immediate = |i: usize| match ops.get(i) {
        Some(Operand::Imm32(x)) => Some(i64::from(*x)),
        Some(Operand::Imm12(x)) => Some(i64::from(*x)),
        _ => None,
    };
    let sign = if name == "SUB" { -1 } else { 1 };
    // An address plus an index, shifted left by a constant or not: a few exact places where the
    // analysis knows the values of the index, anywhere otherwise.
    let plus = |p: Place, i: usize| match index_values(st, ops.get(i).copied()) {
        Some((v, scale)) => p.plus_values(&v, scale),
        None => p.plus_index(),
    };
    let minus = |p: Place, i: usize| match index_values(st, ops.get(i).copied()) {
        Some((v, scale)) => p.plus_values(&v.iter().map(|x| x.wrapping_neg()).collect(), scale),
        None => p.plus_index(),
    };
    let points = |i: usize| {
        ops.get(i)
            .is_some_and(|o| registers(o).iter().any(|&r| st.place(r).is_some()))
    };
    // The two operands of an addition, `add rd, rm` adding to `rd`.
    let sum = |a: usize, b: usize| match (plain(a).and_then(|r| st.place(r)), points(b)) {
        (Some(p), false) => Some(plus(p, b)),
        (None, true) if plain(b).is_some() => {
            plain(b).and_then(|r| st.place(r)).map(|p| plus(p, a))
        }
        (None, false) => None,
        _ => Some(Place::Anywhere),
    };
    match (name, ops.len()) {
        // yaxpeax-arm gives A32 `mov` the field Rn, which it ignores, as an operand.
        ("MOV", 2) if plain(1).is_some() => plain(1).and_then(|r| st.place(r)),
        ("MOV", 3) if plain(2).is_some() => plain(2).and_then(|r| st.place(r)),
        ("ADD" | "SUB", 3) if immediate(2).is_some() => plain(1)
            .and_then(|r| st.place(r))
            .map(|p| p.offset(sign * immediate(2).unwrap_or(0))),
        ("ADD" | "SUB", 2) if immediate(1).is_some() => plain(0)
            .and_then(|r| st.place(r))
            .map(|p| p.offset(sign * immediate(1).unwrap_or(0))),
        ("ADD", 3) => sum(1, 2),
        ("ADD", 2) => sum(0, 1),
        // An address minus an index, as a loop counts down from the end of an array.
        ("SUB", 3) if plain(1).is_some() && !points(2) => {
            plain(1).and_then(|r| st.place(r)).map(|p| minus(p, 2))
        }
        ("SUB", 2) if !points(1) => plain(0).and_then(|r| st.place(r)).map(|p| minus(p, 1)),
        // An address on the stack ORed with a constant below 8, as the compiler adds to an
        // address that it knows aligned: the procedure call standard aligns the stack pointer to
        // 8 at a call, so the low three bits of the offset are those of the address.
        ("ORR", 3) if immediate(2).is_some_and(|c| (0..8).contains(&c)) => {
            let c = immediate(2).unwrap_or(0);
            match plain(1).and_then(|r| st.place(r)) {
                Some(p) => Some(
                    p.offsets()
                        .and_then(|o| Place::of(o.into_iter().map(|k| k - (k & 7) + ((k & 7) | c))))
                        .unwrap_or(Place::Anywhere),
                ),
                None => srcs
                    .iter()
                    .any(|&r| st.place(r).is_some())
                    .then_some(Place::Anywhere),
            }
        }
        _ => srcs
            .iter()
            .any(|&r| st.place(r).is_some())
            .then_some(Place::Anywhere),
    }
}

/// The values of an index operand, a register or a register shifted left by a constant, with what
/// the shift multiplies it by, where the analysis knows them.
fn index_values(st: &State, op: Option<&Operand>) -> Option<(Values, i64)> {
    match *op? {
        Operand::Reg(r) => Some((st.values.get(&u16::from(r.number()))?.clone(), 1)),
        Operand::RegShift(shift) => {
            let scale = shift_scale(shift)?;
            let RegShiftStyle::RegImm(s) = shift.into_shift() else {
                return None;
            };
            Some((
                st.values.get(&u16::from(s.shiftee().number()))?.clone(),
                scale,
            ))
        }
        _ => None,
    }
}

/// Where an access at `p` plus the index of `m` lands: a few exact places for an index whose
/// values the analysis knows, anywhere otherwise.
fn indexed_place(st: &State, p: Place, m: &Memory) -> Place {
    match (m.index.as_slice(), m.scale) {
        (&[x], Some(scale)) if st.place(x).is_none() => match st.values.get(&x) {
            Some(v) if m.subtract => {
                p.plus_values(&v.iter().map(|&i| i.wrapping_neg()).collect(), scale)
            }
            Some(v) => p.plus_values(v, scale),
            None => p.plus_index(),
        },
        _ => Place::Anywhere,
    }
}

/// The values of the result of `name` on `ops`, for an instruction other than a load or a store,
/// where the analysis follows them: moves, additions, subtractions, shifts and logic of known
/// values, sign-extended from 32 bits.
fn computed_values(st: &State, name: &str, ops: &[&Operand]) -> Option<Values> {
    let operand = |i: usize| -> Option<Values> {
        match *ops.get(i).copied()? {
            Operand::Reg(r) => st.values.get(&u16::from(r.number())).cloned(),
            Operand::Imm32(x) => Some(Values::from([sign_extend(i64::from(x), 4)])),
            Operand::Imm12(x) => Some(Values::from([i64::from(x)])),
            Operand::RegShift(shift) => {
                let RegShiftStyle::RegImm(s) = shift.into_shift() else {
                    return None;
                };
                let v = st.values.get(&u16::from(s.shiftee().number()))?;
                let n = u32::from(s.imm());
                use yaxpeax_arm::armv7::ShiftStyle;
                Some(match s.stype() {
                    ShiftStyle::LSL => v.iter().map(|&x| x.wrapping_shl(n)).collect(),
                    ShiftStyle::LSR => v
                        .iter()
                        .map(|&x| i64::from((x as u32).wrapping_shr(n)))
                        .collect(),
                    ShiftStyle::ASR => v
                        .iter()
                        .map(|&x| i64::from((x as i32).wrapping_shr(n)))
                        .collect(),
                    _ => return None,
                })
            }
            _ => None,
        }
    };
    let fit = |v: Values| values::fit(v.into_iter().map(|x| sign_extend(x, 4)).collect());
    let both = |a: Option<Values>, b: Option<Values>, f: fn(i64, i64) -> i64| {
        values::pairs(&a?, &b?, |x, y| sign_extend(f(x, y), 4))
    };
    // The operands of a binary operation: `op rd, rn, x`, or `op rd, x` on `rd` itself.
    let (a, b) = match ops.len() {
        3 => (operand(1), operand(2)),
        2 => (operand(0), operand(1)),
        _ => (None, None),
    };
    let shift = |f: fn(i64, u32) -> i64| -> Option<Values> {
        let v = a.clone()?;
        let n = b.as_ref().filter(|n| n.len() == 1)?.first().copied()? as u32;
        fit(v.iter().map(|&x| f(x, n)).collect())
    };
    match name {
        // yaxpeax-arm gives A32 `mov` the field Rn, which it ignores, as an operand.
        "MOV" if ops.len() == 2 => operand(1).and_then(fit),
        "MOV" if ops.len() == 3 => operand(2).and_then(fit),
        "MVN" => operand(ops.len() - 1).and_then(|v| fit(v.iter().map(|&x| !x).collect())),
        // `movt rd, #imm` puts the immediate in the top halfword of `rd` and keeps the bottom one,
        // as `movw` and `movt` make a 32-bit constant, such as the bound of a loop.
        "MOVT" => both(a, b, |low, top| (low & 0xffff) | ((top & 0xffff) << 16)),
        "ADD" => both(a, b, i64::wrapping_add),
        "SUB" => both(a, b, i64::wrapping_sub),
        "RSB" => both(b, a, i64::wrapping_sub),
        "AND" => both(a, b, |x, y| x & y),
        "ORR" => both(a, b, |x, y| x | y),
        "EOR" => both(a, b, |x, y| x ^ y),
        "BIC" => both(a, b, |x, y| x & !y),
        "MUL" => both(a, b, i64::wrapping_mul),
        "LSL" => shift(|x, n| x.wrapping_shl(n)),
        "LSR" => shift(|x, n| i64::from((x as u32).wrapping_shr(n))),
        "ASR" => shift(|x, n| i64::from((x as i32).wrapping_shr(n))),
        _ => None,
    }
}

/// The comparison that `inst` leaves in the flags, if the analysis can narrow values by it: `cmp`
/// with a constant or a register of one known value, `tst`, and the subtraction `subs` as a
/// comparison of its source, or of its result plus the constant when it overwrites the source.
/// Other instructions that set the flags give those of their result, which the conditions on
/// zero and on the sign read.
/// Before `r` changes: where the flags hold a comparison of its values, those values move to
/// [`COMPARED`], which the comparison then names.
fn keep_compared(st: &mut State, r: u16) {
    if let Some(c) = st.compared.as_mut().filter(|c| c.loc == r) {
        match st.values.get(&r).cloned() {
            Some(v) => {
                st.values.insert(COMPARED, v);
                c.loc = COMPARED;
            }
            None => st.compared = None,
        }
    }
}

/// Forgets what the flags held, as they change.
fn forget_flags(st: &mut State) {
    st.compared = None;
    st.addresses = None;
    st.ranged = None;
    st.values.remove(&COMPARED);
}

fn comparison(
    st: &State,
    inst: &Instruction,
    name: &str,
    ops: &[&Operand],
) -> Option<Comparison<u16>> {
    let reg = |i: usize| match ops.get(i) {
        Some(Operand::Reg(r)) => Some(u16::from(r.number())),
        _ => None,
    };
    let constant = |i: usize| match *ops.get(i).copied()? {
        Operand::Imm32(x) => Some(sign_extend(i64::from(x), 4)),
        Operand::Imm12(x) => Some(i64::from(x)),
        Operand::Reg(r) => {
            let v = st.values.get(&u16::from(r.number()))?;
            (v.len() == 1).then(|| v.first().copied()).flatten()
        }
        _ => None,
    };
    match name {
        "CMP" => match (reg(0), constant(1)) {
            (Some(r), Some(c)) => Some(Comparison::with(r, c, 4)),
            // A bound of one value compared with a register of several.
            _ => Some(Comparison {
                swapped: true,
                ..Comparison::with(reg(1)?, constant(0)?, 4)
            }),
        },
        "TST" => Some(Comparison {
            test: true,
            ..Comparison::with(reg(0)?, constant(1)?, 4)
        }),
        // `cmn` sets the flags of `rn + c`: its zero and its sign, those of `rn` against `-c`. Its
        // carry and overflow differ from those of `cmp` with `-c` at the edges, so the comparison
        // decides only the branches on zero and sign.
        "CMN" => Some(Comparison {
            delta: constant(1)?,
            zero_only: true,
            ..Comparison::with(reg(0)?, 0, 4)
        }),
        "TEQ" => None,
        "SUB" if inst.s => {
            let (rd, rn, c) = if ops.len() == 3 {
                (reg(0)?, reg(1)?, constant(2)?)
            } else {
                (reg(0)?, reg(0)?, constant(1)?)
            };
            Some(if rd == rn {
                Comparison {
                    delta: c,
                    ..Comparison::with(rd, c, 4)
                }
            } else {
                Comparison::with(rn, c, 4)
            })
        }
        _ if inst.s => reg(0).map(|rd| Comparison {
            zero_only: true,
            ..Comparison::with(rd, 0, 4)
        }),
        _ => None,
    }
}

/// The condition of a conditional branch, as the analysis narrows values by it.
fn branch_condition(cc: ConditionCode) -> Option<Cond> {
    Some(match cc {
        ConditionCode::EQ => Cond::Eq,
        ConditionCode::NE => Cond::Ne,
        ConditionCode::HS => Cond::Uge,
        ConditionCode::LO => Cond::Ult,
        ConditionCode::MI => Cond::Neg,
        ConditionCode::PL => Cond::NonNeg,
        ConditionCode::HI => Cond::Ugt,
        ConditionCode::LS => Cond::Ule,
        ConditionCode::GE => Cond::Sge,
        ConditionCode::LT => Cond::Slt,
        ConditionCode::GT => Cond::Sgt,
        ConditionCode::LE => Cond::Sle,
        _ => return None,
    })
}

/// The state on the edge of the branch `inst` that is `taken` or not: the values of what the
/// flags compared, or of the register of `cbz` and `cbnz`, kept where they let the branch go that
/// way. `None` if none does, an edge that the code never takes.
fn refine(st: &State, inst: &Instruction, name: &str, taken: bool) -> Option<State> {
    let mut narrowed;
    let mut st = st;
    let (cmp, cond) = match name {
        "CBZ" | "CBNZ" => match inst.operands[0] {
            Operand::Reg(r) => (
                Comparison::with(u16::from(r.number()), 0, 4),
                if name == "CBZ" { Cond::Eq } else { Cond::Ne },
            ),
            _ => return Some(st.clone()),
        },
        "B" => {
            let cond = branch_condition(inst.condition);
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
                narrowed.set_place(r, Some(p.narrow(cond, other, first, taken)?), false);
                st = &narrowed;
            }
            match (st.compared, cond) {
                (Some(cmp), Some(cond)) => (cmp, cond),
                _ => return Some(st.clone()),
            }
        }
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
        if let (Some(&o), Some(v)) = (out.copies.get(&r), out.values.get(&r)) {
            out.slot_values.insert(o, v.clone());
        }
    }
    Some(out)
}

/// The register that `inst` copies whole into its destination, if it moves one: `mov rd, rm`,
/// which yaxpeax-arm gives A32 with the field Rn as a middle operand, and `lsl rd, rm, #0`, as
/// Thumb encodes `movs rd, rm`.
fn moved_from(name: &str, ops: &[&Operand]) -> Option<u16> {
    let whole = |o: &Operand| match *o {
        Operand::Reg(r) => Some(u16::from(r.number())),
        Operand::RegShift(shift) => match shift.into_shift() {
            RegShiftStyle::RegImm(s)
                if s.imm() == 0 && s.stype() == yaxpeax_arm::armv7::ShiftStyle::LSL =>
            {
                Some(u16::from(s.shiftee().number()))
            }
            _ => None,
        },
        _ => None,
    };
    match (name, ops) {
        ("MOV", [_, source] | [_, _, source]) => whole(source),
        ("LSL", [_, source, Operand::Imm32(0) | Operand::Imm12(0)]) => whole(source),
        _ => None,
    }
}

/// A call of a helper of the runtime: its effect on memory and on the registers, by what it does.
fn call_helper(st: &mut State, h: Helper) {
    let arg = |i: usize| ARGUMENTS[i];
    if let Helper::Fill { dst, len, .. } | Helper::Copy { dst, len, .. } = h {
        match (st.place(arg(dst)), values::one(st.values.get(&arg(len)))) {
            (Some(Place::At(d)), Some(n)) => st.forget_slots(Some(Place::At(d)), n),
            (place, _) => st.forget_slots(place.map(Place::indexed), 4),
        }
    }
    forget_flags(st);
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
        st.stack.mark(st.place(arg(address)), n, public, 4);
    }
    // The secret that the helper may leave in its results and scratch registers.
    let data = match h {
        Helper::Fill { dst, len, fill } => {
            let value = fill.is_some_and(|f| st.secret(arg(f)));
            let n = values::one(st.values.get(&arg(len)));
            st.stack.fill(st.place(arg(dst)), n, value, 4);
            value
        }
        Helper::Copy { dst, src, len } => {
            let n = values::one(st.values.get(&arg(len)));
            st.stack.copy(st.place(arg(dst)), st.place(arg(src)), n, 4)
        }
        Helper::Mark { .. } => false,
        _ => inputs,
    };
    let fills = matches!(h, Helper::Fill { .. } | Helper::Copy { .. });
    for r in CLOBBERED
        .into_iter()
        .chain([1])
        .chain(fp_clobbered())
        .chain((!fills).then_some(0))
    {
        if data {
            st.regs.insert(r);
        } else {
            st.regs.remove(&r);
        }
        st.unchanged.remove(&r);
        st.set_place(r, None, false);
        st.values.remove(&r);
        st.forget_copies(r);
    }
}

/// The calls that an analysis follows, and the summaries of the functions already analyzed.
pub(super) struct Calls<'r, 'a> {
    resolve: &'r dyn Fn(u64) -> Option<Callee<'a>>,
    helper: &'r Helpers<'r>,
    done: BTreeMap<(u64, bool, Entry), Summary>,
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

    /// The summary of the function at `target`, in Thumb or A32, when it receives `entry`, if the
    /// file has a function there that this analysis is not already inside of.
    fn follow(&mut self, target: u64, thumb: bool, mut entry: Entry) -> Option<&Summary> {
        // Past `MAX_SEEDS` seeds for one callee, the coarse one.
        if entry.seed.is_some() && !self.done.contains_key(&(target, thumb, entry.clone())) {
            let n = self.seeds.entry(target).or_insert(0);
            if *n >= stack::MAX_SEEDS {
                entry.seed = Some(stack::Seed::coarse(entry.incoming_secret));
            } else {
                *n += 1;
            }
        }
        let key = (target, thumb, entry);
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
            let mut summary = analyze(callee.code, callee.address, thumb, self, &key.2);
            self.active.pop();
            for f in summary.findings.values_mut() {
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
            // `bfc rd, #lsb, #width` as yaxpeax-arm gives it in Thumb: Rd, the program counter as
            // Rn, the lowest bit cleared and the highest.
            0b11100 | 0b11101 if op2 & 0b011 == 0 && field(0) == 15 => (
                Opcode::BFC,
                [
                    rd,
                    Operand::Reg(Reg::from_u8(15)),
                    Operand::Imm12(((word >> 7) & 0x1f) as u16),
                    Operand::Imm32((word >> 16) & 0x1f),
                ],
            ),
            0b11100 | 0b11101 if op2 & 0b011 == 0 => (Opcode::BFI, [rd, rm, n, n]),
            // `udf`, permanently undefined, which yaxpeax-arm does not decode in A32: the traps
            // of `fault::arm` and LLVM's own, 0xe7ffdefe.
            0b11111 if op2 == 0b111 => (Opcode::UDF, [n; 4]),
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

/// An instruction of the floating-point and vector unit, with the halves of its registers ([`FP`])
/// that it reads and writes.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Vector {
    /// Arithmetic, comparisons and moves among the registers of the unit: the halves that it
    /// reads, those that it writes whole, which a public result leaves public, and those that it
    /// may write in part, or that the classes here do not tell apart, which a secret result makes
    /// secret and a public one leaves as they were. A comparison writes the flags of the unit.
    Internal {
        reads: Vec<u16>,
        writes: Vec<u16>,
        partial: Vec<u16>,
        flags: bool,
    },
    /// A load or a store of registers of the unit at `base + offset`, `size` bytes where known,
    /// and a write-back of the base by `delta` where known, or else by the register `step` after
    /// the access, as `vldN` and `vstN` move it. `regs` are the halves that it loads or stores: in
    /// the order of their words in memory, one word each, where `words` says so (the loads and
    /// stores of the VFP), and otherwise as a block (the structures of Advanced SIMD), a load
    /// writing them whole where `exact` says so.
    Memory {
        load: bool,
        base: u16,
        offset: i64,
        step: Option<u16>,
        size: Option<i64>,
        writeback: Option<Option<i64>>,
        regs: Vec<u16>,
        words: bool,
        exact: bool,
    },
    /// A move to core registers from the halves `from`, or to the flags (`vmrs APSR_nzcv`).
    ToCore {
        regs: Vec<u16>,
        flags: bool,
        from: Vec<u16>,
    },
    /// A move from core registers into the halves `to`, in part where `partial` says so.
    FromCore {
        regs: Vec<u16>,
        to: Vec<u16>,
        partial: bool,
    },
}

impl Vector {
    fn text(&self, word: u32) -> String {
        let r = |x: &u16| format!("r{x}");
        match self {
            Vector::Internal { .. } => format!("vector operation {word:#010x}"),
            Vector::Memory { load, base, .. } => format!(
                "vector {} at r{base} {word:#010x}",
                if *load { "load" } else { "store" }
            ),
            Vector::ToCore { regs, .. } => format!(
                "vector move to {} {word:#010x}",
                regs.iter().map(r).collect::<Vec<_>>().join(", ")
            ),
            Vector::FromCore { regs, .. } => format!(
                "vector move from {} {word:#010x}",
                regs.iter().map(r).collect::<Vec<_>>().join(", ")
            ),
        }
    }
}

/// The halves of `count` registers of 4 bytes from s_k, and of 8 bytes from d_n, within the unit.
fn singles(k: u32, count: u32) -> Vec<u16> {
    (k..k + count)
        .filter(|&s| s < 64)
        .map(|s| FP + s as u16)
        .collect()
}

fn doubles(n: u32, count: u32) -> Vec<u16> {
    singles(2 * n, 2 * count)
}

/// The class of a 32-bit instruction of the floating-point and vector unit, `word` with the first
/// halfword on top in Thumb: Advanced SIMD data processing and element or structure loads and
/// stores, and the instructions of coprocessors 10 and 11 (VFP loads and stores, moves to and from
/// core registers, data processing). `None` for every other instruction. The register fields are
/// those of the Arm Architecture Reference Manual for ARMv7-A: Vd in bits 15 to 12 with D in bit
/// 22, Vn in 19 to 16 with N in 7, Vm in 3 to 0 with M in 5, a register of 4 bytes s(V:B) and one
/// of 8 d(B:V).
fn vector(word: u32, thumb: bool) -> Option<Vector> {
    let bit = |n: u32| (word >> n) & 1;
    let field = |n: u32| (word >> n) & 0xf;
    let (vd, vn, vm) = (field(12), field(16), field(0));
    let (d, n, m) = (bit(22), bit(7), bit(5));
    let top = word >> 24;
    let simd_data = if thumb {
        top & 0xef == 0xef
    } else {
        word >> 25 == 0b111_1001
    };
    if simd_data {
        // Advanced SIMD data processing: d, n and m registers of 8 bytes, of 16 where Q (bit 6)
        // says so. The classes of different lengths, of a scalar and of shifts (bit 23) may write
        // or read a q register where Q is clear, and the miscellaneous ones of two registers
        // (VSWP, VTRN, VZIP, VUZP) write Dm too, so the result may reach those, and every class
        // may read Dd, as the accumulating ones do.
        let (dd, dn, dm) = ((d << 4) | vd, (n << 4) | vn, (m << 4) | vm);
        let quad = bit(6) == 1;
        let wide = bit(23) == 1;
        let span = if quad || wide { 2 } else { 1 };
        let reads = [doubles(dn, span), doubles(dm, span), doubles(dd, span)].concat();
        let writes = if wide { Vec::new() } else { doubles(dd, span) };
        let misc = wide && (word >> 20) & 3 == 3 && bit(4) == 0;
        let partial = [
            doubles(dd, 2),
            if misc { doubles(dm, 2) } else { Vec::new() },
        ]
        .concat();
        return Some(Vector::Internal {
            reads,
            writes,
            partial,
            flags: false,
        });
    }
    let simd_memory = (word >> 20) & 0xff1 == if thumb { 0xf90 } else { 0xf40 };
    if simd_memory {
        // `vld1` to `vld4` and `vst1` to `vst4`: the base in bits 19 to 16, and in bits 3 to 0
        // 15 for no write-back, 13 for one by the size, or a register to add. Of multiple
        // structures (bit 23 clear) the type in bits 11 to 8 gives the number of registers of 8
        // bytes and their spacing, of a single structure the element size and the number of
        // structures, whose registers are spaced by 1 or 2.
        let base = ((word >> 16) & 0xf) as u16;
        let rm = (word & 0xf) as u16;
        let first = (d << 4) | vd;
        let (size, regs, exact) = if bit(23) == 0 {
            let (count, spacing, exact) = match (word >> 8) & 0xf {
                0b0111 => (1, 1, true),
                0b1010 => (2, 1, true),
                0b0110 => (3, 1, true),
                0b0010 => (4, 1, true),
                0b1000 => (2, 1, false),
                0b1001 => (2, 2, false),
                0b0011 => (4, 1, false),
                0b0100 => (3, 1, false),
                0b0101 => (3, 2, false),
                0b0000 => (4, 1, false),
                0b0001 => (4, 2, false),
                _ => (8, 1, false),
            };
            let regs: Vec<u16> = (0..count)
                .flat_map(|k| doubles(first + k * spacing, 1))
                .collect();
            (Some(8 * i64::from(count)), regs, exact)
        } else {
            let structures = ((word >> 8) & 3) + 1;
            let element = if (word >> 10) & 3 == 3 {
                1i64 << ((word >> 6) & 3)
            } else {
                1i64 << ((word >> 10) & 3)
            };
            (
                Some(i64::from(structures) * element),
                doubles(first, 2 * structures),
                false,
            )
        };
        return Some(Vector::Memory {
            load: bit(21) == 1,
            base,
            offset: 0,
            step: (rm != 13 && rm != 15).then_some(rm),
            size,
            writeback: match rm {
                15 => None,
                13 => Some(size),
                _ => Some(None),
            },
            regs,
            words: false,
            exact,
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
    let double = bit(8) == 1;
    // A register of the size of the instruction, from its field and its extra bit.
    let reg = |v: u32, b: u32, double: bool| {
        if double {
            doubles((b << 4) | v, 1)
        } else {
            singles((v << 1) | b, 1)
        }
    };
    // Both readings of a field, where the classes here do not tell the size.
    let both = |v: u32, b: u32| [reg(v, b, true), reg(v, b, false)].concat();
    let rt = ((word >> 12) & 0xf) as u16;
    let rn = ((word >> 16) & 0xf) as u16;
    let load = bit(20) == 1;
    match (word >> 24) & 0xf {
        0b1100 | 0b1101 => {
            if (word >> 21) & 0x7f == 0b110_0010 {
                // `vmov` between two core registers and a double or two singles.
                let unit = if double {
                    doubles((m << 4) | vm, 1)
                } else {
                    singles((vm << 1) | m, 2)
                };
                let regs = vec![rt, rn];
                return Some(if load {
                    Vector::ToCore {
                        regs,
                        flags: false,
                        from: unit,
                    }
                } else {
                    Vector::FromCore {
                        regs,
                        to: unit,
                        partial: false,
                    }
                });
            }
            let (p, u, w) = (bit(24) == 1, bit(23) == 1, bit(21) == 1);
            if !p && !u {
                return None;
            }
            let imm = i64::from(word & 0xff) * 4;
            if p && !w {
                // `vldr` and `vstr`: one register at an offset.
                return Some(Vector::Memory {
                    load,
                    base: rn,
                    offset: if u { imm } else { -imm },
                    step: None,
                    size: Some(if double { 8 } else { 4 }),
                    writeback: None,
                    regs: reg(vd, d, double),
                    words: true,
                    exact: true,
                });
            }
            // `vldm`, `vstm`, `vpush`, `vpop`: `imm` bytes from the base, or below it, the
            // registers from Vd up.
            let words = word & 0xff;
            let regs = if double {
                doubles((d << 4) | vd, words / 2)
            } else {
                singles((vd << 1) | d, words)
            };
            Some(Vector::Memory {
                load,
                base: rn,
                offset: if u { 0 } else { -imm },
                step: None,
                size: Some(imm),
                writeback: w.then_some(Some(if u { imm } else { -imm })),
                regs,
                words: true,
                exact: true,
            })
        }
        0b1110 if bit(4) == 0 => {
            // VFP data processing: opc1 in bits 23, 21 and 20.
            let (dd, nn, mm) = (reg(vd, d, double), reg(vn, n, double), reg(vm, m, double));
            let internal = |reads: Vec<u16>, writes: Vec<u16>| Vector::Internal {
                reads,
                writes,
                partial: Vec::new(),
                flags: false,
            };
            Some(match (bit(23) << 2) | ((word >> 20) & 3) {
                // VMLA, VMLS, VNMLA, VNMLS and the fused ones accumulate into Vd.
                0b000 | 0b001 | 0b101 | 0b110 => internal([nn, mm, dd.clone()].concat(), dd),
                // VMUL, VNMUL, VADD, VSUB, VDIV.
                0b010..=0b100 => internal([nn, mm].concat(), dd),
                // the others: opc2 in the field of Vn, opc3 in bits 7 and 6.
                _ if bit(6) == 0 => internal(Vec::new(), dd),
                _ => match vn {
                    // VMOV, VABS, VNEG, VSQRT.
                    0b0000 | 0b0001 => internal(mm, dd),
                    // VCMP, VCMPE, with a register or with zero: the flags of the unit.
                    0b0100 | 0b0101 => Vector::Internal {
                        reads: [dd, if vn == 0b0100 { mm } else { Vec::new() }].concat(),
                        writes: Vec::new(),
                        partial: Vec::new(),
                        flags: true,
                    },
                    // VCVT between double and single.
                    0b0111 => internal(reg(vm, m, double), reg(vd, d, !double)),
                    // VCVT from an integer, which is in a single register.
                    0b1000 => internal(reg(vm, m, false), dd),
                    // VCVT to and from fixed point, in place.
                    0b1010 | 0b1011 | 0b1110 | 0b1111 => internal(dd.clone(), dd),
                    // VCVT to an integer, into a single register.
                    0b1100 | 0b1101 => internal(mm, reg(vd, d, false)),
                    // VCVTB, VCVTT of halves, and what the classes do not know: both readings.
                    _ => Vector::Internal {
                        reads: [both(vm, m), both(vd, d)].concat(),
                        writes: Vec::new(),
                        partial: both(vd, d),
                        flags: false,
                    },
                },
            })
        }
        0b1110 => {
            // Moves between core registers and the unit: of a single (coprocessor 10, opc1 0),
            // of the flags (`vmrs`, `vmsr`, opc1 7), of a scalar and `vdup` (coprocessor 11).
            // `vmrs` to register 15 writes the flags of the core.
            let opc1 = (word >> 21) & 0b111;
            if !double && opc1 == 0b111 {
                return Some(if load {
                    Vector::ToCore {
                        regs: if rt == 15 { Vec::new() } else { vec![rt] },
                        flags: rt == 15,
                        from: vec![FP_FLAGS],
                    }
                } else {
                    Vector::FromCore {
                        regs: vec![rt],
                        to: vec![FP_FLAGS],
                        partial: false,
                    }
                });
            }
            if !double {
                let sn = reg(vn, n, false);
                return Some(if load {
                    Vector::ToCore {
                        regs: vec![rt],
                        flags: false,
                        from: sn,
                    }
                } else {
                    Vector::FromCore {
                        regs: vec![rt],
                        to: sn,
                        partial: opc1 != 0,
                    }
                });
            }
            // A scalar of d(N:Vn), N in bit 7, or `vdup` to d or q (bit 21) from Vn up.
            let scalar = doubles((n << 4) | vn, 1);
            Some(if load {
                Vector::ToCore {
                    regs: vec![rt],
                    flags: false,
                    from: scalar,
                }
            } else if bit(23) == 1 {
                Vector::FromCore {
                    regs: vec![rt],
                    to: doubles((n << 4) | vn, 1 + bit(21)),
                    partial: false,
                }
            } else {
                Vector::FromCore {
                    regs: vec![rt],
                    to: scalar,
                    partial: true,
                }
            })
        }
        _ => None,
    }
}

/// Runs an instruction of the floating-point and vector unit on `st`, and returns what it may
/// reveal.
fn step_vector(v: &Vector, conditional: bool, st: &mut State) -> Vec<Kind> {
    let mut found = Vec::new();
    let on_secret = conditional && st.flags;
    if st.it > 0 {
        st.it -= 1;
    }
    // A register written whole with `value`: a write that may not happen keeps an old secret.
    let write = |st: &mut State, r: u16, value: bool| {
        if value {
            st.regs.insert(r);
        } else if !conditional {
            st.regs.remove(&r);
        }
    };
    match v {
        Vector::Internal {
            reads,
            writes,
            partial,
            flags,
        } => {
            let value = reads.iter().any(|&r| st.secret(r)) || on_secret;
            for &r in writes {
                write(st, r, value);
            }
            if value {
                st.regs.extend(partial.iter().copied());
            }
            if *flags {
                write(st, FP_FLAGS, value);
            }
        }
        Vector::Memory {
            load,
            base,
            offset,
            step,
            size,
            writeback,
            regs,
            words,
            exact,
        } => {
            if st.secret(*base) {
                found.push(Kind::Address);
            }
            if on_secret {
                found.push(Kind::Branch);
            }
            // Where the access lands on the stack: of a size not known, from its start up.
            let place = st.place(*base).map(|p| match size {
                Some(_) => p.offset(*offset),
                None => p.offset(*offset).indexed(),
            });
            let constant = st.constant.contains(base) || *base == PC;
            if *words && size.is_some() {
                // One word for each half, in order.
                for (k, &r) in regs.iter().enumerate() {
                    let at = place.map(|p| p.offset(4 * k as i64));
                    if *load {
                        let (value, _) = st.stack.load(at, 4, 4, constant);
                        write(st, r, value || on_secret);
                    } else {
                        let value = st.secret(r) || on_secret;
                        st.stack.store(at, 4, value, None, 4, false, conditional);
                    }
                }
            } else {
                let n = size.unwrap_or(4);
                if *load {
                    let (value, _) = st.stack.load(place, n, 4, constant);
                    let value = value || on_secret;
                    for &r in regs {
                        if *exact {
                            write(st, r, value);
                        } else if value {
                            st.regs.insert(r);
                        }
                    }
                } else {
                    let value = regs.iter().any(|&r| st.secret(r)) || on_secret;
                    st.stack.store(place, n, value, None, 4, false, conditional);
                }
            }
            if let Some(delta) = writeback {
                // The base moves by the size, or by the values of the step register where the
                // analysis knows them.
                let moved = st.place(*base).map(|p| match (delta, step) {
                    (Some(d), _) => p.offset(*d),
                    (None, Some(r)) => match st.values.get(r) {
                        Some(v) => p.plus_values(v, 1),
                        None => Place::Anywhere,
                    },
                    (None, None) => Place::Anywhere,
                });
                st.set_place(*base, moved, conditional);
                st.unchanged.remove(base);
                keep_compared(st, *base);
                st.values.remove(base);
                st.forget_copies(*base);
                if *base != SP && step.is_some_and(|x| st.secret(x)) {
                    st.regs.insert(*base);
                }
            }
        }
        Vector::ToCore { regs, flags, from } => {
            let value = from.iter().any(|&r| st.secret(r)) || on_secret;
            for &r in regs {
                if r == SP || r == PC {
                    continue;
                }
                st.constant.remove(&r);
                st.unchanged.remove(&r);
                st.set_place(r, None, conditional);
                keep_compared(st, r);
                st.values.remove(&r);
                st.forget_copies(r);
                if value || (conditional && st.regs.contains(&r)) {
                    st.regs.insert(r);
                } else {
                    st.regs.remove(&r);
                }
            }
            if *flags {
                st.flags = value || (conditional && st.flags);
                forget_flags(st);
            }
        }
        Vector::FromCore { regs, to, partial } => {
            let value = regs.iter().any(|&r| st.secret(r)) || on_secret;
            for &r in to {
                if *partial {
                    if value {
                        st.regs.insert(r);
                    }
                } else {
                    write(st, r, value);
                }
            }
            // An address on the stack in the unit, which the analysis does not follow.
            if regs.iter().any(|&r| st.place(r).is_some()) {
                st.stack
                    .store(None, 4, false, Some(Place::Anywhere), 4, false, false);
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
    let decoded: RefCell<BTreeMap<u64, (Option<Decoded>, u64)>> = RefCell::new(BTreeMap::new());
    let decode = |offset: u64| -> (Option<Decoded>, u64) {
        decoded
            .borrow_mut()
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

    let mut start = State::entry(entry.incoming_secret);
    start.regs.extend(entry.regs.iter().copied());
    for &(i, k) in &entry.stack_args {
        start.set_place(
            ARGUMENTS[i as usize],
            Some(Place::At(stack::REGION + k)),
            false,
        );
    }
    if let Some(seed) = &entry.seed {
        start.stack.plant(seed);
    }
    if entry.escaped {
        start.stack.assume_escaped();
    }
    // Steps the instruction at `offset` and says what follows it: a conditional branch narrows the
    // values that the flags compared, on each edge. With a summary, it reports there what it finds.
    let mut advance =
        |offset: u64, st: &mut State, mut report: Option<&mut Summary>| -> Next<State> {
            let (inst, len) = decode(offset);
            let pc = address + offset;
            let mut successors = Vec::new();
            let next = (offset + len < n).then_some(offset + len);
            let mut narrowing: Option<(Instruction, String, u64)> = None;
            let (kinds, inherited, text) = match &inst {
                Some(Decoded::Vector(v, word)) => {
                    let conditional =
                        st.it > 0 || (!thumb && word >> 28 != 0xe && word >> 28 != 0xf);
                    let kinds = step_vector(v, conditional, st);
                    successors.extend(next);
                    (kinds, Vec::new(), v.text(*word))
                }
                Some(Decoded::Arm(inst)) => {
                    let name = base_name(&inst.opcode);
                    let in_it = st.it > 0;
                    let conditional = in_it || inst.condition != ConditionCode::AL;
                    let far = far_branch(inst, pc, len, thumb, bounds, calls);
                    let flow = flow(inst, &name, pc, len, thumb, far);
                    let returns = flow == Flow::Return && RESULTS.iter().any(|&r| st.secret(r));
                    // A tail call returns what its callee returns: secret, to be safe.
                    let tail = name == "B"
                        && branch_target(inst, pc, len, thumb)
                            .is_some_and(|t| !(bounds.0..bounds.1).contains(&t));
                    let (kinds, inherited) = step(
                        inst,
                        pc,
                        len,
                        st,
                        calls,
                        bounds,
                        thumb,
                        report.is_some(),
                        code,
                    );
                    if let Flow::Jump(t) = flow
                        && ((conditional && st.it == 0 && name == "B")
                            || matches!(name.as_str(), "CBZ" | "CBNZ"))
                    {
                        narrowing = Some((*inst, name.clone(), t.wrapping_sub(address)));
                    }
                    match flow {
                        Flow::Next => successors.extend(next),
                        Flow::Return | Flow::Indirect | Flow::Trap => {
                            if conditional {
                                successors.extend(next);
                            }
                        }
                        Flow::Jump(t) => {
                            if (bounds.0..bounds.1).contains(&t) {
                                successors.push(t - address);
                            }
                            // A conditional branch goes on to the next instruction too. A jump out of
                            // the function is a tail call, which does not.
                            if conditional || matches!(name.as_str(), "CBZ" | "CBNZ") {
                                successors.extend(next);
                            }
                        }
                    }
                    if let Some(summary) = report.as_deref_mut() {
                        summary.returns_secret |= returns || tail;
                        // The stack where the function leaves: at a return, or at a tail call,
                        // whose callee the step placed.
                        if flow == Flow::Return || tail {
                            summary.exit(&st.stack);
                        }
                        if kinds.contains(&Kind::IndirectJump) {
                            summary.unplaced = true;
                        }
                    }
                    let mut text = inst.to_string();
                    if in_it {
                        text.push_str(" (in an IT block)");
                    }
                    (kinds, inherited, text)
                }
                None => (vec![Kind::Undecodable], Vec::new(), String::new()),
            };
            // A call that never returns ends the path.
            if std::mem::take(&mut calls.diverged) {
                successors.clear();
            }
            if let Some(summary) = report {
                for kind in kinds {
                    summary.add(pc, kind, || text.clone());
                }
                summary.inherit(inherited);
            }
            successors.retain(|&s| s < n);
            match (successors.as_slice(), &narrowing) {
                ([s], None) => Next::One(*s),
                _ => Next::Edges(
                    successors
                        .iter()
                        .filter_map(|&s| {
                            let edge = match &narrowing {
                                Some((inst, name, target)) if *target != offset + len => {
                                    refine(st, inst, name, s == *target)
                                }
                                _ => Some(st.clone()),
                            };
                            Some((s, edge?))
                        })
                        .collect(),
                ),
            }
        };
    let analysis = Analysis::run(start, State::key, State::join, |o, st| advance(o, st, None));

    let mut summary = Summary::default();
    analysis.replay(|o, st| advance(o, st, Some(&mut summary)));
    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(bytes: &[u8], thumb: bool) -> Instruction {
        InstDecoder::default()
            .with_thumb_mode(thumb)
            .decode(&mut U8Reader::new(bytes))
            .expect("an instruction")
    }

    /// Branches and calls of every encoding, at the addresses where they stand, and the targets
    /// that LLVM's disassembler gives for them: llvm-objdump on `.inst` directives that rustc
    /// assembled for armv7-unknown-linux-gnueabihf. The targets wrap at 2^32.
    #[test]
    fn branch_targets_match_llvm() {
        let a32: &[(u64, u32, u64)] = &[
            (0x00, 0xea00_0005, 0x1c),        // b
            (0x04, 0xeaff_fffa, 0xffff_fff4), // b, backwards
            (0x08, 0xeb00_0003, 0x1c),        // bl
            (0x0c, 0xebff_fff0, 0xffff_ffd4), // bl, backwards
            (0x10, 0x1a00_0002, 0x20),        // bne
            (0x14, 0xfa00_0001, 0x20),        // blx to Thumb
            (0x18, 0xfb00_0001, 0x26),        // blx to Thumb, halfword bit set
            (0x1c, 0xfbff_fffe, 0x1e),        // the same, backwards
        ];
        for &(pc, word, target) in a32 {
            let inst = decode(&word.to_le_bytes(), false);
            let got = branch_target(&inst, pc, 4, false).map(|t| t & 0xffff_ffff);
            assert_eq!(got, Some(target), "{inst} at {pc:#x}");
        }
        let thumb: &[(u64, &[u16], u64)] = &[
            (0x20, &[0xe009], 0x36),          // b (T2)
            (0x22, &[0xe7f0], 0x06),          // b (T2), backwards
            (0x24, &[0xd8f3], 0x0e),          // bhi (T1)
            (0x26, &[0xd104], 0x32),          // bne (T1)
            (0x28, &[0xb110], 0x30),          // cbz
            (0x2a, &[0xbb7f], 0x8c),          // cbnz, the farthest
            (0x2c, &[0xf000, 0x8092], 0x154), // beq.w (T3)
            (0x30, &[0xf47f, 0xaffb], 0x2a),  // bne.w (T3), backwards
            (0x34, &[0xf000, 0xb801], 0x3a),  // b.w (T4)
            (0x38, &[0xf7ff, 0xbff0], 0x1c),  // b.w (T4), backwards
            (0x3c, &[0xf000, 0xf801], 0x42),  // bl
            (0x40, &[0xf7ff, 0xfff0], 0x24),  // bl, backwards
            (0x44, &[0xf000, 0xe802], 0x4c),  // blx to A32
            (0x48, &[0xf7ff, 0xeff0], 0x2c),  // blx to A32, backwards
            (0x4e, &[0xf000, 0xe802], 0x54),  // blx at an address 2 past a word
            (0x52, &[0xf7ff, 0xeff0], 0x34),  // the same, backwards
        ];
        for &(pc, halves, target) in thumb {
            let bytes: Vec<u8> = halves.iter().flat_map(|h| h.to_le_bytes()).collect();
            let inst = decode(&bytes, true);
            let len = 2 * halves.len() as u64;
            let got = branch_target(&inst, pc, len, true).map(|t| t & 0xffff_ffff);
            assert_eq!(got, Some(target), "{inst} at {pc:#x}");
        }
    }
}

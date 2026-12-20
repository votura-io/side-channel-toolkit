//! The analysis of x86-64 code, on iced-x86's decoder and its information about the registers,
//! flags and memory that each instruction uses.

use std::collections::{BTreeMap, BTreeSet};
use std::string::String;
use std::vec;
use std::vec::Vec;

use iced_x86::{
    ConditionCode, Decoder, DecoderOptions, EncodingKind, FlowControl, Formatter, Instruction,
    InstructionInfoFactory, IntelFormatter, Mnemonic, OpAccess, OpKind, Register, RflagsBits,
};

use super::blocks::{Analysis, Key, Next};
use super::stack::{self, Place, Stack, join_places};
use super::values::{self, Comparison, Cond, Moves, Values, join_values, truncate};
use super::{Callee, Finding, Helper, Helpers, Kind, Site, Summary};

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

/// The registers that a function must restore before it returns.
const SAVED: [Register; 6] = [
    Register::RBX,
    Register::RBP,
    Register::R12,
    Register::R13,
    Register::R14,
    Register::R15,
];

/// A calling convention: the registers of the arguments, of the results, those that a callee may
/// change apart from the results, and those that it must restore.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Abi {
    arguments: &'static [Register],
    results: &'static [Register],
    clobbered: &'static [Register],
    saved: &'static [Register],
}

/// The System V ABI, of Linux and macOS.
pub(super) const SYSTEM_V: Abi = Abi {
    arguments: &ARGUMENTS,
    results: &RESULTS,
    clobbered: &CLOBBERED,
    saved: &SAVED,
};

/// The Windows x64 calling convention: arguments in rcx, rdx, r8 and r9, a result in rax, and rdi
/// and rsi kept, as rbx, rbp and r12 to r15 are.
pub(super) const WINDOWS: Abi = Abi {
    arguments: &[
        Register::RCX,
        Register::RDX,
        Register::R8,
        Register::R9,
        Register::XMM0,
        Register::XMM1,
        Register::XMM2,
        Register::XMM3,
    ],
    results: &[Register::RAX, Register::XMM0],
    clobbered: &[
        Register::RCX,
        Register::RDX,
        Register::R8,
        Register::R9,
        Register::R10,
        Register::R11,
        Register::XMM1,
        Register::XMM2,
        Register::XMM3,
        Register::XMM4,
        Register::XMM5,
    ],
    saved: &[
        Register::RBX,
        Register::RBP,
        Register::RDI,
        Register::RSI,
        Register::R12,
        Register::R13,
        Register::R14,
        Register::R15,
    ],
};

/// A register or a word of the stack that a comparison compared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Compared {
    Reg(Register),
    Slot(i64),
    /// A register or word that changed since: its values then, in `State::kept`.
    Kept,
}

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
    /// The stack pointer relative to the stack pointer at entry, while known.
    rsp: Option<i64>,
    /// The full registers other than the stack pointer that may hold an address on the stack,
    /// the frame pointer among them, and where it points.
    places: BTreeMap<Register, Place>,
    /// The bytes of the stack that may hold a secret, and the addresses spilled there. The
    /// caller's part starts at 8, past the return address.
    stack: Stack,
    /// The registers that the function must restore and that still hold their value from entry:
    /// a store of one of them to the stack saves it.
    unchanged: BTreeSet<Register>,
    /// The registers that hold an address of constant data, from `lea` relative to `rip`.
    constant: BTreeSet<Register>,
    /// The values that general registers may hold, where the analysis knows a few: constants,
    /// and the counters of loops with constant bounds. They make an address with an index a few
    /// exact places on the stack. By the full register, or by the low part that an instruction
    /// wrote, as `dl`.
    values: BTreeMap<Register, BTreeSet<i64>>,
    /// The values of words spilled to the stack, by offset, with their size.
    slot_values: BTreeMap<i64, (i64, BTreeSet<i64>)>,
    /// What the flags hold the comparison of with a constant, while they do: the register or
    /// word, the constant, the size of the comparison in bytes, and whether it is a `test` of
    /// the bits of the constant rather than a `cmp`.
    compared: Option<Comparison<Compared>>,
    /// The values that the flags compared, once the register or word that held them changed.
    kept: Option<Values>,
    /// The offsets of two exact addresses on the stack, while the flags hold their comparison.
    addresses: Option<(i64, i64)>,
    /// An address on the stack of several, in a register or a spilled word, while the flags hold
    /// its comparison with an exact one and it has not changed: where it is, the offset of the
    /// exact one, and whether it came first, so that a branch on the flags narrows it.
    ranged: Option<(Compared, i64, bool)>,
    /// The full registers that `mov` copied another register into, while neither changed: a
    /// branch that narrows the values of one narrows those of the other.
    moves: Moves<Register>,
}

impl State {
    fn entry(incoming_secret: bool, abi: &Abi) -> Self {
        State {
            rsp: Some(0),
            stack: Stack::entry(incoming_secret, 8),
            unchanged: abi.saved.iter().copied().collect(),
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
        self.values = self
            .values
            .iter()
            .filter_map(|(r, v)| Some((*r, join_values(v, other.values.get(r)?)?)))
            .collect();
        self.slot_values = self
            .slot_values
            .iter()
            .filter_map(|(o, (size, v))| {
                let (other_size, w) = other.slot_values.get(o)?;
                (size == other_size).then_some(())?;
                Some((*o, (*size, join_values(v, w)?)))
            })
            .collect();
        if self.compared != other.compared {
            self.compared = None;
        }
        self.kept = match (&self.kept, &other.kept) {
            (Some(a), Some(b)) if self.compared.is_some() => join_values(a, b),
            _ => None,
        };
        if self.addresses != other.addresses {
            self.addresses = None;
        }
        if self.ranged != other.ranged {
            self.ranged = None;
        }
        self.moves.retain(|r, m| other.moves.get(r) == Some(m));
        *self != before
    }

    fn secret(&self, r: Register) -> bool {
        let full = r.full_register();
        r != Register::None
            && self.regs.contains(&full)
            && !(low_part(r) && self.clean_low.get(&full).is_some_and(|&n| r.size() <= n))
    }

    /// Where the full register `r` points on the stack, if it may hold an address on it.
    fn place(&self, r: Register) -> Option<Place> {
        match r.full_register() {
            Register::None | Register::RIP => None,
            Register::RSP => Some(self.rsp.map_or(Place::Anywhere, Place::At)),
            full => self.places.get(&full).copied(),
        }
    }

    /// Records where the full register `r` points on the stack.
    fn set_place(&mut self, r: Register, place: Option<Place>) {
        match r.full_register() {
            Register::RSP => {
                self.rsp = match place {
                    Some(Place::At(s)) => Some(s),
                    _ => None,
                }
            }
            Register::None | Register::RIP => {}
            full => {
                match place {
                    Some(p) => self.places.insert(full, p),
                    None => self.places.remove(&full),
                };
                if self
                    .ranged
                    .is_some_and(|(loc, ..)| loc == Compared::Reg(full))
                {
                    self.ranged = None;
                }
            }
        }
    }

    /// The state after the function aligns its stack pointer down by up to `by` bytes, an amount
    /// that it does not know: the offsets count from the aligned stack pointer as if it had not
    /// moved, and the addresses on the stack that registers hold may point up to `by` bytes
    /// higher. The values of the words spilled before are no longer known by their offset. The
    /// `and` that aligns it sets the flags, so that they hold no comparison of a word.
    fn realign(&mut self, by: i64) {
        for p in self.places.values_mut() {
            *p = p.spread(by);
        }
        self.stack.realign(by);
        self.slot_values.clear();
    }

    /// What the state knows exactly, by which the analysis keeps states apart: the stack pointer,
    /// the registers and spilled words of one value, and the addresses at an exact place.
    fn key(&self) -> Key {
        let one = |v: &Values| (v.len() == 1).then(|| v.first().copied()).flatten();
        let mut places = vec![(0, 0, self.rsp.unwrap_or(i64::MIN))];
        places.extend(self.places.iter().filter_map(|(&r, p)| match p {
            Place::At(k) => Some((3, r as i64, *k)),
            _ => None,
        }));
        places.extend(self.stack.exact_pointers().map(|(slot, k)| (4, slot, k)));
        let mut values: Vec<(u8, i64, i64)> = self
            .values
            .iter()
            .filter_map(|(&r, v)| Some((1, r as i64, one(v)?)))
            .collect();
        values.extend(
            self.slot_values
                .iter()
                .filter_map(|(&o, (_, v))| Some((2, o, one(v)?))),
        );
        values.extend(self.kept.as_ref().and_then(one).map(|v| (5, 0, v)));
        Key { places, values }
    }

    /// The values of `r`, where the analysis knows them: of the register itself, or the low bytes
    /// of the full register's.
    fn value_of(&self, r: Register) -> Option<BTreeSet<i64>> {
        if let Some(v) = self.values.get(&r) {
            return Some(v.clone());
        }
        if matches!(r, Register::AH | Register::BH | Register::CH | Register::DH) {
            return None;
        }
        self.values
            .get(&r.full_register())
            .map(|v| v.iter().map(|&x| truncate(x, r.size())).collect())
    }

    /// Records the values of `r`, written by an instruction, and forgets those of the other parts
    /// of its full register.
    fn set_values(&mut self, r: Register, values: Option<BTreeSet<i64>>) {
        let full = r.full_register();
        values::forget_moves(&mut self.moves, full);
        let key = if r.size() >= 4 { full } else { r };
        self.values.retain(|k, _| k.full_register() != full);
        if let Some(v) = values {
            self.values.insert(key, v);
        }
    }

    /// Where `base + index * scale + displacement` points on the stack, if it may point there: an
    /// index whose values the analysis knows makes a few exact places, and one whose value it does
    /// not know may make it point anywhere.
    fn address(
        &self,
        base: Register,
        index: Register,
        scale: u32,
        displacement: u64,
    ) -> Option<Place> {
        let d = displacement as i64;
        let indexed = index != Register::None;
        let index_values = || {
            self.value_of(index).map(|v| {
                v.iter()
                    .map(|&x| truncate(x, index.size()))
                    .collect::<Values>()
            })
        };
        match (
            self.place(base),
            indexed.then(|| self.place(index)).flatten(),
        ) {
            (Some(p), None) if indexed => Some(match index_values() {
                Some(v) => p.offset(d).plus_values(&v, i64::from(scale)),
                None => p.offset(d).plus_index(),
            }),
            (Some(p), None) => Some(p.offset(d)),
            (None, Some(q)) if scale == 1 => Some(match self.value_of(base) {
                Some(v) => q.offset(d).plus_values(&v, 1),
                None => q.offset(d).plus_index(),
            }),
            (None, None) => None,
            _ => Some(Place::Anywhere),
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
/// reveal where the analysis reports, as `report` says. `bounds` are the addresses of the
/// function, to tell a jump out of it, a tail call.
fn step(
    instr: &Instruction,
    st: &mut State,
    infos: &mut InstructionInfoFactory,
    calls: &mut Calls<'_, '_>,
    bounds: (u64, u64),
    report: bool,
) -> (Vec<Kind>, Vec<Finding>) {
    let info = infos.info(instr);
    let mut found = Vec::new();
    let mut inherited = Vec::new();

    // Memory: addresses, values loaded, stack written.
    let mut loaded = false;
    let mut stack_writes: Vec<(Option<Place>, i64)> = Vec::new();
    let mut loaded_pointer: Option<Place> = None;
    let mut loaded_values: Option<BTreeSet<i64>> = None;
    // A string instruction with a repeat prefix moves as many elements as `rcx` says, from its
    // address up or down.
    let repeated = instr.has_rep_prefix() || instr.has_repne_prefix();
    for m in info.used_memory() {
        if m.access() == OpAccess::NoMemAccess {
            continue;
        }
        if m.base() != Register::RIP && (st.secret(m.base()) || st.secret(m.index())) {
            found.push(Kind::Address);
        }
        let size = m.memory_size().size().max(1) as i64;
        let place = st
            .address(m.base(), m.index(), m.scale(), m.displacement())
            .map(|p| {
                if repeated {
                    Place::Anywhere.join_with(Some(p))
                } else {
                    p
                }
            });
        // iced gives a `rip`-relative operand as its absolute address, without base or index:
        // constant data at a fixed address.
        let fixed = m.base() == Register::None && m.index() == Register::None;
        if reads(m.access()) {
            let constant = fixed || (st.constant.contains(&m.base()) && !st.secret(m.index()));
            let (value, pointer) = st.stack.load(place, size, 8, constant);
            loaded |= value;
            loaded_pointer = pointer;
            loaded_values = match place {
                Some(Place::At(o)) => st
                    .slot_values
                    .get(&o)
                    .filter(|(s, _)| *s == size)
                    .map(|(_, v)| v.clone()),
                _ => None,
            };
        }
        if writes(m.access()) {
            stack_writes.push((place, size));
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
    // The addresses on the stack that a callee gets in its argument registers, at a call.
    let passed: Vec<Place> = if call.is_some() || instr.flow_control() == FlowControl::IndirectCall
    {
        calls
            .abi
            .arguments
            .iter()
            .filter_map(|&r| st.place(r))
            .collect()
    } else {
        Vec::new()
    };
    // The exact addresses on the stack among them, by argument and from the lowest, which the
    // callee's analysis gets in a region of their own, when every one is exact (stack::REGION).
    let exact: Vec<(u8, i64)> = calls
        .abi
        .arguments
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
    let site = call.and_then(|target| (calls.helper)(instr.ip(), target));
    let helper = site.and_then(Site::helper);
    if let Some(h) = helper {
        found.extend(h.findings(&|i| st.secret(calls.abi.arguments[i])));
    } else if let Some(target) = call {
        let entry = Entry {
            regs: calls
                .abi
                .arguments
                .iter()
                .copied()
                .filter(|&r| st.secret(r))
                .map(|r| r.full_register())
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
    if matches!(instr.mnemonic(), Mnemonic::Div | Mnemonic::Idiv) && secret {
        found.push(Kind::Division);
    }

    // Where the registers written point on the stack, and the values that they hold, from the
    // state before the instruction.
    let computed = computed_place(instr, st, loaded_pointer);
    let computed_values = computed_values(instr, st, loaded_values);
    let frame = st.place(Register::RBP);
    // The value that a store writes, for the address on the stack that it may be and for a
    // register saved.
    let stored = match instr.mnemonic() {
        Mnemonic::Push if instr.op_kind(0) == OpKind::Register => instr.op0_register(),
        Mnemonic::Mov
            if instr.op_kind(0) == OpKind::Memory && instr.op_kind(1) == OpKind::Register =>
        {
            instr.op1_register()
        }
        _ => Register::None,
    };
    let stored_pointer = st.place(stored);
    let saves = stored.size() == 8 && st.unchanged.contains(&stored.full_register());
    // The values stored: of the register, or of an immediate, at the size of the write.
    let stored_values = match instr.mnemonic() {
        _ if stored != Register::None => st.value_of(stored),
        Mnemonic::Mov if instr.op_kind(0) == OpKind::Memory => {
            immediate(instr, 1).map(|i| BTreeSet::from([truncate(i, instr.memory_size().size())]))
        }
        Mnemonic::Push => immediate(instr, 0).map(|i| BTreeSet::from([i])),
        _ => None,
    };

    // Registers and flags written.
    for r in info.used_registers() {
        let reg = r.register();
        let full = reg.full_register();
        if matches!(full, Register::RSP | Register::RIP) || !writes(r.access()) {
            continue;
        }
        st.unchanged.remove(&full);
        if let Some(Comparison {
            loc: Compared::Reg(c),
            ..
        }) = st
            .compared
            .filter(|c| matches!(c.loc, Compared::Reg(r) if r.full_register() == full))
        {
            // The flags still hold the comparison of the values before.
            keep_compared(st, st.value_of(c));
        }
        // The destination operand, as the instruction writes it: iced may give the full
        // register of a 32-bit write, which clears its top half.
        let own =
            instr.op_kind(0) == OpKind::Register && instr.op0_register().full_register() == full;
        let written = if own { instr.op0_register() } else { reg };
        let new_values = if own { computed_values.clone() } else { None };
        let new_values = match (r.access(), new_values) {
            (OpAccess::CondWrite, Some(v)) => {
                st.value_of(written).and_then(|old| join_values(&old, &v))
            }
            (OpAccess::CondWrite, None) => None,
            (_, v) => v,
        };
        st.set_values(written, new_values);
        if r.access() == OpAccess::CondWrite {
            let old = st.place(full);
            let new = match (old, computed) {
                (Some(o), c) => Some(o.join_with(c)),
                (None, Some(c)) => Some(c.join_with(None)),
                (None, None) => None,
            };
            st.set_place(full, new);
        } else {
            st.set_place(full, computed);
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
    // `mov` of a 64-bit or 32-bit register copies it, the 32-bit one as its low half.
    if instr.mnemonic() == Mnemonic::Mov
        && instr.op_kind(0) == OpKind::Register
        && instr.op_kind(1) == OpKind::Register
    {
        let (dst, src) = (instr.op0_register(), instr.op1_register());
        let (copy, source) = (dst.full_register(), src.full_register());
        if dst.is_gpr()
            && src.is_gpr()
            && dst.size() >= 4
            && copy != source
            && ![copy, source].contains(&Register::RSP)
        {
            st.moves.insert(copy, (source, dst.size()));
        }
    }
    let abi = calls.abi;
    if let Some(h) = helper {
        call_helper(st, h, &abi);
    } else if call.is_some() || instr.flow_control() == FlowControl::IndirectCall {
        // The results are secret if the callee may return a secret, or if it was not followed.
        // The registers that it may change hold what it left there.
        for &r in abi.results {
            st.clean_low.remove(&r.full_register());
            if returns_secret {
                st.regs.insert(r.full_register());
            } else {
                st.regs.remove(&r.full_register());
            }
        }
        for &r in abi.clobbered {
            st.clean_low.remove(&r.full_register());
            st.regs.insert(r.full_register());
            st.unchanged.remove(&r.full_register());
            st.set_values(r, None);
            st.set_place(r, None);
        }
        for &r in abi.results {
            st.set_values(r, None);
        }
        // A callee that gets an address on the stack may change the words there.
        if !passed.is_empty() {
            st.slot_values.clear();
        }
        forget_flags(st);
        // The callee may leave an address on the stack that it got in its results.
        let result = (!passed.is_empty()).then_some(Place::Anywhere);
        for &r in abi.results {
            st.unchanged.remove(&r.full_register());
            st.set_place(r, result);
        }
        match &effect {
            Some(exit) => st.stack.call_with(&passed, base, exit, 8),
            None => st.stack.call(&passed, 8),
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
    for (place, size) in stack_writes {
        let pointer = if size == 8 { stored_pointer } else { None };
        // The values spilled: those of the register stored, or those of a word added to.
        let updated = match (place, instr.mnemonic()) {
            (Some(Place::At(_)), Mnemonic::Mov | Mnemonic::Push) => stored_values
                .clone()
                .filter(|_| stored == Register::None || stored.size() as i64 == size),
            (Some(Place::At(o)), Mnemonic::Add | Mnemonic::Sub | Mnemonic::Inc | Mnemonic::Dec) => {
                st.slot_values
                    .get(&o)
                    .filter(|(s, _)| *s == size)
                    .and_then(|(_, v)| arithmetic(instr, v, size as usize))
            }
            _ => None,
        };
        let reach: Option<(i64, i64)> = match place {
            Some(Place::At(o)) => Some((o, o + size)),
            Some(Place::Range { lo, hi, .. }) => Some((lo, hi + size)),
            Some(Place::From(k)) => Some((k, i64::MAX)),
            Some(Place::Anywhere) => Some((i64::MIN, i64::MAX)),
            None => None,
        };
        if let Some((lo, hi)) = reach {
            if st
                .ranged
                .is_some_and(|(loc, ..)| matches!(loc, Compared::Slot(o) if o + 8 > lo && o < hi))
            {
                st.ranged = None;
            }
            if let Some(Comparison {
                loc: Compared::Slot(o),
                ..
            }) = st
                .compared
                .filter(|c| matches!(c.loc, Compared::Slot(o) if o + c.size as i64 > lo && o < hi))
            {
                let before = st.slot_values.get(&o).map(|(_, v)| v.clone());
                keep_compared(st, before);
            }
            st.slot_values.retain(|&o, (s, _)| o + *s <= lo || o >= hi);
        }
        if let (Some(Place::At(o)), Some(v)) = (place, updated) {
            st.slot_values.insert(o, (size, v));
        }
        st.stack
            .store(place, size, secret, pointer, 8, saves, false);
    }

    // The comparison that the flags now hold, if one with a constant or of two exact addresses
    // on the stack.
    let now = compared(instr, st);
    let operands = match instr.mnemonic() {
        Mnemonic::Cmp => address_operand(instr, st, 0).zip(address_operand(instr, st, 1)),
        _ => None,
    };
    let addresses = operands.and_then(|((_, a), (_, b))| match (a, b) {
        (Place::At(x), Place::At(y)) => Some((x, y)),
        _ => None,
    });
    let ranged = operands.and_then(|((at_a, a), (at_b, b))| match (a, b) {
        (Place::Range { .. }, Place::At(y)) => Some((at_a, y, true)),
        (Place::At(x), Place::Range { .. }) => Some((at_b, x, false)),
        _ => None,
    });
    if now.is_some() || operands.is_some() || instr.rflags_modified() != 0 {
        forget_flags(st);
        st.compared = now;
        st.addresses = addresses;
        st.ranged = ranged;
    }

    // Constant addresses and the stack pointer.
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
    match instr.mnemonic() {
        Mnemonic::Lea if rip_relative => {
            st.constant.insert(op0.full_register());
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
        }
        Mnemonic::Leave => {
            // `mov rsp, rbp` and `pop rbp`: the stack pointer from the frame pointer before.
            st.rsp = match frame {
                Some(Place::At(s)) => Some(s + 8),
                _ => None,
            };
        }
        // `and rsp, -32`: the stack pointer aligned down by up to 31 bytes, an amount that the
        // analysis does not know. The offsets count from it from then on, as if it had not moved.
        Mnemonic::And if op0 == Register::RSP => {
            let by = immediate(1).and_then(stack::alignment);
            match (st.rsp, by) {
                (Some(_), Some(by)) => st.realign(by),
                _ => st.rsp = None,
            }
        }
        Mnemonic::Sub | Mnemonic::Add if op0 == Register::RSP => {
            // An immediate, or a register of one known value: the size of a large frame, which
            // the probe of the stack of Windows takes in rax and leaves there.
            let amount = immediate(1).or_else(|| {
                (instr.op_kind(1) == OpKind::Register)
                    .then(|| values::one(st.value_of(instr.op1_register()).as_ref()))
                    .flatten()
            });
            st.rsp = match (st.rsp, amount) {
                (Some(s), Some(i)) if instr.mnemonic() == Mnemonic::Sub => Some(s - i),
                (Some(s), Some(i)) => Some(s + i),
                _ => None,
            };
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
                st.rsp = match computed {
                    Some(Place::At(s)) if op0 == Register::RSP => Some(s),
                    _ => None,
                };
            }
        }
    }
    (found, inherited)
}

/// The values after `instr` adds to or subtracts from a register or word that holds `values`,
/// `size` bytes, where the analysis knows what it adds.
fn arithmetic(instr: &Instruction, values: &BTreeSet<i64>, size: usize) -> Option<BTreeSet<i64>> {
    let delta = match instr.mnemonic() {
        Mnemonic::Inc => 1,
        Mnemonic::Dec => -1,
        Mnemonic::Add | Mnemonic::Sub => {
            let i = immediate(instr, 1)?;
            if instr.mnemonic() == Mnemonic::Sub {
                -i
            } else {
                i
            }
        }
        _ => return None,
    };
    Some(
        values
            .iter()
            .map(|&v| truncate(v.wrapping_add(delta), size))
            .collect(),
    )
}

/// The immediate operand `i` of `instr`, sign-extended as the instruction extends it.
fn immediate(instr: &Instruction, i: u32) -> Option<i64> {
    match instr.op_kind(i) {
        OpKind::Immediate8
        | OpKind::Immediate16
        | OpKind::Immediate32
        | OpKind::Immediate64
        | OpKind::Immediate8to16
        | OpKind::Immediate8to32
        | OpKind::Immediate8to64
        | OpKind::Immediate32to64 => Some(instr.immediate(i) as i64),
        _ => None,
    }
}

/// The values that the destination register of `instr` holds after it, where the analysis knows
/// them: from constants, moves and conditional moves, `lea`, additions, shifts and masks of known
/// values, and values spilled and loaded back, `loaded`.
fn computed_values(
    instr: &Instruction,
    st: &State,
    loaded: Option<BTreeSet<i64>>,
) -> Option<BTreeSet<i64>> {
    if instr.op_kind(0) != OpKind::Register {
        return None;
    }
    let size = instr.op0_register().size();
    let of = |r: Register| st.value_of(r);
    let fit = |set: Values| values::fit(set.into_iter().map(|v| truncate(v, size)).collect());
    let pairs =
        |a: &Values, b: &Values, f: &dyn Fn(i64, i64) -> i64| values::pairs(a, b, f).and_then(fit);
    let op1 = || match instr.op_kind(1) {
        OpKind::Register => of(instr.op1_register()),
        _ => immediate(instr, 1).map(|i| BTreeSet::from([i])),
    };
    match instr.mnemonic() {
        _ if zeroes(instr) => Some(BTreeSet::from([0])),
        Mnemonic::Mov if instr.op_kind(1) == OpKind::Memory => loaded.and_then(fit),
        Mnemonic::Pop => loaded.and_then(fit),
        Mnemonic::Mov | Mnemonic::Movzx => op1().and_then(fit),
        // A conditional move leaves the value that the register held or the one that it moves.
        Mnemonic::Cmova
        | Mnemonic::Cmovae
        | Mnemonic::Cmovb
        | Mnemonic::Cmovbe
        | Mnemonic::Cmove
        | Mnemonic::Cmovg
        | Mnemonic::Cmovge
        | Mnemonic::Cmovl
        | Mnemonic::Cmovle
        | Mnemonic::Cmovne
        | Mnemonic::Cmovno
        | Mnemonic::Cmovnp
        | Mnemonic::Cmovns
        | Mnemonic::Cmovo
        | Mnemonic::Cmovp
        | Mnemonic::Cmovs => {
            let mut either = of(instr.op0_register())?;
            either.extend(op1()?);
            fit(either)
        }
        Mnemonic::Lea => {
            if st.place(instr.memory_base()).is_some() || st.place(instr.memory_index()).is_some() {
                return None;
            }
            let base = match instr.memory_base() {
                Register::None => BTreeSet::from([0]),
                b => of(b)?,
            };
            let index = match instr.memory_index() {
                Register::None => BTreeSet::from([0]),
                x => of(x)?,
            };
            let scale = i64::from(instr.memory_index_scale());
            let d = instr.memory_displacement64() as i64;
            pairs(&base, &index, &|b, x| {
                b.wrapping_add(x.wrapping_mul(scale)).wrapping_add(d)
            })
        }
        Mnemonic::Add | Mnemonic::Sub => {
            let a = of(instr.op0_register())?;
            let b = op1()?;
            if instr.mnemonic() == Mnemonic::Sub {
                pairs(&a, &b, &|x, y| x.wrapping_sub(y))
            } else {
                pairs(&a, &b, &|x, y| x.wrapping_add(y))
            }
        }
        Mnemonic::Inc | Mnemonic::Dec => arithmetic(instr, &of(instr.op0_register())?, size),
        Mnemonic::Shl => {
            let n = immediate(instr, 1)?;
            fit(of(instr.op0_register())?
                .iter()
                .map(|&v| v.wrapping_shl(n as u32))
                .collect())
        }
        Mnemonic::Shr => {
            let n = immediate(instr, 1)?;
            fit(of(instr.op0_register())?
                .iter()
                .map(|&v| (truncate(v, size) as u64 >> n) as i64)
                .collect())
        }
        Mnemonic::And => {
            let a = of(instr.op0_register())?;
            let b = op1()?;
            pairs(&a, &b, &|x, y| x & y)
        }
        _ => None,
    }
}

/// The comparison of a register or a word of the stack with a constant that `instr` makes, if it
/// makes one: `cmp` with an immediate or a register of one known value, `test` of a register with
/// itself, which compares it with 0, and `test` with an immediate, a test of its bits.
fn compared(instr: &Instruction, st: &State) -> Option<Comparison<Compared>> {
    let what = |i: u32| match instr.op_kind(i) {
        OpKind::Register => Some((
            Compared::Reg(instr.op_register(i)),
            instr.op_register(i).size(),
        )),
        OpKind::Memory => match st.address(
            instr.memory_base(),
            instr.memory_index(),
            instr.memory_index_scale(),
            instr.memory_displacement64(),
        ) {
            Some(Place::At(o)) => Some((Compared::Slot(o), instr.memory_size().size())),
            _ => None,
        },
        _ => None,
    };
    match instr.mnemonic() {
        Mnemonic::Cmp => {
            let one = |r: Register| {
                let v = st.value_of(r)?;
                (v.len() == 1).then(|| v.first().copied()).flatten()
            };
            let constant = match instr.op_kind(1) {
                OpKind::Register => one(instr.op1_register()),
                _ => immediate(instr, 1),
            };
            match (what(0), constant) {
                (Some((target, size)), Some(c)) => Some(Comparison::with(target, c, size)),
                // A bound of one value compared with a register or word of several.
                _ if instr.op_kind(0) == OpKind::Register => {
                    let (target, size) = what(1)?;
                    Some(Comparison {
                        swapped: true,
                        ..Comparison::with(target, one(instr.op0_register())?, size)
                    })
                }
                _ => None,
            }
        }
        Mnemonic::Test if same_registers(instr, 0, 1) => {
            let (target, size) = what(0)?;
            Some(Comparison::with(target, 0, size))
        }
        Mnemonic::Test => {
            let (target, size) = what(0)?;
            Some(Comparison {
                test: true,
                ..Comparison::with(target, immediate(instr, 1)?, size)
            })
        }
        _ => None,
    }
}

/// The condition of a conditional branch of x86-64, as the analysis narrows values by it.
fn condition(cc: ConditionCode) -> Option<Cond> {
    Some(match cc {
        ConditionCode::e => Cond::Eq,
        ConditionCode::ne => Cond::Ne,
        ConditionCode::b => Cond::Ult,
        ConditionCode::ae => Cond::Uge,
        ConditionCode::a => Cond::Ugt,
        ConditionCode::be => Cond::Ule,
        ConditionCode::l => Cond::Slt,
        ConditionCode::ge => Cond::Sge,
        ConditionCode::g => Cond::Sgt,
        ConditionCode::le => Cond::Sle,
        ConditionCode::s => Cond::Neg,
        ConditionCode::ns => Cond::NonNeg,
        _ => return None,
    })
}

/// The state on the edge of a conditional branch `instr` that is `taken` or not: the values of
/// what the flags compared, kept where they let the branch go that way. `None` if none does,
/// an edge that the code never takes.
fn refine(st: &State, instr: &Instruction, taken: bool) -> Option<State> {
    let cond = condition(instr.condition_code());
    if let Some(holds) = st
        .addresses
        .zip(cond)
        .and_then(|((x, y), cond)| values::addresses_hold(cond, x, y))
    {
        return (holds == taken).then(|| st.clone());
    }
    // An address on the stack of several, compared with an exact one, keeps those that let the
    // branch go this way.
    let narrowed;
    let st = match (st.ranged, cond) {
        (Some((loc, other, first)), Some(cond)) => {
            let mut out = st.clone();
            match loc {
                Compared::Reg(r) => {
                    if let Some(p) = st.place(r) {
                        out.set_place(r, Some(p.narrow(cond, other, first, taken)?));
                    }
                }
                Compared::Slot(o) => {
                    if let Some(p) = st.stack.load(Some(Place::At(o)), 8, 8, false).1 {
                        out.stack
                            .narrow_pointer(o, p.narrow(cond, other, first, taken)?);
                    }
                }
                Compared::Kept => {}
            }
            narrowed = out;
            &narrowed
        }
        _ => st,
    };
    let (Some(cmp), Some(cond)) = (st.compared, cond) else {
        return Some(st.clone());
    };
    let values = match cmp.loc {
        Compared::Reg(r) => st.value_of(r),
        Compared::Slot(o) => st.slot_values.get(&o).map(|(_, v)| v.clone()),
        Compared::Kept => st.kept.clone(),
    };
    let Some(values) = values else {
        return Some(st.clone());
    };
    let kept = cmp.narrow(&values, cond, taken)?;
    let mut out = st.clone();
    match cmp.loc {
        Compared::Reg(r) => {
            // The register compared keeps the values that pass, its full register those whose
            // low part does.
            let full = r.full_register();
            if r != full
                && let Some(v) = out.values.get(&full).cloned()
            {
                let passing: Values = v
                    .into_iter()
                    .filter(|&x| kept.contains(&truncate(x, r.size())))
                    .collect();
                out.values.insert(full, passing);
            }
            out.values.insert(r, kept);
            // The registers that copy it or that it copies.
            values::narrow_moves(&mut out.values, &out.moves, full)?;
        }
        Compared::Slot(o) => {
            if let Some(entry) = out.slot_values.get_mut(&o) {
                entry.1 = kept;
            }
        }
        Compared::Kept => out.kept = Some(kept),
    }
    Some(out)
}

/// Before the register or word that the flags compared changes: its values `before` move to
/// [`State::kept`], which the comparison then names, so that a branch on the flags still goes
/// the one way that they allow.
fn keep_compared(st: &mut State, before: Option<Values>) {
    match (before, st.compared.as_mut()) {
        (Some(v), Some(c)) => {
            c.loc = Compared::Kept;
            st.kept = Some(v);
        }
        _ => {
            st.compared = None;
            st.kept = None;
        }
    }
}

/// Forgets what the flags held, as they change.
fn forget_flags(st: &mut State) {
    st.compared = None;
    st.kept = None;
    st.addresses = None;
    st.ranged = None;
}

/// The address on the stack that operand `i` of `instr` holds, a register or a word spilled to
/// the stack at an exact place, and where it is.
fn address_operand(instr: &Instruction, st: &State, i: u32) -> Option<(Compared, Place)> {
    match instr.op_kind(i) {
        OpKind::Register if instr.op_register(i).size() == 8 => {
            let r = instr.op_register(i).full_register();
            Some((Compared::Reg(r), st.place(r)?))
        }
        OpKind::Memory if instr.memory_size().size() == 8 => {
            let slot = st.address(
                instr.memory_base(),
                instr.memory_index(),
                instr.memory_index_scale(),
                instr.memory_displacement64(),
            )?;
            match slot {
                Place::At(o) => {
                    Some((Compared::Slot(o), st.stack.load(Some(slot), 8, 8, false).1?))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// Where the general registers that `instr` writes point on the stack, from the state before it:
/// a move, a `lea` or an addition of an immediate keeps the place of its source, an addition of an
/// index to an address points from that address up, a load gives the address spilled where it
/// loads, `loaded`, and anything else computed from an address on the stack may point anywhere.
fn computed_place(instr: &Instruction, st: &State, loaded: Option<Place>) -> Option<Place> {
    let reg = |i: u32| (instr.op_kind(i) == OpKind::Register).then(|| instr.op_register(i));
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
    let anywhere = || {
        (0..instr.op_count())
            .filter_map(reg)
            .any(|r| st.place(r).is_some())
            .then_some(Place::Anywhere)
    };
    let wide = |r: Register| r.size() == 8;
    match instr.mnemonic() {
        _ if zeroes(instr) => None,
        Mnemonic::Lea => st.address(
            instr.memory_base(),
            instr.memory_index(),
            instr.memory_index_scale(),
            instr.memory_displacement64(),
        ),
        Mnemonic::Pop | Mnemonic::Leave => loaded,
        Mnemonic::Mov if instr.op_kind(1) == OpKind::Memory => loaded,
        Mnemonic::Mov => match reg(1) {
            Some(r) if wide(r) => st.place(r),
            Some(r) => st.place(r).map(|_| Place::Anywhere),
            None => None,
        },
        Mnemonic::Add | Mnemonic::Sub => match (reg(0), immediate(1), reg(1)) {
            (Some(d), Some(i), _) => {
                let i = if instr.mnemonic() == Mnemonic::Sub {
                    -i
                } else {
                    i
                };
                st.place(d).map(|p| {
                    if wide(d) {
                        p.offset(i)
                    } else {
                        Place::Anywhere
                    }
                })
            }
            (Some(d), None, Some(x)) if instr.mnemonic() == Mnemonic::Add && wide(d) => {
                match (st.place(d), st.place(x)) {
                    (None, None) => None,
                    (Some(p), None) | (None, Some(p)) => Some(p.plus_index()),
                    _ => Some(Place::Anywhere),
                }
            }
            _ => anywhere(),
        },
        Mnemonic::Inc | Mnemonic::Dec => match reg(0) {
            Some(d) if wide(d) => {
                let i = if instr.mnemonic() == Mnemonic::Dec {
                    -1
                } else {
                    1
                };
                st.place(d).map(|p| p.offset(i))
            }
            _ => anywhere(),
        },
        _ => anywhere(),
    }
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

/// A call of a helper of the runtime: its effect on memory and on the registers, by what it does.
fn call_helper(st: &mut State, h: Helper, abi: &Abi) {
    // A probe of the stack keeps every register but r10 and r11: the size in rax stays for the
    // subtraction from rsp after it.
    if h == Helper::Probe {
        for r in [Register::R10, Register::R11] {
            st.clean_low.remove(&r);
            st.regs.remove(&r);
            st.set_values(r, None);
            st.unchanged.remove(&r);
            st.set_place(r, None);
        }
        forget_flags(st);
        return;
    }
    let arg = |i: usize| abi.arguments[i];
    // The values of the words that a fill or a copy writes are no longer known: those of its
    // bytes, or of the words from its start up.
    if let Helper::Fill { dst, len, .. } | Helper::Copy { dst, len, .. } = h {
        let reach = match (st.place(arg(dst)), values::one(st.values.get(&arg(len)))) {
            (Some(Place::At(d)), Some(n)) => Some((d, d.saturating_add(n))),
            (Some(p), _) => Some((p.lowest().unwrap_or(i64::MIN), i64::MAX)),
            (None, _) => None,
        };
        if let Some((lo, hi)) = reach {
            st.slot_values.retain(|&o, (s, _)| o + *s <= lo || o >= hi);
        }
    }
    forget_flags(st);
    let inputs = (0..4).any(|i| st.secret(arg(i)));
    // A mark of `ctgrind`: its bytes on the stack public or secret, and no secret left. `public`
    // is a `bool`, which both calling conventions pass in the low byte of its register alone: on
    // Windows LLVM sets it by `mov r8b, 1`, which leaves the rest of r8 as it was, so that the
    // register as a whole held no known value and the mark made the bytes secret (0.2.7, before
    // release, in a library of MinGW).
    if let Helper::Mark {
        address,
        len,
        public,
    } = h
    {
        let n = values::one(st.values.get(&arg(len)));
        let public = values::one(st.value_of(low_byte(arg(public))).as_ref()) == Some(1);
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
    let results = abi
        .results
        .iter()
        .copied()
        .filter(|&r| !(fills && r == arg(0)));
    for r in abi.clobbered.iter().copied().chain(results) {
        st.clean_low.remove(&r.full_register());
        if data {
            st.regs.insert(r.full_register());
        } else {
            st.regs.remove(&r.full_register());
        }
        st.set_values(r, None);
        st.unchanged.remove(&r.full_register());
        st.set_place(r, None);
    }
}

/// The low byte of a general register, where an argument of type `bool` lies.
fn low_byte(r: Register) -> Register {
    match r {
        Register::RAX => Register::AL,
        Register::RCX => Register::CL,
        Register::RDX => Register::DL,
        Register::RBX => Register::BL,
        Register::RSP => Register::SPL,
        Register::RBP => Register::BPL,
        Register::RSI => Register::SIL,
        Register::RDI => Register::DIL,
        Register::R8 => Register::R8L,
        Register::R9 => Register::R9L,
        Register::R10 => Register::R10L,
        Register::R11 => Register::R11L,
        Register::R12 => Register::R12L,
        Register::R13 => Register::R13L,
        Register::R14 => Register::R14L,
        Register::R15 => Register::R15L,
        other => other,
    }
}

/// The calls that an analysis follows, and the summaries of the functions already analyzed.
pub(super) struct Calls<'r, 'a> {
    resolve: &'r dyn Fn(u64) -> Option<Callee<'a>>,
    helper: &'r Helpers<'r>,
    /// The value of a pointer at an address in the file, where the file gives it.
    pointer: &'r dyn Fn(u64) -> Option<u64>,
    done: BTreeMap<(u64, Entry), Summary>,
    active: Vec<u64>,
    /// The seeds with which the analysis followed each callee ([`stack::MAX_SEEDS`]).
    seeds: BTreeMap<u64, usize>,
    /// Whether the call that the step just made never returns ([`super::diverges`]), which ends
    /// the path there.
    diverged: bool,
    /// The calling convention of the code.
    abi: Abi,
}

/// What a function receives secret: its argument registers that hold one, and whether the stack
/// above it does.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Default)]
pub(super) struct Entry {
    regs: BTreeSet<Register>,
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
        pointer: &'r dyn Fn(u64) -> Option<u64>,
        helper: &'r Helpers<'r>,
        abi: Abi,
    ) -> Self {
        Calls {
            resolve,
            pointer,
            helper,
            done: BTreeMap::new(),
            active: Vec::new(),
            seeds: BTreeMap::new(),
            diverged: false,
            abi,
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
    let abi = calls.abi;
    let mut start = State::entry(entry.incoming_secret, &abi);
    start.regs.extend(entry.regs.iter().copied());
    for &(i, k) in &entry.stack_args {
        start.set_place(
            abi.arguments[i as usize],
            Some(Place::At(stack::REGION + k)),
        );
    }
    if let Some(seed) = &entry.seed {
        start.stack.plant(seed);
    }
    if entry.escaped {
        start.stack.assume_escaped();
    }
    // Steps the instruction at index `i`, with what it finds there, and says what follows it: a
    // conditional branch narrows the values that the flags compared, on each edge.
    let mut advance =
        |i: u64, st: &mut State, report: bool| -> (Next<State>, Vec<Kind>, Vec<Finding>) {
            let i = i as usize;
            let x = &instrs[i];
            if x.is_invalid() {
                return (Next::Edges(Vec::new()), vec![Kind::Undecodable], Vec::new());
            }
            let (kinds, inherited) = step(x, st, &mut infos, calls, bounds, report);
            // A call that never returns ends the path.
            if std::mem::take(&mut calls.diverged) {
                return (Next::Edges(Vec::new()), kinds, inherited);
            }
            let branch = x.flow_control() == FlowControl::ConditionalBranch;
            let target = at.get(&x.near_branch_target()).copied();
            let after = successors(i);
            let next = match after.as_slice() {
                [s] if !branch => Next::One(*s as u64),
                _ => Next::Edges(
                    after
                        .iter()
                        .filter_map(|&s| {
                            let edge = if branch && target != Some(i + 1) {
                                refine(st, x, Some(s) == target)
                            } else {
                                Some(st.clone())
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

    let mut formatter = IntelFormatter::new();
    let mut summary = Summary::default();
    analysis.replay(|i, st| {
        let x = &instrs[i as usize];
        let mut ends = false;
        if x.flow_control() == FlowControl::Return {
            summary.returns_secret |= abi.results.iter().any(|&r| st.secret(r));
            ends = true;
        }
        // A tail call returns what its callee returns: secret, to be safe.
        if x.flow_control() == FlowControl::UnconditionalBranch
            && !(bounds.0..bounds.1).contains(&x.near_branch_target())
        {
            summary.returns_secret = true;
            ends = true;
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
        for kind in kinds {
            summary.add(x.ip(), kind, || {
                let mut instruction = String::new();
                formatter.format(x, &mut instruction);
                instruction
            });
        }
        summary.inherit(inherited);
        next
    });
    summary
}

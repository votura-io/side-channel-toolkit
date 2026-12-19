//! A simulation of the power that compiled code leaks and of the faults that it withstands, on
//! interpreters of the instruction sets of microcontrollers: the Thumb of the Cortex-M0 to M33
//! (ARMv6-M, ARMv7-M, ARMv7E-M and ARMv8-M Mainline) and RV32.
//!
//! [`Program::load`] reads a linked ELF file and finds its instruction set in its build
//! attributes ([`Isa`]), and [`Program::call`] runs one of its functions on arguments, recording
//! what every instruction reads and writes. A [`Model`] turns a run into a trace, one number per
//! instruction: the Hamming weight of every value written to a register or memory or read from
//! memory ([`Model::Value`]), or the number of bits that each write flips in the register or
//! memory it overwrites ([`Model::Transition`]), the two common first approximations of the power
//! of a small processor, or the number of bits that each instruction flips on the buses it drives
//! ([`Model::Bus`]). The bus model follows what was measured on a Cortex-M0: ELMO (McCann, Oswald
//! and Whitnall, USENIX Security 2017) found transitions between the operands of consecutive
//! instructions, and Rosita (Shelton and others, NDSS 2021) a storage element of the memory bus
//! that keeps the last word loaded or stored, however far back, moves the whole word for a byte,
//! and lets the bytes of a word interact. [`tvla`] then compares traces for a fixed secret against
//! traces for random ones with Welch's t-test at every instruction, the test vector leakage
//! assessment that laboratories run on measured traces.
//!
//! [`Program::call_with_faults`] runs a call with faults injected ([`Fault`]): instructions
//! skipped, one or several in a row, results with a bit flipped or set to a value, bits flipped in
//! the data of a load or a store, bits flipped in an instruction as it is fetched, which turns it
//! into another instruction or into none, and conditions taken the other way, which send a branch
//! the wrong way. A campaign injects every fault of a model at every step of a run and counts the
//! outcomes, as `tests/leakage.rs` does for the comparisons of [`fault`](crate::fault). An access
//! that the processor would fault on, an instruction that the architecture does not have and a
//! branch that leaves the instruction set end a run as an error, the crash of a real processor, as
//! does a run longer than [`Program::set_step_limit`] allows, its hang.
//!
//! What it shows: whether the compiled code, instruction by instruction, handles a value that
//! depends on a secret in a way that these models see, and whether a fault of these models turns
//! a check into a pass. A masked gadget whose shares the register allocator puts in the same
//! register one after the other shows in the transition model even when it is secure in the
//! probing model, and code that loads, stores or moves the two shares of a secret one after the
//! other shows in the bus model even when no register ever holds both. What it does not show: a
//! real processor leaks more than these models, through its pipeline, buses and latches that the
//! bus model does not have, which differ from one core to another, and glitches, and faults more
//! ways than these, and only a measurement says how much. The bus model is a convention, the same
//! for every core here, and no core was measured for it: the Cortex-M0 measurements above are
//! where it comes from, and on the other cores it is a guess.

mod bus;
mod rv32;
mod thumb;

use std::collections::HashMap;
use std::string::{String, ToString};
use std::vec::Vec;

use object::{Object, ObjectSection, ObjectSymbol};

use bus::{Bus, Memory, Region, Stop};

/// The address that a call returns to, which ends the run.
const RETURN: u32 = 0xffff_fff0;

/// Where the stack and the arguments of a call live.
const RAM: u32 = 0x3000_0000;
const RAM_SIZE: usize = 1 << 16;

/// The most instructions that a call may run, unless [`Program::set_step_limit`] says otherwise.
const STEPS: usize = 10_000_000;

/// A failure to load a program or to run a call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    message: String,
    unsupported: bool,
}

impl Error {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            unsupported: false,
        }
    }

    /// Whether a run stopped at an instruction that the processor runs but the interpreter does
    /// not, such as a floating-point instruction, a supervisor call or a system register: a limit
    /// of the simulation, where every other error of a run is the crash or the hang of a real
    /// processor.
    pub fn unsupported(&self) -> bool {
        self.unsupported
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

/// The instruction set of a program, from the build attributes of its ELF file.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Isa {
    /// ARMv6-M, the Thumb of the Cortex-M0, M0+ and M1 (`thumbv6m-none-eabi`).
    Armv6M,
    /// ARMv7-M, Thumb-2, as on the Cortex-M3 (`thumbv7m-none-eabi`).
    Armv7M,
    /// ARMv7E-M, Thumb-2 with the DSP extension, as on the Cortex-M4 and M7
    /// (`thumbv7em-none-eabi` and `thumbv7em-none-eabihf`).
    Armv7EM,
    /// ARMv8-M Mainline, as on the Cortex-M33 (`thumbv8m.main-none-eabi` and
    /// `thumbv8m.main-none-eabihf`), with the DSP extension where the file says so.
    Armv8MMain,
    /// RV32I with the extensions that the file lists, among those that the interpreter runs: M,
    /// A, C, Zba, Zbb, Zbc, Zbs, Zbkb, Zbkc, Zbkx, Zcb, Zcmp and Zicond
    /// (`riscv32imc-unknown-none-elf` and its kin).
    Rv32,
}

/// What an instruction did, for the leakage models.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// A register written, with the value it held before.
    #[non_exhaustive]
    Register {
        /// The register: 0 to 14 on Arm, `r0` to `lr`, and 1 to 31 on RISC-V, `x1` to `x31`.
        reg: u8,
        /// Its value before.
        old: u32,
        /// Its value after.
        new: u32,
    },
    /// A load of `width` bytes.
    #[non_exhaustive]
    Load {
        /// The address.
        address: u32,
        /// The value loaded, zero-extended.
        value: u32,
        /// The bytes loaded, 1, 2 or 4.
        width: u32,
        /// The aligned word of memory that holds the first byte loaded, all of it, as memory
        /// holds it: what a load moves over the memory bus ([`Model::Bus`]).
        word: u32,
    },
    /// A store of `width` bytes, with the value the memory held before.
    #[non_exhaustive]
    Store {
        /// The address.
        address: u32,
        /// The value of the memory before.
        old: u32,
        /// The value stored.
        new: u32,
        /// The bytes stored, 1, 2 or 4.
        width: u32,
    },
    /// A register read as an operand, onto one of the two operand buses of [`Model::Bus`]: bus 0
    /// carries the first operand, Rn on Arm and rs1 on RISC-V, which is also the base of an
    /// address, and bus 1 the second, Rm and rs2, then the data of a store and any further
    /// register that the instruction reads, in turn. An instruction that reads one register
    /// reads it onto the bus of its name: `mov rd, rm` onto bus 1, `addi rd, rs1, imm` onto bus 0.
    /// Immediates, PC and the zero register of RISC-V are not read onto a bus.
    #[non_exhaustive]
    Read {
        /// The register: 0 to 14 on Arm, `r0` to `lr`, and 1 to 31 on RISC-V, `x1` to `x31`.
        reg: u8,
        /// Its value.
        value: u32,
        /// The operand bus, 0 or 1.
        bus: u8,
    },
}

/// A processor in a run: its registers, and how it runs an instruction.
trait Core {
    /// The address of the next instruction.
    fn pc(&self) -> u32;
    /// Runs one instruction, its bits flipped where `corrupt` has bits set as it is fetched: the
    /// first 16 bits fetched in the low half, the next 16 in the high half.
    fn step(&mut self, bus: &mut Bus, corrupt: u32) -> Result<(), Stop>;
    /// Moves past one instruction without running it.
    fn skip(&mut self, bus: &Bus) -> Result<(), Stop>;
    /// The length in bytes of the next instruction, as memory holds it.
    fn size(&self, bus: &Bus) -> Result<u32, Stop>;
    /// A register, for a fault to change.
    fn register(&mut self, reg: u8) -> &mut u32;
    /// The value that a function returns.
    fn result(&self) -> u32;
}

/// The instruction set of a program and its options.
#[derive(Debug, Clone, Copy)]
enum Config {
    Thumb(thumb::Arch),
    Rv32(rv32::Extensions),
}

/// A linked program for a microcontroller.
pub struct Program {
    isa: Isa,
    config: Config,
    regions: Vec<(u32, Vec<u8>, bool)>,
    symbols: HashMap<String, u32>,
    steps: usize,
    poison: Option<Poison>,
}

/// The words below the stack pointer that [`Program::set_poison`] sets.
const STACK_POISON_WORDS: usize = 128;

/// What [`Program::set_poison`] sets.
#[derive(Debug, Clone)]
struct Poison {
    entry: u32,
    arguments: usize,
    values: Vec<u32>,
}

/// The registers that hold none of the first `arguments` arguments, the stack pointer, the return
/// address or a pointer that the code relies on: r0 to r12 on Arm, x5 to x31 on RISC-V, but the
/// arguments.
fn poisonable(config: Config, arguments: usize) -> Vec<u8> {
    match config {
        Config::Thumb(_) => (arguments.min(4) as u8..13).collect(),
        Config::Rv32(_) => (5u8..32)
            .filter(|&r| !(10..10 + arguments.min(8) as u8).contains(&r))
            .collect(),
    }
}

/// An argument of a call: a word, or bytes that the call gets a pointer to.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub enum Arg {
    /// A word, in its register.
    Word(u32),
    /// Bytes in memory, their address in the register.
    Bytes(Vec<u8>),
}

/// One instruction of a run and what it did.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct Step {
    /// The address of the instruction.
    pub address: u32,
    /// Its length in bytes, 2 or 4, as memory holds it: the bits that a fault on its fetch can
    /// flip.
    pub size: u32,
    /// The condition it took, if it has one: whether a conditional branch, `cbz` or `cbnz`
    /// branched, whether an instruction in an IT block ran, whether a branch of RV32 branched or
    /// `czero.eqz` or `czero.nez` zeroed. `None` for an instruction without a condition, and for
    /// one in an IT block whose condition always holds. [`Fault::Condition`] turns it.
    pub condition: Option<bool>,
    /// What it read and wrote.
    pub events: Vec<Event>,
}

/// A finished call.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct Run {
    /// Every instruction, in order.
    pub steps: Vec<Step>,
    /// The bytes of the arguments that were bytes, as the call left them.
    pub buffers: Vec<Vec<u8>>,
    /// The value that the function returned: `r0` on Arm, `a0` on RISC-V.
    pub result: u32,
}

/// A fault injected into a run. `step` is the index of an instruction in the run, counting from
/// 0 every instruction that the run executes or skips, so that the steps of a run without a fault
/// are the places to inject one into the same call.
///
/// The faults on what an instruction writes or moves count its registers, loads or stores in the
/// order it makes them, 32 bits each: `bit` 0 to 31 is a bit of the first, 32 to 63 a bit of the
/// second, and so on. A fault on a part that the instruction does not have, such as a bit above
/// the width of a load of a byte, changes nothing.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// `count` instructions from `step` on are skipped: the program counter moves past each, and
    /// nothing else changes, as a glitch of the clock or the supply can make a processor do.
    Skip {
        /// The index of the first instruction skipped.
        step: usize,
        /// How many instructions in a row.
        count: usize,
    },
    /// A bit of a register that the instruction writes flips after it, as a laser on a result
    /// can make it.
    Flip {
        /// The index of the instruction in the run.
        step: usize,
        /// The bit, counted over the registers the instruction writes.
        bit: u32,
    },
    /// Every register that the instruction writes holds `value` after it, as a fault that resets
    /// a result or sets all its bits does.
    Set {
        /// The index of the instruction in the run.
        step: usize,
        /// The value, such as 0 or all ones.
        value: u32,
    },
    /// A bit of a value that the instruction loads flips on its way from memory, as on a bus.
    Load {
        /// The index of the instruction in the run.
        step: usize,
        /// The bit, counted over the loads of the instruction.
        bit: u32,
    },
    /// A bit of a value that the instruction stores flips on its way to memory.
    Store {
        /// The index of the instruction in the run.
        step: usize,
        /// The bit, counted over the stores of the instruction.
        bit: u32,
    },
    /// A bit of the instruction flips as it is fetched, which makes it another instruction, or
    /// none: of its first 16 bits for `bit` below 16, of the next 16 for 16 to 31. Memory keeps
    /// the instruction as it was.
    Instruction {
        /// The index of the instruction in the run.
        step: usize,
        /// The bit, 0 to 31.
        bit: u32,
    },
    /// The instruction takes its condition the other way, as a glitch on the flags or on a
    /// comparison can make it: a conditional branch, `cbz` or `cbnz` branches where it would go
    /// on and goes on where it would branch, an instruction in an IT block runs where its
    /// condition fails and does nothing where it holds, and `czero.eqz` or `czero.nez` zeroes where
    /// it would not and the other way round. It changes nothing on an instruction without a
    /// condition: the steps it applies to are those whose [`Step::condition`] is not `None`.
    Condition {
        /// The index of the instruction in the run.
        step: usize,
    },
}

/// How a run becomes a trace.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Model {
    /// The Hamming weight of every value an instruction writes, loads or stores.
    Value,
    /// The number of bits that an instruction flips in the registers and memory it writes.
    Transition,
    /// The number of bits that an instruction flips on the buses it drives, each of which keeps
    /// the last value it carried, however many instructions ago: the two operand buses, which
    /// every register that an instruction reads drives in turn ([`Event::Read`]), and the memory
    /// bus, which every load and store drives with the word it moves, the whole aligned word on
    /// a load ([`Event::Load`]) and the bytes stored in their places on a store, the other bytes
    /// zero. To these it adds, for each word on the memory bus, the bits that differ between
    /// neighbouring bytes of it. Two shares that pass over the same bus one after the other leak
    /// their combination here even when no register or word of memory ever holds both, as do two
    /// bytes masked with the same mask that the memory bus moves in one word.
    Bus,
}

/// What the buses of [`Model::Bus`] hold.
#[derive(Default)]
struct Buses {
    operands: [u32; 2],
    memory: u32,
}

impl Buses {
    /// The bits that `word` flips on the memory bus, its bytes of `lanes` (one bit per byte)
    /// carrying data, and the bits that differ between neighbouring bytes among those.
    fn memory(&mut self, word: u32, lanes: u32) -> u32 {
        let flips = (self.memory ^ word).count_ones();
        self.memory = word;
        let neighbours = (0..3)
            .filter(|i| (lanes >> i) & 3 == 3)
            .map(|i| ((word >> (8 * i)) ^ (word >> (8 * i + 8))) as u8)
            .map(u8::count_ones)
            .sum::<u32>();
        flips + neighbours
    }
}

/// Turns the instructions of a run into the numbers of a model, one after the other: the bus model
/// remembers what its buses hold from one instruction to the next.
struct Tracer {
    model: Model,
    buses: Buses,
}

impl Tracer {
    fn new(model: Model) -> Self {
        Self {
            model,
            buses: Buses::default(),
        }
    }

    /// The number of the next instruction in the model.
    fn next(&mut self, events: &[Event]) -> f64 {
        let mut sum = 0u32;
        for event in events {
            sum += match (self.model, *event) {
                (Model::Value, Event::Register { new, .. }) => new.count_ones(),
                (Model::Value, Event::Load { value, .. }) => value.count_ones(),
                (Model::Value, Event::Store { new, .. }) => new.count_ones(),
                (Model::Transition, Event::Register { old, new, .. }) => (old ^ new).count_ones(),
                (Model::Transition, Event::Store { old, new, .. }) => (old ^ new).count_ones(),
                (Model::Bus, Event::Read { value, bus, .. }) => {
                    let held = &mut self.buses.operands[usize::from(bus & 1)];
                    let flips = (*held ^ value).count_ones();
                    *held = value;
                    flips
                }
                (Model::Bus, Event::Load { word, .. }) => self.buses.memory(word, 0b1111),
                (
                    Model::Bus,
                    Event::Store {
                        address,
                        new,
                        width,
                        ..
                    },
                ) => {
                    let shift = 8 * (address & 3);
                    let lanes = ((1u32 << width) - 1) << (address & 3);
                    self.buses.memory(new << shift, lanes & 0b1111)
                }
                _ => 0,
            };
        }
        f64::from(sum)
    }
}

impl Run {
    /// One number per instruction, by the model.
    pub fn trace(&self, model: Model) -> Vec<f64> {
        let mut tracer = Tracer::new(model);
        self.steps
            .iter()
            .map(|step| tracer.next(&step.events))
            .collect()
    }
}

/// An unsigned number in LEB128, as build attributes write them.
fn uleb(data: &[u8], at: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    let mut shift = 0;
    loop {
        let byte = *data.get(*at)?;
        *at += 1;
        if shift < 64 {
            value |= u64::from(byte & 0x7f) << shift;
        }
        shift += 7;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
}

/// A string ending in a zero byte.
fn ntbs(data: &[u8], at: &mut usize) -> Option<String> {
    let end = *at + data.get(*at..)?.iter().position(|&b| b == 0)?;
    let s = String::from_utf8_lossy(&data[*at..end]).into_owned();
    *at = end + 1;
    Some(s)
}

/// An attribute's value: a number or a string.
enum Value {
    Number(u64),
    Text(String),
}

/// The attributes of the whole file in a section of build attributes (ARM IHI 0045, and the
/// RISC-V ELF psABI), from the subsection of `vendor`, read by `value`, which knows the type of
/// each tag. `None` for a section that does not parse.
fn attributes(
    data: &[u8],
    vendor: &str,
    value: fn(u64, &[u8], &mut usize) -> Option<Value>,
) -> Option<Vec<(u64, Value)>> {
    if data.first() != Some(&b'A') {
        return None;
    }
    let mut at = 1;
    while at + 4 <= data.len() {
        let len = u32::from_le_bytes(data[at..at + 4].try_into().ok()?) as usize;
        if len < 4 || at + len > data.len() {
            return None;
        }
        let sub = &data[at + 4..at + len];
        at += len;
        let mut p = 0;
        if ntbs(sub, &mut p)? != vendor {
            continue;
        }
        // Parts: a tag, a length of four bytes that counts the tag and itself, and attributes.
        while p < sub.len() {
            let start = p;
            let tag = uleb(sub, &mut p)?;
            let size = u32::from_le_bytes(sub.get(p..p + 4)?.try_into().ok()?) as usize;
            p += 4;
            let end = start.checked_add(size)?;
            if end > sub.len() || end <= p {
                return None;
            }
            // Tag_File: the attributes of the whole file.
            if tag == 1 {
                let body = &sub[..end];
                let mut out = Vec::new();
                while p < end {
                    let t = uleb(body, &mut p)?;
                    out.push((t, value(t, body, &mut p)?));
                }
                return Some(out);
            }
            p = end;
        }
    }
    None
}

/// The value of an Arm attribute: strings for the names and the conformance tag and for odd tags
/// from 32 on, a number and a string for Tag_compatibility, numbers otherwise.
fn arm_value(tag: u64, data: &[u8], at: &mut usize) -> Option<Value> {
    match tag {
        32 => {
            uleb(data, at)?;
            ntbs(data, at).map(Value::Text)
        }
        4 | 5 | 67 => ntbs(data, at).map(Value::Text),
        t if t >= 32 && t % 2 == 1 => ntbs(data, at).map(Value::Text),
        _ => uleb(data, at).map(Value::Number),
    }
}

/// The value of a RISC-V attribute: strings for odd tags, numbers for even ones.
fn riscv_value(tag: u64, data: &[u8], at: &mut usize) -> Option<Value> {
    if tag % 2 == 1 {
        ntbs(data, at).map(Value::Text)
    } else {
        uleb(data, at).map(Value::Number)
    }
}

/// The instruction set of a 32-bit Arm file, from its attributes: Tag_CPU_arch (6), its profile
/// (7) and Tag_DSP_extension (46). A file without them runs with every instruction that the
/// interpreter knows.
fn arm_isa(file: &object::File<'_>) -> Result<(Isa, Config), Error> {
    let everything = thumb::Arch {
        thumb2: true,
        dsp: true,
        v8: true,
    };
    let Some(section) = file.section_by_name(".ARM.attributes") else {
        return Ok((Isa::Armv8MMain, Config::Thumb(everything)));
    };
    let data = section.data().map_err(|e| Error::new(e.to_string()))?;
    let attributes = attributes(data, "aeabi", arm_value)
        .ok_or_else(|| Error::new("build attributes that do not parse"))?;
    let number = |tag: u64| {
        attributes.iter().find_map(|(t, v)| match v {
            Value::Number(n) if *t == tag => Some(*n),
            _ => None,
        })
    };
    let profile = number(7).unwrap_or(0);
    let dsp = number(46) == Some(1);
    let arch = |thumb2, dsp, v8| Config::Thumb(thumb::Arch { thumb2, dsp, v8 });
    match number(6) {
        // ARMv6-M and ARMv6S-M.
        Some(11 | 12) => Ok((Isa::Armv6M, arch(false, false, false))),
        // ARMv7 of the M profile.
        Some(10) if profile == u64::from(b'M') => Ok((Isa::Armv7M, arch(true, dsp, false))),
        Some(13) => Ok((Isa::Armv7EM, arch(true, true, false))),
        Some(17) => Ok((Isa::Armv8MMain, arch(true, dsp, true))),
        Some(other) => Err(Error::new(std::format!(
            "a 32-bit Arm file for an architecture that the interpreter does not run: \
             Tag_CPU_arch {other}, profile {profile}"
        ))),
        None => Ok((Isa::Armv8MMain, Config::Thumb(everything))),
    }
}

/// The extensions of a RV32 file, from Tag_RISCV_arch (5), such as
/// `rv32i2p1_m2p0_c2p0_zmmul1p0_zca1p0`. A file without it runs with every extension that the
/// interpreter knows.
fn riscv_isa(file: &object::File<'_>) -> Result<(Isa, Config), Error> {
    let Some(section) = file.section_by_name(".riscv.attributes") else {
        return Ok((Isa::Rv32, Config::Rv32(rv32::Extensions::all())));
    };
    let data = section.data().map_err(|e| Error::new(e.to_string()))?;
    let attributes = attributes(data, "riscv", riscv_value)
        .ok_or_else(|| Error::new("build attributes that do not parse"))?;
    let arch = attributes.iter().find_map(|(t, v)| match v {
        Value::Text(s) if *t == 5 => Some(s.as_str()),
        _ => None,
    });
    match arch {
        Some(arch) => rv32::Extensions::parse(arch)
            .map(|e| (Isa::Rv32, Config::Rv32(e)))
            .ok_or_else(|| {
                Error::new(std::format!(
                    "a RISC-V file whose architecture the interpreter does not run: {arch}"
                ))
            }),
        None => Ok((Isa::Rv32, Config::Rv32(rv32::Extensions::all()))),
    }
}

/// The error for a run that stopped.
fn stopped(function: &str, stop: Stop) -> Error {
    match stop {
        Stop::Memory(a) => Error::new(std::format!(
            "{function}: an access at {a:#010x} outside memory, or a store to read-only memory"
        )),
        Stop::Alignment(a) => {
            Error::new(std::format!("{function}: an unaligned access at {a:#010x}"))
        }
        Stop::Undefined(pc, op) => Error::new(std::format!(
            "{function}: an instruction {op:#x} at {pc:#010x} that the architecture does not have"
        )),
        Stop::Unsupported(pc, op) => Error {
            message: std::format!(
                "{function}: an instruction {op:#x} at {pc:#010x} that the interpreter does not run"
            ),
            unsupported: true,
        },
        Stop::State(a) => Error::new(std::format!(
            "{function}: a branch to {a:#010x}, which the processor does not allow"
        )),
    }
}

impl Program {
    /// Reads a linked ELF file for a microcontroller that the interpreter runs ([`Isa`]): its
    /// allocated sections, its function symbols, and its instruction set.
    pub fn load(elf: &[u8]) -> Result<Self, Error> {
        let file = object::File::parse(elf)
            .map_err(|e| Error::new(std::format!("not an object file: {e}")))?;
        let (isa, config) = match file.architecture() {
            object::Architecture::Arm => arm_isa(&file)?,
            object::Architecture::Riscv32 => riscv_isa(&file)?,
            other => {
                return Err(Error::new(std::format!(
                    "not a program for an instruction set that the interpreter runs: {other:?}"
                )));
            }
        };
        let mut regions = Vec::new();
        for section in file.sections() {
            let size = section.size();
            if size == 0 {
                continue;
            }
            // The sections that the program occupies at run time, not metadata or debug data.
            // Code and constants are read-only, as in flash memory.
            use object::SectionKind as K;
            let writable = match section.kind() {
                K::Data | K::UninitializedData => true,
                K::Text | K::ReadOnlyData | K::ReadOnlyString => false,
                _ => continue,
            };
            let data = section
                .uncompressed_data()
                .map_err(|e| Error::new(e.to_string()))?;
            let mut bytes = data.to_vec();
            bytes.resize(size as usize, 0);
            regions.push((section.address() as u32, bytes, writable));
        }
        let symbols = file
            .symbols()
            .filter(|s| s.kind() == object::SymbolKind::Text)
            .filter_map(|s| Some((s.name().ok()?.to_string(), s.address() as u32)))
            .collect();
        Ok(Self {
            isa,
            config,
            regions,
            symbols,
            steps: STEPS,
            poison: None,
        })
    }

    /// The instruction set of the program.
    pub fn isa(&self) -> Isa {
        self.isa
    }

    /// The most instructions that a call may run before it counts as a hang, 10 million unless
    /// set: a campaign of faults sets a bound a few times the length of a run without a fault, so
    /// that a fault that makes a loop endless costs little.
    pub fn set_step_limit(&mut self, steps: usize) {
        self.steps = steps;
    }

    /// From now on, each call sets every register that holds none of the first `arguments`
    /// arguments of the function at `entry`, the stack pointer, the return address or a pointer
    /// that the code relies on (gp and tp on RISC-V) to `values` in turn when it reaches `entry`,
    /// and gives them back, but the register of the result, when the function returns: what its
    /// caller may have left there, such as the pass code of another check or a pointer to the
    /// other operand, for a campaign of faults that make the function read one of them, which
    /// the zeros of a fresh call hide. The 512 bytes below the stack pointer get `values` in turn
    /// as well, a word each, from the lowest address up: what the caller's earlier calls may have
    /// left there, which a store that a fault turns into a load reads (since 0.2.6). No `values`
    /// ends it.
    pub fn set_poison(&mut self, entry: u32, arguments: usize, values: &[u32]) {
        self.poison = (!values.is_empty()).then(|| Poison {
            entry: entry & !1,
            arguments,
            values: values.to_vec(),
        });
    }

    /// The address of a function, without the Thumb bit.
    pub fn symbol(&self, name: &str) -> Option<u32> {
        self.symbols.get(name).map(|&a| a & !1)
    }

    /// The functions of the program, by their symbol names, with their addresses without the
    /// Thumb bit.
    pub fn functions(&self) -> impl Iterator<Item = (&str, u32)> + '_ {
        self.symbols
            .iter()
            .map(|(name, &a)| (name.as_str(), a & !1))
    }

    /// Calls `function` with `args` in the registers of the first arguments, `r0` to `r3` on Arm
    /// and `a0` to `a7` on RISC-V, the bytes of each [`Arg::Bytes`] copied to memory and passed by
    /// address, and records every instruction until it returns.
    pub fn call(&self, function: &str, args: &[Arg]) -> Result<Run, Error> {
        self.call_with_faults(function, args, &[])
    }

    /// The same call with one fault injected. A faulted run that the processor would crash or
    /// hang on is an error.
    pub fn call_with_fault(
        &self,
        function: &str,
        args: &[Arg],
        fault: Fault,
    ) -> Result<Run, Error> {
        self.call_with_faults(function, args, &[fault])
    }

    /// The same call with every fault of `faults` injected, at their steps.
    pub fn call_with_faults(
        &self,
        function: &str,
        args: &[Arg],
        faults: &[Fault],
    ) -> Result<Run, Error> {
        let mut steps = Vec::new();
        let (result, memory, placed) = self.run(
            function,
            args,
            faults,
            |address, size, condition, events| {
                steps.push(Step {
                    address,
                    size,
                    condition,
                    events: events.to_vec(),
                });
            },
        )?;
        let ram = &memory.regions.last().expect("the RAM").bytes;
        let buffers = placed
            .iter()
            .map(|&(at, len)| ram[at..at + len].to_vec())
            .collect();
        Ok(Run {
            steps,
            buffers,
            result,
        })
    }

    /// Runs a call, handing each instruction's address, length, condition and events to `each`.
    /// Returns the result, the memory, and where the bytes of the arguments are in the RAM.
    #[allow(clippy::type_complexity)]
    fn run(
        &self,
        function: &str,
        args: &[Arg],
        faults: &[Fault],
        each: impl FnMut(u32, u32, Option<bool>, &[Event]),
    ) -> Result<(u32, Memory, Vec<(usize, usize)>), Error> {
        let entry = self
            .symbol(function)
            .ok_or_else(|| Error::new(std::format!("no function {function}")))?;
        let registers = match self.config {
            Config::Thumb(_) => 4,
            Config::Rv32(_) => 8,
        };
        if args.len() > registers {
            return Err(Error::new(std::format!(
                "at most {registers} arguments, in registers"
            )));
        }
        let mut ram = std::vec![0u8; RAM_SIZE];
        let mut next = 0usize;
        let mut placed = Vec::new();
        let mut values = Vec::new();
        for arg in args {
            values.push(match arg {
                Arg::Word(w) => *w,
                Arg::Bytes(b) => {
                    let at = next;
                    if at + b.len() > RAM_SIZE / 2 {
                        return Err(Error::new("arguments of more than 32 KiB"));
                    }
                    ram[at..at + b.len()].copy_from_slice(b);
                    next = (at + b.len() + 7) & !7;
                    placed.push((at, b.len()));
                    RAM + at as u32
                }
            });
        }
        let mut regions: Vec<Region> = self
            .regions
            .iter()
            .map(|(start, bytes, writable)| Region {
                start: *start,
                bytes: bytes.clone(),
                writable: *writable,
            })
            .collect();
        regions.push(Region {
            start: RAM,
            bytes: ram,
            writable: true,
        });
        let memory = Memory { regions };
        let top = RAM + RAM_SIZE as u32;
        let (result, memory) = match self.config {
            Config::Thumb(arch) => {
                let core = thumb::Thumb::new(arch, entry, &values, top, RETURN | 1);
                self.execute(function, core, memory, faults, each)?
            }
            Config::Rv32(extensions) => {
                let core = rv32::Rv32::new(extensions, entry, &values, top, RETURN);
                self.execute(function, core, memory, faults, each)?
            }
        };
        Ok((result, memory, placed))
    }

    /// Runs `core` until it returns, with `faults` injected.
    fn execute<C: Core>(
        &self,
        function: &str,
        mut core: C,
        memory: Memory,
        faults: &[Fault],
        mut each: impl FnMut(u32, u32, Option<bool>, &[Event]),
    ) -> Result<(u32, Memory), Error> {
        let mut bus = Bus::new(memory);
        let mut k = 0usize;
        let mut written: Vec<u8> = Vec::new();
        // The registers that the poison replaced and the return address, from its entry to its
        // return, once.
        let (link, result) = match self.config {
            Config::Thumb(_) => (14u8, 0u8),
            Config::Rv32(_) => (1, 10),
        };
        let mut saved: Option<(Vec<(u8, u32)>, u32)> = None;
        let mut poisoned = false;
        while core.pc() != RETURN {
            if k >= self.steps {
                return Err(Error::new(std::format!(
                    "{function} ran more than {} instructions",
                    self.steps
                )));
            }
            let address = core.pc();
            if let Some(poison) = &self.poison {
                if !poisoned && address == poison.entry {
                    poisoned = true;
                    let regs = poisonable(self.config, poison.arguments);
                    let kept = regs.iter().map(|&r| (r, *core.register(r))).collect();
                    saved = Some((kept, *core.register(link) & !1));
                    for (n, &r) in regs.iter().enumerate() {
                        *core.register(r) = poison.values[n % poison.values.len()];
                    }
                    let sp = *core.register(match self.config {
                        Config::Thumb(_) => 13,
                        Config::Rv32(_) => 2,
                    });
                    for k in 0..STACK_POISON_WORDS {
                        let address = sp.wrapping_sub(4 * (STACK_POISON_WORDS - k) as u32);
                        let value = poison.values[k % poison.values.len()];
                        // below the stack's region nothing is mapped to poison
                        let _ = bus.memory.write(address, 4, value);
                    }
                } else if let Some((kept, back)) = &saved
                    && address == *back
                {
                    for &(r, value) in kept {
                        if r != result {
                            *core.register(r) = value;
                        }
                    }
                    saved = None;
                }
            }
            let size = core.size(&bus).map_err(|stop| stopped(function, stop))?;
            let (mut skip, mut load, mut store, mut corrupt) = (false, None, None, 0u32);
            let mut invert = false;
            for fault in faults {
                match *fault {
                    Fault::Skip { step, count } if k >= step && k - step < count => skip = true,
                    Fault::Condition { step } if step == k => invert = true,
                    Fault::Load { step, bit } if step == k => {
                        load = Some(((bit / 32) as usize, 1 << (bit % 32)));
                    }
                    Fault::Store { step, bit } if step == k => {
                        store = Some(((bit / 32) as usize, 1 << (bit % 32)));
                    }
                    Fault::Instruction { step, bit } if step == k && bit < 32 => {
                        corrupt ^= 1 << bit;
                    }
                    _ => {}
                }
            }
            bus.begin(load, store);
            if invert {
                bus.invert();
            }
            let outcome = if skip {
                core.skip(&bus)
            } else {
                core.step(&mut bus, corrupt)
            };
            outcome.map_err(|stop| stopped(function, stop))?;
            // Faults on the registers that the instruction wrote.
            written.clear();
            written.extend(bus.events.iter().filter_map(|e| match *e {
                Event::Register { reg, .. } => Some(reg),
                _ => None,
            }));
            for fault in faults {
                match *fault {
                    Fault::Flip { step, bit } if step == k => {
                        if let Some(&reg) = written.get((bit / 32) as usize) {
                            *core.register(reg) ^= 1 << (bit % 32);
                        }
                    }
                    Fault::Set { step, value } if step == k => {
                        for &reg in &written {
                            *core.register(reg) = value;
                        }
                    }
                    _ => {}
                }
            }
            each(address, size, bus.condition, &bus.events);
            k += 1;
        }
        Ok((core.result(), bus.memory))
    }
}

/// The outcome of a test vector leakage assessment.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct Assessment {
    /// Welch's t at each instruction, the fixed class against the random one.
    pub t: Vec<f64>,
    /// The address of each instruction.
    pub addresses: Vec<u32>,
    /// The runs of each class.
    pub runs: usize,
}

impl Assessment {
    /// The largest |t| and the address of its instruction.
    pub fn largest(&self) -> (f64, u32) {
        self.t
            .iter()
            .zip(&self.addresses)
            .map(|(t, &a)| (t.abs(), a))
            .fold((0.0, 0), |best, x| if x.0 > best.0 { x } else { best })
    }

    /// Whether some instruction exceeds the usual threshold of 4.5.
    pub fn leaks(&self) -> bool {
        self.largest().0 > 4.5
    }
}

/// Runs `function` `runs` times on arguments from `fixed` and `runs` times on arguments from
/// `random`, alternating, and compares the traces of the model with Welch's t-test at every
/// instruction. The two classes must run the same instructions, as constant-time code does,
/// which is an error otherwise.
pub fn tvla(
    program: &Program,
    function: &str,
    mut fixed: impl FnMut() -> Vec<Arg>,
    mut random: impl FnMut() -> Vec<Arg>,
    runs: usize,
    model: Model,
) -> Result<Assessment, Error> {
    let mut sums: [Vec<f64>; 2] = [Vec::new(), Vec::new()];
    let mut squares: [Vec<f64>; 2] = [Vec::new(), Vec::new()];
    let mut addresses: Vec<u32> = Vec::new();
    for run in 0..runs {
        for class in 0..2 {
            let args = if class == 0 { fixed() } else { random() };
            let first = run == 0 && class == 0;
            let mut i = 0usize;
            let mut differ = false;
            let mut tracer = Tracer::new(model);
            program.run(function, &args, &[], |address, _, _, events| {
                if first {
                    addresses.push(address);
                    for c in 0..2 {
                        sums[c].push(0.0);
                        squares[c].push(0.0);
                    }
                } else if addresses.get(i) != Some(&address) {
                    differ = true;
                    return;
                }
                let x = tracer.next(events);
                sums[class][i] += x;
                squares[class][i] += x * x;
                i += 1;
            })?;
            if differ || i != addresses.len() {
                return Err(Error::new(std::format!(
                    "{function} runs different instructions on different inputs: not constant time"
                )));
            }
        }
    }
    let n = runs as f64;
    let t = (0..addresses.len())
        .map(|i| {
            let mean = |c: usize| sums[c][i] / n;
            let var = |c: usize| (squares[c][i] / n - mean(c) * mean(c)).max(0.0) * n / (n - 1.0);
            let se = (var(0) / n + var(1) / n).sqrt();
            if se == 0.0 {
                if mean(0) == mean(1) {
                    0.0
                } else {
                    f64::INFINITY
                }
            } else {
                (mean(0) - mean(1)) / se
            }
        })
        .collect();
    Ok(Assessment { t, addresses, runs })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bus model counts the bits that each bus flips, each bus keeping its last value from one
    /// instruction to the next, and the bits that differ between neighbouring bytes of a word on
    /// the memory bus. The other models see no reads.
    #[test]
    fn the_bus_model_counts_the_bits_that_each_bus_flips() {
        let read = |reg, value, bus| Event::Read { reg, value, bus };
        let mut tracer = Tracer::new(Model::Bus);
        // Bus 0 from 0 to 0x0f, then to 0xf0, bus 1 apart from it.
        assert_eq!(tracer.next(&[read(1, 0x0f, 0)]), 4.0);
        assert_eq!(tracer.next(&[read(2, 0xf0, 0)]), 8.0);
        assert_eq!(tracer.next(&[read(3, 0xff, 1)]), 8.0);
        // A register written: nothing on a bus. The same value again: nothing flips.
        let written = Event::Register {
            reg: 0,
            old: 0,
            new: u32::MAX,
        };
        assert_eq!(tracer.next(&[written]), 0.0);
        assert_eq!(tracer.next(&[read(4, 0xf0, 0)]), 0.0);
        // A load of a byte moves its whole word: 12 bits from zero, and 3 + 3 + 3 between the
        // bytes 0x34, 0x56, 0x34 and 0x12.
        let load = Event::Load {
            address: 0x101,
            value: 0x56,
            width: 1,
            word: 0x1234_5634,
        };
        assert_eq!(tracer.next(&[load]), 21.0);
        // A store of a byte at offset 1 moves that byte alone, in its place: 0x1234_5634 to
        // 0x0000_ab00 flips 15 bits, and one byte has no neighbour.
        let store = Event::Store {
            address: 0x201,
            old: 0,
            new: 0xab,
            width: 1,
        };
        assert_eq!(tracer.next(&[store]), 15.0);
        // A word stored moves its four bytes, which interact: two shares in neighbouring bytes
        // show their combination.
        let store = |new| Event::Store {
            address: 0x200,
            old: 0,
            new,
            width: 4,
        };
        let mut a = Tracer::new(Model::Bus);
        let mut b = Tracer::new(Model::Bus);
        assert_eq!(
            a.next(&[store(0x0000_5a5a)]) - b.next(&[store(0x0000_5aa5)]),
            -8.0
        );
        // Two reads of one bus in one instruction flip it twice, from its value before.
        let mut tracer = Tracer::new(Model::Bus);
        assert_eq!(tracer.next(&[read(1, 0xff, 1), read(2, 0x0f, 1)]), 12.0);
        for model in [Model::Value, Model::Transition] {
            assert_eq!(Tracer::new(model).next(&[read(1, u32::MAX, 0)]), 0.0);
        }
    }
}

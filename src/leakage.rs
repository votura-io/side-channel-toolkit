//! A simulation of the power that compiled code leaks, on an interpreter of ARMv6-M, the
//! instruction set of the Cortex-M0 and M0+.
//!
//! [`Program::load`] reads a linked ELF file for `thumbv6m-none-eabi`, and [`Program::call`] runs
//! one of its functions on arguments, recording what every instruction writes. A [`Model`] turns
//! a run into a trace, one number per instruction: the Hamming weight of every value written to a
//! register or memory or read from memory ([`Model::Value`]), or the number of bits that each
//! write flips in the register or memory it overwrites ([`Model::Transition`]). These are the two
//! common first approximations of the power of a small processor. [`tvla`] then compares traces
//! for a fixed secret against traces for random ones with Welch's t-test at every instruction, the
//! test vector leakage assessment that laboratories run on measured traces.
//!
//! What it shows: whether the compiled code, instruction by instruction, handles a value that
//! depends on a secret in a way that these models see. A masked gadget whose shares the register
//! allocator puts in the same register one after the other shows in the transition model even
//! when it is secure in the probing model. What it does not show: a real processor leaks more than
//! these models, through its pipeline, its buses and glitches, and only a measurement says how
//! much.

pub(crate) mod armv6m;

use std::collections::HashMap;
use std::string::{String, ToString};
use std::vec::Vec;

use object::{Object, ObjectSection, ObjectSymbol};

pub use armv6m::Event;
use armv6m::{Cpu, Machine, Memory, Region, Stop};

/// The address that a call returns to, which ends the run.
const RETURN: u32 = 0xffff_fff0;

/// Where the stack and the arguments of a call live.
const RAM: u32 = 0x3000_0000;
const RAM_SIZE: usize = 1 << 16;

/// The most instructions that a call may run.
const STEPS: usize = 10_000_000;

/// A failure to load a program or to run a call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(String);

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

/// A linked program for ARMv6-M.
pub struct Program {
    regions: Vec<(u32, Vec<u8>)>,
    symbols: HashMap<String, u32>,
}

/// An argument of a call: a word, or bytes that the call gets a pointer to.
#[derive(Debug, Clone)]
pub enum Arg {
    /// A word, in its register.
    Word(u32),
    /// Bytes in memory, their address in the register.
    Bytes(Vec<u8>),
}

/// One instruction of a run and what it did.
#[derive(Debug, Clone)]
pub struct Step {
    /// The address of the instruction.
    pub address: u32,
    /// What it read and wrote.
    pub events: Vec<Event>,
}

/// A finished call.
#[derive(Debug, Clone)]
pub struct Run {
    /// Every instruction, in order.
    pub steps: Vec<Step>,
    /// The bytes of the arguments that were bytes, as the call left them.
    pub buffers: Vec<Vec<u8>>,
    /// The value in `r0` at the return.
    pub result: u32,
}

/// A fault injected into a run, at the instruction with index `step` in the run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// The instruction is skipped.
    Skip {
        /// The index of the instruction in the run.
        step: usize,
    },
    /// One bit of the register that the instruction writes is flipped after it.
    Flip {
        /// The index of the instruction in the run.
        step: usize,
        /// The bit, 0 to 31.
        bit: u32,
    },
}

/// How a run becomes a trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Model {
    /// The Hamming weight of every value an instruction writes, loads or stores.
    Value,
    /// The number of bits that an instruction flips in the registers and memory it writes.
    Transition,
}

impl Run {
    /// One number per instruction, by the model.
    pub fn trace(&self, model: Model) -> Vec<f64> {
        self.steps
            .iter()
            .map(|step| {
                step.events
                    .iter()
                    .map(|e| match (model, *e) {
                        (Model::Value, Event::Register { new, .. }) => new.count_ones(),
                        (Model::Value, Event::Load { value, .. }) => value.count_ones(),
                        (Model::Value, Event::Store { new, .. }) => new.count_ones(),
                        (Model::Transition, Event::Register { old, new, .. }) => {
                            (old ^ new).count_ones()
                        }
                        (Model::Transition, Event::Store { old, new, .. }) => {
                            (old ^ new).count_ones()
                        }
                        (Model::Transition, Event::Load { .. }) => 0,
                    })
                    .sum::<u32>() as f64
            })
            .collect()
    }
}

impl Program {
    /// Reads a linked 32-bit Arm ELF file: its allocated sections and its function symbols.
    pub fn load(elf: &[u8]) -> Result<Self, Error> {
        let file =
            object::File::parse(elf).map_err(|e| Error(std::format!("not an object file: {e}")))?;
        if file.architecture() != object::Architecture::Arm {
            return Err(Error(std::format!(
                "not a 32-bit Arm file: {:?}",
                file.architecture()
            )));
        }
        let mut regions = Vec::new();
        for section in file.sections() {
            let size = section.size();
            if size == 0 {
                continue;
            }
            // The sections that the program occupies at run time, not metadata or debug data.
            use object::SectionKind as K;
            if !matches!(
                section.kind(),
                K::Text | K::Data | K::ReadOnlyData | K::ReadOnlyString | K::UninitializedData
            ) {
                continue;
            }
            let data = section
                .uncompressed_data()
                .map_err(|e| Error(e.to_string()))?;
            let mut bytes = data.to_vec();
            bytes.resize(size as usize, 0);
            regions.push((section.address() as u32, bytes));
        }
        let symbols = file
            .symbols()
            .filter(|s| s.kind() == object::SymbolKind::Text)
            .filter_map(|s| Some((s.name().ok()?.to_string(), s.address() as u32)))
            .collect();
        Ok(Self { regions, symbols })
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

    /// Calls `function` with `args` in `r0` to `r3`, the bytes of each [`Arg::Bytes`] copied to
    /// memory and passed by address, and records every instruction until it returns.
    pub fn call(&self, function: &str, args: &[Arg]) -> Result<Run, Error> {
        self.run(function, args, None)
    }

    /// The same call with one fault injected. A faulted run that leaves memory, meets an
    /// instruction this interpreter does not know or does not return is an error, which a real
    /// processor would turn into a crash or a hang.
    pub fn call_with_fault(
        &self,
        function: &str,
        args: &[Arg],
        fault: Fault,
    ) -> Result<Run, Error> {
        self.run(function, args, Some(fault))
    }

    fn run(&self, function: &str, args: &[Arg], fault: Option<Fault>) -> Result<Run, Error> {
        let entry = self
            .symbol(function)
            .ok_or_else(|| Error(std::format!("no function {function}")))?;
        if args.len() > 4 {
            return Err(Error("at most four arguments, in registers".into()));
        }
        let mut ram = std::vec![0u8; RAM_SIZE];
        let mut next = 0usize;
        let mut cpu = Cpu::default();
        let mut placed = Vec::new();
        for (i, arg) in args.iter().enumerate() {
            cpu.r[i] = match arg {
                Arg::Word(w) => *w,
                Arg::Bytes(b) => {
                    let at = next;
                    ram[at..at + b.len()].copy_from_slice(b);
                    next = (at + b.len() + 7) & !7;
                    placed.push((at, b.len()));
                    RAM + at as u32
                }
            };
        }
        cpu.r[13] = RAM + RAM_SIZE as u32;
        cpu.r[14] = RETURN | 1;
        cpu.r[15] = entry;
        let mut regions: Vec<Region> = self
            .regions
            .iter()
            .map(|(start, bytes)| Region {
                start: *start,
                bytes: bytes.clone(),
            })
            .collect();
        regions.push(Region {
            start: RAM,
            bytes: ram,
        });
        let mut machine = Machine {
            cpu,
            memory: Memory { regions },
            events: Vec::new(),
        };
        let mut steps = Vec::new();
        while machine.cpu.r[15] != RETURN {
            if steps.len() >= STEPS {
                return Err(Error(std::format!(
                    "{function} ran more than {STEPS} instructions"
                )));
            }
            let k = steps.len();
            let result = match fault {
                Some(Fault::Skip { step }) if step == k => machine.skip(),
                Some(Fault::Flip { step, bit }) if step == k => machine.step().inspect(|_| {
                    machine.flip(bit);
                }),
                _ => machine.step(),
            };
            let address = result.map_err(|stop| match stop {
                Stop::Memory(a) => Error(std::format!("{function}: an access at {a:#010x} outside memory")),
                Stop::Undefined(pc, op) => {
                    Error(std::format!("{function}: an instruction {op:#06x} at {pc:#010x} that the interpreter does not know"))
                }
            })?;
            steps.push(Step {
                address,
                events: machine.events.clone(),
            });
        }
        let ram = &machine.memory.regions.last().expect("the RAM").bytes;
        let buffers = placed
            .iter()
            .map(|&(at, len)| ram[at..at + len].to_vec())
            .collect();
        Ok(Run {
            steps,
            buffers,
            result: machine.cpu.r[0],
        })
    }
}

/// The outcome of a test vector leakage assessment.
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
    for _ in 0..runs {
        for class in 0..2 {
            let args = if class == 0 { fixed() } else { random() };
            let run = program.call(function, &args)?;
            let here: Vec<u32> = run.steps.iter().map(|s| s.address).collect();
            if addresses.is_empty() {
                addresses = here;
                for c in 0..2 {
                    sums[c] = std::vec![0.0; addresses.len()];
                    squares[c] = std::vec![0.0; addresses.len()];
                }
            } else if here != addresses {
                return Err(Error(std::format!(
                    "{function} runs different instructions on different inputs: not constant time"
                )));
            }
            for (i, x) in run.trace(model).into_iter().enumerate() {
                sums[class][i] += x;
                squares[class][i] += x * x;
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

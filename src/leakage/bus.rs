//! The memory of a run, and what the instruction in progress reads from it and writes to it and
//! to the registers: the events of the leakage models, and the faults on loads and stores.

use std::vec::Vec;

use super::Event;

/// A region of memory, at an address, of bytes. A region of code or constants is read-only, as
/// flash memory is: a store to it is a fault.
pub(crate) struct Region {
    pub start: u32,
    pub bytes: Vec<u8>,
    pub writable: bool,
}

/// The memory of a run: regions that do not overlap.
#[derive(Default)]
pub(crate) struct Memory {
    pub regions: Vec<Region>,
}

/// What stops a run: a fault of the processor, or an instruction that the interpreter does not
/// run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Stop {
    /// An access outside every region, or a store to read-only memory, at an address.
    Memory(u32),
    /// An access of more than a byte at an address that the architecture requires to be aligned.
    Alignment(u32),
    /// An instruction that the architecture of the program does not have, with its address and
    /// its bits: a crash of the processor.
    Undefined(u32, u32),
    /// An instruction that the processor runs but the interpreter does not, such as a
    /// floating-point instruction or a supervisor call, with its address and its bits: a limit
    /// of the simulation.
    Unsupported(u32, u32),
    /// A branch to an address that the architecture does not allow, such as a Thumb branch to an
    /// even address, which leaves Thumb state.
    State(u32),
}

impl Memory {
    fn find(&self, address: u32, width: u32) -> Result<(usize, usize), Stop> {
        for (i, r) in self.regions.iter().enumerate() {
            let offset = address.wrapping_sub(r.start) as usize;
            if address >= r.start && offset + width as usize <= r.bytes.len() {
                return Ok((i, offset));
            }
        }
        Err(Stop::Memory(address))
    }

    /// `width` bytes at `address`, little-endian.
    pub(crate) fn read(&self, address: u32, width: u32) -> Result<u32, Stop> {
        let (i, o) = self.find(address, width)?;
        let b = &self.regions[i].bytes[o..o + width as usize];
        Ok(b.iter().rev().fold(0, |acc, &x| (acc << 8) | u32::from(x)))
    }

    fn write(&mut self, address: u32, width: u32, value: u32) -> Result<(), Stop> {
        let (i, o) = self.find(address, width)?;
        let region = &mut self.regions[i];
        if !region.writable {
            return Err(Stop::Memory(address));
        }
        for k in 0..width as usize {
            region.bytes[o + k] = (value >> (8 * k)) as u8;
        }
        Ok(())
    }
}

/// The mask of the low `width` bytes of a word.
fn low_bytes(width: u32) -> u32 {
    if width >= 4 {
        u32::MAX
    } else {
        (1 << (8 * width)) - 1
    }
}

/// The memory of a run and the events of the instruction in progress.
pub(crate) struct Bus {
    pub memory: Memory,
    pub events: Vec<Event>,
    /// A fault on the data of a load of this instruction: the index of the load among its loads,
    /// and the bits to flip.
    load_fault: Option<(usize, u32)>,
    store_fault: Option<(usize, u32)>,
    loads: usize,
    stores: usize,
    /// A fault on the condition of this instruction: it takes its condition the other way.
    invert: bool,
    /// The condition that the instruction took, if it has one.
    pub condition: Option<bool>,
}

impl Bus {
    pub(crate) fn new(memory: Memory) -> Self {
        Self {
            memory,
            events: Vec::new(),
            load_fault: None,
            store_fault: None,
            loads: 0,
            stores: 0,
            invert: false,
            condition: None,
        }
    }

    /// Starts an instruction, with the faults on its loads and stores.
    pub(crate) fn begin(
        &mut self,
        load_fault: Option<(usize, u32)>,
        store_fault: Option<(usize, u32)>,
    ) {
        self.events.clear();
        self.load_fault = load_fault;
        self.store_fault = store_fault;
        self.loads = 0;
        self.stores = 0;
        self.invert = false;
        self.condition = None;
    }

    /// A fault on the condition of the instruction in progress, after [`Bus::begin`].
    pub(crate) fn invert(&mut self) {
        self.invert = true;
    }

    /// The condition of the instruction, `holds` as the processor computed it: what the
    /// instruction takes, turned the other way by a fault, and recorded.
    pub(crate) fn decide(&mut self, holds: bool) -> bool {
        let taken = holds != self.invert;
        self.condition = Some(taken);
        taken
    }

    /// The 16 bits of an instruction at `address`. A fetch is not an event: the models see what
    /// the instructions compute, and the code is public.
    pub(crate) fn fetch(&self, address: u32) -> Result<u32, Stop> {
        self.memory.read(address, 2)
    }

    /// A load of `width` bytes, the value zero-extended. With a fault on it, some of its bits
    /// flip on the way, and the event shows the value as loaded.
    pub(crate) fn load(&mut self, address: u32, width: u32) -> Result<u32, Stop> {
        let mut value = self.memory.read(address, width)?;
        if let Some((index, bits)) = self.load_fault {
            if index == self.loads {
                value ^= bits & low_bytes(width);
            }
        }
        self.loads += 1;
        // The aligned word, for the memory bus: an access that the architecture allows across two
        // words moves the first of them here.
        let word = self.memory.read(address & !3, 4).unwrap_or(value);
        self.events.push(Event::Load {
            address,
            value,
            width,
            word,
        });
        Ok(value)
    }

    /// A store of the low `width` bytes of `value`. With a fault on it, some of its bits flip on
    /// the way, and the event shows the value as stored.
    pub(crate) fn store(&mut self, address: u32, width: u32, value: u32) -> Result<(), Stop> {
        let mut new = value & low_bytes(width);
        if let Some((index, bits)) = self.store_fault {
            if index == self.stores {
                new ^= bits & low_bytes(width);
            }
        }
        self.stores += 1;
        let old = self.memory.read(address, width)?;
        self.memory.write(address, width, new)?;
        self.events.push(Event::Store {
            address,
            old,
            new,
            width,
        });
        Ok(())
    }

    /// A register written, from `old` to `new`.
    pub(crate) fn register(&mut self, reg: u8, old: u32, new: u32) {
        self.events.push(Event::Register { reg, old, new });
    }

    /// A register read as an operand onto operand bus `bus`, 0 or 1 ([`Event::Read`]).
    pub(crate) fn read(&mut self, bus: u8, reg: u8, value: u32) {
        self.events.push(Event::Read { reg, value, bus });
    }
}

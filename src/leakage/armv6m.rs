//! An interpreter of ARMv6-M, the Thumb instruction set of the Cortex-M0 and M0+, for running a
//! compiled function and reporting what each instruction reads and writes.
//!
//! It covers the instructions that the ARMv6-M Architecture Reference Manual (ARM DDI 0419) lists
//! for unprivileged code, without exceptions, interrupts or the system registers: what rustc
//! emits for a function on `thumbv6m-none-eabi`. An instruction it does not know is an error, not
//! a guess.

use std::vec::Vec;

/// A region of memory, at an address, of bytes.
pub(crate) struct Region {
    pub start: u32,
    pub bytes: Vec<u8>,
}

/// The memory of a run: regions that do not overlap.
#[derive(Default)]
pub(crate) struct Memory {
    pub regions: Vec<Region>,
}

/// What stops a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Stop {
    /// An access outside every region.
    Memory(u32),
    /// An instruction this interpreter does not know, with its address.
    Undefined(u32, u32),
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

    pub(crate) fn read(&self, address: u32, width: u32) -> Result<u32, Stop> {
        let (i, o) = self.find(address, width)?;
        let b = &self.regions[i].bytes[o..o + width as usize];
        Ok(b.iter().rev().fold(0, |acc, &x| (acc << 8) | u32::from(x)))
    }

    pub(crate) fn write(&mut self, address: u32, width: u32, value: u32) -> Result<(), Stop> {
        let (i, o) = self.find(address, width)?;
        for k in 0..width as usize {
            self.regions[i].bytes[o + k] = (value >> (8 * k)) as u8;
        }
        Ok(())
    }
}

/// What an instruction did, for the leakage model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// A register written, with the value it held before.
    Register {
        /// The register, 0 to 14.
        reg: u8,
        /// Its value before.
        old: u32,
        /// Its value after.
        new: u32,
    },
    /// A load of `width` bytes.
    Load {
        /// The address.
        address: u32,
        /// The value loaded.
        value: u32,
        /// The bytes loaded, 1, 2 or 4.
        width: u32,
    },
    /// A store of `width` bytes, with the value the memory held before.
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
}

/// The registers and flags.
#[derive(Debug, Clone, Default)]
pub(crate) struct Cpu {
    pub r: [u32; 16],
    pub n: bool,
    pub z: bool,
    pub c: bool,
    pub v: bool,
}

const SP: usize = 13;
const LR: usize = 14;
const PC: usize = 15;

/// `x + y + carry`, with the carry and overflow out.
fn add_with_carry(x: u32, y: u32, carry: bool) -> (u32, bool, bool) {
    let wide = u64::from(x) + u64::from(y) + u64::from(carry);
    let result = wide as u32;
    let signed = i64::from(x as i32) + i64::from(y as i32) + i64::from(carry);
    (result, wide >> 32 != 0, i64::from(result as i32) != signed)
}

fn sign_extend(value: u32, bits: u32) -> u32 {
    let shift = 32 - bits;
    (((value << shift) as i32) >> shift) as u32
}

/// A run in progress: the processor, the memory and the events of the current instruction.
pub(crate) struct Machine {
    pub cpu: Cpu,
    pub memory: Memory,
    pub events: Vec<Event>,
}

impl Machine {
    fn set(&mut self, reg: usize, value: u32) {
        let old = self.cpu.r[reg];
        self.cpu.r[reg] = value;
        if reg != PC {
            self.events.push(Event::Register {
                reg: reg as u8,
                old,
                new: value,
            });
        }
    }

    fn nz(&mut self, value: u32) {
        self.cpu.n = value >> 31 != 0;
        self.cpu.z = value == 0;
    }

    fn load(&mut self, address: u32, width: u32) -> Result<u32, Stop> {
        let value = self.memory.read(address, width)?;
        self.events.push(Event::Load {
            address,
            value,
            width,
        });
        Ok(value)
    }

    fn store(&mut self, address: u32, width: u32, value: u32) -> Result<(), Stop> {
        let mask = if width == 4 {
            u32::MAX
        } else {
            (1 << (8 * width)) - 1
        };
        let old = self.memory.read(address, width)?;
        self.memory.write(address, width, value & mask)?;
        self.events.push(Event::Store {
            address,
            old,
            new: value & mask,
            width,
        });
        Ok(())
    }

    fn condition(&self, cond: u32) -> bool {
        let c = &self.cpu;
        let base = match cond >> 1 {
            0 => c.z,
            1 => c.c,
            2 => c.n,
            3 => c.v,
            4 => c.c && !c.z,
            5 => c.n == c.v,
            6 => !c.z && c.n == c.v,
            _ => true,
        };
        if cond & 1 == 1 && cond != 15 {
            !base
        } else {
            base
        }
    }

    /// The shift of `value` by `amount` from a register, as LSLS, LSRS, ASRS and RORS do, with
    /// the carry out.
    fn shift_reg(&self, kind: u32, value: u32, amount: u32) -> (u32, bool) {
        let amount = amount & 0xff;
        if amount == 0 {
            return (value, self.cpu.c);
        }
        match kind {
            0 => match amount {
                1..=31 => (value << amount, (value >> (32 - amount)) & 1 != 0),
                32 => (0, value & 1 != 0),
                _ => (0, false),
            },
            1 => match amount {
                1..=31 => (value >> amount, (value >> (amount - 1)) & 1 != 0),
                32 => (0, value >> 31 != 0),
                _ => (0, false),
            },
            2 => match amount {
                1..=31 => (
                    ((value as i32) >> amount) as u32,
                    ((value as i32) >> (amount - 1)) & 1 != 0,
                ),
                _ => (((value as i32) >> 31) as u32, value >> 31 != 0),
            },
            _ => {
                let r = amount % 32;
                let result = value.rotate_right(r);
                (result, result >> 31 != 0)
            }
        }
    }

    /// Skips one instruction, as a fault can make a processor do: the program counter moves past
    /// it and nothing else changes. Returns the address of the instruction.
    pub(crate) fn skip(&mut self) -> Result<u32, Stop> {
        self.events.clear();
        let pc = self.cpu.r[PC];
        let op = self.memory.read(pc, 2)?;
        let size = if op >> 11 >= 0b11101 { 4 } else { 2 };
        self.cpu.r[PC] = pc.wrapping_add(size);
        Ok(pc)
    }

    /// Flips `bit` of the last register that the last instruction wrote, as a fault on a result
    /// can. Returns whether there was one.
    pub(crate) fn flip(&mut self, bit: u32) -> bool {
        let last = self.events.iter().rev().find_map(|e| match *e {
            Event::Register { reg, .. } => Some(usize::from(reg)),
            _ => None,
        });
        match last {
            Some(reg) => {
                self.cpu.r[reg] ^= 1 << (bit % 32);
                true
            }
            None => false,
        }
    }

    /// Runs one instruction. Returns the address of the instruction.
    pub(crate) fn step(&mut self) -> Result<u32, Stop> {
        self.events.clear();
        let pc = self.cpu.r[PC];
        let op = self.memory.read(pc, 2)?;
        // The value of PC that instructions read: the address of the instruction plus 4.
        let pcv = pc.wrapping_add(4);
        let mut next = pc.wrapping_add(2);
        let undefined = |op: u32| Stop::Undefined(pc, op);
        let r = |i: u32| i as usize;
        match op >> 11 {
            // LSLS, LSRS, ASRS by an immediate.
            0b00000..=0b00010 => {
                let kind = op >> 11;
                let imm = (op >> 6) & 31;
                let m = self.cpu.r[r((op >> 3) & 7)];
                let (result, carry) = match (kind, imm) {
                    (0, 0) => (m, self.cpu.c),
                    (0, k) => (m << k, (m >> (32 - k)) & 1 != 0),
                    (1, 0) => (0, m >> 31 != 0),
                    (1, k) => (m >> k, (m >> (k - 1)) & 1 != 0),
                    (_, 0) => (((m as i32) >> 31) as u32, m >> 31 != 0),
                    (_, k) => (((m as i32) >> k) as u32, ((m as i32) >> (k - 1)) & 1 != 0),
                };
                self.set(r(op & 7), result);
                self.nz(result);
                self.cpu.c = carry;
            }
            // ADDS, SUBS with a register or a 3-bit immediate.
            0b00011 => {
                let n = self.cpu.r[r((op >> 3) & 7)];
                let operand = if op & (1 << 10) != 0 {
                    (op >> 6) & 7
                } else {
                    self.cpu.r[r((op >> 6) & 7)]
                };
                let (result, c, v) = if op & (1 << 9) != 0 {
                    add_with_carry(n, !operand, true)
                } else {
                    add_with_carry(n, operand, false)
                };
                self.set(r(op & 7), result);
                self.nz(result);
                self.cpu.c = c;
                self.cpu.v = v;
            }
            // MOVS, CMP, ADDS, SUBS with an 8-bit immediate.
            0b00100..=0b00111 => {
                let d = r((op >> 8) & 7);
                let imm = op & 0xff;
                match (op >> 11) & 3 {
                    0 => {
                        self.set(d, imm);
                        self.nz(imm);
                    }
                    1 => {
                        let (result, c, v) = add_with_carry(self.cpu.r[d], !imm, true);
                        self.nz(result);
                        self.cpu.c = c;
                        self.cpu.v = v;
                    }
                    k => {
                        let (result, c, v) = if k == 2 {
                            add_with_carry(self.cpu.r[d], imm, false)
                        } else {
                            add_with_carry(self.cpu.r[d], !imm, true)
                        };
                        self.set(d, result);
                        self.nz(result);
                        self.cpu.c = c;
                        self.cpu.v = v;
                    }
                }
            }
            0b01000 => {
                if op & (1 << 10) == 0 {
                    // Data processing on two low registers.
                    let d = r(op & 7);
                    let m = self.cpu.r[r((op >> 3) & 7)];
                    let n = self.cpu.r[d];
                    match (op >> 6) & 15 {
                        0 => {
                            let x = n & m;
                            self.set(d, x);
                            self.nz(x);
                        }
                        1 => {
                            let x = n ^ m;
                            self.set(d, x);
                            self.nz(x);
                        }
                        2 | 3 | 4 | 7 => {
                            let kind = match (op >> 6) & 15 {
                                2 => 0,
                                3 => 1,
                                4 => 2,
                                _ => 3,
                            };
                            let (x, c) = self.shift_reg(kind, n, m);
                            self.set(d, x);
                            self.nz(x);
                            self.cpu.c = c;
                        }
                        5 => {
                            let (x, c, v) = add_with_carry(n, m, self.cpu.c);
                            self.set(d, x);
                            self.nz(x);
                            self.cpu.c = c;
                            self.cpu.v = v;
                        }
                        6 => {
                            let (x, c, v) = add_with_carry(n, !m, self.cpu.c);
                            self.set(d, x);
                            self.nz(x);
                            self.cpu.c = c;
                            self.cpu.v = v;
                        }
                        8 => {
                            let x = n & m;
                            self.nz(x);
                        }
                        9 => {
                            let (x, c, v) = add_with_carry(!m, 0, true);
                            self.set(d, x);
                            self.nz(x);
                            self.cpu.c = c;
                            self.cpu.v = v;
                        }
                        10 => {
                            let (x, c, v) = add_with_carry(n, !m, true);
                            self.nz(x);
                            self.cpu.c = c;
                            self.cpu.v = v;
                        }
                        11 => {
                            let (x, c, v) = add_with_carry(n, m, false);
                            self.nz(x);
                            self.cpu.c = c;
                            self.cpu.v = v;
                        }
                        12 => {
                            let x = n | m;
                            self.set(d, x);
                            self.nz(x);
                        }
                        13 => {
                            let x = n.wrapping_mul(m);
                            self.set(d, x);
                            self.nz(x);
                        }
                        14 => {
                            let x = n & !m;
                            self.set(d, x);
                            self.nz(x);
                        }
                        _ => {
                            let x = !m;
                            self.set(d, x);
                            self.nz(x);
                        }
                    }
                } else {
                    // ADD, CMP, MOV with high registers, BX, BLX.
                    let m_reg = r((op >> 3) & 15);
                    let d = r((op & 7) | ((op >> 4) & 8));
                    let m = if m_reg == PC { pcv } else { self.cpu.r[m_reg] };
                    match (op >> 8) & 3 {
                        0 => {
                            let n = if d == PC { pcv } else { self.cpu.r[d] };
                            let x = n.wrapping_add(m);
                            if d == PC {
                                next = x & !1;
                            } else {
                                self.set(d, x);
                            }
                        }
                        1 => {
                            let n = if d == PC { pcv } else { self.cpu.r[d] };
                            let (x, c, v) = add_with_carry(n, !m, true);
                            self.nz(x);
                            self.cpu.c = c;
                            self.cpu.v = v;
                        }
                        2 => {
                            if d == PC {
                                next = m & !1;
                            } else {
                                self.set(d, m);
                            }
                        }
                        _ => {
                            if op & (1 << 7) != 0 {
                                self.set(LR, next | 1);
                            }
                            next = m & !1;
                        }
                    }
                }
            }
            // LDR from a literal, relative to PC aligned to 4.
            0b01001 => {
                let address = (pcv & !3).wrapping_add((op & 0xff) << 2);
                let x = self.load(address, 4)?;
                self.set(r((op >> 8) & 7), x);
            }
            // Loads and stores with a register offset.
            0b01010 | 0b01011 => {
                let address =
                    self.cpu.r[r((op >> 3) & 7)].wrapping_add(self.cpu.r[r((op >> 6) & 7)]);
                let t = r(op & 7);
                match (op >> 9) & 7 {
                    0 => self.store(address, 4, self.cpu.r[t])?,
                    1 => self.store(address, 2, self.cpu.r[t])?,
                    2 => self.store(address, 1, self.cpu.r[t])?,
                    3 => {
                        let x = sign_extend(self.load(address, 1)?, 8);
                        self.set(t, x);
                    }
                    4 => {
                        let x = self.load(address, 4)?;
                        self.set(t, x);
                    }
                    5 => {
                        let x = self.load(address, 2)?;
                        self.set(t, x);
                    }
                    6 => {
                        let x = self.load(address, 1)?;
                        self.set(t, x);
                    }
                    _ => {
                        let x = sign_extend(self.load(address, 2)?, 16);
                        self.set(t, x);
                    }
                }
            }
            // Loads and stores with an immediate offset.
            0b01100..=0b10001 => {
                let imm = (op >> 6) & 31;
                let n = self.cpu.r[r((op >> 3) & 7)];
                let t = r(op & 7);
                let (width, load) = match op >> 11 {
                    0b01100 => (4, false),
                    0b01101 => (4, true),
                    0b01110 => (1, false),
                    0b01111 => (1, true),
                    0b10000 => (2, false),
                    _ => (2, true),
                };
                let address = n.wrapping_add(imm * width);
                if load {
                    let x = self.load(address, width)?;
                    self.set(t, x);
                } else {
                    self.store(address, width, self.cpu.r[t])?;
                }
            }
            // STR, LDR relative to SP.
            0b10010 | 0b10011 => {
                let address = self.cpu.r[SP].wrapping_add((op & 0xff) << 2);
                let t = r((op >> 8) & 7);
                if op & (1 << 11) != 0 {
                    let x = self.load(address, 4)?;
                    self.set(t, x);
                } else {
                    self.store(address, 4, self.cpu.r[t])?;
                }
            }
            // ADR, and ADD to SP.
            0b10100 => self.set(r((op >> 8) & 7), (pcv & !3).wrapping_add((op & 0xff) << 2)),
            0b10101 => self.set(
                r((op >> 8) & 7),
                self.cpu.r[SP].wrapping_add((op & 0xff) << 2),
            ),
            // Miscellaneous.
            0b10110 | 0b10111 => match (op >> 8) & 15 {
                0b0000 => {
                    let imm = (op & 0x7f) << 2;
                    let sp = if op & (1 << 7) != 0 {
                        self.cpu.r[SP].wrapping_sub(imm)
                    } else {
                        self.cpu.r[SP].wrapping_add(imm)
                    };
                    self.set(SP, sp);
                }
                0b0010 => {
                    let m = self.cpu.r[r((op >> 3) & 7)];
                    let x = match (op >> 6) & 3 {
                        0 => sign_extend(m & 0xffff, 16),
                        1 => sign_extend(m & 0xff, 8),
                        2 => m & 0xffff,
                        _ => m & 0xff,
                    };
                    self.set(r(op & 7), x);
                }
                0b0100 | 0b0101 => {
                    // PUSH, the registers and LR at descending addresses.
                    let mut list: Vec<usize> = (0..8).filter(|i| op & (1 << i) != 0).collect();
                    if op & (1 << 8) != 0 {
                        list.push(LR);
                    }
                    let start = self.cpu.r[SP].wrapping_sub(4 * list.len() as u32);
                    for (k, &reg) in list.iter().enumerate() {
                        self.store(start + 4 * k as u32, 4, self.cpu.r[reg])?;
                    }
                    self.set(SP, start);
                }
                0b1010 => {
                    let m = self.cpu.r[r((op >> 3) & 7)];
                    let x = match (op >> 6) & 3 {
                        0 => m.swap_bytes(),
                        1 => ((m & 0x00ff_00ff) << 8) | ((m >> 8) & 0x00ff_00ff),
                        3 => sign_extend(u32::from((m as u16).swap_bytes()), 16),
                        _ => return Err(undefined(op)),
                    };
                    self.set(r(op & 7), x);
                }
                0b1100 | 0b1101 => {
                    // POP, the registers and PC from ascending addresses.
                    let mut address = self.cpu.r[SP];
                    for reg in (0..8).filter(|i| op & (1 << i) != 0) {
                        let x = self.load(address, 4)?;
                        self.set(reg, x);
                        address += 4;
                    }
                    if op & (1 << 8) != 0 {
                        next = self.load(address, 4)? & !1;
                        address += 4;
                    }
                    self.set(SP, address);
                }
                0b1110 => return Err(undefined(op)),
                // Hints: NOP, YIELD, WFE, WFI, SEV.
                0b1111 if op & 0xf == 0 => {}
                _ => return Err(undefined(op)),
            },
            // STM, LDM.
            0b11000 | 0b11001 => {
                let n = r((op >> 8) & 7);
                let mut address = self.cpu.r[n];
                let load = op & (1 << 11) != 0;
                for reg in (0..8).filter(|i| op & (1 << i) != 0) {
                    if load {
                        let x = self.load(address, 4)?;
                        self.set(reg, x);
                    } else {
                        self.store(address, 4, self.cpu.r[reg])?;
                    }
                    address += 4;
                }
                if !(load && op & (1 << n) != 0) {
                    self.set(n, address);
                }
            }
            // Conditional branch, and the undefined and supervisor calls.
            0b11010 | 0b11011 => {
                let cond = (op >> 8) & 15;
                if cond >= 14 {
                    return Err(undefined(op));
                }
                if self.condition(cond) {
                    next = pcv.wrapping_add(sign_extend(op & 0xff, 8) << 1);
                }
            }
            0b11100 => next = pcv.wrapping_add(sign_extend(op & 0x7ff, 11) << 1),
            // The 32-bit instructions: BL, and the barriers.
            0b11110 => {
                let low = self.memory.read(pc.wrapping_add(2), 2)?;
                next = pc.wrapping_add(4);
                if low & 0xd000 == 0xd000 {
                    let s = (op >> 10) & 1;
                    let j1 = (low >> 13) & 1;
                    let j2 = (low >> 11) & 1;
                    let i1 = !(j1 ^ s) & 1;
                    let i2 = !(j2 ^ s) & 1;
                    let imm = (s << 24)
                        | (i1 << 23)
                        | (i2 << 22)
                        | ((op & 0x3ff) << 12)
                        | ((low & 0x7ff) << 1);
                    let offset = sign_extend(imm, 25);
                    self.set(LR, next | 1);
                    next = next.wrapping_add(offset);
                } else if op == 0xf3bf && low & 0xff00 == 0x8f00 {
                    // DSB, DMB, ISB.
                } else {
                    return Err(undefined(op | (low << 16)));
                }
            }
            _ => return Err(undefined(op)),
        }
        self.cpu.r[PC] = next;
        Ok(pc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A machine with `code` at 0x1000 and a stack below 0x2000_1000.
    fn machine(code: &[u16]) -> Machine {
        let bytes = code.iter().flat_map(|h| h.to_le_bytes()).collect();
        let mut m = Machine {
            cpu: Cpu::default(),
            memory: Memory {
                regions: std::vec![
                    Region {
                        start: 0x1000,
                        bytes
                    },
                    Region {
                        start: 0x2000_0000,
                        bytes: std::vec![0; 0x1000]
                    },
                ],
            },
            events: Vec::new(),
        };
        m.cpu.r[PC] = 0x1000;
        m.cpu.r[SP] = 0x2000_1000;
        m
    }

    fn run(m: &mut Machine, steps: usize) {
        for _ in 0..steps {
            m.step().unwrap();
        }
    }

    #[test]
    fn arithmetic_and_flags() {
        // movs r0, #200; movs r1, #100; adds r2, r0, r1; subs r3, r1, r0; eors r1, r0
        let mut m = machine(&[0x20c8, 0x2164, 0x1842, 0x1a0b, 0x4041]);
        run(&mut m, 4);
        assert_eq!(m.cpu.r[2], 300);
        assert_eq!(m.cpu.r[3], 100u32.wrapping_sub(200));
        assert!(
            m.cpu.n && !m.cpu.c && !m.cpu.z,
            "100 - 200 borrows and is negative"
        );
        run(&mut m, 1);
        assert_eq!(m.cpu.r[1], 200 ^ 100);
        assert!(
            !m.cpu.n && !m.cpu.z && !m.cpu.c,
            "EORS sets N and Z and keeps the carry"
        );
    }

    #[test]
    fn shifts_and_multiply() {
        // movs r0, #3; lsls r1, r0, #31; lsrs r2, r1, #30; movs r3, #7; muls r3, r0
        let mut m = machine(&[0x2003, 0x07c1, 0x0f8a, 0x2307, 0x4343]);
        run(&mut m, 5);
        assert_eq!(m.cpu.r[1], 0x8000_0000);
        assert_eq!(m.cpu.r[2], 2);
        assert_eq!(m.cpu.r[3], 21);
    }

    #[test]
    fn push_pop_and_memory() {
        // movs r0, #5; movs r1, #9; push {r0, r1}; movs r0, #0; pop {r2, r3}
        let mut m = machine(&[0x2005, 0x2109, 0xb403, 0x2000, 0xbc0c]);
        run(&mut m, 5);
        assert_eq!((m.cpu.r[2], m.cpu.r[3]), (5, 9));
        assert_eq!(m.cpu.r[SP], 0x2000_1000);
    }

    #[test]
    fn branches() {
        // movs r0, #1; cmp r0, #1; beq +2 (to the movs r1, #2); movs r1, #1; movs r1, #2
        let mut m = machine(&[0x2001, 0x2801, 0xd000, 0x2101, 0x2102]);
        run(&mut m, 4);
        assert_eq!(m.cpu.r[1], 2);
    }

    #[test]
    fn branch_with_link() {
        // bl +4: f000 f802, then two nops, then the target
        let mut m = machine(&[0xf000, 0xf802, 0xbf00, 0xbf00, 0x2007]);
        run(&mut m, 2);
        assert_eq!(m.cpu.r[0], 7);
        assert_eq!(m.cpu.r[LR], 0x1005);
    }
}

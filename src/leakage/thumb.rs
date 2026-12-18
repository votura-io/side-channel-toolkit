//! An interpreter of the Thumb instruction sets of the M profile: ARMv6-M (Cortex-M0 and M0+),
//! ARMv7-M (Cortex-M3), ARMv7E-M (Cortex-M4 and M7) and ARMv8-M Mainline (Cortex-M33), for
//! running a compiled function and reporting what each instruction reads and writes.
//!
//! It covers the instructions on integers that the Architecture Reference Manuals of ARMv6-M (ARM
//! DDI 0419), ARMv7-M (ARM DDI 0403) and ARMv8-M (ARM DDI 0553) list for unprivileged code: IT
//! blocks, the DSP extension, the exclusive loads and stores and the load-acquire and
//! store-release instructions, everything rustc emits for a function on these targets apart from
//! floating point. It does not cover exceptions, the system registers apart from the flags, the
//! coprocessor, floating point and the security extension, which stop a run as unsupported. An
//! instruction that the architecture of the program does not have is an error, as on the
//! processor, which faults on it, and so are the encodings that the manuals call unpredictable
//! where the interpreter checks them: a register that an encoding does not allow, a writeback to
//! a register that the instruction also loads. The accesses fault as the processor's do: outside
//! memory, a store to read-only memory, an unaligned access where the architecture requires
//! alignment (every access on ARMv6-M, the multiple and dual ones and the exclusives later), and a
//! branch that would leave Thumb state.

use super::Core;
use super::bus::{Bus, Stop};

const SP: usize = 13;
const LR: usize = 14;
const PC: usize = 15;

/// The operand buses of the bus model: `A` takes Rn and the base of an address, `B` takes Rm, then
/// the data of a store and any further register that an instruction reads.
const A: u8 = 0;
const B: u8 = 1;

/// The architecture of a program, as far as its instructions go.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Arch {
    /// ARMv7-M and later: the 32-bit instructions of Thumb-2, IT, CBZ and CBNZ.
    pub thumb2: bool,
    /// The DSP extension: the parallel additions, the saturating and the halfword multiplications.
    pub dsp: bool,
    /// ARMv8-M: the load-acquire and store-release instructions.
    pub v8: bool,
}

/// The registers, the flags and the state of an IT block.
pub(crate) struct Thumb {
    r: [u32; 16],
    n: bool,
    z: bool,
    c: bool,
    v: bool,
    /// The sticky saturation flag.
    q: bool,
    /// The flags of the parallel additions, one per byte.
    ge: u32,
    /// ITSTATE: the condition of the next instruction of an IT block in the high four bits.
    it: u32,
    /// Whether the exclusive monitor is open.
    exclusive: bool,
    arch: Arch,
}

/// `x + y + carry`, with the carry and overflow out.
fn add_with_carry(x: u32, y: u32, carry: bool) -> (u32, bool, bool) {
    let wide = u64::from(x) + u64::from(y) + u64::from(carry);
    let result = wide as u32;
    let signed = i64::from(x as i32) + i64::from(y as i32) + i64::from(carry);
    (result, wide >> 32 != 0, i64::from(result as i32) != signed)
}

/// The low `bits` bits of `value`, sign-extended.
fn sign_extend(value: u32, bits: u32) -> u32 {
    if bits >= 32 {
        return value;
    }
    let shift = 32 - bits;
    (((value << shift) as i32) >> shift) as u32
}

/// A mask of the low `bits` bits.
fn low(bits: u32) -> u32 {
    if bits >= 32 {
        u32::MAX
    } else {
        (1 << bits) - 1
    }
}

/// The shift of `value` by an immediate, as DecodeImmShift and Shift_C give it: `kind` 0 LSL, 1
/// LSR, 2 ASR, 3 ROR, with an amount of 0 meaning 32 for LSR and ASR and RRX for ROR. With the
/// carry out.
fn shift_imm(kind: u32, amount: u32, value: u32, carry: bool) -> (u32, bool) {
    match (kind, amount) {
        (0, 0) => (value, carry),
        (0, k) => (value << k, (value >> (32 - k)) & 1 != 0),
        (1, 0) => (0, value >> 31 != 0),
        (1, k) => (value >> k, (value >> (k - 1)) & 1 != 0),
        (2, 0) => (((value as i32) >> 31) as u32, value >> 31 != 0),
        (2, k) => (
            ((value as i32) >> k) as u32,
            ((value as i32) >> (k - 1)) & 1 != 0,
        ),
        (_, 0) => ((u32::from(carry) << 31) | (value >> 1), value & 1 != 0),
        (_, k) => {
            let x = value.rotate_right(k);
            (x, x >> 31 != 0)
        }
    }
}

/// The shift of `value` by the low byte of `amount`, as the shifts by a register do, with the
/// carry out.
fn shift_register(kind: u32, value: u32, amount: u32, carry: bool) -> (u32, bool) {
    let amount = amount & 0xff;
    if amount == 0 {
        return (value, carry);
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
            let x = value.rotate_right(amount % 32);
            (x, x >> 31 != 0)
        }
    }
}

/// ThumbExpandImm_C: the 32-bit constant of a 12-bit modified immediate, with the carry out.
fn expand_imm(imm12: u32, carry: bool) -> (u32, bool) {
    if imm12 >> 10 == 0 {
        let b = imm12 & 0xff;
        let x = match (imm12 >> 8) & 3 {
            0 => b,
            1 => (b << 16) | b,
            2 => (b << 24) | (b << 8),
            _ => (b << 24) | (b << 16) | (b << 8) | b,
        };
        (x, carry)
    } else {
        let x = (0x80 | (imm12 & 0x7f)).rotate_right(imm12 >> 7);
        (x, x >> 31 != 0)
    }
}

/// `value` saturated to a signed number of `bits` bits, and whether it saturated.
fn signed_saturate(value: i64, bits: u32) -> (u32, bool) {
    let max = (1i64 << (bits - 1)) - 1;
    let min = -(1i64 << (bits - 1));
    if value > max {
        (max as u32, true)
    } else if value < min {
        (min as u32, true)
    } else {
        (value as u32, false)
    }
}

/// `value` saturated to an unsigned number of `bits` bits, and whether it saturated.
fn unsigned_saturate(value: i64, bits: u32) -> (u32, bool) {
    let max = (1i64 << bits) - 1;
    if value > max {
        (max as u32, true)
    } else if value < 0 {
        (0, true)
    } else {
        (value as u32, false)
    }
}

/// The signed halfword of `x`, the top one with `top`.
fn half(x: u32, top: bool) -> i64 {
    i64::from(if top { (x >> 16) as i16 } else { x as i16 })
}

/// A branch that interworks, as BX and the loads into PC do: the address must have the Thumb
/// bit, since the M profile has only Thumb state.
fn interwork(target: u32) -> Result<u32, Stop> {
    if target & 1 == 0 {
        Err(Stop::State(target))
    } else {
        Ok(target & !1)
    }
}

impl Thumb {
    /// A processor about to run the function at `entry`, with `args` in its first registers.
    pub(crate) fn new(arch: Arch, entry: u32, args: &[u32], sp: u32, lr: u32) -> Self {
        let mut r = [0u32; 16];
        r[..args.len()].copy_from_slice(args);
        r[SP] = sp;
        r[LR] = lr;
        r[PC] = entry;
        Self {
            r,
            n: false,
            z: false,
            c: false,
            v: false,
            q: false,
            ge: 0,
            it: 0,
            exclusive: false,
            arch,
        }
    }

    fn set(&mut self, bus: &mut Bus, reg: usize, value: u32) {
        let old = self.r[reg];
        self.r[reg] = value;
        bus.register(reg as u8, old, value);
    }

    /// Reads register `reg` as an operand onto operand bus `port` of the bus model. PC, which
    /// reads as an address, drives no bus.
    fn read(&self, bus: &mut Bus, port: u8, reg: usize) -> u32 {
        let value = self.r[reg];
        if reg != PC {
            bus.read(port, reg as u8, value);
        }
        value
    }

    fn nz(&mut self, value: u32) {
        self.n = value >> 31 != 0;
        self.z = value == 0;
    }

    fn flags(&mut self, value: u32, c: bool, v: bool) {
        self.nz(value);
        self.c = c;
        self.v = v;
    }

    /// The flags as APSR holds them.
    fn apsr(&self) -> u32 {
        (u32::from(self.n) << 31)
            | (u32::from(self.z) << 30)
            | (u32::from(self.c) << 29)
            | (u32::from(self.v) << 28)
            | (u32::from(self.q) << 27)
            | if self.arch.dsp { self.ge << 16 } else { 0 }
    }

    fn condition(&self, cond: u32) -> bool {
        let base = match cond >> 1 {
            0 => self.z,
            1 => self.c,
            2 => self.n,
            3 => self.v,
            4 => self.c && !self.z,
            5 => self.n == self.v,
            6 => !self.z && self.n == self.v,
            _ => true,
        };
        if cond & 1 == 1 && cond != 15 {
            !base
        } else {
            base
        }
    }

    /// Whether the instruction runs on `cond`: what the bus decides of it, unless it always holds.
    fn decide(&self, bus: &mut Bus, cond: u32) -> bool {
        let holds = self.condition(cond);
        if cond >= 14 { holds } else { bus.decide(holds) }
    }

    /// ITAdvance: the next instruction of an IT block.
    fn advance(&mut self) {
        if self.it & 7 == 0 {
            self.it = 0;
        } else {
            self.it = (self.it & 0xe0) | ((self.it << 1) & 0x1f);
        }
    }

    fn load(&self, bus: &mut Bus, address: u32, width: u32, aligned: bool) -> Result<u32, Stop> {
        if (aligned || !self.arch.thumb2) && !address.is_multiple_of(width) {
            return Err(Stop::Alignment(address));
        }
        bus.load(address, width)
    }

    fn store(
        &self,
        bus: &mut Bus,
        address: u32,
        width: u32,
        value: u32,
        aligned: bool,
    ) -> Result<(), Stop> {
        if (aligned || !self.arch.thumb2) && !address.is_multiple_of(width) {
            return Err(Stop::Alignment(address));
        }
        bus.store(address, width, value)
    }

    /// A 16-bit instruction. Returns the address of the next one.
    fn narrow(&mut self, bus: &mut Bus, pc: u32, op: u32, in_it: bool) -> Result<u32, Stop> {
        let pcv = pc.wrapping_add(4);
        let mut next = pc.wrapping_add(2);
        // Outside an IT block these instructions set the flags, inside they do not.
        let s = !in_it;
        let undefined = Stop::Undefined(pc, op);
        let r = |i: u32| i as usize;
        match op >> 11 {
            // LSLS, LSRS, ASRS by an immediate, and MOVS between low registers.
            0b00000..=0b00010 => {
                let m = self.read(bus, B, r((op >> 3) & 7));
                let (x, carry) = shift_imm(op >> 11, (op >> 6) & 31, m, self.c);
                self.set(bus, r(op & 7), x);
                if s {
                    self.nz(x);
                    self.c = carry;
                }
            }
            // ADDS, SUBS with a register or a 3-bit immediate.
            0b00011 => {
                let n = self.read(bus, A, r((op >> 3) & 7));
                let operand = if op & (1 << 10) != 0 {
                    (op >> 6) & 7
                } else {
                    self.read(bus, B, r((op >> 6) & 7))
                };
                let (x, c, v) = if op & (1 << 9) != 0 {
                    add_with_carry(n, !operand, true)
                } else {
                    add_with_carry(n, operand, false)
                };
                self.set(bus, r(op & 7), x);
                if s {
                    self.flags(x, c, v);
                }
            }
            // MOVS, CMP, ADDS, SUBS with an 8-bit immediate.
            0b00100..=0b00111 => {
                let d = r((op >> 8) & 7);
                let imm = op & 0xff;
                match (op >> 11) & 3 {
                    0 => {
                        self.set(bus, d, imm);
                        if s {
                            self.nz(imm);
                        }
                    }
                    1 => {
                        let n = self.read(bus, A, d);
                        let (x, c, v) = add_with_carry(n, !imm, true);
                        self.flags(x, c, v);
                    }
                    k => {
                        let n = self.read(bus, A, d);
                        let (x, c, v) = if k == 2 {
                            add_with_carry(n, imm, false)
                        } else {
                            add_with_carry(n, !imm, true)
                        };
                        self.set(bus, d, x);
                        if s {
                            self.flags(x, c, v);
                        }
                    }
                }
            }
            // Data processing on two low registers.
            0b01000 if op & (1 << 10) == 0 => {
                let d = r(op & 7);
                let low = r((op >> 3) & 7);
                // `n` is the register in bits 0 to 2, `m` the one in bits 3 to 5, read onto the
                // buses as the encodings name them: Rdn and Rm, but Rm alone for MVN, Rn alone for
                // RSB, and Rn, then Rdm, for MUL.
                let (n, m) = match (op >> 6) & 15 {
                    15 => (self.r[d], self.read(bus, B, low)),
                    9 => (self.r[d], self.read(bus, A, low)),
                    13 => {
                        let m = self.read(bus, A, low);
                        (self.read(bus, B, d), m)
                    }
                    _ => {
                        let n = self.read(bus, A, d);
                        (n, self.read(bus, B, low))
                    }
                };
                match (op >> 6) & 15 {
                    // AND, EOR, ORR, BIC, MVN.
                    k @ (0 | 1 | 12 | 14 | 15) => {
                        let x = match k {
                            0 => n & m,
                            1 => n ^ m,
                            12 => n | m,
                            14 => n & !m,
                            _ => !m,
                        };
                        self.set(bus, d, x);
                        if s {
                            self.nz(x);
                        }
                    }
                    // LSL, LSR, ASR, ROR by a register.
                    k @ (2 | 3 | 4 | 7) => {
                        let kind = match k {
                            2 => 0,
                            3 => 1,
                            4 => 2,
                            _ => 3,
                        };
                        let (x, carry) = shift_register(kind, n, m, self.c);
                        self.set(bus, d, x);
                        if s {
                            self.nz(x);
                            self.c = carry;
                        }
                    }
                    // ADC, SBC, and RSB from zero.
                    k @ (5 | 6 | 9) => {
                        let (x, c, v) = match k {
                            5 => add_with_carry(n, m, self.c),
                            6 => add_with_carry(n, !m, self.c),
                            _ => add_with_carry(!m, 0, true),
                        };
                        self.set(bus, d, x);
                        if s {
                            self.flags(x, c, v);
                        }
                    }
                    // TST, CMP, CMN: always the flags.
                    8 => self.nz(n & m),
                    10 => {
                        let (x, c, v) = add_with_carry(n, !m, true);
                        self.flags(x, c, v);
                    }
                    11 => {
                        let (x, c, v) = add_with_carry(n, m, false);
                        self.flags(x, c, v);
                    }
                    // MUL: N and Z only.
                    _ => {
                        let x = n.wrapping_mul(m);
                        self.set(bus, d, x);
                        if s {
                            self.nz(x);
                        }
                    }
                }
            }
            // ADD, CMP, MOV with any registers, BX, BLX.
            0b01000 => {
                let m_reg = r((op >> 3) & 15);
                let d = r((op & 7) | ((op >> 4) & 8));
                // ADD and CMP read Rdn and Rm, MOV, BX and BLX Rm alone.
                let n = if d == PC {
                    pcv
                } else if (op >> 8) & 3 < 2 {
                    self.read(bus, A, d)
                } else {
                    self.r[d]
                };
                let m = if m_reg == PC {
                    pcv
                } else {
                    self.read(bus, B, m_reg)
                };
                match (op >> 8) & 3 {
                    0 => {
                        let x = n.wrapping_add(m);
                        if d == PC {
                            next = x & !1;
                        } else {
                            self.set(bus, d, x);
                        }
                    }
                    1 => {
                        let (x, c, v) = add_with_carry(n, !m, true);
                        self.flags(x, c, v);
                    }
                    2 => {
                        if d == PC {
                            next = m & !1;
                        } else {
                            self.set(bus, d, m);
                        }
                    }
                    _ => {
                        if op & 7 != 0 {
                            return Err(undefined);
                        }
                        if op & (1 << 7) != 0 {
                            if m_reg == PC {
                                return Err(undefined);
                            }
                            self.set(bus, LR, next | 1);
                        }
                        next = interwork(m)?;
                    }
                }
            }
            // LDR from a literal, relative to PC aligned to 4.
            0b01001 => {
                let address = (pcv & !3).wrapping_add((op & 0xff) << 2);
                let x = self.load(bus, address, 4, false)?;
                self.set(bus, r((op >> 8) & 7), x);
            }
            // Loads and stores with a register offset.
            0b01010 | 0b01011 => {
                let base = self.read(bus, A, r((op >> 3) & 7));
                let address = base.wrapping_add(self.read(bus, B, r((op >> 6) & 7)));
                let t = r(op & 7);
                match (op >> 9) & 7 {
                    k @ 0..=2 => {
                        let value = self.read(bus, B, t);
                        self.store(bus, address, 4 >> k, value, false)?;
                    }
                    k => {
                        let x = match k {
                            3 => sign_extend(self.load(bus, address, 1, false)?, 8),
                            4 => self.load(bus, address, 4, false)?,
                            5 => self.load(bus, address, 2, false)?,
                            6 => self.load(bus, address, 1, false)?,
                            _ => sign_extend(self.load(bus, address, 2, false)?, 16),
                        };
                        self.set(bus, t, x);
                    }
                }
            }
            // Loads and stores with an immediate offset.
            0b01100..=0b10001 => {
                let imm = (op >> 6) & 31;
                let n = self.read(bus, A, r((op >> 3) & 7));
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
                    let x = self.load(bus, address, width, false)?;
                    self.set(bus, t, x);
                } else {
                    let value = self.read(bus, B, t);
                    self.store(bus, address, width, value, false)?;
                }
            }
            // STR, LDR relative to SP.
            0b10010 | 0b10011 => {
                let address = self.read(bus, A, SP).wrapping_add((op & 0xff) << 2);
                let t = r((op >> 8) & 7);
                if op & (1 << 11) != 0 {
                    let x = self.load(bus, address, 4, false)?;
                    self.set(bus, t, x);
                } else {
                    let value = self.read(bus, B, t);
                    self.store(bus, address, 4, value, false)?;
                }
            }
            // ADR, and ADD to SP.
            0b10100 => self.set(
                bus,
                r((op >> 8) & 7),
                (pcv & !3).wrapping_add((op & 0xff) << 2),
            ),
            0b10101 => {
                let x = self.read(bus, A, SP).wrapping_add((op & 0xff) << 2);
                self.set(bus, r((op >> 8) & 7), x);
            }
            // Miscellaneous.
            0b10110 | 0b10111 => match (op >> 8) & 15 {
                0b0000 => {
                    let imm = (op & 0x7f) << 2;
                    let base = self.read(bus, A, SP);
                    let sp = if op & (1 << 7) != 0 {
                        base.wrapping_sub(imm)
                    } else {
                        base.wrapping_add(imm)
                    };
                    self.set(bus, SP, sp);
                }
                // CBZ, CBNZ.
                0b0001 | 0b0011 | 0b1001 | 0b1011 => {
                    if !self.arch.thumb2 || in_it {
                        return Err(undefined);
                    }
                    let offset = (((op >> 9) & 1) << 6) | (((op >> 3) & 31) << 1);
                    let nonzero = op & (1 << 11) != 0;
                    let n = self.read(bus, A, r(op & 7));
                    if bus.decide((n != 0) == nonzero) {
                        next = pcv.wrapping_add(offset);
                    }
                }
                // SXTH, SXTB, UXTH, UXTB.
                0b0010 => {
                    let m = self.read(bus, B, r((op >> 3) & 7));
                    let x = match (op >> 6) & 3 {
                        0 => sign_extend(m & 0xffff, 16),
                        1 => sign_extend(m & 0xff, 8),
                        2 => m & 0xffff,
                        _ => m & 0xff,
                    };
                    self.set(bus, r(op & 7), x);
                }
                // PUSH, the registers and LR at descending addresses.
                0b0100 | 0b0101 => {
                    let mut list = op & 0xff;
                    if op & (1 << 8) != 0 {
                        list |= 1 << LR;
                    }
                    if list == 0 {
                        return Err(undefined);
                    }
                    let start = self.read(bus, A, SP).wrapping_sub(4 * list.count_ones());
                    let mut address = start;
                    for reg in (0..16).filter(|i| list & (1 << i) != 0) {
                        let value = self.read(bus, B, reg);
                        self.store(bus, address, 4, value, true)?;
                        address = address.wrapping_add(4);
                    }
                    self.set(bus, SP, start);
                }
                // CPS: the system state.
                0b0110 => return Err(Stop::Unsupported(pc, op)),
                0b1010 => {
                    let m = self.read(bus, B, r((op >> 3) & 7));
                    let x = match (op >> 6) & 3 {
                        0 => m.swap_bytes(),
                        1 => ((m & 0x00ff_00ff) << 8) | ((m >> 8) & 0x00ff_00ff),
                        3 => sign_extend(u32::from((m as u16).swap_bytes()), 16),
                        _ => return Err(undefined),
                    };
                    self.set(bus, r(op & 7), x);
                }
                // POP, the registers and PC from ascending addresses.
                0b1100 | 0b1101 => {
                    let list = op & 0x1ff;
                    if list == 0 {
                        return Err(undefined);
                    }
                    let mut address = self.read(bus, A, SP);
                    for reg in (0..8).filter(|i| op & (1 << i) != 0) {
                        let x = self.load(bus, address, 4, true)?;
                        self.set(bus, reg, x);
                        address = address.wrapping_add(4);
                    }
                    let mut target = None;
                    if op & (1 << 8) != 0 {
                        target = Some(self.load(bus, address, 4, true)?);
                        address = address.wrapping_add(4);
                    }
                    self.set(bus, SP, address);
                    if let Some(target) = target {
                        next = interwork(target)?;
                    }
                }
                // BKPT: a debug event.
                0b1110 => return Err(Stop::Unsupported(pc, op)),
                // Hints: NOP, YIELD, WFE, WFI, SEV, and the unallocated ones, which run as NOP.
                // IT is handled before.
                0b1111 if op & 0xf == 0 => {}
                _ => return Err(undefined),
            },
            // STM, LDM.
            0b11000 | 0b11001 => {
                let n = r((op >> 8) & 7);
                let list = op & 0xff;
                if list == 0 {
                    return Err(undefined);
                }
                let load = op & (1 << 11) != 0;
                let mut address = self.read(bus, A, n);
                for reg in (0..8).filter(|i| list & (1 << i) != 0) {
                    if load {
                        let x = self.load(bus, address, 4, true)?;
                        self.set(bus, reg, x);
                    } else {
                        let value = self.read(bus, B, reg);
                        self.store(bus, address, 4, value, true)?;
                    }
                    address = address.wrapping_add(4);
                }
                if !(load && list & (1 << n) != 0) {
                    self.set(bus, n, address);
                }
            }
            // Conditional branch, and the undefined and supervisor calls.
            0b11010 | 0b11011 => {
                let cond = (op >> 8) & 15;
                match cond {
                    14 => return Err(undefined),
                    15 => return Err(Stop::Unsupported(pc, op)),
                    _ if in_it => return Err(undefined),
                    _ => {}
                }
                if self.decide(bus, cond) {
                    next = pcv.wrapping_add(sign_extend(op & 0xff, 8) << 1);
                }
            }
            0b11100 => next = pcv.wrapping_add(sign_extend(op & 0x7ff, 11) << 1),
            _ => return Err(undefined),
        }
        Ok(next)
    }

    /// A 32-bit instruction. Returns the address of the next one.
    fn wide(
        &mut self,
        bus: &mut Bus,
        pc: u32,
        hw1: u32,
        hw2: u32,
        in_it: bool,
    ) -> Result<u32, Stop> {
        let undefined = Stop::Undefined(pc, (hw1 << 16) | hw2);
        let next = pc.wrapping_add(4);
        if !self.arch.thumb2 {
            // ARMv6-M: BL, the barriers, MSR, MRS and UDF, all among the branches and the
            // miscellaneous control.
            if hw1 >> 11 == 0b11110 && hw2 & 0x8000 != 0 {
                return self.control(bus, pc, hw1, hw2, in_it);
            }
            return Err(undefined);
        }
        let op1 = (hw1 >> 11) & 3;
        let op2 = (hw1 >> 4) & 0x7f;
        match op1 {
            0b01 => {
                if op2 & 0b110_0100 == 0 {
                    self.multiple(bus, pc, hw1, hw2)
                } else if op2 & 0b110_0100 == 0b000_0100 {
                    self.dual(bus, pc, hw1, hw2)
                } else if op2 & 0b110_0000 == 0b010_0000 {
                    self.dp_shifted(bus, pc, hw1, hw2).map(|()| next)
                } else {
                    // The coprocessor and floating point.
                    Err(Stop::Unsupported(pc, (hw1 << 16) | hw2))
                }
            }
            0b10 => {
                if hw2 & 0x8000 != 0 {
                    self.control(bus, pc, hw1, hw2, in_it)
                } else if op2 & 0b010_0000 == 0 {
                    self.dp_modified(bus, pc, hw1, hw2).map(|()| next)
                } else {
                    self.dp_plain(bus, pc, hw1, hw2).map(|()| next)
                }
            }
            _ => {
                if op2 & 0b111_0001 == 0 || op2 & 0b110_0001 == 1 && op2 & 0b110 != 0b110 {
                    // Stores, and the loads of bytes, halfwords and words.
                    self.single(bus, pc, hw1, hw2)
                } else if op2 & 0b111_0000 == 0b010_0000 {
                    self.dp_register(bus, pc, hw1, hw2).map(|()| next)
                } else if op2 & 0b111_1000 == 0b011_0000 {
                    self.multiply(bus, pc, hw1, hw2).map(|()| next)
                } else if op2 & 0b111_1000 == 0b011_1000 {
                    self.long_multiply(bus, pc, hw1, hw2).map(|()| next)
                } else if op2 & 0b100_0000 != 0 {
                    Err(Stop::Unsupported(pc, (hw1 << 16) | hw2))
                } else {
                    Err(undefined)
                }
            }
        }
    }

    /// Branches and miscellaneous control: B, BL, MSR, MRS, the hints and the barriers.
    fn control(
        &mut self,
        bus: &mut Bus,
        pc: u32,
        hw1: u32,
        hw2: u32,
        in_it: bool,
    ) -> Result<u32, Stop> {
        let undefined = Stop::Undefined(pc, (hw1 << 16) | hw2);
        let next = pc.wrapping_add(4);
        let v6 = !self.arch.thumb2;
        let op1 = (hw2 >> 12) & 7;
        let op = (hw1 >> 4) & 0x7f;
        let s = (hw1 >> 10) & 1;
        let (j1, j2) = ((hw2 >> 13) & 1, (hw2 >> 11) & 1);
        let long = || {
            let (i1, i2) = (!(j1 ^ s) & 1, !(j2 ^ s) & 1);
            let imm =
                (s << 24) | (i1 << 23) | (i2 << 22) | ((hw1 & 0x3ff) << 12) | ((hw2 & 0x7ff) << 1);
            next.wrapping_add(sign_extend(imm, 25))
        };
        match op1 & 0b101 {
            // BL.
            0b101 => {
                self.set(bus, LR, next | 1);
                return Ok(long());
            }
            // B, encoding T4.
            0b001 if !v6 => return Ok(long()),
            0b000 => {}
            _ => return Err(undefined),
        }
        if op1 == 0b010 && op == 0x7f {
            // UDF.
            return Err(undefined);
        }
        if op & 0b011_1000 != 0b011_1000 {
            // B with a condition, encoding T3.
            if v6 || in_it {
                return Err(undefined);
            }
            let cond = (hw1 >> 6) & 15;
            let imm =
                (s << 20) | (j2 << 19) | (j1 << 18) | ((hw1 & 0x3f) << 12) | ((hw2 & 0x7ff) << 1);
            return Ok(if self.decide(bus, cond) {
                next.wrapping_add(sign_extend(imm, 21))
            } else {
                next
            });
        }
        match op {
            // MSR to the flags, APSR_nzcvq and APSR_g.
            0b011_1000 | 0b011_1001 => {
                let (sysm, mask) = (hw2 & 0xff, (hw2 >> 10) & 3);
                if sysm >= 4 {
                    return Err(Stop::Unsupported(pc, (hw1 << 16) | hw2));
                }
                if mask == 0 || mask & 1 != 0 && !self.arch.dsp {
                    return Err(undefined);
                }
                let x = self.read(bus, A, (hw1 & 15) as usize);
                if mask & 2 != 0 {
                    self.n = x >> 31 != 0;
                    self.z = (x >> 30) & 1 != 0;
                    self.c = (x >> 29) & 1 != 0;
                    self.v = (x >> 28) & 1 != 0;
                    self.q = (x >> 27) & 1 != 0;
                }
                if mask & 1 != 0 {
                    self.ge = (x >> 16) & 15;
                }
                Ok(next)
            }
            // NOP, YIELD, WFE, WFI, SEV and DBG, 32 bits wide.
            0b011_1010 if !v6 => Ok(next),
            // CLREX, DSB, DMB, ISB.
            0b011_1011 => match (hw2 >> 4) & 15 {
                2 if !v6 => {
                    self.exclusive = false;
                    Ok(next)
                }
                4..=6 => Ok(next),
                _ => Err(undefined),
            },
            // MRS from the flags, APSR and its kin, which read 0 in the other fields in Thread
            // mode.
            0b011_1110 | 0b011_1111 => {
                if hw2 & 0x8000 == 0 || hw2 & 0xff >= 4 {
                    return Err(Stop::Unsupported(pc, (hw1 << 16) | hw2));
                }
                let d = ((hw2 >> 8) & 15) as usize;
                if bad(d) {
                    return Err(undefined);
                }
                let x = self.apsr();
                self.set(bus, d, x);
                Ok(next)
            }
            _ => Err(undefined),
        }
    }

    /// Data processing with a modified immediate.
    fn dp_modified(&mut self, bus: &mut Bus, pc: u32, hw1: u32, hw2: u32) -> Result<(), Stop> {
        let undefined = Stop::Undefined(pc, (hw1 << 16) | hw2);
        let op = (hw1 >> 5) & 15;
        let s = hw1 & (1 << 4) != 0;
        let n = (hw1 & 15) as usize;
        let d = ((hw2 >> 8) & 15) as usize;
        let imm12 = (((hw1 >> 10) & 1) << 11) | (((hw2 >> 12) & 7) << 8) | (hw2 & 0xff);
        let (imm, carry) = expand_imm(imm12, self.c);
        // A compare when the destination is PC and the flags are set, which writes no register.
        let compare = d == PC && s;
        if d == PC && !s || n == PC && !matches!(op, 0b0010 | 0b0011) {
            return Err(undefined);
        }
        // Rn, but not in MOV and MVN, whose Rn is PC.
        let rn = if n == PC { 0 } else { self.read(bus, A, n) };
        match op {
            // AND, TST, BIC, ORR, MOV, ORN, MVN, EOR, TEQ.
            0b0000..=0b0100 => {
                let x = match op {
                    0b0000 => rn & imm,
                    0b0001 => rn & !imm,
                    0b0010 if n == PC => imm,
                    0b0010 => rn | imm,
                    0b0011 if n == PC => !imm,
                    0b0011 => rn | !imm,
                    _ => rn ^ imm,
                };
                if compare && !matches!(op, 0b0000 | 0b0100) {
                    return Err(undefined);
                }
                if !compare {
                    self.set(bus, d, x);
                }
                if s {
                    self.nz(x);
                    self.c = carry;
                }
            }
            // ADD, CMN, ADC, SBC, SUB, CMP, RSB.
            0b1000 | 0b1010 | 0b1011 | 0b1101 | 0b1110 => {
                let (x, c, v) = match op {
                    0b1000 => add_with_carry(rn, imm, false),
                    0b1010 => add_with_carry(rn, imm, self.c),
                    0b1011 => add_with_carry(rn, !imm, self.c),
                    0b1101 => add_with_carry(rn, !imm, true),
                    _ => add_with_carry(!rn, imm, true),
                };
                if compare && !matches!(op, 0b1000 | 0b1101) {
                    return Err(undefined);
                }
                if !compare {
                    self.set(bus, d, x);
                }
                if s {
                    self.flags(x, c, v);
                }
            }
            _ => return Err(undefined),
        }
        Ok(())
    }

    /// Data processing with a plain binary immediate: ADDW, SUBW, ADR, MOVW, MOVT, the
    /// saturations and the bit fields.
    fn dp_plain(&mut self, bus: &mut Bus, pc: u32, hw1: u32, hw2: u32) -> Result<(), Stop> {
        let undefined = Stop::Undefined(pc, (hw1 << 16) | hw2);
        let op = (hw1 >> 4) & 31;
        let n = (hw1 & 15) as usize;
        let d = ((hw2 >> 8) & 15) as usize;
        let (i, imm3, imm8) = ((hw1 >> 10) & 1, (hw2 >> 12) & 7, hw2 & 0xff);
        let imm12 = (i << 11) | (imm3 << 8) | imm8;
        let imm16 = ((hw1 & 15) << 12) | imm12;
        // The shift amount or the lowest bit of a field, and the last field of the instruction.
        let imm5 = (imm3 << 2) | ((hw2 >> 6) & 3);
        let last = hw2 & 31;
        if d == PC || hw2 & (1 << 5) != 0 && op & 0b10001 == 0b10000 {
            return Err(undefined);
        }
        // Rn, but not in MOVW and MOVT, whose Rn field is a part of the immediate, nor where it is
        // PC, in ADR and BFC.
        let rn = if n == PC || matches!(op, 0b00100 | 0b01100) {
            0
        } else {
            self.read(bus, A, n)
        };
        let align = pc.wrapping_add(4) & !3;
        let x = match op {
            0b00000 if n == PC => align.wrapping_add(imm12),
            0b00000 => rn.wrapping_add(imm12),
            0b01010 if n == PC => align.wrapping_sub(imm12),
            0b01010 => rn.wrapping_sub(imm12),
            0b00100 => imm16,
            0b01100 => (self.read(bus, B, d) & 0xffff) | (imm16 << 16),
            _ if n == PC && op != 0b10110 => return Err(undefined),
            // SSAT16 and USAT16, without a shift.
            0b10010 | 0b11010 if imm5 == 0 => {
                if !self.arch.dsp || hw2 & 0xf0 != 0 {
                    return Err(undefined);
                }
                let bits = hw2 & 15;
                let lane = |v: i64| {
                    if op == 0b10010 {
                        signed_saturate(v, bits + 1)
                    } else {
                        unsigned_saturate(v, bits)
                    }
                };
                let (lo, q1) = lane(half(rn, false));
                let (hi, q2) = lane(half(rn, true));
                self.q |= q1 || q2;
                (hi << 16) | (lo & 0xffff)
            }
            // SSAT and USAT, after a shift left or an arithmetic shift right.
            0b10000 | 0b10010 | 0b11000 | 0b11010 => {
                let kind = if op & 2 != 0 { 2 } else { 0 };
                let operand = i64::from(shift_imm(kind, imm5, rn, self.c).0 as i32);
                let (x, saturated) = if op & 0b01000 == 0 {
                    signed_saturate(operand, last + 1)
                } else {
                    unsigned_saturate(operand, last)
                };
                self.q |= saturated;
                x
            }
            // SBFX, UBFX.
            0b10100 | 0b11100 => {
                let width = last + 1;
                if imm5 + width > 32 {
                    return Err(undefined);
                }
                let field = (rn >> imm5) & low(width);
                if op == 0b10100 {
                    sign_extend(field, width)
                } else {
                    field
                }
            }
            // BFI, and BFC without a source.
            0b10110 => {
                if last < imm5 {
                    return Err(undefined);
                }
                let mask = low(last - imm5 + 1) << imm5;
                let source = if n == PC { 0 } else { rn };
                (self.read(bus, B, d) & !mask) | ((source << imm5) & mask)
            }
            _ => return Err(undefined),
        };
        self.set(bus, d, x);
        Ok(())
    }

    /// Data processing with a register shifted by an immediate, and PKHBT, PKHTB.
    fn dp_shifted(&mut self, bus: &mut Bus, pc: u32, hw1: u32, hw2: u32) -> Result<(), Stop> {
        let undefined = Stop::Undefined(pc, (hw1 << 16) | hw2);
        let op = (hw1 >> 5) & 15;
        let s = hw1 & (1 << 4) != 0;
        let n = (hw1 & 15) as usize;
        let d = ((hw2 >> 8) & 15) as usize;
        let m = (hw2 & 15) as usize;
        let imm5 = (((hw2 >> 12) & 7) << 2) | ((hw2 >> 6) & 3);
        let kind = (hw2 >> 4) & 3;
        let compare = d == PC && s;
        if hw2 & 0x8000 != 0
            || m == PC
            || d == PC && !s
            || n == PC && !matches!(op, 0b0010 | 0b0011)
        {
            return Err(undefined);
        }
        // Rn, but not in MOV and MVN, whose Rn is PC, then Rm.
        let rn = if n == PC { 0 } else { self.read(bus, A, n) };
        let (shifted, carry) = shift_imm(kind, imm5, self.read(bus, B, m), self.c);
        match op {
            0b0000..=0b0100 => {
                let x = match op {
                    0b0000 => rn & shifted,
                    0b0001 => rn & !shifted,
                    0b0010 if n == PC => shifted,
                    0b0010 => rn | shifted,
                    0b0011 if n == PC => !shifted,
                    0b0011 => rn | !shifted,
                    _ => rn ^ shifted,
                };
                if compare && !matches!(op, 0b0000 | 0b0100) {
                    return Err(undefined);
                }
                if !compare {
                    self.set(bus, d, x);
                }
                if s {
                    self.nz(x);
                    self.c = carry;
                }
            }
            // PKHBT, PKHTB.
            0b0110 => {
                if !self.arch.dsp || s || kind & 1 != 0 {
                    return Err(undefined);
                }
                let x = if kind == 2 {
                    (rn & 0xffff_0000) | (shifted & 0xffff)
                } else {
                    (shifted & 0xffff_0000) | (rn & 0xffff)
                };
                self.set(bus, d, x);
            }
            0b1000 | 0b1010 | 0b1011 | 0b1101 | 0b1110 => {
                let (x, c, v) = match op {
                    0b1000 => add_with_carry(rn, shifted, false),
                    0b1010 => add_with_carry(rn, shifted, self.c),
                    0b1011 => add_with_carry(rn, !shifted, self.c),
                    0b1101 => add_with_carry(rn, !shifted, true),
                    _ => add_with_carry(!rn, shifted, true),
                };
                if compare && !matches!(op, 0b1000 | 0b1101) {
                    return Err(undefined);
                }
                if !compare {
                    self.set(bus, d, x);
                }
                if s {
                    self.flags(x, c, v);
                }
            }
            _ => return Err(undefined),
        }
        Ok(())
    }

    /// Data processing on registers: the shifts by a register, the extensions, the parallel
    /// additions and subtractions, and REV, RBIT, CLZ, SEL and the saturating additions.
    fn dp_register(&mut self, bus: &mut Bus, pc: u32, hw1: u32, hw2: u32) -> Result<(), Stop> {
        let undefined = Stop::Undefined(pc, (hw1 << 16) | hw2);
        let op1 = (hw1 >> 4) & 15;
        let op2 = (hw2 >> 4) & 15;
        let n = (hw1 & 15) as usize;
        let d = ((hw2 >> 8) & 15) as usize;
        let m = (hw2 & 15) as usize;
        if hw2 & 0xf000 != 0xf000 || d == PC || m == PC || d == SP || m == SP {
            return Err(undefined);
        }
        // Rn and Rm, but Rm alone in REV, REV16, RBIT, REVSH and CLZ, whose Rn field repeats it,
        // and in the extensions without an addition, whose Rn is PC.
        let misc = op1 & 0b1100 == 0b1000 && op2 & 0b1100 == 0b1000;
        let rn = if n == PC || misc && matches!(op1 & 3, 1 | 3) {
            self.r[n]
        } else {
            self.read(bus, A, n)
        };
        let rm = self.read(bus, B, m);
        let dsp = self.arch.dsp;
        let x = if op1 & 8 == 0 && op2 == 0 {
            // LSL, LSR, ASR, ROR by a register.
            if n == PC || n == SP {
                return Err(undefined);
            }
            let (x, carry) = shift_register((op1 >> 1) & 3, rn, rm, self.c);
            if op1 & 1 != 0 {
                self.nz(x);
                self.c = carry;
            }
            x
        } else if op1 & 8 == 0 && op2 & 8 != 0 {
            // The extensions, with an addition when Rn is not PC.
            if op1 > 5 || n == SP || op2 & 4 != 0 {
                return Err(undefined);
            }
            let add = n != PC;
            if (add || op1 == 2 || op1 == 3) && !dsp {
                return Err(undefined);
            }
            let rotated = rm.rotate_right(((hw2 >> 4) & 3) * 8);
            let base = if add { rn } else { 0 };
            match op1 {
                0 => base.wrapping_add(sign_extend(rotated & 0xffff, 16)),
                1 => base.wrapping_add(rotated & 0xffff),
                4 => base.wrapping_add(sign_extend(rotated & 0xff, 8)),
                5 => base.wrapping_add(rotated & 0xff),
                _ => {
                    let extend = |b: u32| if op1 == 2 { sign_extend(b, 8) } else { b };
                    let lo = (base & 0xffff).wrapping_add(extend(rotated & 0xff));
                    let hi = (base >> 16).wrapping_add(extend((rotated >> 16) & 0xff));
                    (hi << 16) | (lo & 0xffff)
                }
            }
        } else if n == PC || n == SP {
            return Err(undefined);
        } else if op1 & 0b1100 == 0b1000 && op2 & 0b1100 == 0b1000 {
            // The miscellaneous operations.
            match (op1 & 3, op2 & 3) {
                (0, k) => {
                    // QADD, QDADD, QSUB, QDSUB: Rm plus or minus Rn, doubled for QD.
                    if !dsp {
                        return Err(undefined);
                    }
                    let (operand, q1) = if k & 1 != 0 {
                        signed_saturate(2 * i64::from(rn as i32), 32)
                    } else {
                        (rn, false)
                    };
                    let sum = if k & 2 != 0 {
                        i64::from(rm as i32) - i64::from(operand as i32)
                    } else {
                        i64::from(rm as i32) + i64::from(operand as i32)
                    };
                    let (x, q2) = signed_saturate(sum, 32);
                    self.q |= q1 || q2;
                    x
                }
                (1, k) => {
                    if n != m {
                        return Err(undefined);
                    }
                    match k {
                        0 => rm.swap_bytes(),
                        1 => ((rm & 0x00ff_00ff) << 8) | ((rm >> 8) & 0x00ff_00ff),
                        2 => rm.reverse_bits(),
                        _ => sign_extend(u32::from((rm as u16).swap_bytes()), 16),
                    }
                }
                (2, 0) if dsp => (0..4).fold(0, |acc, i| {
                    let from = if self.ge & (1 << i) != 0 { rn } else { rm };
                    acc | (from & (0xff << (8 * i)))
                }),
                (3, 0) if n == m => rm.leading_zeros(),
                _ => return Err(undefined),
            }
        } else if op1 & 8 != 0 && op2 & 8 == 0 {
            // The parallel additions and subtractions, signed and unsigned.
            if !dsp {
                return Err(undefined);
            }
            self.parallel(op1 & 7, op2, rn, rm).ok_or(undefined)?
        } else {
            return Err(undefined);
        };
        self.set(bus, d, x);
        Ok(())
    }

    /// A parallel addition or subtraction: `op` the operation (hw1[6:4]), `kind` its sign and
    /// mode (hw2[6:4]): plain with the GE flags, saturating, or halving.
    fn parallel(&mut self, op: u32, kind: u32, a: u32, b: u32) -> Option<u32> {
        let unsigned = kind & 4 != 0;
        let mode = kind & 3;
        if mode == 3 {
            return None;
        }
        // The lanes and, for each, which lane of `b` it takes and whether it adds.
        let (bits, lanes): (u32, &[(usize, bool)]) = match op {
            0b001 => (16, &[(0, true), (1, true)]),
            0b010 => (16, &[(1, false), (0, true)]),
            0b110 => (16, &[(1, true), (0, false)]),
            0b101 => (16, &[(0, false), (1, false)]),
            0b000 => (8, &[(0, true), (1, true), (2, true), (3, true)]),
            0b100 => (8, &[(0, false), (1, false), (2, false), (3, false)]),
            _ => return None,
        };
        let lane = |x: u32, i: usize| {
            let v = (x >> (bits * i as u32)) & low(bits);
            if unsigned {
                i64::from(v)
            } else {
                i64::from(sign_extend(v, bits) as i32)
            }
        };
        let mut result = 0u32;
        let mut ge = 0u32;
        for (i, &(j, add)) in lanes.iter().enumerate() {
            let v = if add {
                lane(a, i) + lane(b, j)
            } else {
                lane(a, i) - lane(b, j)
            };
            let x = match mode {
                0 => {
                    let set = if unsigned && add {
                        v >= 1 << bits
                    } else {
                        v >= 0
                    };
                    if set {
                        ge |= low(bits / 8) << (i as u32 * bits / 8);
                    }
                    v as u32
                }
                1 if unsigned => unsigned_saturate(v, bits).0,
                1 => signed_saturate(v, bits).0,
                _ => (v >> 1) as u32,
            };
            result |= (x & low(bits)) << (bits * i as u32);
        }
        if mode == 0 {
            self.ge = ge;
        }
        Some(result)
    }

    /// The multiplications and multiply-accumulates to 32 bits, and USAD8.
    fn multiply(&mut self, bus: &mut Bus, pc: u32, hw1: u32, hw2: u32) -> Result<(), Stop> {
        let undefined = Stop::Undefined(pc, (hw1 << 16) | hw2);
        let op1 = (hw1 >> 4) & 7;
        let op2 = (hw2 >> 4) & 3;
        let n = (hw1 & 15) as usize;
        let a = ((hw2 >> 12) & 15) as usize;
        let d = ((hw2 >> 8) & 15) as usize;
        let m = (hw2 & 15) as usize;
        if hw2 & 0xc0 != 0 || [n, d, m].iter().any(|&r| bad(r)) || a == SP {
            return Err(undefined);
        }
        if op1 != 0 && !self.arch.dsp {
            return Err(undefined);
        }
        let rn = self.read(bus, A, n);
        let rm = self.read(bus, B, m);
        let accumulate = a != PC;
        let ra = if accumulate { self.read(bus, B, a) } else { 0 };
        let sra = i64::from(ra as i32);
        let wide = |x: u32| i64::from(x as i32);
        let mut overflow = false;
        let x = match (op1, op2) {
            (0, 0) => rn.wrapping_mul(rm).wrapping_add(ra),
            (0, 1) if accumulate => ra.wrapping_sub(rn.wrapping_mul(rm)),
            // SMUL<x><y>, SMLA<x><y>.
            (1, k) => {
                let product = half(rn, k & 2 != 0) * half(rm, k & 1 != 0);
                let result = product + sra;
                overflow = accumulate && result != i64::from(result as i32);
                result as u32
            }
            // SMUAD, SMLAD, SMUSD, SMLSD, with the halves of Rm swapped for X.
            (2 | 4, 0 | 1) => {
                let operand = if op2 & 1 != 0 {
                    rm.rotate_right(16)
                } else {
                    rm
                };
                let p1 = half(rn, false) * half(operand, false);
                let p2 = half(rn, true) * half(operand, true);
                let result = if op1 == 2 { p1 + p2 } else { p1 - p2 } + sra;
                overflow = result != i64::from(result as i32);
                result as u32
            }
            // SMULW<y>, SMLAW<y>.
            (3, 0 | 1) => {
                let result = wide(rn) * half(rm, op2 & 1 != 0) + (sra << 16);
                let x = result >> 16;
                overflow = accumulate && x != i64::from(x as i32);
                x as u32
            }
            // SMMUL, SMMLA, SMMLS, rounded for R.
            (5 | 6, 0 | 1) => {
                if op1 == 6 && !accumulate {
                    return Err(undefined);
                }
                let product = wide(rn).wrapping_mul(wide(rm));
                let base = sra << 32;
                let mut result = if op1 == 5 {
                    base.wrapping_add(product)
                } else {
                    base.wrapping_sub(product)
                };
                if op2 & 1 != 0 {
                    result = result.wrapping_add(0x8000_0000);
                }
                (result >> 32) as u32
            }
            // USAD8, USADA8.
            (7, 0) => (0..4).fold(ra, |acc, i| {
                let (x, y) = ((rn >> (8 * i)) & 0xff, (rm >> (8 * i)) & 0xff);
                acc.wrapping_add(x.abs_diff(y))
            }),
            _ => return Err(undefined),
        };
        self.q |= overflow;
        self.set(bus, d, x);
        Ok(())
    }

    /// The long multiplications and multiply-accumulates, and the divisions.
    fn long_multiply(&mut self, bus: &mut Bus, pc: u32, hw1: u32, hw2: u32) -> Result<(), Stop> {
        let undefined = Stop::Undefined(pc, (hw1 << 16) | hw2);
        let op1 = (hw1 >> 4) & 7;
        let op2 = (hw2 >> 4) & 15;
        let n = (hw1 & 15) as usize;
        let lo = ((hw2 >> 12) & 15) as usize;
        let hi = ((hw2 >> 8) & 15) as usize;
        let m = (hw2 & 15) as usize;
        if bad(n) || bad(m) || bad(hi) {
            return Err(undefined);
        }
        let rn = self.read(bus, A, n);
        let rm = self.read(bus, B, m);
        if op2 == 15 && (op1 == 1 || op1 == 3) {
            // SDIV, UDIV: a division by zero gives zero, as without DIV_0_TRP.
            if lo != PC {
                return Err(undefined);
            }
            let x = match (op1, rm) {
                (_, 0) => 0,
                (1, _) => (rn as i32).wrapping_div(rm as i32) as u32,
                _ => rn / rm,
            };
            self.set(bus, hi, x);
            return Ok(());
        }
        if bad(lo) || lo == hi {
            return Err(undefined);
        }
        // The accumulating forms read RdLo and RdHi, SMULL and UMULL neither.
        let accumulator = if op1 >= 4 {
            let low = self.read(bus, B, lo);
            (u64::from(self.read(bus, B, hi)) << 32) | u64::from(low)
        } else {
            0
        };
        let signed = |x: u32| i64::from(x as i32);
        let dsp = self.arch.dsp;
        let result: u64 = match (op1, op2) {
            (0, 0) => signed(rn).wrapping_mul(signed(rm)) as u64,
            (2, 0) => u64::from(rn) * u64::from(rm),
            (4, 0) => (signed(rn).wrapping_mul(signed(rm)) as u64).wrapping_add(accumulator),
            (4, 8..=11) if dsp => {
                let product = half(rn, op2 & 2 != 0) * half(rm, op2 & 1 != 0);
                (product as u64).wrapping_add(accumulator)
            }
            (4 | 5, 12 | 13) if dsp => {
                let operand = if op2 & 1 != 0 {
                    rm.rotate_right(16)
                } else {
                    rm
                };
                let p1 = half(rn, false) * half(operand, false);
                let p2 = half(rn, true) * half(operand, true);
                let sum = if op1 == 4 { p1 + p2 } else { p1 - p2 };
                (sum as u64).wrapping_add(accumulator)
            }
            (6, 0) => (u64::from(rn) * u64::from(rm)).wrapping_add(accumulator),
            (6, 6) if dsp => {
                u64::from(rn) * u64::from(rm) + (accumulator & 0xffff_ffff) + (accumulator >> 32)
            }
            _ => return Err(undefined),
        };
        self.set(bus, lo, result as u32);
        self.set(bus, hi, (result >> 32) as u32);
        Ok(())
    }

    /// LDM, STM, and PUSH and POP of more than one register, 32 bits wide.
    fn multiple(&mut self, bus: &mut Bus, pc: u32, hw1: u32, hw2: u32) -> Result<u32, Stop> {
        let undefined = Stop::Undefined(pc, (hw1 << 16) | hw2);
        let op = (hw1 >> 7) & 3;
        let writeback = hw1 & (1 << 5) != 0;
        let load = hw1 & (1 << 4) != 0;
        let n = (hw1 & 15) as usize;
        let list = hw2;
        let count = list.count_ones();
        if n == PC
            || count < 2
            || list & (1 << SP) != 0
            || load && list & 0xc000 == 0xc000
            || !load && list & (1 << PC) != 0
            || writeback && list & (1 << n) != 0
        {
            return Err(undefined);
        }
        let base = self.read(bus, A, n);
        let (start, end) = match op {
            0b01 => (base, base.wrapping_add(4 * count)),
            0b10 => {
                let start = base.wrapping_sub(4 * count);
                (start, start)
            }
            // SRS and RFE: system instructions.
            _ => return Err(undefined),
        };
        let mut next = pc.wrapping_add(4);
        let mut address = start;
        for reg in (0..16).filter(|i| list & (1 << i) != 0) {
            if load {
                let x = self.load(bus, address, 4, true)?;
                if reg == PC {
                    next = interwork(x)?;
                } else {
                    self.set(bus, reg, x);
                }
            } else {
                let value = self.read(bus, B, reg);
                self.store(bus, address, 4, value, true)?;
            }
            address = address.wrapping_add(4);
        }
        if writeback {
            self.set(bus, n, end);
        }
        Ok(next)
    }

    /// LDRD, STRD, the exclusive loads and stores, TBB and TBH, and the load-acquire and
    /// store-release instructions of ARMv8-M.
    fn dual(&mut self, bus: &mut Bus, pc: u32, hw1: u32, hw2: u32) -> Result<u32, Stop> {
        let undefined = Stop::Undefined(pc, (hw1 << 16) | hw2);
        let next = pc.wrapping_add(4);
        let op1 = (hw1 >> 7) & 3;
        let op2 = (hw1 >> 4) & 3;
        let n = (hw1 & 15) as usize;
        let t = ((hw2 >> 12) & 15) as usize;
        let t2 = ((hw2 >> 8) & 15) as usize;
        let op3 = (hw2 >> 4) & 15;
        if op1 & 2 == 0 && op2 & 2 == 0 {
            if n == PC && !(op1 == 1 && op2 == 1 && op3 < 2) {
                return Err(undefined);
            }
            let base = if n == PC { 0 } else { self.read(bus, A, n) };
            match (op1, op2) {
                // STREX, LDREX, with an offset of words.
                (0, 0) => {
                    let address = base.wrapping_add((hw2 & 0xff) << 2);
                    self.exclusive_store(bus, address, 4, t, t2)?;
                }
                (0, _) => {
                    if bad(t) || t2 != PC {
                        return Err(undefined);
                    }
                    let address = base.wrapping_add((hw2 & 0xff) << 2);
                    let x = self.load(bus, address, 4, true)?;
                    self.set(bus, t, x);
                    self.exclusive = true;
                }
                // TBB, TBH.
                (1, 1) if op3 < 2 => {
                    let index = self.read(bus, B, m_of(hw2));
                    let table = if n == PC { next } else { base };
                    let entry = if op3 == 0 {
                        self.load(bus, table.wrapping_add(index), 1, false)?
                    } else {
                        self.load(bus, table.wrapping_add(index << 1), 2, false)?
                    };
                    return Ok(next.wrapping_add(entry << 1));
                }
                (1, k) => {
                    let load = k == 1;
                    // Byte and halfword exclusives, and from ARMv8-M load-acquire and
                    // store-release, plain or exclusive.
                    let (width, exclusive) = match op3 {
                        4 => (1, true),
                        5 => (2, true),
                        8 if self.arch.v8 => (1, false),
                        9 if self.arch.v8 => (2, false),
                        10 if self.arch.v8 => (4, false),
                        12 if self.arch.v8 => (1, true),
                        13 if self.arch.v8 => (2, true),
                        14 if self.arch.v8 => (4, true),
                        _ => return Err(undefined),
                    };
                    if bad(t) || t2 != PC || (load || !exclusive) && hw2 & 15 != 15 {
                        return Err(undefined);
                    }
                    if load {
                        let x = self.load(bus, base, width, true)?;
                        self.set(bus, t, x);
                        if exclusive {
                            self.exclusive = true;
                        }
                    } else if exclusive {
                        self.exclusive_store(bus, base, width, t, m_of(hw2))?;
                    } else {
                        let value = self.read(bus, B, t);
                        self.store(bus, base, width, value, true)?;
                    }
                }
                _ => return Err(undefined),
            }
            return Ok(next);
        }
        // LDRD, STRD: P, U, W and L from op1 and op2.
        let (p, u, w, l) = (op1 & 2 != 0, op1 & 1 != 0, op2 & 2 != 0, op2 & 1 != 0);
        if bad(t) || bad(t2) || l && t == t2 || w && (n == t || n == t2) || n == PC && (!l || w) {
            return Err(undefined);
        }
        let base = if n == PC {
            next & !3
        } else {
            self.read(bus, A, n)
        };
        let imm = (hw2 & 0xff) << 2;
        let offset = if u {
            base.wrapping_add(imm)
        } else {
            base.wrapping_sub(imm)
        };
        let address = if p { offset } else { base };
        if l {
            let x = self.load(bus, address, 4, true)?;
            let y = self.load(bus, address.wrapping_add(4), 4, true)?;
            if w {
                self.set(bus, n, offset);
            }
            self.set(bus, t, x);
            self.set(bus, t2, y);
        } else {
            let value = self.read(bus, B, t);
            self.store(bus, address, 4, value, true)?;
            let value = self.read(bus, B, t2);
            self.store(bus, address.wrapping_add(4), 4, value, true)?;
            if w {
                self.set(bus, n, offset);
            }
        }
        Ok(next)
    }

    /// An exclusive store of register `t`, its status in register `d`: 0 and the store if the
    /// monitor is open, 1 and no store otherwise. Either closes the monitor.
    fn exclusive_store(
        &mut self,
        bus: &mut Bus,
        address: u32,
        width: u32,
        t: usize,
        d: usize,
    ) -> Result<(), Stop> {
        if bad(t) || bad(d) || d == t {
            return Err(Stop::Undefined(self.r[PC], 0));
        }
        if !address.is_multiple_of(width) {
            return Err(Stop::Alignment(address));
        }
        let status = if self.exclusive {
            let value = self.read(bus, B, t);
            self.store(bus, address, width, value, true)?;
            0
        } else {
            1
        };
        self.exclusive = false;
        self.set(bus, d, status);
        Ok(())
    }

    /// The loads and stores of one register, 32 bits wide, and the preloads.
    fn single(&mut self, bus: &mut Bus, pc: u32, hw1: u32, hw2: u32) -> Result<u32, Stop> {
        let undefined = Stop::Undefined(pc, (hw1 << 16) | hw2);
        let mut next = pc.wrapping_add(4);
        let n = (hw1 & 15) as usize;
        let t = ((hw2 >> 12) & 15) as usize;
        let load = hw1 & (1 << 4) != 0;
        let signed = hw1 & (1 << 8) != 0;
        let imm12_form = hw1 & (1 << 7) != 0;
        let width = match (hw1 >> 5) & 3 {
            0 => 1,
            1 => 2,
            2 if !signed => 4,
            _ => return Err(undefined),
        };
        if !load && (signed || n == PC) {
            return Err(undefined);
        }
        let mut writeback = None;
        let address = if n == PC {
            // From a literal, relative to PC aligned to 4, the offset added for U.
            let align = next & !3;
            if imm12_form {
                align.wrapping_add(hw2 & 0xfff)
            } else {
                align.wrapping_sub(hw2 & 0xfff)
            }
        } else if imm12_form {
            self.read(bus, A, n).wrapping_add(hw2 & 0xfff)
        } else {
            let op2 = (hw2 >> 6) & 63;
            if op2 == 0 {
                let m = m_of(hw2);
                if bad(m) {
                    return Err(undefined);
                }
                let base = self.read(bus, A, n);
                base.wrapping_add(self.read(bus, B, m) << ((hw2 >> 4) & 3))
            } else if op2 & 0b10_0100 == 0b10_0100 || op2 & 0b11_1100 == 0b11_0000 {
                let (p, u, w) = (
                    hw2 & (1 << 10) != 0,
                    hw2 & (1 << 9) != 0,
                    hw2 & (1 << 8) != 0,
                );
                let imm8 = hw2 & 0xff;
                let base = self.read(bus, A, n);
                let offset = if u {
                    base.wrapping_add(imm8)
                } else {
                    base.wrapping_sub(imm8)
                };
                if w {
                    if n == t {
                        return Err(undefined);
                    }
                    writeback = Some(offset);
                }
                if p { offset } else { base }
            } else if op2 & 0b11_1100 == 0b11_1000 {
                // The unprivileged LDRT and STRT, which run as the others in Thread mode.
                self.read(bus, A, n).wrapping_add(hw2 & 0xff)
            } else {
                return Err(undefined);
            }
        };
        if load {
            if t == PC && width < 4 {
                // PLD, PLI, and the hints of the halfword loads: no access.
                if writeback.is_some() {
                    return Err(undefined);
                }
                return Ok(next);
            }
            let raw = self.load(bus, address, width, false)?;
            if let Some(a) = writeback {
                self.set(bus, n, a);
            }
            if t == PC {
                next = interwork(raw)?;
            } else {
                let x = if signed {
                    sign_extend(raw, 8 * width)
                } else {
                    raw
                };
                self.set(bus, t, x);
            }
        } else {
            if t == PC {
                return Err(undefined);
            }
            let value = self.read(bus, B, t);
            self.store(bus, address, width, value, false)?;
            if let Some(a) = writeback {
                self.set(bus, n, a);
            }
        }
        Ok(next)
    }
}

/// The register in the low four bits of the second half of an instruction.
fn m_of(hw2: u32) -> usize {
    (hw2 & 15) as usize
}

/// Whether a register is SP or PC, which most 32-bit encodings do not allow where they name a
/// general register.
fn bad(reg: usize) -> bool {
    reg == SP || reg == PC
}

impl Core for Thumb {
    fn pc(&self) -> u32 {
        self.r[PC]
    }

    fn step(&mut self, bus: &mut Bus, corrupt: u32) -> Result<(), Stop> {
        let pc = self.r[PC];
        let hw1 = bus.fetch(pc)? ^ (corrupt & 0xffff);
        let wide = hw1 >> 11 >= 0b11101;
        let hw2 = if wide {
            bus.fetch(pc.wrapping_add(2))? ^ (corrupt >> 16)
        } else {
            0
        };
        let in_it = self.it & 0xf != 0;
        // IT: the conditions of the next one to four instructions.
        if !wide && hw1 & 0xff00 == 0xbf00 && hw1 & 0xf != 0 {
            let first = (hw1 >> 4) & 15;
            if !self.arch.thumb2
                || in_it
                || first == 15
                || first == 14 && (hw1 & 0xf).count_ones() != 1
            {
                return Err(Stop::Undefined(pc, hw1));
            }
            self.it = hw1 & 0xff;
            self.r[PC] = pc.wrapping_add(2);
            return Ok(());
        }
        let passed = !in_it || self.decide(bus, self.it >> 4);
        let next = if !passed {
            pc.wrapping_add(if wide { 4 } else { 2 })
        } else if wide {
            self.wide(bus, pc, hw1, hw2, in_it)?
        } else {
            self.narrow(bus, pc, hw1, in_it)?
        };
        if in_it {
            self.advance();
        }
        self.r[PC] = next;
        Ok(())
    }

    fn size(&self, bus: &Bus) -> Result<u32, Stop> {
        Ok(if bus.fetch(self.r[PC])? >> 11 >= 0b11101 {
            4
        } else {
            2
        })
    }

    fn skip(&mut self, bus: &Bus) -> Result<(), Stop> {
        let pc = self.r[PC];
        let size = self.size(bus)?;
        if self.it & 0xf != 0 {
            self.advance();
        }
        self.r[PC] = pc.wrapping_add(size);
        Ok(())
    }

    fn register(&mut self, reg: u8) -> &mut u32 {
        &mut self.r[usize::from(reg) & 15]
    }

    fn result(&self) -> u32 {
        self.r[0]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::leakage::bus::{Memory, Region};

    const V6: Arch = Arch {
        thumb2: false,
        dsp: false,
        v8: false,
    };
    const V7EM: Arch = Arch {
        thumb2: true,
        dsp: true,
        v8: false,
    };

    /// A processor and memory with `code` at 0x1000 and a stack below 0x2000_1000.
    fn machine(arch: Arch, code: &[u16]) -> (Thumb, Bus) {
        let bytes = code.iter().flat_map(|h| h.to_le_bytes()).collect();
        let bus = Bus::new(Memory {
            regions: std::vec![
                Region {
                    start: 0x1000,
                    bytes,
                    writable: false,
                },
                Region {
                    start: 0x2000_0000,
                    bytes: std::vec![0; 0x1000],
                    writable: true,
                },
            ],
        });
        (Thumb::new(arch, 0x1000, &[], 0x2000_1000, 0xffff_fff1), bus)
    }

    fn run(core: &mut Thumb, bus: &mut Bus, steps: usize) {
        for _ in 0..steps {
            bus.begin(None, None);
            core.step(bus, 0).unwrap();
        }
    }

    /// The registers that each instruction reads, in order, and onto which operand bus of the bus
    /// model: A for Rn and the base of an address, B for Rm, the data of a store and further
    /// registers, nothing for immediates. The encodings are those that LLVM assembles.
    #[test]
    fn instructions_read_their_operands_onto_their_buses() {
        use crate::leakage::Event;
        let reads = |arch: Arch, code: &[u16], small: &[usize]| {
            let (mut core, mut bus) = machine(arch, code);
            // Addresses in the RAM, and small offsets where an instruction adds two registers.
            for (i, r) in core.r[..13].iter_mut().enumerate() {
                *r = if small.contains(&i) {
                    0x10
                } else {
                    0x2000_0100 + 0x20 * i as u32
                };
            }
            bus.begin(None, None);
            core.step(&mut bus, 0).unwrap();
            bus.events
                .iter()
                .filter_map(|e| match *e {
                    Event::Read { reg, bus, .. } => Some((reg, bus)),
                    _ => None,
                })
                .collect::<std::vec::Vec<_>>()
        };
        // The code, the registers read with their buses, the architecture, and the registers
        // that hold small offsets.
        type Case = (&'static [u16], &'static [(u8, u8)], Arch, &'static [usize]);
        let cases: [Case; 26] = [
            // `adds r0, r1, r2`, `movs r0, r1`, `mvns r0, r1`, `muls r0, r1, r0`,
            // `rsbs r0, r1, #0`, `ands r0, r1`.
            (&[0x1888], &[(1, A), (2, B)], V6, &[]),
            (&[0x0008], &[(1, B)], V6, &[]),
            (&[0x43c8], &[(1, B)], V6, &[]),
            (&[0x4348], &[(1, A), (0, B)], V6, &[]),
            (&[0x4248], &[(1, A)], V6, &[]),
            (&[0x4008], &[(0, A), (1, B)], V6, &[]),
            // `str r2, [r1, #4]`, `str r3, [r1, r2]`, `push {r4, r5, lr}`, `ldr r0, [r1, #4]`.
            (&[0x604a], &[(1, A), (2, B)], V6, &[]),
            (&[0x508b], &[(1, A), (2, B), (3, B)], V6, &[2]),
            (&[0xb530], &[(13, A), (4, B), (5, B), (14, B)], V6, &[]),
            (&[0x6848], &[(1, A)], V6, &[]),
            // `cmp r0, #5`, `mov r8, r1`, `add r0, r8`, `movs r0, #5`, `uxtb r0, r1`.
            (&[0x2805], &[(0, A)], V6, &[]),
            (&[0x4688], &[(1, B)], V6, &[]),
            (&[0x4440], &[(0, A), (8, B)], V6, &[]),
            (&[0x2005], &[], V6, &[]),
            (&[0xb2c8], &[(1, B)], V6, &[]),
            // `add.w r0, r1, r2, lsl #2`, `mla r0, r1, r2, r3`, `umlal r0, r1, r2, r3`.
            (&[0xeb01, 0x0082], &[(1, A), (2, B)], V7EM, &[]),
            (&[0xfb01, 0x3002], &[(1, A), (2, B), (3, B)], V7EM, &[]),
            (
                &[0xfbe2, 0x0103],
                &[(2, A), (3, B), (0, B), (1, B)],
                V7EM,
                &[],
            ),
            // `strd r2, r3, [r1, #8]`, `clz r0, r1`, `movw r0, #0x1234`, `movt r0, #0x1234`.
            (&[0xe9c1, 0x2302], &[(1, A), (2, B), (3, B)], V7EM, &[]),
            (&[0xfab1, 0xf081], &[(1, B)], V7EM, &[]),
            (&[0xf241, 0x2034], &[], V7EM, &[]),
            (&[0xf2c1, 0x2034], &[(0, B)], V7EM, &[]),
            // `orr r0, r1, #0xff`, `mov.w r0, #0xff`, `ldr.w r0, [r1, r2, lsl #2]`,
            // `uxtab r0, r1, r2`.
            (&[0xf041, 0x00ff], &[(1, A)], V7EM, &[]),
            (&[0xf04f, 0x00ff], &[], V7EM, &[]),
            (&[0xf851, 0x0022], &[(1, A), (2, B)], V7EM, &[2]),
            (&[0xfa51, 0xf082], &[(1, A), (2, B)], V7EM, &[]),
        ];
        for (code, expected, arch, small) in cases {
            assert_eq!(reads(arch, code, small), expected, "{code:04x?}");
        }
    }

    #[test]
    fn arithmetic_and_flags() {
        // movs r0, #200 then movs r1, #100 then adds r2, r0, r1 then subs r3, r1, r0
        // then eors r1, r0
        let (mut m, mut bus) = machine(V6, &[0x20c8, 0x2164, 0x1842, 0x1a0b, 0x4041]);
        run(&mut m, &mut bus, 4);
        assert_eq!(m.r[2], 300);
        assert_eq!(m.r[3], 100u32.wrapping_sub(200));
        assert!(m.n && !m.c && !m.z, "100 - 200 borrows and is negative");
        run(&mut m, &mut bus, 1);
        assert_eq!(m.r[1], 200 ^ 100);
        assert!(
            !m.n && !m.z && !m.c,
            "EORS sets N and Z and keeps the carry"
        );
    }

    #[test]
    fn shifts_and_multiply() {
        // movs r0, #3 then lsls r1, r0, #31 then lsrs r2, r1, #30 then movs r3, #7 then muls r3, r0
        let (mut m, mut bus) = machine(V6, &[0x2003, 0x07c1, 0x0f8a, 0x2307, 0x4343]);
        run(&mut m, &mut bus, 5);
        assert_eq!(m.r[1], 0x8000_0000);
        assert_eq!(m.r[2], 2);
        assert_eq!(m.r[3], 21);
    }

    #[test]
    fn push_pop_and_memory() {
        // movs r0, #5 then movs r1, #9 then push {r0, r1} then movs r0, #0 then pop {r2, r3}
        let (mut m, mut bus) = machine(V6, &[0x2005, 0x2109, 0xb403, 0x2000, 0xbc0c]);
        run(&mut m, &mut bus, 5);
        assert_eq!((m.r[2], m.r[3]), (5, 9));
        assert_eq!(m.r[SP], 0x2000_1000);
    }

    #[test]
    fn branches() {
        // movs r0, #1 then cmp r0, #1 then beq +2 (to the movs r1, #2) then movs r1, #1
        // then movs r1, #2
        let (mut m, mut bus) = machine(V6, &[0x2001, 0x2801, 0xd000, 0x2101, 0x2102]);
        run(&mut m, &mut bus, 4);
        assert_eq!(m.r[1], 2);
    }

    #[test]
    fn branch_with_link() {
        // bl +4: f000 f802, then two nops, then the target
        let (mut m, mut bus) = machine(V6, &[0xf000, 0xf802, 0xbf00, 0xbf00, 0x2007]);
        run(&mut m, &mut bus, 2);
        assert_eq!(m.r[0], 7);
        assert_eq!(m.r[LR], 0x1005);
    }

    #[test]
    fn armv6m_has_no_thumb2() {
        // add.w r0, r1, r2 and cbz r0: undefined on ARMv6-M, run on ARMv7E-M.
        for code in [&[0xeb01, 0x0002][..], &[0xb100][..]] {
            let (mut m, mut bus) = machine(V6, code);
            bus.begin(None, None);
            assert!(matches!(m.step(&mut bus, 0), Err(Stop::Undefined(..))));
            let (mut m, mut bus) = machine(V7EM, code);
            bus.begin(None, None);
            assert!(m.step(&mut bus, 0).is_ok());
        }
    }

    #[test]
    fn armv6m_faults_on_unaligned_words() {
        // movs r0, #2 then lsls r0, r0, #28 (0x2000_0000) then adds r0, #1 then ldr r1, [r0]
        let code = [0x2002, 0x0700, 0x3001, 0x6801];
        let (mut m, mut bus) = machine(V6, &code);
        run(&mut m, &mut bus, 3);
        bus.begin(None, None);
        assert_eq!(m.step(&mut bus, 0), Err(Stop::Alignment(0x2000_0001)));
        let (mut m, mut bus) = machine(V7EM, &code);
        run(&mut m, &mut bus, 4);
    }

    #[test]
    fn a_store_to_flash_faults() {
        // movs r0, #1 then lsls r0, r0, #12 (0x1000, the code) then str r0, [r0]
        let (mut m, mut bus) = machine(V6, &[0x2001, 0x0300, 0x6000]);
        run(&mut m, &mut bus, 2);
        bus.begin(None, None);
        assert_eq!(m.step(&mut bus, 0), Err(Stop::Memory(0x1000)));
    }

    #[test]
    fn a_branch_without_the_thumb_bit_faults() {
        // movs r0, #8 then bx r0
        let (mut m, mut bus) = machine(V6, &[0x2008, 0x4700]);
        run(&mut m, &mut bus, 1);
        bus.begin(None, None);
        assert_eq!(m.step(&mut bus, 0), Err(Stop::State(8)));
    }

    #[test]
    fn an_it_block_runs_its_instructions_on_their_conditions() {
        // movs r0, #1 then cmp r0, #1 then ite eq then moveq r1, #5 then movne r1, #6
        // then adds r2, r1, #0
        // In the block the 16-bit MOV sets no flags: after it Z is still set by the CMP.
        let (mut m, mut bus) = machine(V7EM, &[0x2001, 0x2801, 0xbf0c, 0x2105, 0x2106, 0x1c0a]);
        run(&mut m, &mut bus, 5);
        assert_eq!(m.r[1], 5);
        assert!(m.z, "a MOV in an IT block keeps the flags");
        assert_eq!(m.it, 0);
        run(&mut m, &mut bus, 1);
        assert!(!m.z, "an ADDS after the block sets them");
    }

    /// Runs `steps` instructions, the one at `turned` taking its condition the other way, and
    /// returns the condition that each took.
    fn run_turned(
        core: &mut Thumb,
        bus: &mut Bus,
        steps: usize,
        turned: usize,
    ) -> std::vec::Vec<Option<bool>> {
        (0..steps)
            .map(|k| {
                bus.begin(None, None);
                if k == turned {
                    bus.invert();
                }
                core.step(bus, 0).unwrap();
                bus.condition
            })
            .collect()
    }

    #[test]
    fn a_fault_turns_a_condition() {
        // movs r0, #1 then cmp r0, #1 then beq +2 (to the movs r1, #2) then movs r1, #1
        // then movs r1, #2: turned, the BEQ goes on to the movs r1, #1.
        let (mut m, mut bus) = machine(V6, &[0x2001, 0x2801, 0xd000, 0x2101, 0x2102]);
        let conditions = run_turned(&mut m, &mut bus, 4, 2);
        assert_eq!(conditions, [None, None, Some(false), None]);
        assert_eq!(m.r[1], 1);
        // movs r0, #1 then cbz r0 over the next instruction then movs r1, #1 then movs r1, #2:
        // turned, the CBZ branches.
        let (mut m, mut bus) = machine(V7EM, &[0x2001, 0xb100, 0x2101, 0x2102]);
        assert_eq!(run_turned(&mut m, &mut bus, 3, 1), [None, Some(true), None]);
        assert_eq!(m.r[1], 2);
        // movs r0, #1 then cmp r0, #1 then ite eq then moveq r1, #5 then movne r1, #6: turned,
        // the MOVEQ does nothing, and the MOVNE does nothing on its own condition.
        let (mut m, mut bus) = machine(V7EM, &[0x2001, 0x2801, 0xbf0c, 0x2105, 0x2106]);
        let conditions = run_turned(&mut m, &mut bus, 5, 3);
        assert_eq!(conditions, [None, None, None, Some(false), Some(false)]);
        assert_eq!(m.r[1], 0);
    }

    #[test]
    fn modified_immediates() {
        for (imm12, value) in [
            (0x0ab, 0x0000_00ab),
            (0x1ab, 0x00ab_00ab),
            (0x2ab, 0xab00_ab00),
            (0x3ab, 0xabab_abab),
            (0x4ff, 0x7f80_0000),
            (0xfff, 0x0000_01fe),
        ] {
            assert_eq!(expand_imm(imm12, false).0, value, "{imm12:#x}");
        }
    }
}

/// The interpreter against the processor that runs the tests, on 32-bit Arm Linux in Thumb state,
/// as QEMU's user mode runs them in CI (`--cfg side_channel_toolkit_thumb`): each instruction below
/// runs on random registers and flags, natively and in the interpreter, from the same state, and
/// the registers and the flags must agree after it. The encodings are those that LLVM assembles,
/// read back from the code, and the instructions are those that compiled code rarely holds: the
/// DSP extension, the saturations, the multiplications and the setting of the flags.
#[cfg(all(test, side_channel_toolkit_thumb))]
mod native {
    use super::*;
    use crate::leakage::bus::{Memory, Region};
    use std::vec::Vec;

    /// The runs of each instruction.
    const ROUNDS: usize = 300;

    /// The flags of APSR that a program sees: N, Z, C, V, Q and GE.
    const FLAGS: u32 = 0xf80f_0000;

    /// The registers that the test saves around an instruction: r0 to r12 and LR.
    const SAVED: usize = 14;

    /// Runs the instruction `code` in the interpreter from the registers `pre` (r0 to r12 and LR)
    /// and the flags, and returns the registers and the flags after it.
    fn interpreted(code: &[u16], pre: &[u32; SAVED], flags: u32) -> ([u32; SAVED], u32) {
        let bytes: Vec<u8> = code.iter().flat_map(|h| h.to_le_bytes()).collect();
        let mut bus = Bus::new(Memory {
            regions: std::vec![Region {
                start: 0x1000,
                bytes,
                writable: false,
            }],
        });
        let arch = Arch {
            thumb2: true,
            dsp: true,
            v8: false,
        };
        let mut core = Thumb::new(arch, 0x1000, &[], 0x2000_1000, 0);
        core.r[..13].copy_from_slice(&pre[..13]);
        core.r[LR] = pre[13];
        core.n = flags >> 31 != 0;
        core.z = (flags >> 30) & 1 != 0;
        core.c = (flags >> 29) & 1 != 0;
        core.v = (flags >> 28) & 1 != 0;
        core.q = (flags >> 27) & 1 != 0;
        core.ge = (flags >> 16) & 15;
        bus.begin(None, None);
        if let Err(stop) = core.step(&mut bus, 0) {
            panic!("the interpreter stops at {code:04x?}: {stop:?}");
        }
        let mut post = [0u32; SAVED];
        post[..13].copy_from_slice(&core.r[..13]);
        post[13] = core.r[LR];
        (post, core.apsr() & FLAGS)
    }

    /// A random word, a fourth of them from the edges of the lanes, where saturations and
    /// carries happen.
    fn value(rng: &mut impl FnMut() -> u32) -> u32 {
        const EDGES: [u32; 8] = [
            0,
            u32::MAX,
            0x8000_0000,
            0x7fff_ffff,
            0x8000_8000,
            0x7fff_7fff,
            0x8080_8080,
            0x7f7f_7f7f,
        ];
        match rng() % 4 {
            0 => EDGES[(rng() % 8) as usize] ^ (rng() & 0x0101_0101),
            _ => rng(),
        }
    }

    /// Runs each instruction natively and in the interpreter, `ROUNDS` times, with `{d}` and `{e}`
    /// registers that it may write, holding random values before, and `{n}` and `{m}` that it
    /// reads.
    macro_rules! compare {
        ($rng:expr, $($instruction:literal),+ $(,)?) => {$(
            for _ in 0..ROUNDS {
                let (n, m, d, e) = (
                    value(&mut $rng),
                    value(&mut $rng),
                    value(&mut $rng),
                    value(&mut $rng),
                );
                let flags = $rng() & FLAGS;
                let mut pre = [0u32; SAVED];
                let mut post = [0u32; SAVED];
                let (address, apsr): (usize, u32);
                // SAFETY: the block stores registers into the two arrays, sets and reads the
                // flags, and runs one instruction on the registers that it names, two of them
                // outputs.
                unsafe {
                    core::arch::asm!(
                        "adr {address}, 2f",
                        "msr APSR_nzcvqg, {flags}",
                        "stm {pre}, {{r0-r12, lr}}",
                        ".balign 4",
                        "2:",
                        $instruction,
                        "stm {post}, {{r0-r12, lr}}",
                        "mrs {apsr}, APSR",
                        "/* {d} {e} {n} {m} */",
                        address = out(reg) address,
                        flags = in(reg) flags,
                        pre = in(reg) pre.as_mut_ptr(),
                        post = in(reg) post.as_mut_ptr(),
                        apsr = out(reg) apsr,
                        n = in(reg) n,
                        m = in(reg) m,
                        d = inout(reg) d => _,
                        e = inout(reg) e => _,
                        options(nostack),
                    );
                }
                // SAFETY: reads of the code of this function, at the instruction.
                let first = unsafe { (address as *const u16).read() };
                let code: Vec<u16> = if first >> 11 >= 0b11101 {
                    // SAFETY: as above, the second half of a 32-bit instruction.
                    std::vec![first, unsafe { (address as *const u16).add(1).read() }]
                } else {
                    std::vec![first]
                };
                let (expected, expected_flags) = (post, apsr & FLAGS);
                let (got, got_flags) = interpreted(&code, &pre, flags);
                assert_eq!(
                    (got, got_flags),
                    (expected, expected_flags),
                    "{} ({code:04x?}) from {pre:08x?} and flags {flags:08x}",
                    $instruction
                );
            }
        )+};
    }

    #[test]
    fn the_interpreter_agrees_with_the_processor() {
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut rng = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 16) as u32
        };
        // The parallel additions and subtractions, SEL and the saturating additions.
        compare!(
            rng,
            "sadd16 {d}, {n}, {m}",
            "sasx {d}, {n}, {m}",
            "ssax {d}, {n}, {m}",
            "ssub16 {d}, {n}, {m}",
            "sadd8 {d}, {n}, {m}",
            "ssub8 {d}, {n}, {m}",
            "qadd16 {d}, {n}, {m}",
            "qasx {d}, {n}, {m}",
            "qsax {d}, {n}, {m}",
            "qsub16 {d}, {n}, {m}",
            "qadd8 {d}, {n}, {m}",
            "qsub8 {d}, {n}, {m}",
            "shadd16 {d}, {n}, {m}",
            "shasx {d}, {n}, {m}",
            "shsax {d}, {n}, {m}",
            "shsub16 {d}, {n}, {m}",
            "shadd8 {d}, {n}, {m}",
            "shsub8 {d}, {n}, {m}",
            "uadd16 {d}, {n}, {m}",
            "uasx {d}, {n}, {m}",
            "usax {d}, {n}, {m}",
            "usub16 {d}, {n}, {m}",
            "uadd8 {d}, {n}, {m}",
            "usub8 {d}, {n}, {m}",
            "uqadd16 {d}, {n}, {m}",
            "uqasx {d}, {n}, {m}",
            "uqsax {d}, {n}, {m}",
            "uqsub16 {d}, {n}, {m}",
            "uqadd8 {d}, {n}, {m}",
            "uqsub8 {d}, {n}, {m}",
            "uhadd16 {d}, {n}, {m}",
            "uhasx {d}, {n}, {m}",
            "uhsax {d}, {n}, {m}",
            "uhsub16 {d}, {n}, {m}",
            "uhadd8 {d}, {n}, {m}",
            "uhsub8 {d}, {n}, {m}",
            "sel {d}, {n}, {m}",
            "qadd {d}, {n}, {m}",
            "qsub {d}, {n}, {m}",
            "qdadd {d}, {n}, {m}",
            "qdsub {d}, {n}, {m}",
        );
        // The saturations, the extensions, the packing, the bit fields and the reversals.
        compare!(
            rng,
            "ssat {d}, #13, {n}",
            "ssat {d}, #1, {n}, lsl #3",
            "ssat {d}, #32, {n}, asr #7",
            "usat {d}, #0, {n}",
            "usat {d}, #31, {n}, asr #4",
            "usat {d}, #16, {n}, lsl #9",
            "ssat16 {d}, #9, {n}",
            "ssat16 {d}, #16, {n}",
            "usat16 {d}, #7, {n}",
            "usat16 {d}, #0, {n}",
            "sxtb16 {d}, {n}",
            "sxtb16 {d}, {n}, ror #8",
            "uxtb16 {d}, {n}, ror #16",
            "sxtab16 {d}, {n}, {m}, ror #24",
            "uxtab16 {d}, {n}, {m}",
            "sxtab {d}, {n}, {m}, ror #8",
            "uxtab {d}, {n}, {m}",
            "sxtah {d}, {n}, {m}",
            "uxtah {d}, {n}, {m}, ror #16",
            "sxtb {d}, {n}, ror #24",
            "uxth {d}, {n}, ror #8",
            "sxth {d}, {n}",
            "uxtb {d}, {n}",
            "pkhbt {d}, {n}, {m}, lsl #5",
            "pkhtb {d}, {n}, {m}, asr #11",
            "pkhtb {d}, {n}, {m}, asr #32",
            "ubfx {d}, {n}, #3, #17",
            "sbfx {d}, {n}, #9, #23",
            "sbfx {d}, {n}, #0, #32",
            "bfi {d}, {n}, #5, #11",
            "bfc {d}, #12, #20",
            "rbit {d}, {n}",
            "rev {d}, {n}",
            "rev16 {d}, {n}",
            "revsh {d}, {n}",
            "clz {d}, {n}",
        );
        // The multiplications.
        compare!(
            rng,
            "mul {d}, {n}, {m}",
            "mla {d}, {n}, {m}, {e}",
            "mls {d}, {n}, {m}, {e}",
            "smulbb {d}, {n}, {m}",
            "smulbt {d}, {n}, {m}",
            "smultb {d}, {n}, {m}",
            "smultt {d}, {n}, {m}",
            "smlabb {d}, {n}, {m}, {e}",
            "smlabt {d}, {n}, {m}, {e}",
            "smlatb {d}, {n}, {m}, {e}",
            "smlatt {d}, {n}, {m}, {e}",
            "smulwb {d}, {n}, {m}",
            "smulwt {d}, {n}, {m}",
            "smlawb {d}, {n}, {m}, {e}",
            "smlawt {d}, {n}, {m}, {e}",
            "smuad {d}, {n}, {m}",
            "smuadx {d}, {n}, {m}",
            "smusd {d}, {n}, {m}",
            "smusdx {d}, {n}, {m}",
            "smlad {d}, {n}, {m}, {e}",
            "smladx {d}, {n}, {m}, {e}",
            "smlsd {d}, {n}, {m}, {e}",
            "smlsdx {d}, {n}, {m}, {e}",
            "smmul {d}, {n}, {m}",
            "smmulr {d}, {n}, {m}",
            "smmla {d}, {n}, {m}, {e}",
            "smmlar {d}, {n}, {m}, {e}",
            "smmls {d}, {n}, {m}, {e}",
            "smmlsr {d}, {n}, {m}, {e}",
            "usad8 {d}, {n}, {m}",
            "usada8 {d}, {n}, {m}, {e}",
            "smull {d}, {e}, {n}, {m}",
            "umull {d}, {e}, {n}, {m}",
            "smlal {d}, {e}, {n}, {m}",
            "umlal {d}, {e}, {n}, {m}",
            "umaal {d}, {e}, {n}, {m}",
            "smlalbb {d}, {e}, {n}, {m}",
            "smlalbt {d}, {e}, {n}, {m}",
            "smlaltb {d}, {e}, {n}, {m}",
            "smlaltt {d}, {e}, {n}, {m}",
            "smlald {d}, {e}, {n}, {m}",
            "smlaldx {d}, {e}, {n}, {m}",
            "smlsld {d}, {e}, {n}, {m}",
            "smlsldx {d}, {e}, {n}, {m}",
        );
        // Data processing that sets the flags: carries, shifts by registers and immediates, and
        // modified immediates of every pattern.
        compare!(
            rng,
            "adds {d}, {n}, {m}",
            "adcs {d}, {n}, {m}",
            "sbcs {d}, {n}, {m}",
            "subs {d}, {n}, {m}, lsl #7",
            "rsbs {d}, {n}, {m}, asr #3",
            "rsbs {d}, {n}, #0",
            "adds {d}, {n}, #0x00ab00ab",
            "subs {d}, {n}, #0xff000000",
            "adcs {d}, {n}, #1",
            "sbcs {d}, {n}, #0x3fc",
            "ands {d}, {n}, #0xff00ff00",
            "orrs {d}, {n}, {m}, ror #13",
            "eors {d}, {n}, {m}, lsr #32",
            "bics {d}, {n}, {m}, asr #32",
            "mvns {d}, {n}, lsl #1",
            "orns {d}, {n}, {m}, lsr #2",
            "movs {d}, {n}, rrx",
            "ands {d}, {n}, #0x7f80",
            "lsls {d}, {n}, {m}",
            "lsrs {d}, {n}, {m}",
            "asrs {d}, {n}, {m}",
            "rors {d}, {n}, {m}",
            "lsls {d}, {n}, #31",
            "asrs {d}, {n}, #1",
            "lsrs {d}, {n}, #32",
            "tst {n}, {m}",
            "teq {n}, #0xab00ab00",
            "cmn {n}, {m}",
            "cmp {n}, #0x3fc00000",
            "cmp {n}, {m}, lsl #2",
            "movw {d}, #0xabcd",
            "movt {d}, #0x1234",
            "addw {d}, {n}, #0xfff",
            "subw {d}, {n}, #0x123",
        );
    }
}

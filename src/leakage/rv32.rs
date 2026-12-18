//! An interpreter of RV32, the 32-bit RISC-V of microcontrollers, for running a compiled function
//! and reporting what each instruction reads and writes.
//!
//! It covers RV32I and the extensions that the build attributes of the program list among M (or
//! Zmmul), A, C, Zcb, Zcmp, Zba, Zbb, Zbc, Zbs, Zbkb, Zbkc, Zbkx and Zicond, as the unprivileged
//! specification (version 20240411) and the Zc and bit manipulation specifications define them.
//! An instruction of an extension that the program does not list is an error, as on the processor,
//! which traps on it. The floating-point instructions, the control and status registers, `ecall`
//! and `ebreak` stop a run as unsupported. Accesses trap where a microcontroller traps: outside
//! memory, a store to read-only memory, and an access that is not aligned to its width, which
//! the specification lets a processor trap on and most microcontrollers do.

use super::Core;
use super::bus::{Bus, Stop};

/// The extensions of a program.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Extensions {
    pub m: bool,
    pub zmmul: bool,
    pub a: bool,
    pub f: bool,
    pub c: bool,
    pub zcb: bool,
    pub zba: bool,
    pub zbb: bool,
    pub zbc: bool,
    pub zbs: bool,
    pub zbkb: bool,
    pub zbkc: bool,
    pub zbkx: bool,
    pub zicond: bool,
    pub zcmp: bool,
}

impl Extensions {
    /// Every extension that the interpreter runs.
    pub(crate) fn all() -> Self {
        Self {
            m: true,
            zmmul: true,
            a: true,
            f: false,
            c: true,
            zcb: true,
            zba: true,
            zbb: true,
            zbc: true,
            zbs: true,
            zbkb: true,
            zbkc: true,
            zbkx: true,
            zicond: true,
            zcmp: true,
        }
    }

    /// The extensions of an architecture string such as `rv32i2p1_m2p0_c2p0_zmmul1p0_zca1p0` or
    /// `rv32imac`. `None` for another base than RV32I.
    pub(crate) fn parse(arch: &str) -> Option<Self> {
        let arch = arch.to_ascii_lowercase();
        let mut tokens = arch.strip_prefix("rv32")?.split('_');
        let mut e = Self::default();
        let mut base = None;
        // The first token: the base and single-letter extensions, each with a version or none.
        let first = tokens.next()?.as_bytes();
        let mut i = 0;
        while i < first.len() {
            let letter = first[i];
            if !letter.is_ascii_alphabetic() {
                return None;
            }
            i += 1;
            while i < first.len() && first[i].is_ascii_digit() {
                i += 1;
            }
            if i + 1 < first.len() && first[i] == b'p' && first[i + 1].is_ascii_digit() {
                i += 1;
                while i < first.len() && first[i].is_ascii_digit() {
                    i += 1;
                }
            }
            if base.is_none() {
                base = Some(letter);
            }
            e.letter(letter);
        }
        if !matches!(base, Some(b'i' | b'g')) {
            return None;
        }
        for token in tokens {
            // A version at the end: digits, then `p` and digits.
            let name = token.trim_end_matches(|c: char| c.is_ascii_digit());
            let name = match name.strip_suffix('p') {
                Some(rest)
                    if rest.ends_with(|c: char| c.is_ascii_digit()) && name.len() < token.len() =>
                {
                    rest.trim_end_matches(|c: char| c.is_ascii_digit())
                }
                _ => name,
            };
            if name.len() == 1 {
                e.letter(name.as_bytes()[0]);
                continue;
            }
            match name {
                "zmmul" => e.zmmul = true,
                "zaamo" | "zalrsc" => e.a = true,
                "zca" => e.c = true,
                "zcb" => e.zcb = true,
                "zcf" | "zcd" | "zfinx" | "zdinx" => e.f = true,
                "zba" => e.zba = true,
                "zbb" => e.zbb = true,
                "zbc" => e.zbc = true,
                "zbs" => e.zbs = true,
                "zbkb" => e.zbkb = true,
                "zbkc" => e.zbkc = true,
                "zbkx" => e.zbkx = true,
                "zicond" => e.zicond = true,
                "zcmp" => e.zcmp = true,
                // Others that a program may list: what the interpreter meets of them is
                // unsupported or undefined.
                _ => {}
            }
        }
        Some(e)
    }

    fn letter(&mut self, letter: u8) {
        match letter {
            b'm' => self.m = true,
            b'a' => self.a = true,
            b'f' | b'd' | b'q' => self.f = true,
            b'c' => self.c = true,
            b'g' => {
                self.m = true;
                self.a = true;
                self.f = true;
            }
            _ => {}
        }
    }

    fn multiply(&self) -> bool {
        self.m || self.zmmul
    }
}

/// The registers and the program counter.
pub(crate) struct Rv32 {
    x: [u32; 32],
    pc: u32,
    ext: Extensions,
    /// Whether a reservation of `lr.w` is open.
    reserved: bool,
}

/// The low `bits` bits of `value`, sign-extended.
fn sext(value: u32, bits: u32) -> u32 {
    let shift = 32 - bits;
    (((value << shift) as i32) >> shift) as u32
}

/// The carry-less product of `a` and `b`.
fn clmul(a: u32, b: u32) -> u64 {
    (0..32).fold(0u64, |acc, i| {
        if (b >> i) & 1 != 0 {
            acc ^ (u64::from(a) << i)
        } else {
            acc
        }
    })
}

/// `xperm4` and `xperm8`: each lane of `b`, of `bits` bits, picks a lane of `a`, or zero beyond
/// the lanes.
fn xperm(a: u32, b: u32, bits: u32) -> u32 {
    let lanes = 32 / bits;
    let mask = (1u32 << bits) - 1;
    (0..lanes).fold(0, |acc, i| {
        let index = (b >> (bits * i)) & mask;
        if index < lanes {
            acc | (((a >> (bits * index)) & mask) << (bits * i))
        } else {
            acc
        }
    })
}

/// The offset of `c.j` and `c.jal`.
fn cj(c: u32) -> u32 {
    let imm = (((c >> 12) & 1) << 11)
        | (((c >> 11) & 1) << 4)
        | (((c >> 9) & 3) << 8)
        | (((c >> 8) & 1) << 10)
        | (((c >> 7) & 1) << 6)
        | (((c >> 6) & 1) << 7)
        | (((c >> 3) & 7) << 1)
        | (((c >> 2) & 1) << 5);
    sext(imm, 12)
}

/// The offset of `c.beqz` and `c.bnez`.
fn cb(c: u32) -> u32 {
    let imm = (((c >> 12) & 1) << 8)
        | (((c >> 10) & 3) << 3)
        | (((c >> 5) & 3) << 6)
        | (((c >> 3) & 3) << 1)
        | (((c >> 2) & 1) << 5);
    sext(imm, 9)
}

impl Rv32 {
    /// A processor about to run the function at `entry`, with `args` in `a0` on.
    pub(crate) fn new(ext: Extensions, entry: u32, args: &[u32], sp: u32, ra: u32) -> Self {
        let mut x = [0u32; 32];
        x[10..10 + args.len()].copy_from_slice(args);
        x[1] = ra;
        x[2] = sp;
        Self {
            x,
            pc: entry,
            ext,
            reserved: false,
        }
    }

    fn set(&mut self, bus: &mut Bus, rd: usize, value: u32) {
        if rd != 0 {
            let old = self.x[rd];
            self.x[rd] = value;
            bus.register(rd as u8, old, value);
        }
    }

    /// Reads register `reg` as an operand onto operand bus `port` of the bus model: 0 for rs1, 1
    /// for rs2 and the data of a store. The zero register drives no bus.
    fn read(&self, bus: &mut Bus, port: u8, reg: usize) -> u32 {
        let value = self.x[reg];
        if reg != 0 {
            bus.read(port, reg as u8, value);
        }
        value
    }

    fn load(&self, bus: &mut Bus, address: u32, width: u32) -> Result<u32, Stop> {
        if !address.is_multiple_of(width) {
            return Err(Stop::Alignment(address));
        }
        bus.load(address, width)
    }

    fn store(&self, bus: &mut Bus, address: u32, width: u32, value: u32) -> Result<(), Stop> {
        if !address.is_multiple_of(width) {
            return Err(Stop::Alignment(address));
        }
        bus.store(address, width, value)
    }

    /// A jump or a taken branch: its target must be aligned to the instructions, 2 bytes with C
    /// and 4 without.
    fn jump(&self, target: u32) -> Result<u32, Stop> {
        let align = if self.ext.c { 2 } else { 4 };
        if !target.is_multiple_of(align) {
            return Err(Stop::State(target));
        }
        Ok(target)
    }

    /// Zcmp: CM.PUSH and CM.POP of `ra` and the saved registers, CM.POPRET and CM.POPRETZ, which
    /// also return, and CM.MVSA01 and CM.MVA01S, which move `a0` and `a1` to and from two saved
    /// registers. The registers go to and from the stack one word at a time in the order of the
    /// specification, `s11` down to `s2`, then `s1`, `s0` and `ra`, from the top of the frame down.
    /// Returns the address of the next instruction.
    fn zcmp(&mut self, bus: &mut Bus, pc: u32, c: u32) -> Result<u32, Stop> {
        const ORDER: [usize; 13] = [27, 26, 25, 24, 23, 22, 21, 20, 19, 18, 9, 8, 1];
        let undefined = Stop::Undefined(pc, c);
        let next = pc.wrapping_add(2);
        match (c >> 10) & 7 {
            // CM.MVSA01 and CM.MVA01S, the registers s0 to s7 by three bits.
            0b011 => {
                let saved = |r: u32| {
                    if r < 2 {
                        8 + r as usize
                    } else {
                        16 + r as usize
                    }
                };
                let (r1, r2) = (saved((c >> 7) & 7), saved((c >> 2) & 7));
                match (c >> 5) & 3 {
                    0b01 if r1 != r2 => {
                        // Two moves, each `addi` from its register.
                        let a0 = self.read(bus, 0, 10);
                        let a1 = self.read(bus, 0, 11);
                        self.set(bus, r1, a0);
                        self.set(bus, r2, a1);
                    }
                    0b11 => {
                        let v1 = self.read(bus, 0, r1);
                        let v2 = self.read(bus, 0, r2);
                        self.set(bus, 10, v1);
                        self.set(bus, 11, v2);
                    }
                    _ => return Err(undefined),
                }
                Ok(next)
            }
            // CM.PUSH and CM.POP, then CM.POPRETZ and CM.POPRET.
            0b110 | 0b111 => {
                let rlist = (c >> 4) & 15;
                if rlist < 4 || (c >> 8) & 1 != 0 {
                    return Err(undefined);
                }
                // ra and s0 to s(saved - 1), the frame rounded up to 16 bytes, plus 16 for each
                // step of the immediate.
                let saved = if rlist == 15 {
                    12
                } else {
                    (rlist - 4) as usize
                };
                let listed = |x: usize| match x {
                    1 => true,
                    8 | 9 => x - 8 < saved,
                    _ => x - 16 < saved,
                };
                let frame = (4 * (saved as u32 + 1)).next_multiple_of(16) + 16 * ((c >> 2) & 3);
                let sp = self.read(bus, 0, 2);
                // Bits 10 and 9: CM.PUSH, CM.POP, CM.POPRETZ, CM.POPRET.
                let kind = (c >> 9) & 3;
                if kind == 0 {
                    let mut address = sp.wrapping_sub(4);
                    for x in ORDER.into_iter().filter(|&x| listed(x)) {
                        let value = self.read(bus, 1, x);
                        self.store(bus, address, 4, value)?;
                        address = address.wrapping_sub(4);
                    }
                    self.set(bus, 2, sp.wrapping_sub(frame));
                    return Ok(next);
                }
                let mut address = sp.wrapping_add(frame).wrapping_sub(4);
                for x in ORDER.into_iter().filter(|&x| listed(x)) {
                    let value = self.load(bus, address, 4)?;
                    self.set(bus, x, value);
                    address = address.wrapping_sub(4);
                }
                if kind == 2 {
                    self.set(bus, 10, 0);
                }
                self.set(bus, 2, sp.wrapping_add(frame));
                if kind == 1 {
                    Ok(next)
                } else {
                    // The return, `jalr` from `ra`.
                    let ra = self.read(bus, 0, 1);
                    self.jump(ra & !1)
                }
            }
            // CM.JT and CM.JALT of Zcmt, and reserved encodings.
            _ => Err(undefined),
        }
    }

    /// A floating-point instruction: unsupported where the program has floating point, and
    /// undefined where it has none.
    fn float(&self, pc: u32, bits: u32) -> Stop {
        if self.ext.f {
            Stop::Unsupported(pc, bits)
        } else {
            Stop::Undefined(pc, bits)
        }
    }

    /// A 32-bit instruction. Returns the address of the next one.
    fn full(&mut self, bus: &mut Bus, pc: u32, w: u32) -> Result<u32, Stop> {
        let next = pc.wrapping_add(4);
        let undefined = Stop::Undefined(pc, w);
        let opcode = w & 0x7f;
        let rd = ((w >> 7) & 31) as usize;
        let f3 = (w >> 12) & 7;
        let rs1 = ((w >> 15) & 31) as usize;
        let rs2 = ((w >> 20) & 31) as usize;
        let f7 = w >> 25;
        // The registers that the instruction reads onto the operand buses: rs1 for all but LUI,
        // AUIPC, JAL, FENCE and the system instructions, rs2 for the branches, the stores, the
        // operations on registers and the atomic operations but LR.W.
        let (reads1, reads2) = match opcode {
            0x67 | 0x03 | 0x13 => (true, false),
            0x63 | 0x23 | 0x33 => (true, true),
            0x2f => (true, w >> 27 != 0x02),
            _ => (false, false),
        };
        let a = if reads1 {
            self.read(bus, 0, rs1)
        } else {
            self.x[rs1]
        };
        let b = if reads2 {
            self.read(bus, 1, rs2)
        } else {
            self.x[rs2]
        };
        let imm_i = sext(w >> 20, 12);
        let imm_s = sext(((w >> 25) << 5) | ((w >> 7) & 31), 12);
        let ext = self.ext;
        let x = match opcode {
            // LUI, AUIPC.
            0x37 => w & 0xffff_f000,
            0x17 => pc.wrapping_add(w & 0xffff_f000),
            // JAL, JALR.
            0x6f => {
                let imm = sext(
                    ((w >> 31) << 20)
                        | (((w >> 12) & 0xff) << 12)
                        | (((w >> 20) & 1) << 11)
                        | (((w >> 21) & 0x3ff) << 1),
                    21,
                );
                let target = self.jump(pc.wrapping_add(imm))?;
                self.set(bus, rd, next);
                return Ok(target);
            }
            0x67 if f3 == 0 => {
                let target = self.jump(a.wrapping_add(imm_i) & !1)?;
                self.set(bus, rd, next);
                return Ok(target);
            }
            // Branches.
            0x63 => {
                let holds = match f3 {
                    0 => a == b,
                    1 => a != b,
                    4 => (a as i32) < (b as i32),
                    5 => (a as i32) >= (b as i32),
                    6 => a < b,
                    7 => a >= b,
                    _ => return Err(undefined),
                };
                if !bus.decide(holds) {
                    return Ok(next);
                }
                let imm = sext(
                    ((w >> 31) << 12)
                        | (((w >> 7) & 1) << 11)
                        | (((w >> 25) & 0x3f) << 5)
                        | (((w >> 8) & 15) << 1),
                    13,
                );
                return self.jump(pc.wrapping_add(imm));
            }
            // Loads.
            0x03 => {
                let address = a.wrapping_add(imm_i);
                match f3 {
                    0 => sext(self.load(bus, address, 1)?, 8),
                    1 => sext(self.load(bus, address, 2)?, 16),
                    2 => self.load(bus, address, 4)?,
                    4 => self.load(bus, address, 1)?,
                    5 => self.load(bus, address, 2)?,
                    _ => return Err(undefined),
                }
            }
            // Stores.
            0x23 => {
                let width = match f3 {
                    0 => 1,
                    1 => 2,
                    2 => 4,
                    _ => return Err(undefined),
                };
                self.store(bus, a.wrapping_add(imm_s), width, b)?;
                return Ok(next);
            }
            // Operations with an immediate.
            0x13 => {
                let shamt = rs2 as u32;
                match (f3, f7) {
                    (0, _) => a.wrapping_add(imm_i),
                    (2, _) => u32::from((a as i32) < (imm_i as i32)),
                    (3, _) => u32::from(a < imm_i),
                    (4, _) => a ^ imm_i,
                    (6, _) => a | imm_i,
                    (7, _) => a & imm_i,
                    (1, 0x00) => a << shamt,
                    (5, 0x00) => a >> shamt,
                    (5, 0x20) => ((a as i32) >> shamt) as u32,
                    // Zbb: CLZ, CTZ, CPOP, SEXT.B, SEXT.H.
                    (1, 0x30) if ext.zbb => match shamt {
                        0 => a.leading_zeros(),
                        1 => a.trailing_zeros(),
                        2 => a.count_ones(),
                        4 => sext(a & 0xff, 8),
                        5 => sext(a & 0xffff, 16),
                        _ => return Err(undefined),
                    },
                    // Zbs: BCLRI, BSETI, BINVI, BEXTI.
                    (1, 0x24) if ext.zbs => a & !(1 << shamt),
                    (1, 0x14) if ext.zbs => a | (1 << shamt),
                    (1, 0x34) if ext.zbs => a ^ (1 << shamt),
                    (5, 0x24) if ext.zbs => (a >> shamt) & 1,
                    // Zbb and Zbkb: RORI, REV8. Zbb: ORC.B. Zbkb: BREV8, ZIP, UNZIP.
                    (5, 0x30) if ext.zbb || ext.zbkb => a.rotate_right(shamt),
                    (5, 0x34) if shamt == 0x18 && (ext.zbb || ext.zbkb) => a.swap_bytes(),
                    (5, 0x14) if shamt == 0x07 && ext.zbb => (0..4).fold(0, |acc, i| {
                        if (a >> (8 * i)) & 0xff != 0 {
                            acc | (0xff << (8 * i))
                        } else {
                            acc
                        }
                    }),
                    (5, 0x34) if shamt == 0x07 && ext.zbkb => (0..4).fold(0, |acc, i| {
                        acc | (u32::from(((a >> (8 * i)) as u8).reverse_bits()) << (8 * i))
                    }),
                    (1, 0x04) if shamt == 0x0f && ext.zbkb => (0..16).fold(0, |acc, i| {
                        acc | (((a >> i) & 1) << (2 * i)) | (((a >> (i + 16)) & 1) << (2 * i + 1))
                    }),
                    (5, 0x04) if shamt == 0x0f && ext.zbkb => (0..16).fold(0, |acc, i| {
                        acc | (((a >> (2 * i)) & 1) << i) | (((a >> (2 * i + 1)) & 1) << (i + 16))
                    }),
                    _ => return Err(undefined),
                }
            }
            // Operations on registers.
            0x33 => match (f7, f3) {
                (0x00, 0) => a.wrapping_add(b),
                (0x20, 0) => a.wrapping_sub(b),
                (0x00, 1) => a << (b & 31),
                (0x00, 2) => u32::from((a as i32) < (b as i32)),
                (0x00, 3) => u32::from(a < b),
                (0x00, 4) => a ^ b,
                (0x00, 5) => a >> (b & 31),
                (0x20, 5) => ((a as i32) >> (b & 31)) as u32,
                (0x00, 6) => a | b,
                (0x00, 7) => a & b,
                // M and Zmmul: the multiplications. M: the divisions.
                (0x01, 0) if ext.multiply() => a.wrapping_mul(b),
                (0x01, 1) if ext.multiply() => {
                    ((i64::from(a as i32) * i64::from(b as i32)) >> 32) as u32
                }
                (0x01, 2) if ext.multiply() => ((i64::from(a as i32) * i64::from(b)) >> 32) as u32,
                (0x01, 3) if ext.multiply() => ((u64::from(a) * u64::from(b)) >> 32) as u32,
                (0x01, 4) if ext.m => match b {
                    0 => u32::MAX,
                    _ => (a as i32).wrapping_div(b as i32) as u32,
                },
                (0x01, 5) if ext.m => a.checked_div(b).unwrap_or(u32::MAX),
                (0x01, 6) if ext.m => match b {
                    0 => a,
                    _ => (a as i32).wrapping_rem(b as i32) as u32,
                },
                (0x01, 7) if ext.m => a.checked_rem(b).unwrap_or(a),
                // Zba: SH1ADD, SH2ADD, SH3ADD.
                (0x10, 2 | 4 | 6) if ext.zba => (a << (f3 / 2)).wrapping_add(b),
                // Zbb and Zbkb: XNOR, ORN, ANDN, ROL, ROR.
                (0x20, 4) if ext.zbb || ext.zbkb => !(a ^ b),
                (0x20, 6) if ext.zbb || ext.zbkb => a | !b,
                (0x20, 7) if ext.zbb || ext.zbkb => a & !b,
                (0x30, 1) if ext.zbb || ext.zbkb => a.rotate_left(b & 31),
                (0x30, 5) if ext.zbb || ext.zbkb => a.rotate_right(b & 31),
                // Zbb: MIN, MINU, MAX, MAXU, and ZEXT.H, which is PACK with x0.
                (0x05, 4) if ext.zbb => (a as i32).min(b as i32) as u32,
                (0x05, 5) if ext.zbb => a.min(b),
                (0x05, 6) if ext.zbb => (a as i32).max(b as i32) as u32,
                (0x05, 7) if ext.zbb => a.max(b),
                (0x04, 4) if ext.zbkb || ext.zbb && rs2 == 0 => (b << 16) | (a & 0xffff),
                (0x04, 7) if ext.zbkb => ((b & 0xff) << 8) | (a & 0xff),
                // Zbs: BCLR, BSET, BINV, BEXT.
                (0x24, 1) if ext.zbs => a & !(1 << (b & 31)),
                (0x14, 1) if ext.zbs => a | (1 << (b & 31)),
                (0x34, 1) if ext.zbs => a ^ (1 << (b & 31)),
                (0x24, 5) if ext.zbs => (a >> (b & 31)) & 1,
                // Zbc and Zbkc: CLMUL, CLMULH. Zbc: CLMULR.
                (0x05, 1) if ext.zbc || ext.zbkc => clmul(a, b) as u32,
                (0x05, 3) if ext.zbc || ext.zbkc => (clmul(a, b) >> 32) as u32,
                (0x05, 2) if ext.zbc => (clmul(a, b) >> 31) as u32,
                // Zbkx: XPERM4, XPERM8.
                (0x14, 2) if ext.zbkx => xperm(a, b, 4),
                (0x14, 4) if ext.zbkx => xperm(a, b, 8),
                // Zicond: CZERO.EQZ, CZERO.NEZ.
                (0x07, 5) if ext.zicond => {
                    if bus.decide(b == 0) {
                        0
                    } else {
                        a
                    }
                }
                (0x07, 7) if ext.zicond => {
                    if bus.decide(b != 0) {
                        0
                    } else {
                        a
                    }
                }
                _ => return Err(undefined),
            },
            // FENCE, FENCE.I.
            0x0f if f3 <= 1 => return Ok(next),
            // ECALL, EBREAK, the control and status registers, WFI.
            0x73 => return Err(Stop::Unsupported(pc, w)),
            // A: LR.W, SC.W and the atomic operations on words.
            0x2f if f3 == 2 && ext.a => {
                if a % 4 != 0 {
                    return Err(Stop::Alignment(a));
                }
                match w >> 27 {
                    0x02 => {
                        if rs2 != 0 {
                            return Err(undefined);
                        }
                        let x = self.load(bus, a, 4)?;
                        self.reserved = true;
                        x
                    }
                    0x03 => {
                        let status = if self.reserved {
                            self.store(bus, a, 4, b)?;
                            0
                        } else {
                            1
                        };
                        self.reserved = false;
                        status
                    }
                    op => {
                        let old = self.load(bus, a, 4)?;
                        let new = match op {
                            0x01 => b,
                            0x00 => old.wrapping_add(b),
                            0x04 => old ^ b,
                            0x0c => old & b,
                            0x08 => old | b,
                            0x10 => (old as i32).min(b as i32) as u32,
                            0x14 => (old as i32).max(b as i32) as u32,
                            0x18 => old.min(b),
                            0x1c => old.max(b),
                            _ => return Err(undefined),
                        };
                        self.store(bus, a, 4, new)?;
                        old
                    }
                }
            }
            // Floating point: loads, stores, fused multiply-adds, operations.
            0x07 | 0x27 | 0x43 | 0x47 | 0x4b | 0x4f | 0x53 => return Err(self.float(pc, w)),
            _ => return Err(undefined),
        };
        self.set(bus, rd, x);
        Ok(next)
    }

    /// A 16-bit instruction of C and Zcb. Returns the address of the next one.
    fn compressed(&mut self, bus: &mut Bus, pc: u32, c: u32) -> Result<u32, Stop> {
        let next = pc.wrapping_add(2);
        let undefined = Stop::Undefined(pc, c);
        let ext = self.ext;
        let op = c & 3;
        let f3 = (c >> 13) & 7;
        // The full registers, and the registers x8 to x15 of three bits.
        let rd = ((c >> 7) & 31) as usize;
        let rs2 = ((c >> 2) & 31) as usize;
        let rd3 = 8 + ((c >> 2) & 7) as usize;
        let rs3 = 8 + ((c >> 7) & 7) as usize;
        let imm6 = sext((((c >> 12) & 1) << 5) | ((c >> 2) & 31), 6);
        let shamt = (((c >> 12) & 1) << 5) | ((c >> 2) & 31);
        if c == 0 {
            return Err(undefined);
        }
        match (op, f3) {
            // C.ADDI4SPN.
            (0, 0) => {
                let imm = (((c >> 7) & 15) << 6)
                    | (((c >> 11) & 3) << 4)
                    | (((c >> 5) & 1) << 3)
                    | (((c >> 6) & 1) << 2);
                if imm == 0 {
                    return Err(undefined);
                }
                let sp = self.read(bus, 0, 2);
                self.set(bus, rd3, sp.wrapping_add(imm));
            }
            // C.LW, C.SW.
            (0, 2 | 6) => {
                let imm = (((c >> 10) & 7) << 3) | (((c >> 6) & 1) << 2) | (((c >> 5) & 1) << 6);
                let address = self.read(bus, 0, rs3).wrapping_add(imm);
                if f3 == 2 {
                    let x = self.load(bus, address, 4)?;
                    self.set(bus, rd3, x);
                } else {
                    let value = self.read(bus, 1, rd3);
                    self.store(bus, address, 4, value)?;
                }
            }
            // Zcb: C.LBU, C.LHU, C.LH, C.SB, C.SH.
            (0, 4) if ext.zcb => {
                let byte = (((c >> 5) & 1) << 1) | ((c >> 6) & 1);
                let half = ((c >> 5) & 1) << 1;
                let base = self.read(bus, 0, rs3);
                match ((c >> 10) & 7, (c >> 6) & 1) {
                    (0, _) => {
                        let x = self.load(bus, base.wrapping_add(byte), 1)?;
                        self.set(bus, rd3, x);
                    }
                    (1, signed) => {
                        let x = self.load(bus, base.wrapping_add(half), 2)?;
                        let x = if signed == 1 { sext(x, 16) } else { x };
                        self.set(bus, rd3, x);
                    }
                    (2, _) => {
                        let value = self.read(bus, 1, rd3);
                        self.store(bus, base.wrapping_add(byte), 1, value)?;
                    }
                    (3, 0) => {
                        let value = self.read(bus, 1, rd3);
                        self.store(bus, base.wrapping_add(half), 2, value)?;
                    }
                    _ => return Err(undefined),
                }
            }
            // C.FLD, C.FLW, C.FSD, C.FSW.
            (0, 1 | 3 | 5 | 7) => return Err(self.float(pc, c)),
            // C.ADDI, C.NOP.
            (1, 0) => {
                let x = self.read(bus, 0, rd).wrapping_add(imm6);
                self.set(bus, rd, x);
            }
            // C.JAL, C.J.
            (1, 1 | 5) => {
                let target = self.jump(pc.wrapping_add(cj(c)))?;
                if f3 == 1 {
                    self.set(bus, 1, next);
                }
                return Ok(target);
            }
            // C.LI.
            (1, 2) => self.set(bus, rd, imm6),
            // C.ADDI16SP, C.LUI.
            (1, 3) => {
                if rd == 2 {
                    let imm = sext(
                        (((c >> 12) & 1) << 9)
                            | (((c >> 3) & 3) << 7)
                            | (((c >> 5) & 1) << 6)
                            | (((c >> 2) & 1) << 5)
                            | (((c >> 6) & 1) << 4),
                        10,
                    );
                    if imm == 0 {
                        return Err(undefined);
                    }
                    let sp = self.read(bus, 0, 2);
                    self.set(bus, 2, sp.wrapping_add(imm));
                } else {
                    let imm = sext((((c >> 12) & 1) << 17) | (((c >> 2) & 31) << 12), 18);
                    if imm == 0 {
                        return Err(undefined);
                    }
                    self.set(bus, rd, imm);
                }
            }
            (1, 4) => {
                let a = self.read(bus, 0, rs3);
                // The second register, for the operations on two: C.SUB, C.XOR, C.OR, C.AND and
                // C.MUL.
                let two =
                    (c >> 10) & 3 == 3 && matches!(((c >> 12) & 1, (c >> 5) & 3), (0, _) | (1, 2));
                let b = if two {
                    self.read(bus, 1, rd3)
                } else {
                    self.x[rd3]
                };
                let x = match (c >> 10) & 3 {
                    // C.SRLI, C.SRAI: RV32 has no shift of 32 or more.
                    0 | 1 if shamt >= 32 => return Err(undefined),
                    0 => a >> shamt,
                    1 => ((a as i32) >> shamt) as u32,
                    2 => a & imm6,
                    _ => match ((c >> 12) & 1, (c >> 5) & 3) {
                        (0, 0) => a.wrapping_sub(b),
                        (0, 1) => a ^ b,
                        (0, 2) => a | b,
                        (0, 3) => a & b,
                        // Zcb: C.MUL, and C.ZEXT.B, C.SEXT.B, C.ZEXT.H, C.SEXT.H, C.NOT.
                        (1, 2) if ext.zcb && ext.multiply() => a.wrapping_mul(b),
                        (1, 3) if ext.zcb => match (c >> 2) & 7 {
                            0 => a & 0xff,
                            1 if ext.zbb => sext(a & 0xff, 8),
                            2 if ext.zbb => a & 0xffff,
                            3 if ext.zbb => sext(a & 0xffff, 16),
                            5 => !a,
                            _ => return Err(undefined),
                        },
                        _ => return Err(undefined),
                    },
                };
                self.set(bus, rs3, x);
            }
            // C.BEQZ, C.BNEZ.
            (1, 6 | 7) => {
                let a = self.read(bus, 0, rs3);
                if bus.decide((a == 0) == (f3 == 6)) {
                    return self.jump(pc.wrapping_add(cb(c)));
                }
            }
            // C.SLLI.
            (2, 0) => {
                if shamt >= 32 {
                    return Err(undefined);
                }
                let x = self.read(bus, 0, rd) << shamt;
                self.set(bus, rd, x);
            }
            // C.LWSP.
            (2, 2) => {
                if rd == 0 {
                    return Err(undefined);
                }
                let imm = (((c >> 12) & 1) << 5) | (((c >> 4) & 7) << 2) | (((c >> 2) & 3) << 6);
                let sp = self.read(bus, 0, 2);
                let x = self.load(bus, sp.wrapping_add(imm), 4)?;
                self.set(bus, rd, x);
            }
            // C.JR, C.MV, C.EBREAK, C.JALR, C.ADD.
            (2, 4) => match ((c >> 12) & 1, rd, rs2) {
                (0, 0, 0) => return Err(undefined),
                (0, _, 0) => {
                    let target = self.read(bus, 0, rd);
                    return self.jump(target & !1);
                }
                // C.MV, `add rd, x0, rs2`.
                (0, _, _) => {
                    let x = self.read(bus, 1, rs2);
                    self.set(bus, rd, x);
                }
                (1, 0, 0) => return Err(Stop::Unsupported(pc, c)),
                (1, _, 0) => {
                    let target = self.read(bus, 0, rd);
                    let target = self.jump(target & !1)?;
                    self.set(bus, 1, next);
                    return Ok(target);
                }
                _ => {
                    let x = self.read(bus, 0, rd);
                    let y = self.read(bus, 1, rs2);
                    self.set(bus, rd, x.wrapping_add(y));
                }
            },
            // C.SWSP.
            (2, 6) => {
                let imm = (((c >> 9) & 15) << 2) | (((c >> 7) & 3) << 6);
                let sp = self.read(bus, 0, 2);
                let value = self.read(bus, 1, rs2);
                self.store(bus, sp.wrapping_add(imm), 4, value)?;
            }
            // Zcmp, in the encodings of C.FSDSP, which a processor with Zcmp does not have.
            (2, 5) if ext.zcmp => return self.zcmp(bus, pc, c),
            // C.FLDSP, C.FLWSP, C.FSDSP, C.FSWSP.
            (2, 1 | 3 | 5 | 7) => return Err(self.float(pc, c)),
            _ => return Err(undefined),
        }
        Ok(next)
    }
}

impl Core for Rv32 {
    fn pc(&self) -> u32 {
        self.pc
    }

    fn step(&mut self, bus: &mut Bus, corrupt: u32) -> Result<(), Stop> {
        let pc = self.pc;
        let low = bus.fetch(pc)? ^ (corrupt & 0xffff);
        let next = if low & 3 != 3 {
            if !self.ext.c {
                return Err(Stop::Undefined(pc, low));
            }
            self.compressed(bus, pc, low)?
        } else if low & 0x1c == 0x1c {
            // Encodings of 48 bits and more, which no extension here has.
            return Err(Stop::Undefined(pc, low));
        } else {
            let high = bus.fetch(pc.wrapping_add(2))? ^ (corrupt >> 16);
            self.full(bus, pc, low | (high << 16))?
        };
        self.pc = next;
        Ok(())
    }

    fn size(&self, bus: &Bus) -> Result<u32, Stop> {
        Ok(if bus.fetch(self.pc)? & 3 == 3 { 4 } else { 2 })
    }

    fn skip(&mut self, bus: &Bus) -> Result<(), Stop> {
        let size = if bus.fetch(self.pc)? & 3 == 3 { 4 } else { 2 };
        self.pc = self.pc.wrapping_add(size);
        Ok(())
    }

    fn register(&mut self, reg: u8) -> &mut u32 {
        &mut self.x[usize::from(reg) & 31]
    }

    fn result(&self) -> u32 {
        self.x[10]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::leakage::bus::{Memory, Region};

    /// The registers that each instruction reads, in order, and onto which operand bus of the bus
    /// model: 0 for rs1, 1 for rs2 and the data of a store, nothing for immediates and x0. The
    /// encodings are those that LLVM assembles.
    #[test]
    fn instructions_read_their_operands_onto_their_buses() {
        use crate::leakage::Event;
        let reads = |code: u32| {
            let size = if code & 3 == 3 { 4 } else { 2 };
            let mut bus = Bus::new(Memory {
                regions: std::vec![
                    Region {
                        start: 0x1000,
                        bytes: code.to_le_bytes()[..size].to_vec(),
                        writable: false,
                    },
                    Region {
                        start: 0x2000_0000,
                        bytes: std::vec![0; 0x1000],
                        writable: true,
                    },
                ],
            });
            // A stack pointer with room above it, for `c.swsp`.
            let sp = 0x2000_0f00;
            let mut core = Rv32::new(Extensions::all(), 0x1000, &[], sp, 0x1008);
            for (i, x) in core.x[8..16].iter_mut().enumerate() {
                *x = 0x2000_0100 + 0x100 * i as u32;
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
        let cases: [(u32, &[(u8, u8)]); 15] = [
            // `add a0, a1, a2`, `sw a1, 4(a2)`, `addi a0, zero, 5`, `lr.w a0, (a1)`,
            // `sc.w a0, a2, (a1)`.
            (0x00c5_8533, &[(11, 0), (12, 1)]),
            (0x00b6_2223, &[(12, 0), (11, 1)]),
            (0x0050_0513, &[]),
            (0x1005_a52f, &[(11, 0)]),
            (0x18c5_a52f, &[(11, 0), (12, 1)]),
            // `zext.h a0, a1`, which is pack with x0, `jalr ra, 0(a1)`.
            (0x0805_c533, &[(11, 0)]),
            (0x0005_80e7, &[(11, 0)]),
            // `c.mv a0, a1`, `c.add a0, a1`, `c.swsp a1, 8(sp)`, `c.li a0, 5`, `c.sub a0, a1`,
            // `c.andi a0, 3`.
            (0x852e, &[(11, 1)]),
            (0x952e, &[(10, 0), (11, 1)]),
            (0xc42e, &[(2, 0), (11, 1)]),
            (0x4515, &[]),
            (0x8d0d, &[(10, 0), (11, 1)]),
            (0x890d, &[(10, 0)]),
            // `cm.push {ra, s0}, -16`, which stores s0 and then ra, `cm.mvsa01 s0, s1`, two moves.
            (0xb852, &[(2, 0), (8, 1), (1, 1)]),
            (0xac26, &[(10, 0), (11, 0)]),
        ];
        for (code, expected) in cases {
            assert_eq!(reads(code), expected, "{code:#x}");
        }
    }

    #[test]
    fn architecture_strings() {
        let e = Extensions::parse("rv32i2p1_m2p0_c2p0_zmmul1p0_zca1p0").unwrap();
        assert!(e.m && e.c && e.zmmul && !e.a && !e.zbb);
        let e = Extensions::parse("rv32imac").unwrap();
        assert!(e.m && e.a && e.c && !e.f);
        let e = Extensions::parse("rv32i2p1_m2p0_a2p1_c2p0_zba1p0_zbb1p0_zbs1p0_zbkb1p0_zcb1p0")
            .unwrap();
        assert!(e.zba && e.zbb && e.zbs && e.zbkb && e.zcb && !e.zbc);
        // rustc 1.100 for -C target-cpu=rp2350-hazard3.
        let e = Extensions::parse(concat!(
            "rv32i2p1_m2p0_a2p1_c2p0_b1p0_zicsr2p0_zifencei2p0_zmmul1p0_zaamo1p0_zalrsc1p0_zca1p0",
            "_zcb1p0_zcmp1p0_zba1p0_zbb1p0_zbkb1p0_zbs1p0"
        ))
        .unwrap();
        assert!(e.m && e.a && e.c && e.zcb && e.zcmp && e.zba && e.zbb && e.zbkb && e.zbs);
        assert!(!e.zbc && !e.zicond && !e.f);
        assert!(Extensions::parse("rv64imac").is_none());
        assert!(Extensions::parse("rv32e2p0_c2p0").is_none());
    }

    #[test]
    fn compressed_offsets() {
        // c.j -2: 0xbffd. c.beqz s0, -4: 0xdc75.
        assert_eq!(cj(0xbffd) as i32, -2);
        assert_eq!(cb(0xdc75) as i32, -4);
    }

    #[test]
    fn carry_less_and_permutations() {
        assert_eq!(clmul(0b101, 0b11), 0b1111);
        assert_eq!(clmul(u32::MAX, u32::MAX) >> 32, 0x5555_5555);
        assert_eq!(xperm(0x7654_3210, 0x0000_0123, 4), 0x0000_0123);
        assert_eq!(xperm(0x4433_2211, 0x0001_0203, 8), 0x1122_3344);
        assert_eq!(xperm(0x4433_2211, 0x0000_00ff, 8), 0x1111_1100);
    }

    /// RV32 with every extension and `code` at 0x1000, run for `steps` instructions, the one at
    /// `turned` taking its condition the other way. Returns the processor and the condition that
    /// each instruction took.
    fn run_turned(
        code: &[u16],
        steps: usize,
        turned: usize,
    ) -> (Rv32, std::vec::Vec<Option<bool>>) {
        let bytes = code.iter().flat_map(|h| h.to_le_bytes()).collect();
        let mut bus = Bus::new(Memory {
            regions: std::vec![Region {
                start: 0x1000,
                bytes,
                writable: false,
            }],
        });
        let mut core = Rv32::new(Extensions::all(), 0x1000, &[], 0x2000_1000, 0xffff_fff0);
        let conditions = (0..steps)
            .map(|k| {
                bus.begin(None, None);
                if k == turned {
                    bus.invert();
                }
                core.step(&mut bus, 0).unwrap();
                bus.condition
            })
            .collect();
        (core, conditions)
    }

    #[test]
    fn zcmp_pushes_moves_and_pops() {
        let code: [u16; 7] = [
            0xb872, // cm.push {ra, s0-s2}, -16
            0xac26, // cm.mvsa01 s0, s1
            0xad62, // cm.mva01s s2, s0
            0xbe72, // cm.popret {ra, s0-s2}, 16
            0xb8fe, // cm.push {ra, s0-s11}, -112
            0xba42, // cm.pop {ra}, 16
            0xbc56, // cm.popretz {ra, s0}, 32
        ];
        let bytes = code.iter().flat_map(|h| h.to_le_bytes()).collect();
        let mut bus = Bus::new(Memory {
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
        let top = 0x2000_1000;
        let mut core = Rv32::new(Extensions::all(), 0x1000, &[0xa0, 0xa1], top, 0x1008);
        (core.x[8], core.x[9], core.x[18]) = (0x50, 0x51, 0x52);
        fn step(core: &mut Rv32, bus: &mut Bus) {
            bus.begin(None, None);
            core.step(bus, 0).unwrap();
        }
        let word = |bus: &Bus, address: u32| bus.memory.read(address, 4).unwrap();
        // s2 goes highest, then s1, s0 and ra, and sp moves down by the frame.
        step(&mut core, &mut bus);
        assert_eq!(core.x[2], top - 16);
        for (offset, value) in [(4, 0x52), (8, 0x51), (12, 0x50), (16, 0x1008)] {
            assert_eq!(word(&bus, top - offset), value);
        }
        step(&mut core, &mut bus);
        assert_eq!((core.x[8], core.x[9]), (0xa0, 0xa1));
        step(&mut core, &mut bus);
        assert_eq!((core.x[10], core.x[11]), (0x52, 0xa0));
        // The pop restores s0 to s2 and ra, moves sp back and returns to ra, the next push.
        step(&mut core, &mut bus);
        assert_eq!((core.x[8], core.x[9], core.x[18]), (0x50, 0x51, 0x52));
        assert_eq!((core.x[2], core.pc()), (top, 0x1008));
        // Thirteen registers make a frame of 64 bytes, and the immediate adds 48: s11 goes to the
        // top word and ra, thirteenth, 52 bytes below the top.
        step(&mut core, &mut bus);
        assert_eq!(core.x[2], top - 112);
        assert_eq!((word(&bus, top - 40), word(&bus, top - 52)), (0x52, 0x1008));
        // cm.pop {ra}, 16 takes ra from the top word of its frame of 16 bytes, never written.
        step(&mut core, &mut bus);
        assert_eq!((core.x[1], core.x[2]), (0, top - 96));
        // cm.popretz {ra, s0}, 32 zeroes a0 and returns to the ra it pops, here 0.
        core.x[10] = 7;
        step(&mut core, &mut bus);
        assert_eq!((core.x[10], core.x[2], core.pc()), (0, top - 64, 0));
    }

    #[test]
    fn a_fault_turns_a_condition() {
        // li a0, 1 then beqz a0 over the next instruction then li a1, 1 then li a1, 2, in their
        // 32-bit encodings: turned, the BEQ branches.
        let branch = [
            0x0513, 0x0010, 0x0463, 0x0005, 0x0593, 0x0010, 0x0593, 0x0020,
        ];
        let (core, conditions) = run_turned(&branch, 3, 1);
        assert_eq!(conditions, [None, Some(true), None]);
        assert_eq!(core.x[11], 2);
        let (core, _) = run_turned(&branch, 3, usize::MAX);
        assert_eq!(core.x[11], 1);
        // c.beqz s0 over the next instruction, s0 being zero, then c.li a1, 1 then c.li a1, 2:
        // turned, it goes on.
        let (core, conditions) = run_turned(&[0xc011, 0x4585, 0x4589], 2, 0);
        assert_eq!(conditions, [Some(false), None]);
        assert_eq!(core.x[11], 1);
        // li a0, 1 then czero.eqz a2, a0, a1, a1 being zero: turned, it keeps a0.
        let (core, conditions) = run_turned(&[0x0513, 0x0010, 0x5633, 0x0eb5], 2, 1);
        assert_eq!(conditions, [None, Some(false)]);
        assert_eq!(core.x[12], 1);
    }
}

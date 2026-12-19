//! The analysis of RISC-V code, RV32 and RV64, on a decoder of its own.
//!
//! The decoder reads the base instructions (I, M, A, Zicsr, Zifencei), the loads, stores and
//! moves of F and D, the compressed instructions (C), those of the bit manipulation extensions
//! (Zba, Zbb, Zbc, Zbs, Zbkb, Zbkx) and of Zicond, and since 0.2.6 those of the vector extension
//! (V), each as the registers that it reads and writes. RISC-V has no flags: a branch compares two
//! registers, and is a finding when one is secret.
//!
//! The vector registers v0 to v31 are secret or not each, and so is vl, the number of elements:
//! from a secret length, a loop over a secret number of elements. A vector load or store is a
//! finding when its base, its stride, its vector of indices, its mask (v0) or vl is secret, since
//! the addresses that it touches then depend on a secret. A vector operation writes a group of
//! registers, as many as `vsetvli` set (LMUL, 8 where the analysis does not know), and twice as
//! many to be safe where an operation widens: a secret result makes the whole group secret, and a
//! public one makes it public only where every element is written (a move of whole registers, or
//! a move of a value to every element unmasked with vl at its most), since elements past vl or
//! under the mask keep what they held. A division or a square root of a secret is a finding, as
//! the division of integers is.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::format;
use std::string::String;
use std::vec;
use std::vec::Vec;

use super::blocks::{Analysis, Key, Next};
use super::stack::{self, Place, Stack, join_places};
use super::values::{self, Comparison, Cond, Moves, Values, join_value_maps, truncate};
use super::{Callee, Finding, Helper, Helpers, Kind, Site, Summary};

/// Register ids: 0 to 31 the integer registers, `x0` always zero, and 32 to 63 the floating-point
/// registers.
const ZERO: u16 = 0;
const RA: u16 = 1;
const SP: u16 = 2;
/// The frame pointer, `s0`.
const F: u16 = 32;
/// The vector registers v0 to v31, from 64, and vl.
const V: u16 = 64;
const VL: u16 = 96;

/// The registers that carry arguments in the standard calling convention (`a0` to `a7`, `fa0` to
/// `fa7`), those that carry results, and those that a callee may change apart from the results.
const ARGUMENTS: [u16; 16] = [
    10,
    11,
    12,
    13,
    14,
    15,
    16,
    17,
    F + 10,
    F + 11,
    F + 12,
    F + 13,
    F + 14,
    F + 15,
    F + 16,
    F + 17,
];
const RESULTS: [u16; 4] = [10, 11, F + 10, F + 11];
const CLOBBERED: [u16; 31] = [
    RA,
    5,
    6,
    7,
    12,
    13,
    14,
    15,
    16,
    17,
    28,
    29,
    30,
    31,
    F,
    F + 1,
    F + 2,
    F + 3,
    F + 4,
    F + 5,
    F + 6,
    F + 7,
    F + 12,
    F + 13,
    F + 14,
    F + 15,
    F + 16,
    F + 17,
    F + 28,
    F + 29,
    F + 30,
];

/// The registers that a function must restore before it returns, and the return address: `ra`,
/// `s0` to `s11`, `fs0` to `fs11`.
const SAVED: [u16; 25] = [
    RA,
    8,
    9,
    18,
    19,
    20,
    21,
    22,
    23,
    24,
    25,
    26,
    27,
    F + 8,
    F + 9,
    F + 18,
    F + 19,
    F + 20,
    F + 21,
    F + 22,
    F + 23,
    F + 24,
    F + 25,
    F + 26,
    F + 27,
];

/// What an instruction does, as far as secrets go.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Op {
    /// A load of `width` bytes into `rd` from `base + offset`.
    Load {
        rd: u16,
        base: u16,
        offset: i64,
        width: i64,
    },
    /// A store of `width` bytes of `src` to `base + offset`.
    Store {
        src: u16,
        base: u16,
        offset: i64,
        width: i64,
    },
    /// An atomic operation on the word at `base`: it reads it into `rd` and writes `src` or a
    /// result of both.
    Atomic { rd: u16, base: u16, src: u16 },
    /// A conditional branch on `rs1` and `rs2`, taken where `cond` holds of them.
    Branch {
        rs1: u16,
        rs2: u16,
        offset: i64,
        cond: Cond,
    },
    /// A jump to `pc + offset` that writes the return address to `rd`: a call unless `rd` is
    /// `x0`.
    Jal { rd: u16, offset: i64 },
    /// A jump to `rs1 + offset` that writes the return address to `rd`.
    Jalr { rd: u16, rs1: u16, offset: i64 },
    /// `rd` the sum of `srcs`, the first shifted left by `shift` bits, and its low 32 bits taken
    /// first when `word` (`add.uw`): an address plus an index, among others.
    Sum {
        rd: u16,
        srcs: [u16; 2],
        shift: u32,
        word: bool,
    },
    /// `rd` computed from `srcs`, and, when `add` is given, exactly `srcs[0] + add`. `alu` says
    /// what it computes, where the analysis follows the values.
    Compute {
        rd: u16,
        srcs: Vec<u16>,
        add: Option<i64>,
        alu: Alu,
    },
    /// A division or a remainder of `srcs`, whose time depends on its operands on most
    /// processors.
    Divide { rd: u16, srcs: [u16; 2] },
    /// `rd` set to an immediate (`lui`, `c.li`), or to the program counter plus an immediate
    /// (`auipc`), which make addresses of constant data.
    Immediate {
        rd: u16,
        pc_relative: bool,
        value: i64,
    },
    /// No register written: fences, `ecall`, hints.
    Nothing,
    /// `vsetvli`, `vsetivli` and `vsetvl`: vl from the register `avl`, from an immediate where
    /// `None`, or at its most where `max`, kept where `keep`, and the group of registers (LMUL) and
    /// the bits of an element (SEW) that the immediate gives, or that the register `vtype` gives,
    /// not known here. `rd` gets vl.
    VectorConfig {
        rd: u16,
        avl: Option<u16>,
        vtype: Option<u16>,
        group: Option<u32>,
        sew: Option<u32>,
        max: bool,
        keep: bool,
    },
    /// A load or a store of the vector registers from `first`: `count` of them where known (whole
    /// registers, a mask), and otherwise as many as `fields` groups of elements of `eew` bits take.
    /// At `base`, by a stride register or a vector of indices of `eew` bits, under the mask v0
    /// where `masked`.
    VectorMemory {
        load: bool,
        first: u16,
        count: Option<u32>,
        fields: u32,
        eew: u32,
        base: u16,
        stride: Option<u16>,
        index: Option<u16>,
        masked: bool,
    },
    /// A vector operation.
    VectorCompute(VectorCompute),
}

/// A vector operation: the group from `vd` written from the groups `vsrcs` and the scalars
/// `ssrcs`, under the mask v0 where `masked`, groups of twice the registers where it widens or
/// narrows (`wide`). `scalar` is the register written instead from one register (`vmv.x.s`,
/// `vcpop.m`, `vfirst.m`, `vfmv.f.s`), `element` writes element 0 alone (`vmv.s.x`, `vfmv.s.f`),
/// `exact` writes every element up to vl (`vmv.v.v` and its kin), `copy` moves that many whole
/// registers (`vmv1r.v` to `vmv8r.v`), and `divide` divides or takes a root.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct VectorCompute {
    wide: bool,
    vd: u16,
    vsrcs: Vec<u16>,
    ssrcs: Vec<u16>,
    masked: bool,
    scalar: Option<u16>,
    element: bool,
    exact: bool,
    copy: Option<u32>,
    divide: bool,
}

/// What a computation does to the values of its sources, where the analysis follows them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Alu {
    /// The first source plus the immediate, as 32 bits sign-extended (`addiw`).
    AddWord(i64),
    /// The first source shifted left, logically right or arithmetically right.
    Shl(u32),
    Shr(u32),
    Sra(u32),
    /// The first source AND, OR or XOR the immediate.
    AndImm(i64),
    OrImm(i64),
    XorImm(i64),
    /// The first source less, AND, OR or XOR the second.
    Sub,
    And,
    Or,
    Xor,
    /// The first source, or 0 where the second is 0 (`czero.eqz`) or is not (`czero.nez`).
    CzeroEqz,
    CzeroNez,
    /// What `add` says, or nothing that the analysis follows.
    Other,
}

/// A decoded instruction: what it does and its text.
#[derive(Clone, Debug)]
struct Inst {
    op: Op,
    text: String,
}

const NAMES: [&str; 32] = [
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4",
    "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4",
    "t5", "t6",
];
const FNAMES: [&str; 32] = [
    "ft0", "ft1", "ft2", "ft3", "ft4", "ft5", "ft6", "ft7", "fs0", "fs1", "fa0", "fa1", "fa2",
    "fa3", "fa4", "fa5", "fa6", "fa7", "fs2", "fs3", "fs4", "fs5", "fs6", "fs7", "fs8", "fs9",
    "fs10", "fs11", "ft8", "ft9", "ft10", "ft11",
];

fn name(r: u16) -> &'static str {
    if r >= F {
        FNAMES[usize::from(r - F) % 32]
    } else {
        NAMES[usize::from(r) % 32]
    }
}

/// Sign-extends the low `bits` bits of `value`.
fn sext(value: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((u64::from(value) << shift) as i64) >> shift
}

/// Decodes the instruction at the start of `bytes`, for RV64 when `rv64` is set and RV32
/// otherwise. `None` with a length for bytes that do not decode.
fn decode(bytes: &[u8], rv64: bool) -> (Option<Inst>, u64) {
    if bytes.len() < 2 {
        return (None, 2);
    }
    let low = u16::from_le_bytes([bytes[0], bytes[1]]);
    if low & 3 != 3 {
        return (compressed(low, rv64), 2);
    }
    if bytes.len() < 4 {
        return (None, 4);
    }
    let w = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    // Longer encodings (48 bits and more) are not used by the extensions read here.
    if w & 0x1f == 0x1f {
        return (None, 4);
    }
    (full(w, rv64), 4)
}

/// An instruction of `_len` bytes, which the caller of `decode` gets with it.
fn inst(op: Op, _len: u64, text: String) -> Option<Inst> {
    Some(Inst { op, text })
}

/// The registers of the vector group of LMUL `zimm & 7` in the immediate of `vsetvli`, 1, 2, 4 or
/// 8, 1 for the fractions, none for the reserved value, and the bits of an element of SEW in bits 5
/// to 3, 8 to 64.
fn vector_type(zimm: u32) -> (Option<u32>, Option<u32>) {
    let group = match zimm & 7 {
        0 => Some(1),
        1 => Some(2),
        2 => Some(4),
        3 => Some(8),
        5..=7 => Some(1),
        _ => None,
    };
    let sew = match (zimm >> 3) & 7 {
        k @ 0..=3 => Some(8 << k),
        _ => None,
    };
    (group, sew)
}

/// A vector load or store, of LOAD-FP or STORE-FP with a vector width: unit-stride (mop 0), whole
/// registers (lumop 8), a mask (lumop 11), fault-only-first (lumop 16), strided (mop 2), or by a
/// vector of indices (mop 1 and 3).
fn vector_memory(w: u32, load: bool) -> Option<Inst> {
    let first = ((w >> 7) & 31) as u16;
    let base = ((w >> 15) & 31) as u16;
    let field = ((w >> 20) & 31) as u16;
    let masked = (w >> 25) & 1 == 0;
    let fields = (w >> 29) + 1;
    let eew = match (w >> 12) & 7 {
        0 => 8,
        5 => 16,
        6 => 32,
        _ => 64,
    };
    if (w >> 28) & 1 == 1 {
        return None;
    }
    let (count, stride, index) = match (w >> 26) & 3 {
        0 => match field {
            0b00000 | 0b10000 => (None, None, None),
            0b01000 => (Some(fields), None, None),
            0b01011 => (Some(1), None, None),
            _ => return None,
        },
        2 => (None, Some(field), None),
        _ => (None, None, Some(V + field)),
    };
    let what = if load { "load" } else { "store" };
    inst(
        Op::VectorMemory {
            load,
            first: V + first,
            count,
            fields,
            eew,
            base,
            stride,
            index,
            masked,
        },
        4,
        format!("vector {what} v{first}, ({}) {w:#010x}", name(base)),
    )
}

/// A vector operation of OP-V: configuration (funct3 7), or arithmetic on vectors (OPIVV, OPFVV,
/// OPMVV), on a vector and an immediate (OPIVI), and on a vector and a scalar (OPIVX, OPMVX, and
/// OPFVF with a floating-point register).
fn vector_op(w: u32) -> Option<Inst> {
    let funct3 = (w >> 12) & 7;
    let vd = ((w >> 7) & 31) as u16;
    let rs1 = ((w >> 15) & 31) as u16;
    let vs2 = ((w >> 20) & 31) as u16;
    let masked = (w >> 25) & 1 == 0;
    let funct6 = w >> 26;
    let text = format!("vector operation {w:#010x}");
    if funct3 == 7 {
        let (avl, vtype, (group, sew), max, keep) = if w >> 31 == 0 {
            // vsetvli rd, rs1, zimm
            (
                (rs1 != ZERO).then_some(rs1),
                None,
                vector_type(w >> 20),
                rs1 == ZERO && vd != ZERO,
                rs1 == ZERO && vd == ZERO,
            )
        } else if w >> 30 == 0b11 {
            // vsetivli rd, uimm, zimm
            (None, None, vector_type(w >> 20), false, false)
        } else if w >> 25 == 0b100_0000 {
            // vsetvl rd, rs1, rs2
            (
                (rs1 != ZERO).then_some(rs1),
                Some(vs2),
                (None, None),
                rs1 == ZERO && vd != ZERO,
                rs1 == ZERO && vd == ZERO,
            )
        } else {
            return None;
        };
        return inst(
            Op::VectorConfig {
                rd: vd,
                avl,
                vtype,
                group,
                sew,
                max,
                keep,
            },
            4,
            format!("vector configuration {w:#010x}"),
        );
    }
    // The second source: a vector (vs1), a scalar of the integer or the floating-point registers,
    // or an immediate.
    let (vector, scalar): (Option<u16>, Option<u16>) = match funct3 {
        0..=2 => (Some(V + rs1), None),
        3 => (None, None),
        5 => (None, Some(F + rs1)),
        _ => (None, Some(rs1)),
    };
    let float = funct3 == 1 || funct3 == 5;
    let integer_m = funct3 == 2 || funct3 == 6;
    let compute = |vd: u16, vsrcs: Vec<u16>, ssrcs: Vec<u16>| VectorCompute {
        vd,
        vsrcs,
        ssrcs,
        masked,
        ..VectorCompute::default()
    };
    let op = match (funct6, funct3) {
        // vmv.x.s, vcpop.m, vfirst.m, and vfmv.f.s: a scalar from vs2, and v0 for the masked ones
        (0b010000, 2) | (0b010000, 1) => VectorCompute {
            scalar: Some(if funct3 == 1 { F + vd } else { vd }),
            ..compute(V + vd, vec![V + vs2], Vec::new())
        },
        // vmv.s.x and vfmv.s.f: element 0 of vd from a scalar
        (0b010000, 6) | (0b010000, 5) => VectorCompute {
            element: true,
            masked: false,
            ..compute(V + vd, Vec::new(), scalar.into_iter().collect())
        },
        // vmv.v.v, vmv.v.x, vmv.v.i unmasked: every element from vs1, a scalar or an immediate.
        // vmerge masked: from vs2 and those under the mask v0.
        (0b010111, 0 | 3 | 4) if !masked => VectorCompute {
            exact: true,
            ..compute(
                V + vd,
                vector.into_iter().collect(),
                scalar.into_iter().collect(),
            )
        },
        // vmv1r.v to vmv8r.v: whole registers from vs2
        (0b100111, 3) => VectorCompute {
            copy: Some(u32::from(rs1) + 1),
            masked: false,
            ..compute(V + vd, vec![V + vs2], Vec::new())
        },
        _ => {
            let divide = (integer_m && (0b100000..=0b100011).contains(&funct6))
                || (float && (funct6 == 0b100000 || funct6 == 0b100001))
                || (funct3 == 1 && funct6 == 0b010011 && rs1 == 0);
            let mut vsrcs = vec![V + vs2];
            vsrcs.extend(vector);
            // widening (funct6 from 0b110000) and narrowing (0b101100 to 0b101111 of OPIVV, OPIVX,
            // OPIVI) take or give groups of twice the registers
            let wide = funct6 >= 0b11_0000
                || (matches!(funct3, 0 | 3 | 4) && (0b10_1100..=0b10_1111).contains(&funct6));
            VectorCompute {
                divide,
                wide,
                ..compute(V + vd, vsrcs, scalar.into_iter().collect())
            }
        }
    };
    inst(Op::VectorCompute(op), 4, text)
}

/// A 32-bit instruction.
fn full(w: u32, rv64: bool) -> Option<Inst> {
    let opcode = w & 0x7f;
    let rd = ((w >> 7) & 31) as u16;
    let funct3 = (w >> 12) & 7;
    let rs1 = ((w >> 15) & 31) as u16;
    let rs2 = ((w >> 20) & 31) as u16;
    let funct7 = w >> 25;
    let imm_i = sext(w >> 20, 12);
    let imm_s = sext(((w >> 25) << 5) | ((w >> 7) & 31), 12);
    let imm_b = sext(
        ((w >> 31) << 12)
            | (((w >> 7) & 1) << 11)
            | (((w >> 25) & 0x3f) << 5)
            | (((w >> 8) & 0xf) << 1),
        13,
    );
    let imm_u = sext(w & 0xffff_f000, 32);
    let imm_j = sext(
        ((w >> 31) << 20)
            | (((w >> 12) & 0xff) << 12)
            | (((w >> 20) & 1) << 11)
            | (((w >> 21) & 0x3ff) << 1),
        21,
    );
    let (n, nd, n1, n2) = (name, name(rd), name(rs1), name(rs2));
    match opcode {
        0x03 => {
            let (m, width) = match funct3 {
                0 => ("lb", 1),
                1 => ("lh", 2),
                2 => ("lw", 4),
                3 if rv64 => ("ld", 8),
                4 => ("lbu", 1),
                5 => ("lhu", 2),
                6 if rv64 => ("lwu", 4),
                _ => return None,
            };
            inst(
                Op::Load {
                    rd,
                    base: rs1,
                    offset: imm_i,
                    width,
                },
                4,
                format!("{m} {nd}, {imm_i}({n1})"),
            )
        }
        0x07 if matches!(funct3, 0 | 5 | 6 | 7) => vector_memory(w, true),
        0x27 if matches!(funct3, 0 | 5 | 6 | 7) => vector_memory(w, false),
        0x57 => vector_op(w),
        0x07 => {
            let (m, width) = match funct3 {
                1 => ("flh", 2),
                2 => ("flw", 4),
                3 => ("fld", 8),
                4 => ("flq", 16),
                _ => return None,
            };
            inst(
                Op::Load {
                    rd: F + rd,
                    base: rs1,
                    offset: imm_i,
                    width,
                },
                4,
                format!("{m} {}, {imm_i}({n1})", n(F + rd)),
            )
        }
        0x0f => inst(
            Op::Nothing,
            4,
            String::from(if funct3 == 1 { "fence.i" } else { "fence" }),
        ),
        0x13 | 0x1b => {
            let w32 = if opcode == 0x1b { "w" } else { "" };
            let m = match funct3 {
                0 => "addi",
                1 => "slli",
                2 => "slti",
                3 => "sltiu",
                4 => "xori",
                5 if funct7 & 0x20 != 0 => "srai",
                5 => "srli",
                6 => "ori",
                _ => "andi",
            };
            // Additions that give an address exactly: `addi`, not the 32-bit `addiw`.
            let add = (opcode == 0x13 && funct3 == 0).then_some(imm_i);
            let text = match (funct3, rs1, imm_i) {
                (0, 0, _) if opcode == 0x13 => format!("li {nd}, {imm_i}"),
                (0, _, 0) if opcode == 0x13 => format!("mv {nd}, {n1}"),
                (1 | 5, _, _) => format!("{m}{w32} {nd}, {n1}, {}", (w >> 20) & 0x3f),
                _ => format!("{m}{w32} {nd}, {n1}, {imm_i}"),
            };
            if rs1 == ZERO && opcode == 0x13 && funct3 == 0 {
                return inst(
                    Op::Immediate {
                        rd,
                        pc_relative: false,
                        value: imm_i,
                    },
                    4,
                    text,
                );
            }
            let shamt = (w >> 20) & 0x3f;
            let alu = match (opcode, funct3) {
                (0x1b, 0) => Alu::AddWord(imm_i),
                (0x13, 1) => Alu::Shl(shamt),
                (0x13, 5) if funct7 & 0x20 != 0 => Alu::Sra(shamt),
                (0x13, 5) => Alu::Shr(shamt),
                (0x13, 4) => Alu::XorImm(imm_i),
                (0x13, 6) => Alu::OrImm(imm_i),
                (0x13, 7) => Alu::AndImm(imm_i),
                _ => Alu::Other,
            };
            inst(
                Op::Compute {
                    rd,
                    srcs: vec![rs1],
                    add,
                    alu,
                },
                4,
                text,
            )
        }
        0x17 => inst(
            Op::Immediate {
                rd,
                pc_relative: true,
                value: imm_u,
            },
            4,
            format!("auipc {nd}, {:#x}", (w >> 12) & 0xfffff),
        ),
        0x23 => {
            let (m, width) = match funct3 {
                0 => ("sb", 1),
                1 => ("sh", 2),
                2 => ("sw", 4),
                3 if rv64 => ("sd", 8),
                _ => return None,
            };
            inst(
                Op::Store {
                    src: rs2,
                    base: rs1,
                    offset: imm_s,
                    width,
                },
                4,
                format!("{m} {n2}, {imm_s}({n1})"),
            )
        }
        0x27 => {
            let (m, width) = match funct3 {
                1 => ("fsh", 2),
                2 => ("fsw", 4),
                3 => ("fsd", 8),
                4 => ("fsq", 16),
                _ => return None,
            };
            inst(
                Op::Store {
                    src: F + rs2,
                    base: rs1,
                    offset: imm_s,
                    width,
                },
                4,
                format!("{m} {}, {imm_s}({n1})", n(F + rs2)),
            )
        }
        0x2f if funct3 == 2 || funct3 == 3 => {
            let size = if funct3 == 2 { "w" } else { "d" };
            let m = match w >> 27 {
                0x00 => "amoadd",
                0x01 => "amoswap",
                0x02 => "lr",
                0x03 => "sc",
                0x04 => "amoxor",
                0x08 => "amoor",
                0x0c => "amoand",
                0x10 => "amomin",
                0x14 => "amomax",
                0x18 => "amominu",
                0x1c => "amomaxu",
                _ => return None,
            };
            inst(
                Op::Atomic {
                    rd,
                    base: rs1,
                    src: rs2,
                },
                4,
                format!("{m}.{size} {nd}, {n2}, ({n1})"),
            )
        }
        0x33 | 0x3b => {
            let w32 = opcode == 0x3b;
            let divide = funct7 == 0x01 && funct3 >= 4;
            let m = match (funct7, funct3) {
                (0x00, 0) => "add",
                (0x20, 0) => "sub",
                (0x00, 1) => "sll",
                (0x00, 2) => "slt",
                (0x00, 3) => "sltu",
                (0x00, 4) => "xor",
                (0x00, 5) => "srl",
                (0x20, 5) => "sra",
                (0x00, 6) => "or",
                (0x00, 7) => "and",
                (0x01, 0) => "mul",
                (0x01, 1) => "mulh",
                (0x01, 2) => "mulhsu",
                (0x01, 3) => "mulhu",
                (0x01, 4) => "div",
                (0x01, 5) => "divu",
                (0x01, 6) => "rem",
                (0x01, 7) => "remu",
                (0x04, 0) => "add.uw",
                (0x04, 4) => "pack",
                (0x04, 7) => "packh",
                (0x05, 1) => "clmul",
                (0x05, 2) => "clmulr",
                (0x05, 3) => "clmulh",
                (0x05, 4) => "min",
                (0x05, 5) => "minu",
                (0x05, 6) => "max",
                (0x05, 7) => "maxu",
                (0x07, 5) => "czero.eqz",
                (0x07, 7) => "czero.nez",
                (0x10, 2) => "sh1add",
                (0x10, 4) => "sh2add",
                (0x10, 6) => "sh3add",
                (0x14, 1) => "bset",
                (0x14, 2) => "xperm4",
                (0x14, 4) => "xperm8",
                (0x20, 4) => "xnor",
                (0x20, 6) => "orn",
                (0x20, 7) => "andn",
                (0x24, 1) => "bclr",
                (0x24, 5) => "bext",
                (0x30, 1) => "rol",
                (0x30, 5) => "ror",
                (0x34, 1) => "binv",
                _ => return None,
            };
            let m = if w32 {
                format!("{m}w")
            } else {
                String::from(m)
            };
            let text = format!("{m} {nd}, {n1}, {n2}");
            // `add`, and on RV64 `add.uw`, and `sh1add` to `sh3add` and their `.uw` forms.
            let shift = if funct7 == 0x10 { funct3 / 2 } else { 0 };
            let sum = matches!((funct7, funct3), (0x00, 0) | (0x04, 0) | (0x10, 2 | 4 | 6))
                && (!w32 || funct7 != 0x00);
            let alu = match (w32, funct7, funct3) {
                (false, 0x20, 0) => Alu::Sub,
                (false, 0x00, 4) => Alu::Xor,
                (false, 0x00, 6) => Alu::Or,
                (false, 0x00, 7) => Alu::And,
                (false, 0x07, 5) => Alu::CzeroEqz,
                (false, 0x07, 7) => Alu::CzeroNez,
                _ => Alu::Other,
            };
            if divide {
                inst(
                    Op::Divide {
                        rd,
                        srcs: [rs1, rs2],
                    },
                    4,
                    text,
                )
            } else if sum {
                inst(
                    Op::Sum {
                        rd,
                        srcs: [rs1, rs2],
                        shift,
                        word: w32,
                    },
                    4,
                    text,
                )
            } else {
                inst(
                    Op::Compute {
                        rd,
                        srcs: vec![rs1, rs2],
                        add: None,
                        alu,
                    },
                    4,
                    text,
                )
            }
        }
        0x37 => inst(
            Op::Immediate {
                rd,
                pc_relative: false,
                value: imm_u,
            },
            4,
            format!("lui {nd}, {:#x}", (w >> 12) & 0xfffff),
        ),
        0x43 | 0x47 | 0x4b | 0x4f => {
            let rs3 = ((w >> 27) & 31) as u16;
            let m = ["fmadd", "fmsub", "fnmsub", "fnmadd"][((opcode >> 2) & 3) as usize];
            inst(
                Op::Compute {
                    rd: F + rd,
                    srcs: vec![F + rs1, F + rs2, F + rs3],
                    add: None,
                    alu: Alu::Other,
                },
                4,
                format!(
                    "{m} {}, {}, {}, {}",
                    n(F + rd),
                    n(F + rs1),
                    n(F + rs2),
                    n(F + rs3)
                ),
            )
        }
        0x53 => {
            // The destination is an integer register for comparisons, conversions to integers,
            // moves to integer registers and `fclass`; the source is one for conversions from
            // integers and moves from them.
            let to_x = matches!(funct7 >> 2, 0x14 | 0x18 | 0x1c);
            let from_x = matches!(funct7 >> 2, 0x1a | 0x1e);
            let one = matches!(funct7 >> 2, 0x0b | 0x08 | 0x18 | 0x1a | 0x1c | 0x1e);
            let d = if to_x { rd } else { F + rd };
            let s1 = if from_x { rs1 } else { F + rs1 };
            let mut srcs = vec![s1];
            if !one {
                srcs.push(F + rs2);
            }
            let text = format!("fp.op{funct7:#x} {}, {}", n(d), n(s1));
            inst(
                Op::Compute {
                    rd: d,
                    srcs,
                    add: None,
                    alu: Alu::Other,
                },
                4,
                text,
            )
        }
        0x63 => {
            let (m, cond) = match funct3 {
                0 => ("beq", Cond::Eq),
                1 => ("bne", Cond::Ne),
                4 => ("blt", Cond::Slt),
                5 => ("bge", Cond::Sge),
                6 => ("bltu", Cond::Ult),
                7 => ("bgeu", Cond::Uge),
                _ => return None,
            };
            inst(
                Op::Branch {
                    rs1,
                    rs2,
                    offset: imm_b,
                    cond,
                },
                4,
                format!("{m} {n1}, {n2}, {imm_b:+}"),
            )
        }
        0x67 if funct3 == 0 => {
            let text = match (rd, rs1, imm_i) {
                (0, 1, 0) => String::from("ret"),
                (0, _, _) => format!("jr {imm_i}({n1})"),
                _ => format!("jalr {nd}, {imm_i}({n1})"),
            };
            inst(
                Op::Jalr {
                    rd,
                    rs1,
                    offset: imm_i,
                },
                4,
                text,
            )
        }
        0x6f => {
            let text = if rd == 0 {
                format!("j {imm_j:+}")
            } else {
                format!("jal {nd}, {imm_j:+}")
            };
            inst(Op::Jal { rd, offset: imm_j }, 4, text)
        }
        0x73 => match funct3 {
            0 => inst(Op::Nothing, 4, format!("system {:#x}", w >> 20)),
            1..=3 => inst(
                Op::Compute {
                    rd,
                    srcs: vec![],
                    add: None,
                    alu: Alu::Other,
                },
                4,
                format!(
                    "csr{} {nd}, {:#x}, {n1}",
                    ["", "rw", "rs", "rc"][funct3 as usize],
                    w >> 20
                ),
            ),
            5..=7 => inst(
                Op::Compute {
                    rd,
                    srcs: vec![],
                    add: None,
                    alu: Alu::Other,
                },
                4,
                format!(
                    "csr{}i {nd}, {:#x}",
                    ["", "", "", "", "", "rw", "rs", "rc"][funct3 as usize],
                    w >> 20
                ),
            ),
            _ => None,
        },
        _ => None,
    }
}

/// A compressed instruction.
fn compressed(c: u16, rv64: bool) -> Option<Inst> {
    let c32 = u32::from(c);
    let bit = |i: u32| (c32 >> i) & 1;
    let bits = |hi: u32, lo: u32| (c32 >> lo) & ((1 << (hi - lo + 1)) - 1);
    let funct3 = bits(15, 13);
    // The registers x8 to x15 of the three-bit fields.
    let r3 = |lo: u32| 8 + bits(lo + 2, lo) as u16;
    let r5 = |lo: u32| bits(lo + 4, lo) as u16;
    let n = name;
    match (c & 3, funct3) {
        (0, 0) => {
            let imm = (bits(10, 7) << 6) | (bits(12, 11) << 4) | (bit(5) << 3) | (bit(6) << 2);
            if imm == 0 {
                return None;
            }
            let rd = r3(2);
            inst(
                Op::Compute {
                    rd,
                    srcs: vec![SP],
                    add: Some(i64::from(imm)),
                    alu: Alu::Other,
                },
                2,
                format!("c.addi4spn {}, sp, {imm}", n(rd)),
            )
        }
        (0, 1 | 2 | 3 | 5 | 6 | 7) => {
            let word = (bits(12, 10) << 3) | (bit(6) << 2) | (bit(5) << 6);
            let double = (bits(12, 10) << 3) | (bits(6, 5) << 6);
            let (rs1, r) = (r3(7), r3(2));
            let (m, reg, width, offset) = match funct3 {
                1 => ("c.fld", F + r, 8, double),
                2 => ("c.lw", r, 4, word),
                3 if rv64 => ("c.ld", r, 8, double),
                3 => ("c.flw", F + r, 4, word),
                5 => ("c.fsd", F + r, 8, double),
                6 => ("c.sw", r, 4, word),
                7 if rv64 => ("c.sd", r, 8, double),
                _ => ("c.fsw", F + r, 4, word),
            };
            let offset = i64::from(offset);
            let text = format!("{m} {}, {offset}({})", n(reg), n(rs1));
            if funct3 < 4 {
                inst(
                    Op::Load {
                        rd: reg,
                        base: rs1,
                        offset,
                        width,
                    },
                    2,
                    text,
                )
            } else {
                inst(
                    Op::Store {
                        src: reg,
                        base: rs1,
                        offset,
                        width,
                    },
                    2,
                    text,
                )
            }
        }
        (1, 0) => {
            let rd = r5(7);
            let imm = sext((bit(12) << 5) | bits(6, 2), 6);
            let text = if rd == 0 {
                String::from("c.nop")
            } else {
                format!("c.addi {}, {imm}", n(rd))
            };
            inst(
                Op::Compute {
                    rd,
                    srcs: vec![rd],
                    add: Some(imm),
                    alu: Alu::Other,
                },
                2,
                text,
            )
        }
        (1, 1) if !rv64 => {
            let offset = cj(c32);
            inst(Op::Jal { rd: RA, offset }, 2, format!("c.jal {offset:+}"))
        }
        (1, 1) => {
            let rd = r5(7);
            let imm = sext((bit(12) << 5) | bits(6, 2), 6);
            inst(
                Op::Compute {
                    rd,
                    srcs: vec![rd],
                    add: None,
                    alu: Alu::AddWord(imm),
                },
                2,
                format!("c.addiw {}, {imm}", n(rd)),
            )
        }
        (1, 2) => {
            let rd = r5(7);
            let imm = sext((bit(12) << 5) | bits(6, 2), 6);
            inst(
                Op::Immediate {
                    rd,
                    pc_relative: false,
                    value: imm,
                },
                2,
                format!("c.li {}, {imm}", n(rd)),
            )
        }
        (1, 3) => {
            let rd = r5(7);
            if rd == SP {
                let imm = sext(
                    (bit(12) << 9)
                        | (bits(4, 3) << 7)
                        | (bit(5) << 6)
                        | (bit(2) << 5)
                        | (bit(6) << 4),
                    10,
                );
                inst(
                    Op::Compute {
                        rd: SP,
                        srcs: vec![SP],
                        add: Some(imm),
                        alu: Alu::Other,
                    },
                    2,
                    format!("c.addi16sp sp, {imm}"),
                )
            } else {
                let imm = sext((bit(12) << 17) | (bits(6, 2) << 12), 18);
                inst(
                    Op::Immediate {
                        rd,
                        pc_relative: false,
                        value: imm,
                    },
                    2,
                    format!("c.lui {}, {:#x}", n(rd), (imm >> 12) & 0xfffff),
                )
            }
        }
        (1, 4) => {
            let rd = r3(7);
            let rs2 = r3(2);
            let m = match bits(11, 10) {
                0 => "c.srli",
                1 => "c.srai",
                2 => "c.andi",
                _ => match (bit(12), bits(6, 5)) {
                    (0, 0) => "c.sub",
                    (0, 1) => "c.xor",
                    (0, 2) => "c.or",
                    (0, 3) => "c.and",
                    (1, 0) => "c.subw",
                    (1, 1) => "c.addw",
                    _ => return None,
                },
            };
            let srcs = if bits(11, 10) == 3 {
                vec![rd, rs2]
            } else {
                vec![rd]
            };
            let text = if bits(11, 10) == 3 {
                format!("{m} {}, {}", n(rd), n(rs2))
            } else {
                format!("{m} {}, {}", n(rd), sext((bit(12) << 5) | bits(6, 2), 6))
            };
            let imm6 = sext((bit(12) << 5) | bits(6, 2), 6);
            let shamt = (bit(12) << 5) | bits(6, 2);
            let alu = match (bits(11, 10), bit(12), bits(6, 5)) {
                (0, ..) => Alu::Shr(shamt),
                (1, ..) => Alu::Sra(shamt),
                (2, ..) => Alu::AndImm(imm6),
                (_, 0, 0) => Alu::Sub,
                (_, 0, 1) => Alu::Xor,
                (_, 0, 2) => Alu::Or,
                (_, 0, 3) => Alu::And,
                _ => Alu::Other,
            };
            inst(
                Op::Compute {
                    rd,
                    srcs,
                    add: None,
                    alu,
                },
                2,
                text,
            )
        }
        (1, 5) => {
            let offset = cj(c32);
            inst(Op::Jal { rd: ZERO, offset }, 2, format!("c.j {offset:+}"))
        }
        (1, 6 | 7) => {
            let offset = sext(
                (bit(12) << 8)
                    | (bits(11, 10) << 3)
                    | (bits(6, 5) << 6)
                    | (bits(4, 3) << 1)
                    | (bit(2) << 5),
                9,
            );
            let rs1 = r3(7);
            let (m, cond) = if funct3 == 6 {
                ("c.beqz", Cond::Eq)
            } else {
                ("c.bnez", Cond::Ne)
            };
            inst(
                Op::Branch {
                    rs1,
                    rs2: ZERO,
                    offset,
                    cond,
                },
                2,
                format!("{m} {}, {offset:+}", n(rs1)),
            )
        }
        (2, 0) => {
            let rd = r5(7);
            inst(
                Op::Compute {
                    rd,
                    srcs: vec![rd],
                    add: None,
                    alu: Alu::Shl((bit(12) << 5) | bits(6, 2)),
                },
                2,
                format!("c.slli {}, {}", n(rd), (bit(12) << 5) | bits(6, 2)),
            )
        }
        (2, 1..=3) => {
            let rd = r5(7);
            let word = (bit(12) << 5) | (bits(6, 4) << 2) | (bits(3, 2) << 6);
            let double = (bit(12) << 5) | (bits(6, 5) << 3) | (bits(4, 2) << 6);
            let (m, reg, width, offset) = match funct3 {
                1 => ("c.fldsp", F + rd, 8, double),
                2 => ("c.lwsp", rd, 4, word),
                _ if rv64 => ("c.ldsp", rd, 8, double),
                _ => ("c.flwsp", F + rd, 4, word),
            };
            let offset = i64::from(offset);
            inst(
                Op::Load {
                    rd: reg,
                    base: SP,
                    offset,
                    width,
                },
                2,
                format!("{m} {}, {offset}(sp)", n(reg)),
            )
        }
        (2, 4) => {
            let (rd, rs2) = (r5(7), r5(2));
            match (bit(12), rd, rs2) {
                (0, 0, _) => None,
                (0, _, 0) => inst(
                    Op::Jalr {
                        rd: ZERO,
                        rs1: rd,
                        offset: 0,
                    },
                    2,
                    {
                        if rd == RA {
                            String::from("c.jr ra")
                        } else {
                            format!("c.jr {}", n(rd))
                        }
                    },
                ),
                (0, _, _) => inst(
                    Op::Compute {
                        rd,
                        srcs: vec![rs2],
                        add: Some(0),
                        alu: Alu::Other,
                    },
                    2,
                    format!("c.mv {}, {}", n(rd), n(rs2)),
                ),
                (_, 0, 0) => inst(Op::Nothing, 2, String::from("c.ebreak")),
                (_, _, 0) => inst(
                    Op::Jalr {
                        rd: RA,
                        rs1: rd,
                        offset: 0,
                    },
                    2,
                    format!("c.jalr {}", n(rd)),
                ),
                _ => inst(
                    Op::Sum {
                        rd,
                        srcs: [rd, rs2],
                        shift: 0,
                        word: false,
                    },
                    2,
                    format!("c.add {}, {}", n(rd), n(rs2)),
                ),
            }
        }
        (2, 5..=7) => {
            let rs2 = r5(2);
            let word = (bits(12, 9) << 2) | (bits(8, 7) << 6);
            let double = (bits(12, 10) << 3) | (bits(9, 7) << 6);
            let (m, reg, width, offset) = match funct3 {
                5 => ("c.fsdsp", F + rs2, 8, double),
                6 => ("c.swsp", rs2, 4, word),
                _ if rv64 => ("c.sdsp", rs2, 8, double),
                _ => ("c.fswsp", F + rs2, 4, word),
            };
            let offset = i64::from(offset);
            inst(
                Op::Store {
                    src: reg,
                    base: SP,
                    offset,
                    width,
                },
                2,
                format!("{m} {}, {offset}(sp)", n(reg)),
            )
        }
        _ => None,
    }
}

/// The offset of `c.j` and `c.jal`.
fn cj(c: u32) -> i64 {
    let bit = |i: u32| (c >> i) & 1;
    sext(
        (bit(12) << 11)
            | (bit(11) << 4)
            | (((c >> 9) & 3) << 8)
            | (bit(8) << 10)
            | (bit(7) << 6)
            | (bit(6) << 7)
            | (((c >> 3) & 7) << 1)
            | (bit(2) << 5),
        12,
    )
}

/// What the analysis knows at one point of a function.
#[derive(Clone, PartialEq, Eq, Default)]
struct State {
    regs: BTreeSet<u16>,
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
    /// The registers that hold an address of constant data, and the value where it is known,
    /// from `auipc` (and `lui`) and additions of immediates to them.
    constant: BTreeMap<u16, Option<u64>>,
    /// The values that registers may hold, where the analysis knows a few: constants, and the
    /// counters and indices of loops with constant bounds. On RV32 sign-extended from 32 bits.
    values: BTreeMap<u16, Values>,
    /// The values of words spilled to the stack, by offset, with their size.
    slot_values: BTreeMap<i64, (i64, Values)>,
    /// The registers that `mv` copied another register into, while neither changed: a branch
    /// that narrows the values of one narrows those of the other.
    moves: Moves,
    /// The registers of a vector group (LMUL), where `vsetvli` set it, and whether vl is at its
    /// most, so that an operation without a mask writes every element of its group.
    vector_group: Option<u32>,
    vector_sew: Option<u32>,
    vl_max: bool,
}

impl State {
    fn entry(incoming_secret: bool) -> Self {
        State {
            sp: Some(0),
            stack: Stack::entry(incoming_secret, 0),
            unchanged: SAVED.iter().copied().collect(),
            // vl and the vector type come from the caller, whatever it left there.
            regs: BTreeSet::from([VL]),
            ..State::default()
        }
    }

    /// Whether one of the `n` vector registers from `v` is secret.
    fn group_secret(&self, v: u16, n: u32) -> bool {
        (v..(v + n as u16).min(V + 32)).any(|r| self.secret(r))
    }

    /// What a call leaves of the vector unit: any register may hold anything, and vl and the
    /// vector type are the callee's.
    fn clobber_vectors(&mut self) {
        self.regs.extend(V..V + 32);
        self.regs.insert(VL);
        self.vector_group = None;
        self.vector_sew = None;
        self.vl_max = false;
    }

    fn join(&mut self, other: &State) -> bool {
        let before = self.clone();
        self.regs.extend(other.regs.iter().copied());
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
            .iter()
            .filter_map(|(r, v)| {
                let w = other.constant.get(r)?;
                Some((*r, if v == w { *v } else { None }))
            })
            .collect();
        join_value_maps(&mut self.values, &other.values);
        self.slot_values = self
            .slot_values
            .iter()
            .filter_map(|(o, (size, v))| {
                let (other_size, w) = other.slot_values.get(o)?;
                (size == other_size).then_some(())?;
                Some((*o, (*size, values::join_values(v, w)?)))
            })
            .collect();
        self.moves.retain(|r, m| other.moves.get(r) == Some(m));
        if self.vector_group != other.vector_group {
            self.vector_group = None;
        }
        if self.vector_sew != other.vector_sew {
            self.vector_sew = None;
        }
        self.vl_max &= other.vl_max;
        *self != before
    }

    fn secret(&self, r: u16) -> bool {
        r != ZERO && r != SP && self.regs.contains(&r)
    }

    fn write(&mut self, r: u16, secret: bool) {
        if r == ZERO {
            return;
        }
        self.constant.remove(&r);
        self.unchanged.remove(&r);
        self.values.remove(&r);
        values::forget_moves(&mut self.moves, r);
        if secret {
            self.regs.insert(r);
        } else {
            self.regs.remove(&r);
        }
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
                .filter_map(|(&o, (_, v))| Some((2, o, one(v)?))),
        );
        Key { places, values }
    }

    /// The values of `r`, where the analysis knows them.
    fn value_of(&self, r: u16) -> Option<Values> {
        if r == ZERO {
            return Some(Values::from([0]));
        }
        self.values.get(&r).cloned()
    }

    /// Records the values of `r`.
    fn set_values(&mut self, r: u16, values: Option<Values>) {
        if r == ZERO {
            return;
        }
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
        self.slot_values
            .retain(|&o, (s, _)| o + *s <= lo || o >= hi);
    }

    /// Where `r` points on the stack, if it may hold an address on it.
    fn place(&self, r: u16) -> Option<Place> {
        if r == SP {
            Some(self.sp.map_or(Place::Anywhere, Place::At))
        } else {
            self.places.get(&r).copied()
        }
    }

    /// Records where `r` points on the stack, as [`State::place`] gives it.
    fn set_place(&mut self, r: u16, place: Option<Place>) {
        if r == SP {
            self.sp = match place {
                Some(Place::At(s)) => Some(s),
                _ => None,
            };
        } else if r != ZERO {
            match place {
                Some(p) => self.places.insert(r, p),
                None => self.places.remove(&r),
            };
        }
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
        self.set_place(r, Some(Place::At(offset)));
    }
}

/// How an instruction moves control.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Flow {
    Next,
    Return,
    Indirect,
    /// A jump to a known address, and whether it also goes on to the next instruction (a
    /// conditional branch, or a call that returns).
    Jump(u64, bool),
}

/// The known target of a `jalr` through a register that holds an address made of the program
/// counter, as in `auipc ra, %pcrel_hi(f); jalr ra, %pcrel_lo(f)(ra)`.
fn known_target(st: &State, rs1: u16, offset: i64) -> Option<u64> {
    st.constant
        .get(&rs1)
        .copied()
        .flatten()
        .map(|v| v.wrapping_add(offset as u64))
}

fn flow(inst: &Inst, pc: u64, st: &State) -> Flow {
    match inst.op {
        Op::Branch { offset, .. } => Flow::Jump(pc.wrapping_add(offset as u64), true),
        Op::Jal { rd, offset } => Flow::Jump(pc.wrapping_add(offset as u64), rd != ZERO),
        Op::Jalr {
            rd: ZERO,
            rs1: RA,
            offset: 0,
        } => Flow::Return,
        Op::Jalr { rd, rs1, offset } => match known_target(st, rs1, offset) {
            Some(t) => Flow::Jump(t, rd != ZERO),
            None if rd != ZERO => Flow::Next,
            None => Flow::Indirect,
        },
        _ => Flow::Next,
    }
}

/// `v` as a register of `word` bytes holds it: on RV32 sign-extended from 32 bits.
fn normal(v: i64, word: usize) -> i64 {
    if word == 4 {
        values::sign_extend(v, 4)
    } else {
        v
    }
}

/// The values of the result of a computation of `srcs`, where the analysis follows it.
fn compute_values(
    st: &State,
    srcs: &[u16],
    add: Option<i64>,
    alu: Alu,
    word: usize,
) -> Option<Values> {
    let first = srcs.first().and_then(|&r| st.value_of(r));
    let second = srcs.get(1).and_then(|&r| st.value_of(r));
    let map = |f: &dyn Fn(i64) -> i64| -> Option<Values> {
        first
            .as_ref()
            .map(|a| a.iter().map(|&x| normal(f(x), word)).collect())
    };
    let both = |f: fn(i64, i64) -> i64| -> Option<Values> {
        values::pairs(first.as_ref()?, second.as_ref()?, |x, y| {
            normal(f(x, y), word)
        })
    };
    if let Some(i) = add {
        return map(&|x| x.wrapping_add(i));
    }
    match alu {
        Alu::AddWord(i) => first.as_ref().map(|a| {
            a.iter()
                .map(|&x| values::sign_extend(x.wrapping_add(i), 4))
                .collect()
        }),
        Alu::Shl(n) => map(&|x| x.wrapping_shl(n)),
        Alu::Shr(n) => map(&|x| (truncate(x, word) as u64).wrapping_shr(n) as i64),
        Alu::Sra(n) => map(&|x| normal(x, word).wrapping_shr(n)),
        Alu::AndImm(i) => map(&|x| x & i),
        Alu::OrImm(i) => map(&|x| x | i),
        Alu::XorImm(i) => map(&|x| x ^ i),
        Alu::Sub => both(i64::wrapping_sub),
        Alu::And => both(|x, y| x & y),
        Alu::Or => both(|x, y| x | y),
        Alu::Xor => both(|x, y| x ^ y),
        // The value of the first source or 0, by the values of the second where known.
        Alu::CzeroEqz | Alu::CzeroNez => {
            let kept = first?;
            let zero_on = |c: i64| (c == 0) == matches!(alu, Alu::CzeroEqz);
            let conditions = second.unwrap_or_else(|| Values::from([0, 1]));
            let mut out = Values::new();
            if conditions.iter().any(|&c| zero_on(c)) {
                out.insert(0);
            }
            if conditions.iter().any(|&c| !zero_on(c)) {
                out.extend(kept.iter().map(|&x| normal(x, word)));
            }
            values::fit(out)
        }
        Alu::Other => None,
    }
}

/// The state on the edge of a branch on `rs1` and `rs2` that is `taken` or not: the values of
/// a register compared with a constant, and an address on the stack compared with an exact one,
/// kept where they let the branch go that way. `None` if none does, an edge that the code never
/// takes.
fn refine(st: &State, rs1: u16, rs2: u16, cond: Cond, taken: bool, word: usize) -> Option<State> {
    // Two exact addresses on the stack compare as their offsets do.
    if let (Some(Place::At(x)), Some(Place::At(y))) = (st.place(rs1), st.place(rs2))
        && let Some(holds) = values::addresses_hold(cond, x, y)
    {
        return (holds == taken).then(|| st.clone());
    }
    let mut out = st.clone();
    let single = |v: &Option<Values>| {
        v.as_ref()
            .filter(|v| v.len() == 1)
            .and_then(|v| v.first().copied())
    };
    let (a, b) = (st.value_of(rs1), st.value_of(rs2));
    // The register narrowed, and then the registers that copy it or that it copies.
    let narrowed = if let (Some(values), Some(c)) = (&a, single(&b)) {
        let kept = Comparison::with(rs1, c, word).narrow(values, cond, taken)?;
        out.set_values(rs1, Some(kept));
        Some(rs1)
    } else if let (Some(values), Some(c), Some(swapped)) = (&b, single(&a), cond.swapped()) {
        let kept = Comparison::with(rs2, c, word).narrow(values, swapped, taken)?;
        out.set_values(rs2, Some(kept));
        Some(rs2)
    } else {
        None
    };
    if let Some(r) = narrowed.filter(|&r| r != ZERO) {
        values::narrow_moves(&mut out.values, &out.moves, r)?;
    }
    // An address on the stack of several compared with an exact one keeps those that let the
    // branch go this way.
    match (st.place(rs1), st.place(rs2)) {
        (Some(p), Some(Place::At(e))) if rs1 != SP => {
            out.set_place(rs1, Some(p.narrow(cond, e, true, taken)?))
        }
        (Some(Place::At(e)), Some(p)) if rs2 != SP => {
            out.set_place(rs2, Some(p.narrow(cond, e, false, taken)?))
        }
        _ => {}
    }
    Some(out)
}

/// Runs `inst`, at `pc`, on `st`, and returns what it may reveal, with what the functions that it
/// calls reveal where the analysis reports, as `report` says. `bounds` are the addresses of the
/// function, to tell a jump out of it, a tail call.
fn step(
    inst: &Inst,
    pc: u64,
    st: &mut State,
    calls: &mut Calls<'_, '_>,
    bounds: (u64, u64),
    report: bool,
) -> (Vec<Kind>, Vec<Finding>) {
    let mut found = Vec::new();
    let mut inherited = Vec::new();
    let word = if calls.rv64 { 8 } else { 4 };
    let mut call: Option<u64> = None;
    let mut indirect_call = false;
    match inst.op.clone() {
        Op::VectorConfig {
            rd,
            avl,
            vtype,
            group,
            sew,
            max,
            keep,
        } => {
            if !keep {
                let secret =
                    avl.is_some_and(|r| st.secret(r)) || vtype.is_some_and(|r| st.secret(r));
                if secret {
                    st.regs.insert(VL);
                } else {
                    st.regs.remove(&VL);
                }
                st.vl_max = max;
            }
            st.vector_group = group;
            st.vector_sew = sew;
            st.write(rd, st.secret(VL));
            st.set_place(rd, None);
            st.set_values(rd, None);
        }
        Op::VectorMemory {
            load,
            first,
            count,
            fields,
            eew,
            base,
            stride,
            index,
            masked,
        } => {
            // The registers of a group of elements of `eew` bits (EMUL, EEW / SEW times LMUL, one
            // at least), and of the data of an access by indices (LMUL): 8 where not known.
            let (group, emul) = match (st.vector_group, st.vector_sew) {
                (Some(g), Some(sew)) => (g, (eew * g / sew).max(1)),
                _ => (8, 8),
            };
            if st.secret(base)
                || stride.is_some_and(|r| st.secret(r))
                || index.is_some_and(|v| st.group_secret(v, emul))
                || (masked && st.secret(V))
                || (count.is_none() && st.secret(VL))
            {
                found.push(Kind::Address);
            }
            let n = count.unwrap_or(fields * if index.is_some() { group } else { emul });
            // From the base up for consecutive elements, anywhere for a stride or indices.
            let place = st.place(base).map(|p| {
                if stride.is_some() || index.is_some() {
                    Place::Anywhere
                } else {
                    p.indexed()
                }
            });
            if load {
                let constant = st.constant.contains_key(&base);
                let (value, _) = st.stack.load(place, word, word, constant);
                let value = value || (masked && st.secret(V)) || st.secret(VL);
                for r in first..(first + n as u16).min(V + 32) {
                    if value {
                        st.regs.insert(r);
                    } else if count.is_some() && !masked {
                        st.regs.remove(&r);
                    }
                }
            } else {
                let value = st.group_secret(first, n) || (masked && st.secret(V));
                st.stack.store(place, word, value, None, word, false, true);
                st.forget_slots(place, word);
            }
        }
        Op::VectorCompute(VectorCompute {
            wide,
            vd,
            vsrcs,
            ssrcs,
            masked,
            scalar,
            element,
            exact,
            copy,
            divide,
        }) => {
            let group = st.vector_group.unwrap_or(8);
            let span = match (copy, scalar, wide) {
                (Some(n), ..) => n,
                (None, Some(_), _) => 1,
                (None, None, true) => 2 * group,
                (None, None, false) => group,
            };
            let value = vsrcs.iter().any(|&v| st.group_secret(v, span))
                || ssrcs.iter().any(|&r| st.secret(r))
                || (masked && st.secret(V))
                || (copy.is_none() && st.secret(VL));
            if divide && value {
                found.push(Kind::Division);
            }
            if let Some(r) = scalar {
                st.write(r, value);
                st.set_place(r, None);
                st.set_values(r, None);
            } else {
                let n = if element { 1 } else { span };
                // Written whole: a move of whole registers, or of a value to every element
                // without a mask while vl is at its most.
                let whole =
                    copy.is_some() || (exact && st.vl_max && !masked && st.vector_group.is_some());
                let n = if exact && whole { group } else { n };
                for r in vd..(vd + n as u16).min(V + 32) {
                    if value {
                        st.regs.insert(r);
                    } else if whole {
                        st.regs.remove(&r);
                    }
                }
            }
        }
        Op::Load {
            rd,
            base,
            offset,
            width,
        } => {
            if st.secret(base) {
                found.push(Kind::Address);
            }
            let place = st.place(base).map(|p| p.offset(offset));
            let constant = st.constant.contains_key(&base);
            let (value, pointer) = st.stack.load(place, width, word, constant);
            // A word spilled whole and loaded back keeps its values.
            let values = match place {
                Some(Place::At(o)) if width == word => st
                    .slot_values
                    .get(&o)
                    .filter(|(s, _)| *s == width)
                    .map(|(_, v)| v.clone()),
                _ => None,
            };
            st.write(rd, value);
            st.set_place(rd, pointer);
            st.set_values(rd, values);
        }
        Op::Store {
            src,
            base,
            offset,
            width,
        } => {
            if st.secret(base) {
                found.push(Kind::Address);
            }
            let place = st.place(base).map(|p| p.offset(offset));
            let saves = st.unchanged.contains(&src);
            let (value, pointer) = (st.secret(src), st.place(src));
            st.stack
                .store(place, width, value, pointer, word, saves, false);
            st.forget_slots(place, width);
            if let (Some(Place::At(o)), Some(v), true) = (place, st.value_of(src), width == word) {
                st.slot_values.insert(o, (width, v));
            }
        }
        Op::Atomic { rd, base, src } => {
            if st.secret(base) {
                found.push(Kind::Address);
            }
            // The memory gets an operation of its old value and `src`, which may be secret if
            // either is: as a store through an address not known exactly.
            let place = st.place(base).map(|p| p.indexed());
            let (value, pointer) = (st.secret(src), st.place(src));
            st.stack
                .store(place, word, value, pointer, word, false, false);
            st.forget_slots(place, word);
            let (_, loaded) = st.stack.load(place, word, word, false);
            st.write(rd, true);
            st.set_place(rd, loaded);
        }
        Op::Branch { rs1, rs2, .. } => {
            if st.secret(rs1) || st.secret(rs2) {
                found.push(Kind::Branch);
            }
        }
        Op::Jal { rd, offset } => {
            // The return address, public, in `rd`.
            st.write(rd, false);
            st.set_place(rd, None);
            // A call, or a jump out of the function, a tail call.
            let target = pc.wrapping_add(offset as u64);
            if rd != ZERO || !(bounds.0..bounds.1).contains(&target) {
                call = Some(target);
            }
        }
        Op::Jalr { rd, rs1, offset } => {
            // A return goes back through the return address that the function got, which the
            // model takes as restored from where the function saved it, as on the other
            // architectures: after a function aligns its stack pointer, the analysis no longer
            // knows exactly where that word lies.
            let returns = rd == ZERO && rs1 == RA && offset == 0;
            if st.secret(rs1) && !returns {
                found.push(Kind::Branch);
            }
            let target = known_target(st, rs1, offset);
            // The return address, public, in `rd`.
            st.write(rd, false);
            st.set_place(rd, None);
            match target {
                Some(t) if rd != ZERO || !(bounds.0..bounds.1).contains(&t) => call = Some(t),
                Some(_) => {}
                None if rd == ZERO && rs1 == RA && offset == 0 => {}
                None if rd != ZERO => indirect_call = true,
                None => found.push(Kind::IndirectJump),
            }
        }
        Op::Compute { rd, srcs, add, alu } => {
            let value = srcs.iter().any(|&r| st.secret(r));
            let values = compute_values(st, &srcs, add, alu, word as usize);
            let base = srcs.first().copied();
            // `andi` of an exact address on the stack with -2^k aligns it down, as a function
            // with an object aligned above 16 bytes aligns its stack pointer: `andi sp, sp, -64`.
            let aligned = match (alu, base.and_then(|b| st.place(b))) {
                (Alu::AndImm(mask), Some(Place::At(o))) => stack::alignment(mask).map(|by| (o, by)),
                _ => None,
            };
            let known = base.and_then(|b| st.constant.get(&b).copied());
            // An address on the stack plus an immediate keeps its place, and anything else
            // computed from one may point anywhere.
            let place = match (add, base) {
                (Some(i), Some(b)) => st.place(b).map(|p| p.offset(i)),
                // An address minus an index, as a loop counts down from the end of an array.
                (None, Some(b))
                    if matches!(alu, Alu::Sub)
                        && srcs.len() == 2
                        && st.place(srcs[1]).is_none() =>
                {
                    st.place(b).map(|p| match st.value_of(srcs[1]) {
                        Some(v) => p.plus_values(&v.iter().map(|x| x.wrapping_neg()).collect(), 1),
                        None => p.plus_index(),
                    })
                }
                _ => srcs
                    .iter()
                    .any(|&r| st.place(r).is_some())
                    .then_some(Place::Anywhere),
            };
            st.write(rd, value);
            st.set_place(rd, place);
            if place.is_none() {
                st.set_values(rd, values);
            }
            if let Some((offset, by)) = aligned.filter(|_| rd != ZERO) {
                st.realign(rd, offset, by);
            }
            // `mv rd, rs`, an addition of 0, copies the whole register.
            if let ([source], Some(0), None) = (srcs.as_slice(), add, place)
                && rd != ZERO
                && *source != ZERO
                && *source != rd
            {
                st.moves.insert(rd, (*source, 8));
            }
            // Additions of an immediate to an address of constant data.
            if let (Some(i), Some(v), None) = (add, known, place)
                && rd != ZERO
            {
                st.constant.insert(rd, v.map(|v| v.wrapping_add(i as u64)));
            }
        }
        Op::Sum {
            rd,
            srcs,
            shift,
            word: zero_extend,
        } => {
            let value = srcs.iter().any(|&r| st.secret(r));
            // The first source as the sum takes it: its low 32 bits for `add.uw`, then shifted.
            let first = st.value_of(srcs[0]).map(|v| {
                v.iter()
                    .map(|&x| {
                        let x = if zero_extend { truncate(x, 4) } else { x };
                        x.wrapping_shl(shift)
                    })
                    .collect::<Values>()
            });
            let second = st.value_of(srcs[1]);
            // An address on the stack plus an index of known values points to a few exact
            // places, plus one of unknown value anywhere. A shifted address is no address.
            let place = match (st.place(srcs[0]), st.place(srcs[1])) {
                (None, None) => None,
                (None, Some(p)) => Some(match &first {
                    Some(v) => p.plus_values(v, 1),
                    None => p.plus_index(),
                }),
                (Some(p), None) if shift == 0 && !zero_extend => Some(match &second {
                    Some(v) => p.plus_values(v, 1),
                    None => p.plus_index(),
                }),
                _ => Some(Place::Anywhere),
            };
            let values = match (&first, &second, place) {
                (Some(a), Some(b), None) => {
                    values::pairs(a, b, |x, y| normal(x.wrapping_add(y), word as usize))
                }
                _ => None,
            };
            st.write(rd, value);
            st.set_place(rd, place);
            st.set_values(rd, values);
        }
        Op::Divide { rd, srcs } => {
            let value = srcs.iter().any(|&r| st.secret(r));
            if value {
                found.push(Kind::Division);
            }
            st.write(rd, value);
            st.set_place(rd, None);
        }
        Op::Immediate {
            rd,
            pc_relative,
            value,
        } => {
            st.write(rd, false);
            st.set_place(rd, None);
            if !pc_relative {
                st.set_values(rd, Some(Values::from([normal(value, word as usize)])));
            }
            if rd != ZERO {
                let v = if pc_relative {
                    Some(pc.wrapping_add(value as u64))
                } else {
                    Some(value as u64)
                };
                st.constant.insert(rd, v);
            }
        }
        Op::Nothing => {}
    }

    // The addresses on the stack that a callee gets in its argument registers, at a call.
    let passed: Vec<Place> = if call.is_some() || indirect_call {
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
    let site = call.and_then(|target| (calls.helper)(pc, target));
    let helper = site.and_then(Site::helper);
    if let Some(h) = helper {
        found.extend(h.findings(&|i| st.secret(ARGUMENTS[i])));
    } else if let Some(target) = call {
        let entry = Entry {
            regs: ARGUMENTS
                .iter()
                .copied()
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
    if indirect_call {
        found.push(Kind::Call);
    }
    if let Some(h) = helper {
        call_helper(st, h, word);
    } else if call.is_some() || indirect_call {
        // The results are secret if the callee may return a secret, or if it was not followed,
        // and may be an address on the stack if it got one.
        for r in CLOBBERED {
            st.write(r, true);
            st.set_place(r, None);
        }
        st.clobber_vectors();
        let result = (!passed.is_empty()).then_some(Place::Anywhere);
        for r in RESULTS {
            st.write(r, returns_secret);
            st.set_place(r, result);
        }
        // A callee that gets an address on the stack may change the words there.
        if !passed.is_empty() {
            st.slot_values.clear();
        }
        match &effect {
            Some(exit) => st.stack.call_with(&passed, base, exit, word),
            None => st.stack.call(&passed, word),
        }
    }
    (found, inherited)
}

/// A call of a helper of the runtime: its effect on memory and on the registers, by what it does.
fn call_helper(st: &mut State, h: Helper, word: i64) {
    let arg = |i: usize| ARGUMENTS[i];
    if let Helper::Fill { dst, len, .. } | Helper::Copy { dst, len, .. } = h {
        match (st.place(arg(dst)), values::one(st.values.get(&arg(len)))) {
            (Some(Place::At(d)), Some(n)) => st.forget_slots(Some(Place::At(d)), n),
            (place, _) => st.forget_slots(place.map(Place::indexed), word),
        }
    }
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
        st.stack.mark(st.place(arg(address)), n, public, word);
    }
    // The secret that the helper may leave in its results and scratch registers.
    let data = match h {
        Helper::Fill { dst, len, fill } => {
            let value = fill.is_some_and(|f| st.secret(arg(f)));
            let n = values::one(st.values.get(&arg(len)));
            st.stack.fill(st.place(arg(dst)), n, value, word);
            value
        }
        Helper::Copy { dst, src, len } => {
            let n = values::one(st.values.get(&arg(len)));
            st.stack
                .copy(st.place(arg(dst)), st.place(arg(src)), n, word)
        }
        Helper::Mark { .. } => false,
        _ => inputs,
    };
    // A fill or a copy returns its destination in `a0`.
    let fills = matches!(h, Helper::Fill { .. } | Helper::Copy { .. });
    let results = RESULTS.into_iter().filter(|&r| !(fills && r == arg(0)));
    for r in CLOBBERED.into_iter().chain(results) {
        st.write(r, data);
        st.set_place(r, None);
    }
    st.clobber_vectors();
}

/// The calls that an analysis follows, and the summaries of the functions already analyzed.
pub(super) struct Calls<'r, 'a> {
    resolve: &'r dyn Fn(u64) -> Option<Callee<'a>>,
    helper: &'r Helpers<'r>,
    rv64: bool,
    done: BTreeMap<(u64, Entry), Summary>,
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
        rv64: bool,
        helper: &'r Helpers<'r>,
    ) -> Self {
        Calls {
            resolve,
            helper,
            rv64,
            done: BTreeMap::new(),
            active: Vec::new(),
            seeds: BTreeMap::new(),
            diverged: false,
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
            let rv64 = self.rv64;
            let mut summary = analyze(callee.code, callee.address, rv64, self, &key.1);
            self.active.pop();
            for f in summary.findings.values_mut() {
                f.instruction = format!("{} (in {})", f.instruction, super::demangle(callee.name));
            }
            self.done.insert(key.clone(), summary);
        }
        self.done.get(&key)
    }
}

/// Analyzes the function at `address`, RV64 when `rv64` is set and RV32 otherwise, which
/// receives `entry`, following its calls through `calls`. Instructions are decoded where control
/// reaches.
pub(super) fn analyze(
    code: &[u8],
    address: u64,
    rv64: bool,
    calls: &mut Calls<'_, '_>,
    entry: &Entry,
) -> Summary {
    let n = code.len() as u64;
    if n == 0 {
        return Summary::default();
    }
    let bounds = (address, address + n);
    let decoded: RefCell<BTreeMap<u64, (Option<Inst>, u64)>> = RefCell::new(BTreeMap::new());
    let decode_at = |offset: u64| -> (Option<Inst>, u64) {
        decoded
            .borrow_mut()
            .entry(offset)
            .or_insert_with(|| decode(&code[offset as usize..], rv64))
            .clone()
    };

    let mut start = State::entry(entry.incoming_secret);
    start.regs.extend(entry.regs.iter().copied());
    for &(i, k) in &entry.stack_args {
        start.set_place(ARGUMENTS[i as usize], Some(Place::At(stack::REGION + k)));
    }
    if let Some(seed) = &entry.seed {
        start.stack.plant(seed);
    }
    if entry.escaped {
        start.stack.assume_escaped();
    }
    let word = if rv64 { 8 } else { 4 };
    // Steps the instruction at `offset`, with what it finds there, and says what follows it: a
    // branch narrows the values that it compares, on each edge.
    let mut advance =
        |offset: u64, st: &mut State, report: bool| -> (Next<State>, Vec<Kind>, Vec<Finding>) {
            let (inst, len) = decode_at(offset);
            let Some(inst) = inst else {
                return (Next::Edges(Vec::new()), vec![Kind::Undecodable], Vec::new());
            };
            let pc = address + offset;
            let flow = flow(&inst, pc, st);
            let (kinds, inherited) = step(&inst, pc, st, calls, bounds, report);
            // A call that never returns ends the path.
            if std::mem::take(&mut calls.diverged) {
                return (Next::Edges(Vec::new()), kinds, inherited);
            }
            let next = (offset + len < n).then_some(offset + len);
            let mut successors = Vec::new();
            match flow {
                Flow::Next => successors.extend(next),
                Flow::Return | Flow::Indirect => {}
                Flow::Jump(t, also_next) => {
                    let inside = (bounds.0..bounds.1).contains(&t);
                    // A call goes on to the next instruction, as does a conditional branch. A jump
                    // within the function goes to its target.
                    let is_call =
                        matches!(inst.op, Op::Jal { rd, .. } | Op::Jalr { rd, .. } if rd != ZERO);
                    if inside && !is_call {
                        successors.push(t - address);
                    }
                    if also_next {
                        successors.extend(next);
                    }
                }
            }
            successors.retain(|&s| s < n);
            let branch = match inst.op {
                Op::Branch {
                    rs1,
                    rs2,
                    offset: imm,
                    cond,
                } => Some((rs1, rs2, cond, imm)),
                _ => None,
            };
            let next = match (successors.as_slice(), branch) {
                ([s], None) => Next::One(*s),
                _ => Next::Edges(
                    successors
                        .iter()
                        .filter_map(|&s| {
                            let edge = match branch {
                                Some((rs1, rs2, cond, imm)) if imm != len as i64 => {
                                    let taken = s as i64 == offset as i64 + imm;
                                    refine(st, rs1, rs2, cond, taken, word)
                                }
                                _ => Some(st.clone()),
                            };
                            Some((s, edge?))
                        })
                        .collect(),
                ),
            };
            (next, kinds, inherited)
        };
    let analysis = Analysis::run(start, State::key, State::join, |o, st| {
        advance(o, st, false).0
    });

    let mut summary = Summary::default();
    analysis.replay(|offset, st| {
        let pc = address + offset;
        let mut ends = false;
        let (inst, _) = decode_at(offset);
        if let Some(inst) = &inst {
            let flow = flow(inst, pc, st);
            if flow == Flow::Return {
                summary.returns_secret |= RESULTS.iter().any(|&r| st.secret(r));
                ends = true;
            }
            // A tail call returns what its callee returns: secret, to be safe.
            if let Flow::Jump(t, false) = flow
                && !(bounds.0..bounds.1).contains(&t)
            {
                summary.returns_secret = true;
                ends = true;
            }
        }
        let (next, kinds, inherited) = advance(offset, st, true);
        // The stack where the function leaves: at a return, or at a tail call, whose callee the
        // step placed.
        if ends {
            summary.exit(&st.stack);
        }
        if kinds.contains(&Kind::IndirectJump) {
            summary.unplaced = true;
        }
        let instruction = inst.map(|i| i.text).unwrap_or_default();
        for kind in kinds {
            summary.add(pc, kind, || instruction.clone());
        }
        summary.inherit(inherited);
        next
    });
    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op(bytes: &[u8], rv64: bool) -> (Op, u64) {
        let (inst, len) = decode(bytes, rv64);
        (inst.expect("decodes").op, len)
    }

    /// Branches and jumps of every form, at the addresses where they stand, and the targets that
    /// llvm-objdump gives for them: `.insn` directives that rustc assembled for
    /// riscv32imc-unknown-none-elf and riscv64gc-unknown-linux-gnu, the same bytes on both. The
    /// targets wrap at 2^32.
    #[test]
    fn branch_targets_match_llvm() {
        let cases: &[(u64, u32, u64, u64)] = &[
            (0x00, 0x00b5_0863, 4, 0x10),        // beq a0, a1
            (0x04, 0xfeb5_18e3, 4, 0xffff_fff4), // bne a0, a1, backwards
            (0x08, 0x7eb5_4fe3, 4, 0x1006),      // blt a0, a1, the farthest
            (0x0c, 0x80b5_7063, 4, 0xffff_f00c), // bgeu a0, a1, the farthest back
            (0x10, 0x0040_00ef, 4, 0x14),        // jal
            (0x14, 0xffc0_006f, 4, 0xfff0_0810), // j, backwards
            (0x18, 0x7fff_f06f, 4, 0x0010_0016), // j, far
            (0x1c, 0x8000_00ef, 4, 0xfff0_001c), // jal, the farthest back
            (0x20, 0xaffd, 2, 0x81e),            // c.j, the farthest
            (0x22, 0xb001, 2, 0xffff_f822),      // c.j, the farthest back
            (0x24, 0xa019, 2, 0x2a),             // c.j
            (0x26, 0xcc7d, 2, 0x124),            // c.beqz s0, the farthest
            (0x28, 0xd081, 2, 0xffff_ff28),      // c.beqz s1, the farthest back
            (0x2a, 0xe789, 2, 0x34),             // c.bnez a5
            (0x2c, 0xfd7d, 2, 0x2a),             // c.bnez a0, backwards
        ];
        for rv64 in [false, true] {
            for &(pc, word, len, target) in cases {
                let bytes = &word.to_le_bytes()[..len as usize];
                let (op, got_len) = op(bytes, rv64);
                assert_eq!(got_len, len);
                let offset = match op {
                    Op::Branch { offset, .. } | Op::Jal { offset, .. } => offset,
                    other => panic!("{word:#x} decodes to {other:?}"),
                };
                let got = pc.wrapping_add(offset as u64) & 0xffff_ffff;
                assert_eq!(got, target, "{word:#x} at {pc:#x}, rv64 {rv64}");
            }
        }
    }

    /// Encodings from LLVM's assembler (rustc 1.100), with what llvm-objdump makes of them.
    #[test]
    fn decodes_what_llvm_assembles() {
        // lb a0, -0x3(a1)
        let lb = Op::Load {
            rd: 10,
            base: 11,
            offset: -3,
            width: 1,
        };
        assert_eq!(op(&[0x03, 0x85, 0xd5, 0xff], true), (lb, 4));
        // sd a0, 0x7f8(a1)
        let sd = Op::Store {
            src: 10,
            base: 11,
            offset: 0x7f8,
            width: 8,
        };
        assert_eq!(op(&[0x23, 0xbc, 0xa5, 0x7e], true), (sd, 4));
        // div a0, a1, a2
        let div = Op::Divide {
            rd: 10,
            srcs: [11, 12],
        };
        assert_eq!(op(&[0x33, 0xc5, 0xc5, 0x02], true), (div, 4));
        // addi a0, a1, -0x800
        let addi = Op::Compute {
            rd: 10,
            srcs: vec![11],
            add: Some(-0x800),
            alu: Alu::Other,
        };
        assert_eq!(op(&[0x13, 0x85, 0x05, 0x80], true), (addi, 4));
        // auipc a0, 0x1
        let auipc = Op::Immediate {
            rd: 10,
            pc_relative: true,
            value: 0x1000,
        };
        assert_eq!(op(&[0x17, 0x15, 0x00, 0x00], true), (auipc, 4));
        // czero.eqz a0, a1, a2
        let czero = Op::Compute {
            rd: 10,
            srcs: vec![11, 12],
            add: None,
            alu: Alu::CzeroEqz,
        };
        assert_eq!(op(&[0x33, 0xd5, 0xc5, 0x0e], true), (czero, 4));
        // beq a0, a1 at 0x178 to 0x8, and bgeu a0, a1 at 0x184 to 0x8
        let beq = Op::Branch {
            rs1: 10,
            rs2: 11,
            offset: 0x8 - 0x178,
            cond: Cond::Eq,
        };
        assert_eq!(op(&[0xe3, 0x08, 0xb5, 0xe8], true), (beq, 4));
        let bgeu = Op::Branch {
            rs1: 10,
            rs2: 11,
            offset: 0x8 - 0x184,
            cond: Cond::Uge,
        };
        assert_eq!(op(&[0xe3, 0x72, 0xb5, 0xe8], true), (bgeu, 4));
        // c.addi16sp sp, -0x40, c.sdsp ra, 0x38(sp), c.addi4spn s0, sp, 0x40, c.jr ra
        let addi16sp = Op::Compute {
            rd: 2,
            srcs: vec![2],
            add: Some(-0x40),
            alu: Alu::Other,
        };
        assert_eq!(op(&[0x39, 0x71], true), (addi16sp, 2));
        let sdsp = Op::Store {
            src: 1,
            base: 2,
            offset: 0x38,
            width: 8,
        };
        assert_eq!(op(&[0x06, 0xfc], true), (sdsp, 2));
        let addi4spn = Op::Compute {
            rd: 8,
            srcs: vec![2],
            add: Some(0x40),
            alu: Alu::Other,
        };
        assert_eq!(op(&[0x80, 0x00], true), (addi4spn, 2));
        assert_eq!(
            op(&[0x82, 0x80], true),
            (
                Op::Jalr {
                    rd: 0,
                    rs1: 1,
                    offset: 0
                },
                2
            )
        );
        // c.jal to 0x14 on RV32, which is c.addiw on RV64
        assert_eq!(
            op(&[0x11, 0x28], false),
            (
                Op::Jal {
                    rd: 1,
                    offset: 0x14
                },
                2
            )
        );
        assert!(matches!(
            op(&[0x11, 0x28], true).0,
            Op::Compute { rd: 16, .. }
        ));
        // An instruction of the vector extension is read since 0.2.6: `vsetvli zero, zero, e8,
        // m1, tu, mu`, which keeps vl, and a reserved width of a vector load is not.
        assert!(matches!(
            op(&[0x57, 0x70, 0x00, 0x00], true).0,
            Op::VectorConfig {
                keep: true,
                group: Some(1),
                sew: Some(8),
                ..
            }
        ));
        assert!(decode(&[0x07, 0x04, 0x05, 0x12], true).0.is_none());
    }
}

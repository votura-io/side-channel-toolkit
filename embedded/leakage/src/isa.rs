//! Functions on integers that the compiler turns into much of the instruction set of a target:
//! arithmetic with immediates of every shape, shifts and rotations, 64-bit products and
//! divisions, bit counts and reversals, bit fields, jump tables, loops, copies, sorting, and
//! the halfword products of the DSP extension. tests/leakage.rs runs each in the simulation on
//! random words and compares the result with the same function run on the host, a test of the
//! interpreters on the code that a compiler emits. Shared by the program of embedded/leakage and
//! the test, which includes this file.

#![allow(clippy::needless_range_loop)]

/// The checks, by name, each from eight words to eight words.
macro_rules! checks {
    ($($name:ident),* $(,)?) => {
        /// Every check, by the name of its exported function.
        #[allow(dead_code)]
        pub(crate) const CHECKS: &[(&str, fn(&[u32; 8]) -> [u32; 8])] =
            &[$((stringify!($name), $name)),*];

        /// The functions that the simulation calls: the input and the output by address.
        #[cfg(target_os = "none")]
        mod exported {
            $(
                #[unsafe(no_mangle)]
                pub(crate) extern "C" fn $name(x: &[u32; 8], out: &mut [u32; 8]) {
                    *out = super::$name(core::hint::black_box(x));
                }
            )*
        }
    };
}

checks!(
    isa_immediates,
    isa_shifts,
    isa_products,
    isa_divisions,
    isa_bits,
    isa_selections,
    isa_bytes,
    isa_fields,
    isa_tables,
    isa_loops,
    isa_copies,
    isa_wide,
    isa_signed,
    isa_halfwords,
    isa_crc,
    isa_mix,
    isa_sort,
    isa_unaligned,
    isa_wide_divisions,
    isa_masks,
);

/// Constants of every shape that Thumb-2 encodes, and some that it cannot.
pub(crate) fn isa_immediates(x: &[u32; 8]) -> [u32; 8] {
    [
        x[0].wrapping_add(0x00ab_00ab),
        x[1].wrapping_sub(0x1234_5678),
        x[2] ^ 0xff00_ff00,
        !x[3] & 0x7fff_fffc,
        x[4] | 0x8000_0001,
        x[5].wrapping_neg().wrapping_add(0xabab_abab),
        x[6].wrapping_mul(3).wrapping_sub(0x0000_1000),
        x[7].wrapping_add(4095) ^ 0x0001_fe00,
    ]
}

/// Shifts and rotations by fixed and variable amounts.
pub(crate) fn isa_shifts(x: &[u32; 8]) -> [u32; 8] {
    let k = x[1] & 31;
    [
        x[0] << k,
        x[0] >> (x[2] & 31),
        ((x[0] as i32) >> (x[3] & 31)) as u32,
        x[0].rotate_left(x[4] & 31),
        x[0].rotate_right(7) ^ (x[5] >> 30),
        ((u64::from(x[5]) << 32 | u64::from(x[6])) >> (x[7] & 63)) as u32,
        ((i64::from(x[6] as i32) << 20) >> (x[1] & 63)) as u32,
        (x[7] << 3).wrapping_add(x[7] >> 29),
    ]
}

/// 32 and 64-bit products, signed and unsigned, with accumulations.
pub(crate) fn isa_products(x: &[u32; 8]) -> [u32; 8] {
    let p = u64::from(x[0]) * u64::from(x[1]);
    let s = i64::from(x[2] as i32) * i64::from(x[3] as i32);
    let acc = p
        .wrapping_add(u64::from(x[4]))
        .wrapping_add(u64::from(x[5]));
    let sacc = s.wrapping_add(i64::from(x[6] as i32) * i64::from(x[7] as i32));
    let mixed = (i64::from(x[0] as i32) * i64::from(x[5])) >> 32;
    [
        p as u32,
        (p >> 32) as u32,
        s as u32,
        (s >> 32) as u32,
        acc as u32 ^ (acc >> 32) as u32,
        sacc as u32 ^ (sacc >> 32) as u32,
        x[6].wrapping_mul(x[7]).wrapping_add(x[0]),
        x[1].wrapping_sub(x[2].wrapping_mul(x[3])) ^ mixed as u32,
    ]
}

/// Divisions and remainders, by variables and by constants.
pub(crate) fn isa_divisions(x: &[u32; 8]) -> [u32; 8] {
    let d = x[1] | 1;
    let sd = (x[3] as i32) | 1;
    [
        x[0] / d,
        x[0] % d,
        ((x[2] as i32).wrapping_div(sd)) as u32,
        ((x[2] as i32).wrapping_rem(sd)) as u32,
        x[4] / 7,
        x[5] % 10,
        ((x[6] as i32) / -3) as u32,
        x[7] / (x[7] >> 28 | 1),
    ]
}

/// Bit counts, reversals and swaps.
pub(crate) fn isa_bits(x: &[u32; 8]) -> [u32; 8] {
    [
        x[0].leading_zeros() | x[1].trailing_zeros() << 8,
        x[2].count_ones() | (x[3] >> 16).leading_zeros() << 8,
        x[4].swap_bytes(),
        x[5].reverse_bits(),
        u32::from((x[6] as u16).swap_bytes()) | u32::from((x[7] as u16).reverse_bits()) << 16,
        (u64::from(x[0]) << 32 | u64::from(x[1])).leading_zeros(),
        (u64::from(x[2]) << 32 | u64::from(x[3])).count_ones(),
        (x[4] & 0x00ff_0000).trailing_zeros() ^ x[5].rotate_left(16),
    ]
}

/// Comparisons and selections, which compile to IT blocks, conditional moves or branches.
pub(crate) fn isa_selections(x: &[u32; 8]) -> [u32; 8] {
    [
        if x[0] < x[1] { x[2] } else { x[3] },
        (x[0] as i32).min(x[1] as i32) as u32,
        x[2].max(x[3]),
        (x[4] as i32).wrapping_abs() as u32,
        x[5].saturating_add(x[6]),
        x[6].saturating_sub(x[7]),
        ((x[7] as i32).saturating_add(x[0] as i32)) as u32,
        u32::from(x[1] == x[2]) | u32::from((x[3] as i32) > 0) << 1 | u32::from(x[4] >= x[5]) << 2,
    ]
}

/// Bytes and halfwords: loads, sign extensions, and arithmetic.
pub(crate) fn isa_bytes(x: &[u32; 8]) -> [u32; 8] {
    let mut bytes = [0u8; 32];
    for (i, w) in x.iter().enumerate() {
        bytes[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
    }
    let sum = bytes
        .iter()
        .fold(0u32, |acc, &b| acc.wrapping_add(u32::from(b)));
    let signed = bytes
        .iter()
        .fold(0i32, |acc, &b| acc.wrapping_add(i32::from(b as i8)));
    let halves = (0..16).fold(0u32, |acc, i| {
        acc.wrapping_add(u32::from(u16::from_le_bytes([
            bytes[2 * i],
            bytes[2 * i + 1],
        ])))
    });
    [
        sum,
        signed as u32,
        halves,
        x[0] as i8 as i32 as u32,
        x[1] as i16 as i32 as u32,
        u32::from((x[2] as u8).wrapping_mul(x[3] as u8)),
        u32::from((x[4] as u16).wrapping_add(x[5] as u16)),
        x[6].wrapping_add(x[7] & 0xff)
            .wrapping_add(x[7] >> 16 & 0xffff),
    ]
}

/// Bit fields: extractions, insertions and clears.
pub(crate) fn isa_fields(x: &[u32; 8]) -> [u32; 8] {
    [
        (x[0] >> 7) & 0x1ff,
        (((x[1] as i32) << 5) >> 20) as u32,
        (x[2] & !0x00ff_ff00) | ((x[3] & 0xffff) << 8),
        x[4] & !0x0ff0_0000,
        (x[5] >> 31) | ((x[5] & 1) << 31),
        (x[6] & 0x0000_ffff) | (x[7] << 16),
        (x[0] & 0xffff_0000) | (x[1] >> 16),
        ((x[2] >> 12) & 0xf) * 0x1111_1111,
    ]
}

/// Jump tables and tables of constants.
pub(crate) fn isa_tables(x: &[u32; 8]) -> [u32; 8] {
    static TABLE: [u32; 16] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
    ];
    let mut out = [0u32; 8];
    for i in 0..8 {
        out[i] = match x[i] % 11 {
            0 => x[i] ^ 0x1234,
            1 => x[i].wrapping_mul(5),
            2 => x[i] >> 3,
            3 => x[i].rotate_left(9),
            4 => !x[i],
            5 => x[i].wrapping_add(TABLE[(x[i] >> 4) as usize & 15]),
            6 => x[i] & 0xff00_ff00,
            7 => x[i].wrapping_sub(0x77),
            8 => x[i].swap_bytes(),
            9 => x[i] | 0x8000_0000,
            _ => TABLE[i],
        };
    }
    out
}

/// Loops that end on a comparison with zero, and an early exit.
pub(crate) fn isa_loops(x: &[u32; 8]) -> [u32; 8] {
    let mut n = x[0] & 0xff;
    let mut steps = 0u32;
    while n != 0 {
        n &= n - 1;
        steps += 1;
    }
    let mut collatz = (x[1] & 0x3ff) | 1;
    let mut length = 0u32;
    while collatz != 1 && length < 200 {
        collatz = if collatz.is_multiple_of(2) {
            collatz / 2
        } else {
            3 * collatz + 1
        };
        length += 1;
    }
    let first = x
        .iter()
        .position(|&w| w & 0x8000_0000 != 0)
        .map_or(8, |i| i as u32);
    let sum = x.iter().fold(0u32, |acc, &w| acc.wrapping_add(w));
    [steps, length, first, sum, 0, 0, 0, 0]
}

/// Copies of records of several sizes, as loads and stores of several registers.
pub(crate) fn isa_copies(x: &[u32; 8]) -> [u32; 8] {
    #[derive(Clone, Copy)]
    struct Record {
        a: u64,
        b: u32,
        c: u16,
        d: u8,
    }
    let mut records = [Record {
        a: 0,
        b: 0,
        c: 0,
        d: 0,
    }; 4];
    for i in 0..4 {
        records[i] = Record {
            a: u64::from(x[2 * i]) << 32 | u64::from(x[2 * i + 1]),
            b: x[i] ^ x[7 - i],
            c: x[i] as u16,
            d: (x[i] >> 24) as u8,
        };
    }
    let copy = core::hint::black_box(records);
    let mut out = [0u32; 8];
    out[..4].copy_from_slice(&x[4..]);
    for (i, r) in copy.iter().enumerate() {
        out[4 + i] =
            (r.a as u32) ^ ((r.a >> 32) as u32) ^ r.b ^ u32::from(r.c) ^ u32::from(r.d) << 16;
    }
    out
}

/// Arithmetic on 64 bits: additions with carries, shifts, comparisons, and 128-bit products.
pub(crate) fn isa_wide(x: &[u32; 8]) -> [u32; 8] {
    let a = u64::from(x[0]) << 32 | u64::from(x[1]);
    let b = u64::from(x[2]) << 32 | u64::from(x[3]);
    let sum = a.wrapping_add(b);
    let difference = a.wrapping_sub(b);
    let product = u128::from(a) * u128::from(b);
    [
        sum as u32,
        (sum >> 32) as u32,
        difference as u32 ^ (difference >> 32) as u32,
        u32::from(a < b) | u32::from((a as i64) < (b as i64)) << 1,
        (a << (x[4] & 63)) as u32 ^ (a >> (x[5] & 63)) as u32,
        product as u32 ^ (product >> 96) as u32,
        (product >> 32) as u32 ^ (product >> 64) as u32,
        (a.rotate_left(x[6] & 63) >> 17) as u32,
    ]
}

/// Signed arithmetic: arithmetic shifts, negations, sign and absolute values.
pub(crate) fn isa_signed(x: &[u32; 8]) -> [u32; 8] {
    let a = x[0] as i32;
    let b = i64::from(x[1] as i32) << 32 | i64::from(x[2]);
    [
        (a >> 5) as u32,
        a.signum() as u32,
        a.wrapping_neg() as u32,
        (b.wrapping_neg() >> 7) as u32,
        ((b >> 40) as i32) as u32,
        u32::from(a < x[3] as i32),
        (a.wrapping_mul(x[4] as i32) >> 3) as u32,
        ((x[5] as i32) / 8) as u32,
    ]
}

/// Products of halfwords, which the DSP extension computes in one instruction.
pub(crate) fn isa_halfwords(x: &[u32; 8]) -> [u32; 8] {
    let lo = |w: u32| i32::from(w as i16);
    let hi = |w: u32| i32::from((w >> 16) as i16);
    [
        lo(x[0]).wrapping_mul(lo(x[1])) as u32,
        hi(x[2]).wrapping_mul(hi(x[3])).wrapping_add(x[4] as i32) as u32,
        lo(x[5]).wrapping_mul(hi(x[6])) as u32,
        ((i64::from(x[7] as i32) * i64::from(lo(x[0]))) >> 16) as u32,
        lo(x[1])
            .wrapping_mul(lo(x[2]))
            .wrapping_add(hi(x[1]).wrapping_mul(hi(x[2]))) as u32,
        i64::from(lo(x[3]) * lo(x[4])).wrapping_add(i64::from(x[5] as i32) << 32 | i64::from(x[6]))
            as u32,
        ((i64::from(x[7] as i32) * i64::from(x[0] as i32)) >> 32) as u32,
        u32::from((x[1] as u16).wrapping_mul(x[2] as u16)),
    ]
}

/// A cyclic redundancy check of the words, bit by bit.
pub(crate) fn isa_crc(x: &[u32; 8]) -> [u32; 8] {
    let mut crc = u32::MAX;
    for w in x {
        for b in w.to_le_bytes() {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
            }
        }
    }
    let mut out = [0u32; 8];
    out[0] = !crc;
    out
}

/// Mixing functions of hashes: products, rotations and XORs.
pub(crate) fn isa_mix(x: &[u32; 8]) -> [u32; 8] {
    let mut h = 0x811c_9dc5u32;
    let mut out = [0u32; 8];
    for (i, &w) in x.iter().enumerate() {
        h = (h ^ w).wrapping_mul(0x0100_0193);
        let mut k = w
            .wrapping_mul(0xcc9e_2d51)
            .rotate_left(15)
            .wrapping_mul(0x1b87_3593);
        k ^= k >> 16;
        out[i] = h ^ k;
    }
    out
}

/// A sort of the words, with the comparisons and swaps of the core library.
pub(crate) fn isa_sort(x: &[u32; 8]) -> [u32; 8] {
    let mut out = *x;
    out.sort_unstable();
    let mut signed = x.map(|w| w as i32);
    signed.sort_unstable_by(|a, b| b.cmp(a));
    out[0] ^= signed[0] as u32;
    out
}

/// Words read from bytes at any offset.
pub(crate) fn isa_unaligned(x: &[u32; 8]) -> [u32; 8] {
    let mut bytes = [0u8; 32];
    for (i, w) in x.iter().enumerate() {
        bytes[4 * i..4 * i + 4].copy_from_slice(&w.to_be_bytes());
    }
    let mut out = [0u32; 8];
    for i in 0..7 {
        let at = (x[i] & 3) as usize + 4 * i;
        out[i] = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap_or([0; 4]));
    }
    out[7] = u32::from(u16::from_be_bytes([bytes[3], bytes[4]]));
    out
}

/// Divisions of 64 bits, which take library calls on 32-bit processors.
pub(crate) fn isa_wide_divisions(x: &[u32; 8]) -> [u32; 8] {
    let a = u64::from(x[0]) << 32 | u64::from(x[1]);
    let b = (u64::from(x[2] >> 8) << 32 | u64::from(x[3])) | 1;
    let s = (i64::from(x[4] as i32) << 32 | i64::from(x[5])) | 1;
    let q = a / b;
    let r = a % b;
    let sq = (a as i64).wrapping_div(s);
    [
        q as u32,
        (q >> 32) as u32,
        r as u32,
        (r >> 32) as u32,
        sq as u32,
        (sq >> 32) as u32,
        (a / 1_000_000_007) as u32,
        (a % 10) as u32 ^ (x[6] / 3),
    ]
}

/// The masks of constant-time code: all ones or all zeros from a bit, a comparison or a sign.
pub(crate) fn isa_masks(x: &[u32; 8]) -> [u32; 8] {
    let bit = 0u32.wrapping_sub(x[0] & 1);
    let nonzero = ((x[1] | x[1].wrapping_neg()) as i32 >> 31) as u32;
    let less = 0u32.wrapping_sub(u32::from(x[2] < x[3]));
    [
        bit & x[4],
        nonzero,
        less,
        (x[5] & bit) | (x[6] & !bit),
        x[7] ^ (less & (x[0] ^ x[7])),
        ((x[1] as i32) >> 31) as u32,
        u32::from(x[2] != 0) * x[3],
        (x[4] ^ x[5]).wrapping_sub(1) >> 31,
    ]
}

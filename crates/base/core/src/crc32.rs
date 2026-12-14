//! CRC-32 with the IEEE 802.3 polynomial, bit-reflected (`0xEDB88320`): the
//! checksum of zlib, gzip, PNG, xz, `.gnu_debuglink`, COFF COMDAT sections
//! and PDB type records.
//!
//! The CRC is a 32-bit *register* that each byte updates. The variants
//! differ only in what the register starts as and what is done to it at
//! the end:
//!
//! | Variant | Initial register | Final step | Function |
//! |---|---|---|---|
//! | The standard checksum (CRC-32/ISO-HDLC: zlib's, `.gnu_debuglink`'s, xz's) | `0xFFFF_FFFF` | inverted | [`checksum`], [`Crc32`] |
//! | COFF's COMDAT `CheckSum`, PDB's type-record hash | `0` | none | [`update`]`(0, data)` |
//!
//! [`update`] is the register step itself, so any other variant is a
//! combination of it: `checksum(d) == !update(!0, d)`.
//!
//! The register is updated sixteen bytes at a time (slicing-by-16, with
//! tables made at compile time), a long input in four lanes at once whose
//! registers are joined after (a register carried past `n` bytes is a
//! multiplication by `x^(8n)` modulo the polynomial; see [`combine`]), and,
//! with the `parallel` feature, a large input in pieces on every core,
//! joined the same way.
//!
//! # Provenance
//!
//! Slicing-by-N is Intel's (Kounavis and Berry, "A Systematic Approach to
//! Building High Performance Software-based CRC Generators", 2005); the
//! combination of registers is zlib's `crc32_combine` (zlib licence),
//! written here from the arithmetic.

/// The CRC-32 polynomial, bit-reflected (IEEE 802.3's `0x04C11DB7`).
pub const POLYNOMIAL: u32 = 0xEDB8_8320;

/// How many bytes a step of the main loop takes.
const SLICE: usize = 16;

/// `TABLES[0]` updates the register for one byte; `TABLES[k]` for a byte
/// followed by `k` zero bytes.
static TABLES: [[u32; 256]; SLICE] = tables();

const fn tables() -> [[u32; 256]; SLICE] {
    let mut t = [[0u32; 256]; SLICE];
    let mut i = 0u32;
    while i < 256 {
        let mut c = i;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                POLYNOMIAL ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        t[0][i as usize] = c;
        i += 1;
    }
    let mut k = 1;
    while k < SLICE {
        let mut i = 0;
        while i < 256 {
            let previous = t[k - 1][i];
            t[k][i] = (previous >> 8) ^ t[0][(previous & 0xFF) as usize];
            i += 1;
        }
        k += 1;
    }
    t
}

/// The standard CRC-32 of `data` (CRC-32/ISO-HDLC: the register starts
/// as `0xFFFF_FFFF` and is inverted at the end), as zlib's `crc32`.
#[inline]
pub fn checksum(data: &[u8]) -> u32 {
    !update(!0, data)
}

/// The register `register` updated by `data`, with no initial or final
/// inversion: the step every variant is made of. COFF's COMDAT checksum
/// and PDB's type-record hash are `update(0, data)`.
#[inline]
pub fn update(register: u32, data: &[u8]) -> u32 {
    #[cfg(feature = "parallel")]
    if data.len() >= parallel::MIN {
        return parallel::update(register, data);
    }
    update_serial(register, data)
}

/// [`update`] on the caller's thread: a long input in four lanes at once
/// (each lane's register depends only on its own bytes, so the core works
/// on four at a time), their registers joined after.
fn update_serial(register: u32, data: &[u8]) -> u32 {
    /// The shortest input split into lanes (joining them costs about as
    /// much as a few hundred bytes).
    const LANES_MIN: usize = 4096;
    if data.len() < LANES_MIN {
        return update_slices(register, data);
    }
    let lane = data.len() / 4 / SLICE * SLICE;
    let (lanes, rest) = data.split_at(4 * lane);
    let (l0, l1) = lanes.split_at(lane);
    let (l1, l2) = l1.split_at(lane);
    let (l2, l3) = l2.split_at(lane);
    let mut r = [register, 0, 0, 0];
    for (((s0, s1), s2), s3) in l0
        .as_chunks::<SLICE>()
        .0
        .iter()
        .zip(l1.as_chunks::<SLICE>().0)
        .zip(l2.as_chunks::<SLICE>().0)
        .zip(l3.as_chunks::<SLICE>().0)
    {
        r[0] = step(r[0], s0);
        r[1] = step(r[1], s1);
        r[2] = step(r[2], s2);
        r[3] = step(r[3], s3);
    }
    let power = power(lane as u64);
    let joined = r[1..]
        .iter()
        .fold(r[0], |joined, &next| multiply(power, joined) ^ next);
    update_slices(joined, rest)
}

/// The register updated by `data`, sixteen bytes at a time.
fn update_slices(mut register: u32, data: &[u8]) -> u32 {
    let (slices, rest) = data.as_chunks::<SLICE>();
    for s in slices {
        register = step(register, s);
    }
    let t = &TABLES[0];
    for &byte in rest {
        register = t[((register ^ u32::from(byte)) & 0xFF) as usize] ^ (register >> 8);
    }
    register
}

/// The register updated by sixteen bytes.
#[inline(always)]
fn step(register: u32, s: &[u8; SLICE]) -> u32 {
    let t = &TABLES;
    let a = u32::from_le_bytes([s[0], s[1], s[2], s[3]]) ^ register;
    let b = u32::from_le_bytes([s[4], s[5], s[6], s[7]]);
    let c = u32::from_le_bytes([s[8], s[9], s[10], s[11]]);
    let d = u32::from_le_bytes([s[12], s[13], s[14], s[15]]);
    (t[15][(a & 0xFF) as usize]
        ^ t[14][((a >> 8) & 0xFF) as usize]
        ^ t[13][((a >> 16) & 0xFF) as usize]
        ^ t[12][(a >> 24) as usize])
        ^ (t[11][(b & 0xFF) as usize]
            ^ t[10][((b >> 8) & 0xFF) as usize]
            ^ t[9][((b >> 16) & 0xFF) as usize]
            ^ t[8][(b >> 24) as usize])
        ^ (t[7][(c & 0xFF) as usize]
            ^ t[6][((c >> 8) & 0xFF) as usize]
            ^ t[5][((c >> 16) & 0xFF) as usize]
            ^ t[4][(c >> 24) as usize])
        ^ (t[3][(d & 0xFF) as usize]
            ^ t[2][((d >> 8) & 0xFF) as usize]
            ^ t[1][((d >> 16) & 0xFF) as usize]
            ^ t[0][(d >> 24) as usize])
}

/// `a` times `b` modulo the polynomial, both bit-reflected (bit 31 is
/// `x^0`).
const fn multiply(a: u32, mut b: u32) -> u32 {
    let mut product = 0;
    let mut bit = 1u32 << 31;
    while bit != 0 {
        if a & bit != 0 {
            product ^= b;
        }
        bit >>= 1;
        b = if b & 1 != 0 {
            (b >> 1) ^ POLYNOMIAL
        } else {
            b >> 1
        };
    }
    product
}

/// `x^(2^k)` modulo the polynomial, for each `k` a 64-bit byte count's
/// bits reach (`8 len` is `len` shifted by 3).
static POWERS: [u32; 67] = {
    let mut p = [0u32; 67];
    // x^1.
    p[0] = 1 << 30;
    let mut k = 1;
    while k < 67 {
        p[k] = multiply(p[k - 1], p[k - 1]);
        k += 1;
    }
    p
};

/// The register `register` updated by `len` zero bytes, less what zeros
/// alone would add: `register` times `x^(8 len)`. So the register of
/// `a` then `b` is `shift(update(r, a), b.len()) ^ update(0, b)`.
fn shift(register: u32, len: u64) -> u32 {
    multiply(power(len), register)
}

/// `x^(8 len)` modulo the polynomial: the product of `x^(2^(k + 3))` over
/// the bits `k` of `len`.
fn power(len: u64) -> u32 {
    let mut power = 1u32 << 31;
    let mut n = len;
    let mut k = 3;
    while n != 0 {
        if n & 1 != 0 {
            power = multiply(power, POWERS[k]);
        }
        n >>= 1;
        k += 1;
    }
    power
}

/// The register after two pieces of data, from `first`, the register
/// after the first piece (from whatever it started as), and `second`,
/// `update(0, piece)` of the second piece, `second_len` bytes long: so
/// pieces' registers can be computed apart and joined.
#[inline]
pub fn combine(first: u32, second: u32, second_len: u64) -> u32 {
    shift(first, second_len) ^ second
}

#[cfg(feature = "parallel")]
mod parallel {
    use alloc::vec::Vec;

    /// The least input split across the cores.
    pub(super) const MIN: usize = 4 << 20;
    /// The least each core takes.
    const PIECE: usize = 1 << 20;

    pub(super) fn update(register: u32, data: &[u8]) -> u32 {
        let threads = turbonop_par::threads();
        if threads < 2 {
            return super::update_serial(register, data);
        }
        // More pieces than threads, so that one the machine pauses holds
        // up little.
        let size = data.len().div_ceil(threads * 4).max(PIECE);
        let pieces: Vec<&[u8]> = data.chunks(size).collect();
        let registers = turbonop_par::map_balanced(&pieces, 1, |p| super::update_serial(0, p));
        pieces
            .iter()
            .zip(registers)
            .fold(register, |r, (p, piece)| {
                super::combine(r, piece, p.len() as u64)
            })
    }
}

/// A CRC-32 computed a piece at a time: [`update`](Crc32::update) with
/// each piece in order, then [`finish`](Crc32::finish). The same as
/// [`checksum`] of the pieces joined.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Crc32 {
    register: u32,
}

impl Default for Crc32 {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32 {
    /// The standard CRC-32 (the register starts as `0xFFFF_FFFF`).
    pub const fn new() -> Self {
        Self { register: !0 }
    }

    /// Takes in `data`, after what came before.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.register = update(self.register, data);
    }

    /// The CRC-32 of everything taken in.
    #[inline]
    pub const fn finish(&self) -> u32 {
        !self.register
    }
}

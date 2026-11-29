//! LEB128: round trips, every boundary, overlong and overflowing input,
//! truncation, and WebAssembly's strict rules; and agreement with simple
//! reference models of each flavour on every short input and many long
//! ones.

#![allow(clippy::cast_lossless, clippy::cast_possible_truncation)]

use turbonop_core::leb128::{
    self, DecodeError, read_i32, read_i64, read_signed, read_signed_bits, read_signed_bounded,
    read_u32, read_u64, read_unsigned, read_unsigned_bits, read_unsigned_bounded, signed_len,
    unsigned_len, write_signed, write_unsigned,
};
use turbonop_core::{ErrorKind, Reader};
use turbonop_global_alloc as _;

fn unsigned(v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    write_unsigned(&mut out, v);
    out
}

fn signed(v: i64) -> Vec<u8> {
    let mut out = Vec::new();
    write_signed(&mut out, v);
    out
}

/// What a reader gives for `data` from position 0, and where it leaves the
/// position.
fn run<T>(
    f: impl Fn(&[u8], &mut usize) -> Result<T, DecodeError>,
    data: &[u8],
) -> (Result<T, DecodeError>, usize) {
    let mut at = 0;
    let r = f(data, &mut at);
    (r, at)
}

const UNSIGNED_EDGES: &[u64] = &[
    0,
    1,
    0x3F,
    0x40,
    0x7F,
    0x80,
    0xFF,
    0x3FFF,
    0x4000,
    0x1F_FFFF,
    0x20_0000,
    0x0FFF_FFFF,
    0x1000_0000,
    u32::MAX as u64 - 1,
    u32::MAX as u64,
    u32::MAX as u64 + 1,
    (1 << 35) - 1,
    1 << 35,
    (1 << 56) - 1,
    1 << 56,
    (1 << 63) - 1,
    1 << 63,
    (1 << 63) + 1,
    u64::MAX - 1,
    u64::MAX,
];

const SIGNED_EDGES: &[i64] = &[
    0,
    1,
    -1,
    63,
    64,
    -64,
    -65,
    127,
    128,
    -128,
    -129,
    8191,
    8192,
    -8192,
    -8193,
    i32::MAX as i64,
    i32::MAX as i64 + 1,
    i32::MIN as i64,
    i32::MIN as i64 - 1,
    (1 << 62) - 1,
    1 << 62,
    -(1 << 62),
    -(1 << 62) - 1,
    i64::MAX - 1,
    i64::MAX,
    i64::MIN,
    i64::MIN + 1,
];

#[test]
fn encodings_of_the_boundaries() {
    assert_eq!(unsigned(0), [0x00]);
    assert_eq!(unsigned(127), [0x7F]);
    assert_eq!(unsigned(128), [0x80, 0x01]);
    assert_eq!(unsigned(624_485), [0xE5, 0x8E, 0x26]);
    assert_eq!(
        unsigned(1 << 63),
        [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01]
    );
    assert_eq!(
        unsigned(u64::MAX),
        [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01]
    );
    assert_eq!(signed(0), [0x00]);
    assert_eq!(signed(-1), [0x7F]);
    assert_eq!(signed(63), [0x3F]);
    assert_eq!(signed(64), [0xC0, 0x00]);
    assert_eq!(signed(-64), [0x40]);
    assert_eq!(signed(-65), [0xBF, 0x7F]);
    assert_eq!(signed(-123_456), [0xC0, 0xBB, 0x78]);
    assert_eq!(
        signed(i64::MIN),
        [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7F]
    );
    assert_eq!(
        signed(i64::MAX),
        [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00]
    );
}

#[test]
fn unsigned_round_trips() {
    let mut values: Vec<u64> = UNSIGNED_EDGES.to_vec();
    for bit in 0..64 {
        values.extend([1u64 << bit, (1u64 << bit) - 1, (1u64 << bit) + 1]);
    }
    for v in values {
        let e = unsigned(v);
        assert_eq!(e.len(), unsigned_len(v), "{v:#x}");
        assert!(e.len() <= leb128::MAX_LEN_64);
        // The last byte ends it; the others continue.
        assert_eq!(e.iter().filter(|&&b| b & 0x80 == 0).count(), 1);
        assert_eq!(run(read_unsigned, &e), (Ok(v), e.len()), "{v:#x}");
        assert_eq!(
            run(|d, a| read_unsigned_bounded(d, a, 10), &e),
            (Ok(v), e.len())
        );
        assert_eq!(run(read_u64, &e), (Ok(v), e.len()), "{v:#x}");
        let as_u32 = run(read_u32, &e);
        match u32::try_from(v) {
            Ok(w) => assert_eq!(as_u32, (Ok(w), e.len())),
            Err(_) => assert!(as_u32.0.is_err(), "{v:#x}"),
        }
        // Trailing bytes are left alone.
        let mut more = e.clone();
        more.extend([0xFF, 0x00]);
        assert_eq!(run(read_unsigned, &more), (Ok(v), e.len()));
        // Every proper prefix is truncated.
        for cut in 0..e.len() {
            assert_eq!(
                run(read_unsigned, &e[..cut]),
                (Err(DecodeError::Truncated), cut)
            );
            assert_eq!(run(read_u64, &e[..cut]), (Err(DecodeError::Truncated), cut));
        }
    }
}

#[test]
fn signed_round_trips() {
    let mut values: Vec<i64> = SIGNED_EDGES.to_vec();
    for bit in 0..63 {
        let p = 1i64 << bit;
        values.extend([p, p - 1, p + 1, -p, -p - 1, -p + 1]);
    }
    for v in values {
        let e = signed(v);
        assert_eq!(e.len(), signed_len(v), "{v}");
        assert!(e.len() <= leb128::MAX_LEN_64);
        assert_eq!(run(read_signed, &e), (Ok(v), e.len()), "{v}");
        assert_eq!(
            run(|d, a| read_signed_bounded(d, a, 10), &e),
            (Ok(v), e.len())
        );
        assert_eq!(run(read_i64, &e), (Ok(v), e.len()), "{v}");
        let as_i32 = run(read_i32, &e);
        match i32::try_from(v) {
            Ok(w) => assert_eq!(as_i32, (Ok(w), e.len()), "{v}"),
            Err(_) => assert!(as_i32.0.is_err(), "{v}"),
        }
        for cut in 0..e.len() {
            assert_eq!(
                run(read_signed, &e[..cut]),
                (Err(DecodeError::Truncated), cut)
            );
            assert_eq!(run(read_i64, &e[..cut]), (Err(DecodeError::Truncated), cut));
        }
    }
}

#[test]
fn lengths() {
    assert_eq!(unsigned_len(0), 1);
    assert_eq!(unsigned_len(127), 1);
    assert_eq!(unsigned_len(128), 2);
    assert_eq!(unsigned_len(u64::MAX), 10);
    assert_eq!(signed_len(0), 1);
    assert_eq!(signed_len(63), 1);
    assert_eq!(signed_len(64), 2);
    assert_eq!(signed_len(-64), 1);
    assert_eq!(signed_len(-65), 2);
    assert_eq!(signed_len(i64::MIN), 10);
    assert_eq!(signed_len(i64::MAX), 10);
}

#[test]
fn lenient_readers_take_overlong_encodings() {
    // 1, padded to twelve bytes.
    let mut e = vec![0x81];
    e.extend([0x80; 10]);
    e.push(0x00);
    assert_eq!(run(read_unsigned, &e), (Ok(1), 12));
    assert_eq!(run(read_signed, &e), (Ok(1), 12));
    // -1, padded: the sign comes from the last byte.
    let e = [0xFF, 0xFF, 0x7F];
    assert_eq!(run(read_signed, &e), (Ok(-1), 3));
    let e = [
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F,
    ];
    assert_eq!(run(read_signed, &e), (Ok(-1), 11));
    // An unbounded run of continuation bytes.
    let mut e = vec![0x80; 1000];
    e.push(0x05);
    assert_eq!(run(read_unsigned, &e), (Ok(0), 1001));
    assert_eq!(run(read_signed, &e), (Ok(0), 1001));
}

#[test]
fn lenient_readers_drop_bits_past_64() {
    // 2^64 + 3: the tenth byte's bits past bit 63 are dropped.
    let e = [0x83, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02];
    assert_eq!(run(read_unsigned, &e), (Ok(3), 10));
    let e = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F];
    assert_eq!(run(read_unsigned, &e), (Ok(u64::MAX), 10));
    assert_eq!(run(read_signed, &e), (Ok(-1), 10));
    // The tenth byte's bit 0 is the sign: 0x01 makes it negative.
    let e = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01];
    assert_eq!(run(read_signed, &e), (Ok(i64::MIN), 10));
    // An eleventh byte only ends the number.
    let e = [
        0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7F,
    ];
    assert_eq!(run(read_unsigned, &e), (Ok(0), 11));
    assert_eq!(run(read_signed, &e), (Ok(0), 11));
}

#[test]
fn bounded_readers() {
    let ten = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01];
    assert_eq!(
        run(|d, a| read_unsigned_bounded(d, a, 10), &ten),
        (Ok(1 << 63), 10)
    );
    assert_eq!(
        run(|d, a| read_unsigned_bounded(d, a, 9), &ten),
        (Err(DecodeError::TooLong), 9)
    );
    assert_eq!(
        run(|d, a| read_signed_bounded(d, a, 9), &ten),
        (Err(DecodeError::TooLong), 9)
    );
    // Too long is found at the limit, before the data ends.
    assert_eq!(
        run(|d, a| read_unsigned_bounded(d, a, 3), &[0x80, 0x80, 0x80]),
        (Err(DecodeError::TooLong), 3)
    );
    assert_eq!(
        run(|d, a| read_unsigned_bounded(d, a, 4), &[0x80, 0x80, 0x80]),
        (Err(DecodeError::Truncated), 3)
    );
    // No bytes allowed at all.
    assert_eq!(
        run(|d, a| read_unsigned_bounded(d, a, 0), &[0x00]),
        (Err(DecodeError::TooLong), 0)
    );
    assert_eq!(
        run(|d, a| read_signed_bounded(d, a, 0), &[0x00]),
        (Err(DecodeError::TooLong), 0)
    );
    assert_eq!(
        run(|d, a| read_unsigned_bounded(d, a, 1), &[0x7F]),
        (Ok(127), 1)
    );
    assert_eq!(
        run(|d, a| read_signed_bounded(d, a, 1), &[0x7F]),
        (Ok(-1), 1)
    );
}

#[test]
fn position_past_the_end_and_in_the_middle() {
    let data = [0xAA, 0xE5, 0x8E, 0x26, 0x7F];
    let mut at = 1;
    assert_eq!(read_unsigned(&data, &mut at), Ok(624_485));
    assert_eq!(at, 4);
    assert_eq!(read_signed(&data, &mut at), Ok(-1));
    assert_eq!(at, 5);
    assert_eq!(read_unsigned(&data, &mut at), Err(DecodeError::Truncated));
    assert_eq!(at, 5);
    let mut at = 9;
    assert_eq!(read_unsigned(&data, &mut at), Err(DecodeError::Truncated));
    assert_eq!(at, 9);
    assert_eq!(read_u32(&data, &mut at), Err(DecodeError::Truncated));
    assert_eq!(at, 9);
    assert_eq!(read_unsigned(&[], &mut 0), Err(DecodeError::Truncated));
}

#[test]
fn strict_unsigned_rules() {
    // u32: at most five bytes; the fifth below 0x10.
    let max = [0xFF, 0xFF, 0xFF, 0xFF, 0x0F];
    assert_eq!(run(read_u32, &max), (Ok(u32::MAX), 5));
    assert_eq!(
        run(read_u32, &[0xFF, 0xFF, 0xFF, 0xFF, 0x1F]),
        (Err(DecodeError::Overflow), 5)
    );
    // Padding to five bytes is allowed...
    assert_eq!(run(read_u32, &[0x80, 0x80, 0x80, 0x80, 0x00]), (Ok(0), 5));
    // ... but not to six.
    assert_eq!(
        run(read_u32, &[0x80, 0x80, 0x80, 0x80, 0x80, 0x00]),
        (Err(DecodeError::TooLong), 5)
    );
    // Unused bits are checked before the continuation bit.
    assert_eq!(
        run(read_u32, &[0x80, 0x80, 0x80, 0x80, 0x90, 0x00]),
        (Err(DecodeError::Overflow), 5)
    );
    // u64: the tenth byte is 0 or 1.
    let e = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01];
    assert_eq!(run(read_u64, &e), (Ok(1 << 63), 10));
    let e = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02];
    assert_eq!(run(read_u64, &e), (Err(DecodeError::Overflow), 10));
    let e = [
        0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00,
    ];
    assert_eq!(run(read_u64, &e), (Err(DecodeError::TooLong), 10));
    // Widths that are multiples of seven have no unused bits.
    assert_eq!(
        run(|d, a| read_unsigned_bits(d, a, 7), &[0x7F]),
        (Ok(127), 1)
    );
    assert_eq!(
        run(|d, a| read_unsigned_bits(d, a, 7), &[0x80, 0x00]),
        (Err(DecodeError::TooLong), 1)
    );
    assert_eq!(
        run(|d, a| read_unsigned_bits(d, a, 14), &[0xFF, 0x7F]),
        (Ok(0x3FFF), 2)
    );
    // Narrow widths: one byte, with unused bits.
    assert_eq!(run(|d, a| read_unsigned_bits(d, a, 1), &[0x01]), (Ok(1), 1));
    assert_eq!(
        run(|d, a| read_unsigned_bits(d, a, 1), &[0x02]),
        (Err(DecodeError::Overflow), 1)
    );
    assert_eq!(
        run(|d, a| read_unsigned_bits(d, a, 6), &[0x3F]),
        (Ok(63), 1)
    );
    assert_eq!(
        run(|d, a| read_unsigned_bits(d, a, 6), &[0x40]),
        (Err(DecodeError::Overflow), 1)
    );
    // A truncated strict number.
    assert_eq!(
        run(read_u32, &[0x80, 0x80]),
        (Err(DecodeError::Truncated), 2)
    );
}

#[test]
fn strict_signed_rules() {
    // i32: the fifth byte's bits 3..6 copy the sign (bit 3).
    assert_eq!(
        run(read_i32, &[0xFF, 0xFF, 0xFF, 0xFF, 0x07]),
        (Ok(i32::MAX), 5)
    );
    assert_eq!(
        run(read_i32, &[0x80, 0x80, 0x80, 0x80, 0x78]),
        (Ok(i32::MIN), 5)
    );
    assert_eq!(
        run(read_i32, &[0xFF, 0xFF, 0xFF, 0xFF, 0x0F]),
        (Err(DecodeError::Overflow), 5)
    );
    assert_eq!(
        run(read_i32, &[0x80, 0x80, 0x80, 0x80, 0x70]),
        (Err(DecodeError::Overflow), 5)
    );
    // Padding: -1 in five bytes, but not six.
    assert_eq!(run(read_i32, &[0xFF, 0xFF, 0xFF, 0xFF, 0x7F]), (Ok(-1), 5));
    assert_eq!(
        run(read_i32, &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F]),
        (Err(DecodeError::TooLong), 5)
    );
    // i64: the tenth byte is 0x00 or 0x7F.
    let mut e = [0x80; 10];
    e[9] = 0x7F;
    assert_eq!(run(read_i64, &e), (Ok(i64::MIN), 10));
    e[9] = 0x00;
    assert_eq!(run(read_i64, &e), (Ok(0), 10));
    e[9] = 0x01;
    assert_eq!(run(read_i64, &e), (Err(DecodeError::Overflow), 10));
    e[9] = 0x40;
    assert_eq!(run(read_i64, &e), (Err(DecodeError::Overflow), 10));
    // s33, WebAssembly's block type: the fifth byte's bits 4..6 copy bit 4.
    let s33 = |d: &[u8], a: &mut usize| read_signed_bits(d, a, 33);
    assert_eq!(
        run(s33, &[0xFF, 0xFF, 0xFF, 0xFF, 0x0F]),
        (Ok(u32::MAX as i64), 5)
    );
    assert_eq!(
        run(s33, &[0x80, 0x80, 0x80, 0x80, 0x70]),
        (Ok(-(1 << 32)), 5)
    );
    assert_eq!(
        run(s33, &[0x80, 0x80, 0x80, 0x80, 0x10]),
        (Err(DecodeError::Overflow), 5)
    );
    assert_eq!(run(s33, &[0x40]), (Ok(-64), 1));
    // Narrow widths.
    let s1 = |d: &[u8], a: &mut usize| read_signed_bits(d, a, 1);
    assert_eq!(run(s1, &[0x00]), (Ok(0), 1));
    assert_eq!(run(s1, &[0x7F]), (Ok(-1), 1));
    assert_eq!(run(s1, &[0x01]), (Err(DecodeError::Overflow), 1));
    let s7 = |d: &[u8], a: &mut usize| read_signed_bits(d, a, 7);
    assert_eq!(run(s7, &[0x40]), (Ok(-64), 1));
    assert_eq!(run(s7, &[0x3F]), (Ok(63), 1));
    assert_eq!(run(s7, &[0xC0, 0x00]), (Err(DecodeError::TooLong), 1));
}

/// Reference models: the obvious loops, for each flavour.
mod model {
    use super::DecodeError;

    pub fn unsigned(d: &[u8], max_len: usize) -> (Result<u64, DecodeError>, usize) {
        let mut v = 0u64;
        for i in 0..max_len {
            let Some(&b) = d.get(i) else {
                return (Err(DecodeError::Truncated), i);
            };
            if 7 * i < 64 {
                v |= u64::from(b & 0x7F) << (7 * i);
            }
            if b & 0x80 == 0 {
                return (Ok(v), i + 1);
            }
        }
        (Err(DecodeError::TooLong), max_len)
    }

    pub fn signed(d: &[u8], max_len: usize) -> (Result<i64, DecodeError>, usize) {
        let mut v = 0i128;
        for i in 0..max_len {
            let Some(&b) = d.get(i) else {
                return (Err(DecodeError::Truncated), i);
            };
            if 7 * i < 64 {
                v |= i128::from(b & 0x7F) << (7 * i);
            }
            if b & 0x80 == 0 {
                let shift = 7 * (i + 1);
                if shift < 64 && b & 0x40 != 0 {
                    v |= -1 << shift;
                }
                #[allow(clippy::cast_possible_truncation)]
                return (Ok(v as i64), i + 1);
            }
        }
        (Err(DecodeError::TooLong), max_len)
    }

    /// Strict: the value, in 128 bits, must fit `bits`.
    pub fn strict_unsigned(d: &[u8], bits: u32) -> (Result<u64, DecodeError>, usize) {
        let max = bits.div_ceil(7) as usize;
        let mut v = 0u128;
        for i in 0..max {
            let Some(&b) = d.get(i) else {
                return (Err(DecodeError::Truncated), i);
            };
            v |= u128::from(b & 0x7F) << (7 * i);
            if v >> bits != 0 {
                return (Err(DecodeError::Overflow), i + 1);
            }
            if b & 0x80 == 0 {
                #[allow(clippy::cast_possible_truncation)]
                return (Ok(v as u64), i + 1);
            }
        }
        (Err(DecodeError::TooLong), max)
    }

    pub fn strict_signed(d: &[u8], bits: u32) -> (Result<i64, DecodeError>, usize) {
        let max = bits.div_ceil(7) as usize;
        let mut v = 0i128;
        for i in 0..max {
            let Some(&b) = d.get(i) else {
                return (Err(DecodeError::Truncated), i);
            };
            v |= i128::from(b & 0x7F) << (7 * i);
            // The value so far, sign-extended from this byte, must fit.
            let shift = 7 * (i as u32 + 1);
            let extended = if b & 0x40 != 0 { v | (-1 << shift) } else { v };
            let low = -(1i128 << (bits - 1));
            let high = (1i128 << (bits - 1)) - 1;
            if i + 1 == max && !(low..=high).contains(&extended) {
                return (Err(DecodeError::Overflow), i + 1);
            }
            if b & 0x80 == 0 {
                #[allow(clippy::cast_possible_truncation)]
                return (Ok(extended as i64), i + 1);
            }
        }
        (Err(DecodeError::TooLong), max)
    }
}

/// Every input of up to three bytes (with two bytes after it), and
/// pseudo-random ones up to fourteen bytes long, read by every flavour,
/// against the models.
#[test]
fn agrees_with_the_models() {
    let mut inputs: Vec<Vec<u8>> = Vec::new();
    for a in 0..=255u8 {
        inputs.push(vec![a]);
        for b in 0..=255u8 {
            inputs.push(vec![a, b]);
        }
    }
    // Three bytes, the first two continuing (the others are covered).
    for a in 0x80..=0xFFu8 {
        for b in 0x80..=0xFFu8 {
            for c in [0x00, 0x01, 0x3F, 0x40, 0x7F, 0x80, 0xC0, 0xFF] {
                inputs.push(vec![a, b, c]);
            }
        }
    }
    let mut x = 0x2545_F491_4F6C_DD1Du64;
    for _ in 0..200_000 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let len = (x % 15) as usize;
        let mut v: Vec<u8> = (0..len)
            .map(|i| {
                #[allow(clippy::cast_possible_truncation)]
                let b = (x >> (i * 4 % 60)) as u8;
                b | 0x80
            })
            .collect();
        // End it (sometimes), with a byte that tests the last-byte rules.
        if x & 3 != 0 {
            #[allow(clippy::cast_possible_truncation)]
            v.push((x >> 40) as u8 & 0x7F);
        }
        inputs.push(v);
    }
    for input in &inputs {
        let d = input.as_slice();
        assert_eq!(
            run(read_unsigned, d),
            model::unsigned(d, usize::MAX),
            "{d:02x?}"
        );
        assert_eq!(
            run(read_signed, d),
            model::signed(d, usize::MAX),
            "{d:02x?}"
        );
        for max_len in [1, 2, 5, 9, 10, 11] {
            assert_eq!(
                run(|d, a| read_unsigned_bounded(d, a, max_len), d),
                model::unsigned(d, max_len),
                "{d:02x?} {max_len}"
            );
            assert_eq!(
                run(|d, a| read_signed_bounded(d, a, max_len), d),
                model::signed(d, max_len),
                "{d:02x?} {max_len}"
            );
        }
        for bits in [1, 6, 7, 8, 13, 14, 15, 32, 33, 63, 64] {
            assert_eq!(
                run(|d, a| read_unsigned_bits(d, a, bits), d),
                model::strict_unsigned(d, bits),
                "{d:02x?} u{bits}"
            );
            assert_eq!(
                run(|d, a| read_signed_bits(d, a, bits), d),
                model::strict_signed(d, bits),
                "{d:02x?} s{bits}"
            );
        }
    }
}

#[test]
fn reader_methods() {
    let mut data = Vec::new();
    write_unsigned(&mut data, 300);
    write_signed(&mut data, -300);
    write_unsigned(&mut data, u64::from(u32::MAX));
    write_signed(&mut data, i64::from(i32::MIN));
    write_unsigned(&mut data, u64::MAX);
    write_signed(&mut data, i64::MIN);
    data.extend([0xFF, 0xFF, 0xFF, 0xFF, 0x1F]);
    let mut r = Reader::with_base(&data, 0x1000);
    assert_eq!(r.unsigned_leb128(), Ok(300));
    assert_eq!(r.signed_leb128(), Ok(-300));
    assert_eq!(r.u32_leb128(), Ok(u32::MAX));
    assert_eq!(r.i32_leb128(), Ok(i32::MIN));
    assert_eq!(r.u64_leb128(), Ok(u64::MAX));
    assert_eq!(r.i64_leb128(), Ok(i64::MIN));
    // A failed read reports where the number starts and does not advance.
    let at = r.offset();
    let e = r.u32_leb128().unwrap_err();
    assert_eq!((e.kind, e.offset), (ErrorKind::Malformed, at));
    assert_eq!(r.offset(), at);
    assert_eq!(r.unsigned_leb128(), Ok(0x1_FFFF_FFFF));
    let e = r.unsigned_leb128().unwrap_err();
    assert_eq!((e.kind, e.offset), (ErrorKind::Truncated, at + 5));
    let ten = [
        0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00,
    ];
    let mut r = Reader::new(&ten);
    let e = r.unsigned_leb128_bounded(10).unwrap_err();
    assert_eq!((e.kind, e.offset), (ErrorKind::Malformed, 0));
    let e = r.signed_leb128_bounded(10).unwrap_err();
    assert_eq!((e.kind, e.offset), (ErrorKind::Malformed, 0));
    assert_eq!(r.signed_leb128_bounded(11), Ok(0));
    assert!(r.is_empty());
    let mut r = Reader::new(&ten);
    assert_eq!(r.unsigned_leb128_bounded(11), Ok(0));
    let mut r = Reader::new(&[0x80, 0x80]);
    assert_eq!(r.signed_leb128().unwrap_err().kind, ErrorKind::Truncated);
    assert_eq!(r.i64_leb128().unwrap_err().kind, ErrorKind::Truncated);
    assert_eq!(r.position(), 0);
}

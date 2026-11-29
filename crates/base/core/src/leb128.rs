//! LEB128: little-endian base-128 integers, seven bits a byte, the high bit
//! set on every byte but the last.
//!
//! Decoding comes in three flavours, which differ only on input that a
//! canonical encoder never writes:
//!
//! | Functions | Length | Bits past the value's width |
//! |---|---|---|
//! | [`read_unsigned`], [`read_signed`] | any | dropped (past bit 63) |
//! | [`read_unsigned_bounded`], [`read_signed_bounded`] | at most `max_len` bytes | dropped (past bit 63) |
//! | [`read_u32`], [`read_i32`], [`read_u64`], [`read_i64`], [`read_unsigned_bits`], [`read_signed_bits`] | at most ⌈N/7⌉ bytes | an error |
//!
//! The first two are the lenient readers that DWARF, Mach-O and ELF
//! consumers use: an overlong encoding (padded with `0x80` bytes) reads as
//! its value, and a value wider than 64 bits keeps its low 64 bits (a
//! signed one is sign-extended from its last byte only while that is below
//! bit 64). The last is WebAssembly's rule for `uN` and `sN`: at most
//! ⌈N/7⌉ bytes, and the unused bits of the last byte must be zero (unsigned)
//! or copies of the sign bit (signed).
//!
//! Every reader takes the data and a position, `*at`. On success `*at` is
//! just past the number. On failure it is where the failure was found:
//! `data.len()` (or `*at`, if that was already past the end) when the data
//! ends first, otherwise just past the byte that broke the rule. No reader
//! allocates, and a one-byte number takes a single compare.

use alloc::vec::Vec;

/// Why a LEB128 number could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DecodeError {
    /// The data ends before the number's last byte.
    Truncated,
    /// The number has more bytes than the reader allows: the last byte it
    /// may read still has its continuation bit set.
    TooLong,
    /// The number's value does not fit its width: the unused bits of its
    /// last byte are not zero (unsigned) or copies of the sign (signed).
    Overflow,
}

impl core::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            DecodeError::Truncated => "truncated LEB128 integer",
            DecodeError::TooLong => "LEB128 integer too long",
            DecodeError::Overflow => "LEB128 integer too large",
        })
    }
}

impl core::error::Error for DecodeError {}

/// The most bytes a canonical 64-bit LEB128 number takes.
pub const MAX_LEN_64: usize = 10;

/// An unsigned LEB128 number of any length; bits past bit 63 are dropped.
#[inline]
pub fn read_unsigned(data: &[u8], at: &mut usize) -> Result<u64, DecodeError> {
    read_unsigned_bounded(data, at, usize::MAX)
}

/// A signed LEB128 number of any length; bits past bit 63 are dropped.
#[inline]
pub fn read_signed(data: &[u8], at: &mut usize) -> Result<i64, DecodeError> {
    read_signed_bounded(data, at, usize::MAX)
}

/// An unsigned LEB128 number of at most `max_len` bytes
/// ([`DecodeError::TooLong`] if the `max_len`th still continues); bits past
/// bit 63 are dropped.
#[inline]
pub fn read_unsigned_bounded(
    data: &[u8],
    at: &mut usize,
    max_len: usize,
) -> Result<u64, DecodeError> {
    let start = *at;
    if let Some(&b) = data.get(start)
        && b < 0x80
        && max_len > 0
    {
        *at = start + 1;
        return Ok(u64::from(b));
    }
    unsigned_slow(data, at, max_len)
}

/// The bytes a bounded reader may look at, from `start`.
#[inline]
fn window(data: &[u8], start: usize, max_len: usize) -> &[u8] {
    let rest = data.get(start..).unwrap_or(&[]);
    &rest[..rest.len().min(max_len)]
}

/// Where a reader that found no last byte in `bytes` (of at most `max_len`)
/// stops, and why.
#[inline]
fn unfinished(at: &mut usize, bytes: &[u8], max_len: usize) -> DecodeError {
    *at += bytes.len();
    if bytes.len() == max_len {
        DecodeError::TooLong
    } else {
        DecodeError::Truncated
    }
}

#[inline]
fn unsigned_slow(data: &[u8], at: &mut usize, max_len: usize) -> Result<u64, DecodeError> {
    let bytes = window(data, *at, max_len);
    let mut value = 0u64;
    for (i, &b) in bytes.iter().enumerate() {
        if i < 10 {
            value |= u64::from(b & 0x7F) << (7 * i);
        }
        if b & 0x80 == 0 {
            *at += i + 1;
            return Ok(value);
        }
    }
    Err(unfinished(at, bytes, max_len))
}

/// A signed LEB128 number of at most `max_len` bytes
/// ([`DecodeError::TooLong`] if the `max_len`th still continues); bits past
/// bit 63 are dropped.
#[inline]
pub fn read_signed_bounded(
    data: &[u8],
    at: &mut usize,
    max_len: usize,
) -> Result<i64, DecodeError> {
    let start = *at;
    if let Some(&b) = data.get(start)
        && b < 0x80
        && max_len > 0
    {
        *at = start + 1;
        // Sign-extend from bit 6.
        return Ok(i64::from((b << 1).cast_signed() >> 1));
    }
    signed_slow(data, at, max_len)
}

#[inline]
fn signed_slow(data: &[u8], at: &mut usize, max_len: usize) -> Result<i64, DecodeError> {
    let bytes = window(data, *at, max_len);
    let mut value = 0i64;
    for (i, &b) in bytes.iter().enumerate() {
        if i < 10 {
            value |= i64::from(b & 0x7F) << (7 * i);
        }
        if b & 0x80 == 0 {
            // Sign-extend from this byte's bit 6, while that is below bit 63.
            if i < 9 && b & 0x40 != 0 {
                value |= -1 << (7 * (i + 1));
            }
            *at += i + 1;
            return Ok(value);
        }
    }
    Err(unfinished(at, bytes, max_len))
}

/// An unsigned LEB128 number of `bits` bits (1 to 64), by WebAssembly's
/// rule: at most ⌈bits/7⌉ bytes, and the last byte's unused bits zero.
///
/// The last byte allowed is checked for unused bits
/// ([`DecodeError::Overflow`]) before its continuation bit
/// ([`DecodeError::TooLong`]).
#[inline]
pub fn read_unsigned_bits(data: &[u8], at: &mut usize, bits: u32) -> Result<u64, DecodeError> {
    debug_assert!((1..=64).contains(&bits));
    let start = *at;
    if let Some(&b) = data.get(start)
        && b < 0x80
        && (bits >= 7 || u32::from(b) >> bits == 0)
    {
        *at = start + 1;
        return Ok(u64::from(b));
    }
    unsigned_bits_slow(data, at, bits)
}

#[inline]
fn unsigned_bits_slow(data: &[u8], at: &mut usize, bits: u32) -> Result<u64, DecodeError> {
    let max_len = bits.div_ceil(7) as usize;
    // The bits the last byte may hold (1 to 7).
    let last_bits = bits - 7 * (bits.div_ceil(7) - 1);
    let bytes = window(data, *at, max_len);
    let mut value = 0u64;
    for (i, &b) in bytes.iter().enumerate() {
        let last = i + 1 == max_len;
        if last && u32::from(b & 0x7F) >> last_bits != 0 {
            *at += i + 1;
            return Err(DecodeError::Overflow);
        }
        value |= u64::from(b & 0x7F) << (7 * i);
        if b & 0x80 == 0 {
            *at += i + 1;
            return Ok(value);
        }
        if last {
            *at += i + 1;
            return Err(DecodeError::TooLong);
        }
    }
    Err(unfinished(at, bytes, max_len))
}

/// A signed LEB128 number of `bits` bits (1 to 64), by WebAssembly's rule:
/// at most ⌈bits/7⌉ bytes, and the last byte's unused bits copies of the
/// sign bit.
///
/// The last byte allowed is checked for unused bits
/// ([`DecodeError::Overflow`]) before its continuation bit
/// ([`DecodeError::TooLong`]).
#[inline]
pub fn read_signed_bits(data: &[u8], at: &mut usize, bits: u32) -> Result<i64, DecodeError> {
    debug_assert!((1..=64).contains(&bits));
    let start = *at;
    if bits >= 7
        && let Some(&b) = data.get(start)
        && b < 0x80
    {
        *at = start + 1;
        return Ok(i64::from((b << 1).cast_signed() >> 1));
    }
    signed_bits_slow(data, at, bits)
}

#[inline]
fn signed_bits_slow(data: &[u8], at: &mut usize, bits: u32) -> Result<i64, DecodeError> {
    let max_len = bits.div_ceil(7) as usize;
    // The bits the last byte may hold (1 to 7), the top one the sign.
    let last_bits = bits - 7 * (bits.div_ceil(7) - 1);
    let bytes = window(data, *at, max_len);
    let mut value = 0i64;
    for (i, &b) in bytes.iter().enumerate() {
        let last = i + 1 == max_len;
        if last {
            // The sign bit and the unused bits above it must be all zeros
            // or all ones.
            let high = (b & 0x7F) >> (last_bits - 1);
            if high != 0 && high != 0x7F >> (last_bits - 1) {
                *at += i + 1;
                return Err(DecodeError::Overflow);
            }
        }
        value |= i64::from(b & 0x7F) << (7 * i);
        if b & 0x80 == 0 {
            if i < 9 && b & 0x40 != 0 {
                value |= -1 << (7 * (i + 1));
            }
            *at += i + 1;
            return Ok(value);
        }
        if last {
            *at += i + 1;
            return Err(DecodeError::TooLong);
        }
    }
    Err(unfinished(at, bytes, max_len))
}

/// An unsigned 32-bit LEB128 number, strictly (see
/// [`read_unsigned_bits`]).
#[inline]
pub fn read_u32(data: &[u8], at: &mut usize) -> Result<u32, DecodeError> {
    #[allow(clippy::cast_possible_truncation)] // 32 bits checked
    read_unsigned_bits(data, at, 32).map(|v| v as u32)
}

/// A signed 32-bit LEB128 number, strictly (see [`read_signed_bits`]).
#[inline]
pub fn read_i32(data: &[u8], at: &mut usize) -> Result<i32, DecodeError> {
    #[allow(clippy::cast_possible_truncation)] // 32 bits checked
    read_signed_bits(data, at, 32).map(|v| v as i32)
}

/// An unsigned 64-bit LEB128 number, strictly (see
/// [`read_unsigned_bits`]).
#[inline]
pub fn read_u64(data: &[u8], at: &mut usize) -> Result<u64, DecodeError> {
    read_unsigned_bits(data, at, 64)
}

/// A signed 64-bit LEB128 number, strictly (see [`read_signed_bits`]).
#[inline]
pub fn read_i64(data: &[u8], at: &mut usize) -> Result<i64, DecodeError> {
    read_signed_bits(data, at, 64)
}

/// Appends `value`'s shortest unsigned LEB128 encoding to `out`.
#[inline]
pub fn write_unsigned(out: &mut Vec<u8>, mut value: u64) {
    loop {
        #[allow(clippy::cast_possible_truncation)] // seven bits
        let b = (value & 0x7F) as u8;
        value >>= 7;
        if value == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

/// Appends `value`'s shortest signed LEB128 encoding to `out`.
#[inline]
pub fn write_signed(out: &mut Vec<u8>, mut value: i64) {
    loop {
        #[allow(clippy::cast_possible_truncation)] // seven bits
        let b = (value & 0x7F) as u8;
        value >>= 7;
        if (value == 0 && b & 0x40 == 0) || (value == -1 && b & 0x40 != 0) {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

/// How many bytes `value`'s shortest unsigned LEB128 encoding takes (1 to
/// 10).
#[inline]
pub const fn unsigned_len(value: u64) -> usize {
    let significant = 64 - (value | 1).leading_zeros();
    significant.div_ceil(7) as usize
}

/// How many bytes `value`'s shortest signed LEB128 encoding takes (1 to
/// 10).
#[inline]
pub const fn signed_len(value: i64) -> usize {
    // The bits that differ from the sign, plus the sign bit itself.
    let magnitude = if value < 0 { !value } else { value };
    let significant = 64 - magnitude.leading_zeros() + 1;
    significant.div_ceil(7) as usize
}

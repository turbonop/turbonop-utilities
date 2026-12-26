//! ARM64 unwind information, read in place: `.xdata` records, and packed
//! unwind data; and ARM32 records' extent.

use turbonop_core::Rva;

use super::*;

/// The size of an ARM32 or ARM64 `.xdata` record at `rva` (header, epilog
/// scopes, unwind codes, and the handler RVA if it has one), and the
/// handler's RVA. The two differ only in how the first word packs the
/// epilog count and code words.
pub fn arm_xdata_extent(file: &ImageFile<'_>, rva: Rva, arm32: bool) -> Option<(u32, Option<Rva>)> {
    let word = |at: u32| file.u32_at_rva(Rva(at));
    let first = word(rva.get())?;
    let x = (first >> 20) & 1 != 0;
    let e = (first >> 21) & 1 != 0;
    let (epilogs, codes) = if arm32 {
        ((first >> 23) & 0x1F, (first >> 28) & 0xF)
    } else {
        ((first >> 22) & 0x1F, (first >> 27) & 0x1F)
    };
    let (mut size, epilogs, codes) = if epilogs == 0 && codes == 0 {
        let second = word(rva.get().checked_add(4)?)?;
        (8, second & 0xFFFF, (second >> 16) & 0xFF)
    } else {
        (4, epilogs, codes)
    };
    if !e {
        size += 4 * epilogs;
    }
    size += 4 * codes;
    let handler = if x {
        let at = rva.get().checked_add(size)?;
        size += 4;
        Some(Rva(word(at)?))
    } else {
        None
    };
    Some((size, handler))
}

/// ARM64 packed unwind data (`.pdata` entries with flag 1 or 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Arm64PackedUnwind {
    /// 1: packed; 2: packed, for a fragment without a prolog.
    pub flag: u8,
    /// In bytes.
    pub function_length: u32,
    /// The number of saved floating-point registers (d8–d15), minus one.
    pub reg_f: u8,
    /// The number of saved integer registers (x19–x28).
    pub reg_i: u8,
    /// Whether x0–x7 are homed.
    pub h: bool,
    /// 0: unchained; 1: lr saved alone (unchained); 2: chained, with a
    /// `pacibsp`; 3: chained.
    pub cr: u8,
    /// In bytes.
    pub frame_size: u32,
}

impl Arm64PackedUnwind {
    /// Decodes a `.pdata` entry's second word; `None` unless its flag is
    /// 1 or 2 (packed).
    pub fn decode(word: u32) -> Option<Self> {
        let flag = (word & 3) as u8;
        if flag == 0 || flag == 3 {
            return None;
        }
        Some(Self {
            flag,
            function_length: ((word >> 2) & 0x7FF) * 4,
            reg_f: ((word >> 13) & 7) as u8,
            reg_i: ((word >> 16) & 0xF) as u8,
            h: (word >> 20) & 1 != 0,
            cr: ((word >> 21) & 3) as u8,
            frame_size: ((word >> 23) & 0x1FF) * 16,
        })
    }
}

impl Arm64PackedUnwind {
    /// The packed unwind word (the `.pdata` entry's second word). The
    /// inverse of [`decode`](Self::decode).
    pub fn encode(&self) -> Result<u32, UnwindDataError> {
        let field = |value: u32, unit: u32, bits: u32, what| {
            if value.is_multiple_of(unit) && value / unit < 1 << bits {
                Ok(value / unit)
            } else {
                Err(UnwindDataError::OutOfRange(what))
            }
        };
        if !matches!(self.flag, 1 | 2) {
            return Err(UnwindDataError::OutOfRange("packed unwind flag"));
        }
        Ok(u32::from(self.flag)
            | field(self.function_length, 4, 11, "packed function length")? << 2
            | field(u32::from(self.reg_f), 1, 3, "packed RegF")? << 13
            | field(u32::from(self.reg_i), 1, 4, "packed RegI")? << 16
            | u32::from(self.h) << 20
            | field(u32::from(self.cr), 1, 2, "packed CR")? << 21
            | field(self.frame_size, 16, 9, "packed frame size")? << 23)
    }
}

/// An ARM64 `.xdata` record.
#[derive(Clone, Copy, Debug)]
pub struct Arm64Xdata<'data> {
    /// The header words (one, or two with the extended counts).
    pub header: &'data [u8],
    /// In bytes.
    pub function_length: u32,
    pub version: u8,
    /// Whether an exception handler follows the codes.
    pub x: bool,
    /// Whether the single epilog's codes are given by `epilog_count`
    /// (an index into the codes) rather than an epilog scope list.
    pub e: bool,
    pub epilog_count: u16,
    pub code_words: u8,
    /// The epilog scopes (one word each), unless `e`.
    pub epilog_scopes: &'data [u8],
    /// The unwind code bytes (`code_words * 4`).
    pub codes: &'data [u8],
    /// The handler RVA, if `x`.
    pub handler: Option<Rva>,
    /// The record's total size, in bytes (handler RVA included).
    pub size: u32,
}

/// One ARM64 epilog scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Arm64EpilogScope {
    /// In bytes from the function start.
    pub start_offset: u32,
    /// The condition (always 14, "always", on ARM64).
    pub condition: u8,
    /// The index of the epilog's first unwind code byte.
    pub start_index: u16,
}

impl<'data> Arm64Xdata<'data> {
    /// Reads the record at `rva`; `None` if any of it lies outside the
    /// file's data.
    pub fn parse(file: &ImageFile<'data>, rva: Rva) -> Option<Self> {
        let first = file.u32_at_rva(rva)?;
        let function_length = (first & 0x3_FFFF) * 4;
        let version = ((first >> 18) & 3) as u8;
        let x = (first >> 20) & 1 != 0;
        let e = (first >> 21) & 1 != 0;
        let mut epilog_count = ((first >> 22) & 0x1F) as u16;
        let mut code_words = (first >> 27) as u8;
        let mut header_len = 4u32;
        if epilog_count == 0 && code_words == 0 {
            let second = file.u32_at_rva(Rva(rva.get().checked_add(4)?))?;
            epilog_count = (second & 0xFFFF) as u16;
            code_words = ((second >> 16) & 0xFF) as u8;
            header_len = 8;
        }
        let header = file.bytes_at_rva(rva, header_len).ok()?;
        let scopes_len = if e { 0 } else { u32::from(epilog_count) * 4 };
        let epilog_scopes = file
            .bytes_at_rva(Rva(rva.get().checked_add(header_len)?), scopes_len)
            .ok()?;
        let codes_rva = rva.get().checked_add(header_len + scopes_len)?;
        let codes_len = u32::from(code_words) * 4;
        let codes = file.bytes_at_rva(Rva(codes_rva), codes_len).ok()?;
        let mut size = header_len + scopes_len + codes_len;
        let handler = if x {
            let handler = file.u32_at_rva(Rva(codes_rva.checked_add(codes_len)?))?;
            size += 4;
            Some(Rva(handler))
        } else {
            None
        };
        Some(Self {
            header,
            function_length,
            version,
            x,
            e,
            epilog_count,
            code_words,
            epilog_scopes,
            codes,
            handler,
            size,
        })
    }

    /// The epilog scopes, decoded.
    pub fn epilog_scopes(&self) -> impl Iterator<Item = Arm64EpilogScope> + 'data {
        self.epilog_scopes.as_chunks::<4>().0.iter().map(|c| {
            let w = u32::from_le_bytes(*c);
            Arm64EpilogScope {
                start_offset: (w & 0x3_FFFF) * 4,
                condition: ((w >> 18) & 0xF) as u8,
                start_index: (w >> 22) as u16,
            }
        })
    }

    /// The decoded unwind codes starting at byte `index`, up to and
    /// including the first `end` (or `end_c`).
    pub fn codes_from(
        &self,
        index: usize,
    ) -> impl Iterator<Item = (usize, Arm64UnwindCode)> + 'data {
        let codes = self.codes;
        let mut i = index;
        let mut done = false;
        core::iter::from_fn(move || {
            if done {
                return None;
            }
            let (code, len) = Arm64UnwindCode::decode(codes.get(i..)?)?;
            let at = i;
            i += len;
            if matches!(code, Arm64UnwindCode::End | Arm64UnwindCode::EndC) {
                done = true;
            }
            Some((at, code))
        })
    }
}

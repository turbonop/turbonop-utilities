//! ReadyToRun's debug information: where a method's is, and which IL each
//! piece of its native code is of.

use turbonop_core::{Error, ErrorKind, Result, Rva};

use super::image::ReadyToRun;
use super::native::{Nibbles, SparseArray, unsigned};
use super::section;

/// What native code is of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Source {
    /// The IL at this offset.
    Il(u32),
    /// None that is known.
    Unknown,
    /// The method's prolog.
    Prolog,
    /// Its epilog.
    Epilog,
}

/// Where a piece of a method's native code starts, and what it is of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Bound {
    /// From the start of the method's code.
    pub native: u32,
    /// What it is of.
    pub source: Source,
    /// Whether it is a call's own instruction's end, which a debugger
    /// steps into it by, not the start of a statement.
    pub call: bool,
}

/// IL offsets are written from this one: the last three are no offsets.
const LOWEST: u32 = (-3i32).cast_unsigned();

fn source(written: u32) -> Source {
    match written.wrapping_add(LOWEST) {
        0xFFFF_FFFF => Source::Unknown,
        0xFFFF_FFFE => Source::Prolog,
        0xFFFF_FFFD => Source::Epilog,
        offset => Source::Il(offset),
    }
}

/// The version that packs bounds in bits, not nibbles.
const PACKED: u16 = 16;
/// The one with more kinds of debug information than bounds and variables,
/// and a bit more of each bound.
const MORE: u16 = 17;

/// A method's debug information.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry<'d> {
    /// Where it is: its first byte's RVA, and its size. (Methods whose is
    /// the same have one.)
    pub at: (u32, u32),
    /// What says where that is, if it isn't just before it: its RVA, and its
    /// size.
    pub reference: Option<(u32, u32)>,
    pub(super) bounds: &'d [u8],
    pub(super) variables: &'d [u8],
}

/// The debug information of the method whose first runtime function is
/// `function`: none, if the image has none of it.
///
/// # Errors
///
/// If it is damaged.
pub fn entry<'d>(image: &ReadyToRun<'d>, function: u32) -> Result<Option<Entry<'d>>> {
    let Some(s) = image.header().section(section::DEBUG_INFO) else {
        return Ok(None);
    };
    let data = image.pe().bytes_at_rva(Rva(s.rva), s.size)?;
    let Some(at) = SparseArray::at(data, 0)?.get(function)? else {
        return Ok(None);
    };
    let damaged = |what| Error::new(ErrorKind::Malformed, u64::from(s.rva) + at as u64, what);
    let place = |start: usize, end: usize| {
        let (start, end) = (u32::try_from(start).ok()?, u32::try_from(end).ok()?);
        Some((s.rva.checked_add(start)?, end.checked_sub(start)?))
    };
    let whole = |place: Option<(u32, u32)>| {
        place.ok_or_else(|| damaged("place of ReadyToRun debug information"))
    };
    // (Many methods' are the same: it is here, or some way back.)
    let (back, next) = unsigned(data, at)?;
    let (first, start) = match back {
        0 => (at, next),
        back => {
            let start = at.checked_sub(back as usize);
            let start = start.ok_or_else(|| damaged("ReadyToRun debug information"))?;
            (start, start)
        }
    };
    let mut header = Nibbles::at(data, start);
    let mut sizes = [header.unsigned()?, 0, 0, 0, 0, 0];
    if image.header().major_version >= MORE && sizes[0] == 0 {
        // (With more: the sizes of six kinds, of which bounds' is first.)
        for size in &mut sizes {
            *size = header.unsigned()?;
        }
    } else {
        sizes[1] = header.unsigned()?;
    }
    let mut end = header.next_byte();
    let mut part = |size: u32, what| {
        let bytes = data.get(end..end.saturating_add(size as usize));
        end = end.saturating_add(size as usize);
        bytes.ok_or_else(|| damaged(what))
    };
    let bounds = part(sizes[0], "ReadyToRun bounds")?;
    let variables = part(sizes[1], "ReadyToRun variables")?;
    for size in &sizes[2..] {
        part(*size, "ReadyToRun debug information")?;
    }
    Ok(Some(Entry {
        at: whole(place(first, end))?,
        reference: (back != 0).then(|| whole(place(at, next))).transpose()?,
        bounds,
        variables,
    }))
}

/// Each bound of the native code of the method whose first runtime function
/// is `function`: none, if the image doesn't say.
///
/// # Errors
///
/// If what it says is damaged.
pub fn bounds(image: &ReadyToRun<'_>, function: u32) -> Result<Vec<Bound>> {
    let data = match entry(image, function)? {
        Some(entry) if !entry.bounds.is_empty() => entry.bounds,
        _ => return Ok(Vec::new()),
    };
    let version = image.header().major_version;
    if version >= PACKED {
        packed(data, version >= MORE)
    } else {
        nibbles(data)
    }
}

/// Bounds as nibbles: each its distance from the one before, its IL, its
/// kind.
fn nibbles(data: &[u8]) -> Result<Vec<Bound>> {
    let mut n = Nibbles::at(data, 0);
    let count = n.unsigned()?;
    let mut native = 0u32;
    let mut bounds = Vec::new();
    for _ in 0..count {
        native = native.saturating_add(n.unsigned()?);
        let source = source(n.unsigned()?);
        /// `SourceTypes.CallInstruction`.
        const CALL: u32 = 0x10;
        let call = n.unsigned()? & CALL != 0;
        bounds.push(Bound {
            native,
            source,
            call,
        });
    }
    Ok(bounds)
}

/// Bounds as bits: each its kind, its distance, its IL.
fn packed(data: &[u8], more: bool) -> Result<Vec<Bound>> {
    let mut n = Nibbles::at(data, 0);
    let count = n.unsigned()?;
    let wide = |bits: u32| {
        let error = Error::new(ErrorKind::Malformed, 0, "ReadyToRun bounds' widths");
        (bits < 32).then_some(bits + 1).ok_or(error)
    };
    let distance = wide(n.unsigned()?)?;
    let offset = wide(n.unsigned()?)?;
    let kind = if more { 3 } else { 2 };
    let data = &data[n.next_byte().min(data.len())..];
    let bits = |at: u64, width: u32| -> Option<u32> {
        let mut value = 0u64;
        let first = usize::try_from(at / 8).ok()?;
        // (32 bits are of five bytes at most.)
        let last = usize::try_from((at + u64::from(width) - 1) / 8).ok()?;
        for (i, b) in data.get(first..=last)?.iter().enumerate() {
            value |= u64::from(*b) << (8 * i);
        }
        let value = value >> (at % 8) & ((1u64 << width) - 1);
        u32::try_from(value).ok()
    };
    let mut native = 0u32;
    let mut bounds = Vec::new();
    let mut at = 0u64;
    for _ in 0..count {
        let short = || Error::new(ErrorKind::Truncated, at / 8, "ReadyToRun bounds");
        let kinds = bits(at, kind).ok_or_else(short)?;
        let by = bits(at + u64::from(kind), distance).ok_or_else(short)?;
        let il = bits(at + u64::from(kind + distance), offset).ok_or_else(short)?;
        at += u64::from(kind + distance + offset);
        native = native.saturating_add(by);
        bounds.push(Bound {
            native,
            source: source(il),
            call: kinds & 1 != 0,
        });
    }
    Ok(bounds)
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn bound(native: u32, source: Source, call: bool) -> Bound {
        Bound {
            native,
            source,
            call,
        }
    }

    const PROLOG: Bound = bound(0, Source::Prolog, false);

    #[test]
    fn as_nibbles() {
        // Two: (0, the prolog, 0), (9, IL 7, 16), a nibble or two each.
        let two = nibbles(&[0x02, 0x01, 0x19, 0x29, 0x0A]);
        assert_eq!(two, Ok(vec![PROLOG, bound(9, Source::Il(7), true)]));
        assert!(nibbles(&[0x02, 0x01]).is_err());
        assert_eq!(nibbles(&[0]), Ok(vec![]));
    }

    #[test]
    fn as_bits() {
        // Two, whose distances are 4 bits, and offsets 5: with 3 of kind.
        let bits = 1 << 7 | (1 | 9 << 3 | 10 << 7) << 12;
        let [a, b, c, _] = u32::to_le_bytes(bits);
        let two = packed(&[0x32, 0x04, a, b, c], true);
        assert_eq!(two, Ok(vec![PROLOG, bound(9, Source::Il(7), true)]));
        // And with 2.
        let bits = 1 << 6 | (1 | 9 << 2 | 10 << 6) << 11;
        let [a, b, c, _] = u32::to_le_bytes(bits);
        let two = packed(&[0x32, 0x04, a, b, c], false);
        assert_eq!(two, Ok(vec![PROLOG, bound(9, Source::Il(7), true)]));
        assert!(packed(&[0x32, 0x04, a], false).is_err());
        // Widths past 32 bits.
        assert!(packed(&[0xF1, 0x34, 0, 0, 0, 0, 0], false).is_err());
    }
}

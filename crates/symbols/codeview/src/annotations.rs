//! Inline sites' binary annotations: the code an inlined copy of a function
//! occupies (as offsets from its enclosing function's start) and the source
//! lines it came from.
//!
//! Each annotation is an opcode and one or two compressed integers (one to
//! four bytes, by their first byte's top bits; signed ones keep their sign
//! in the low bit). The code offset starts at 0 and moves by them, and each
//! move starts a line entry: its code runs to the next entry's start, or
//! for a length an annotation gives (cvinfo.h: "length of code, default
//! next start"). A length given after an entry moves the code offset to its
//! end; one given with a jump (`BA_OP_ChangeCodeLengthAndCodeOffset`, which
//! MSVC emits) leaves it at the entry's start. A site's code is its
//! entries'; a nested site's code is within its caller's (DIA's reading).

use turbonop_core::Reader;

/// The opcodes (`BinaryAnnotationOpcode`: `BA_OP_*`).
pub mod op {
    pub const BA_OP_INVALID: u32 = 0;
    pub const BA_OP_CODE_OFFSET: u32 = 1;
    pub const BA_OP_CHANGE_CODE_OFFSET_BASE: u32 = 2;
    pub const BA_OP_CHANGE_CODE_OFFSET: u32 = 3;
    pub const BA_OP_CHANGE_CODE_LENGTH: u32 = 4;
    pub const BA_OP_CHANGE_FILE: u32 = 5;
    pub const BA_OP_CHANGE_LINE_OFFSET: u32 = 6;
    pub const BA_OP_CHANGE_LINE_END_DELTA: u32 = 7;
    pub const BA_OP_CHANGE_RANGE_KIND: u32 = 8;
    pub const BA_OP_CHANGE_COLUMN_START: u32 = 9;
    pub const BA_OP_CHANGE_COLUMN_END_DELTA: u32 = 10;
    pub const BA_OP_CHANGE_CODE_OFFSET_AND_LINE_OFFSET: u32 = 11;
    pub const BA_OP_CHANGE_CODE_LENGTH_AND_CODE_OFFSET: u32 = 12;
    pub const BA_OP_CHANGE_COLUMN_END: u32 = 13;
}

/// The compressed integer encoding (cvinfo.h's `CVUncompressData`): the
/// first byte's top bits say how many bytes follow, and its other bits are
/// the value's top bits.
mod compressed {
    /// `0xxxxxxx`: one byte, 7 bits.
    pub const ONE_BYTE_PREFIX_MASK: u32 = 0x80;
    pub const ONE_BYTE_PREFIX: u32 = 0x00;
    /// The largest value one byte holds.
    pub const ONE_BYTE_MAX: u32 = 0x7F;
    /// `10xxxxxx` and a byte: 14 bits.
    pub const TWO_BYTE_PREFIX_MASK: u32 = 0xC0;
    pub const TWO_BYTE_PREFIX: u32 = 0x80;
    pub const TWO_BYTE_VALUE_MASK: u32 = 0x3F;
    /// The largest value two bytes hold.
    pub const TWO_BYTE_MAX: u32 = 0x3FFF;
    /// `110xxxxx` and three bytes: 29 bits.
    pub const FOUR_BYTE_PREFIX_MASK: u32 = 0xE0;
    pub const FOUR_BYTE_PREFIX: u32 = 0xC0;
    pub const FOUR_BYTE_VALUE_MASK: u32 = 0x1F;
}

/// `BA_OP_CHANGE_CODE_OFFSET_AND_LINE_OFFSET`'s operand: the code delta in
/// its low four bits, the source line delta above them.
const CODE_DELTA_MASK: u32 = 0xF;
const LINE_DELTA_SHIFT: u32 = 4;
/// The largest compressed line delta that operand holds and still takes
/// one byte (MSVC's limit: 3 bits).
const PACKED_LINE_DELTA_MAX: u32 = compressed::ONE_BYTE_MAX >> LINE_DELTA_SHIFT;

/// A compressed unsigned integer, or `None` at the end or for a bad prefix.
fn uncompress(r: &mut Reader<'_>) -> Option<u32> {
    use compressed::*;
    let b = u32::from(r.u8().ok()?);
    if b & ONE_BYTE_PREFIX_MASK == ONE_BYTE_PREFIX {
        return Some(b);
    }
    if b & TWO_BYTE_PREFIX_MASK == TWO_BYTE_PREFIX {
        return Some(((b & TWO_BYTE_VALUE_MASK) << 8) | u32::from(r.u8().ok()?));
    }
    if b & FOUR_BYTE_PREFIX_MASK == FOUR_BYTE_PREFIX {
        let (b1, b2, b3) = (r.u8().ok()?, r.u8().ok()?, r.u8().ok()?);
        return Some(
            ((b & FOUR_BYTE_VALUE_MASK) << 24)
                | u32::from(b1) << 16
                | u32::from(b2) << 8
                | u32::from(b3),
        );
    }
    None
}

/// A signed value as compressed: its magnitude, shifted, with the sign in
/// the low bit.
fn signed(u: u32) -> i32 {
    let magnitude = (u >> 1) as i32;
    if u & 1 != 0 { -magnitude } else { magnitude }
}

/// What an inline site's annotations say.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Site {
    /// Code ranges, as (offset from the enclosing function's start,
    /// length), in order.
    pub ranges: Vec<(u32, u32)>,
    /// Where each line's code starts (an offset as above), its line (from
    /// the inlinee's first line, a delta), and its file (a file checksum
    /// offset, if the annotations change it from the inlinee's).
    pub lines: Vec<(u32, i32, Option<u32>)>,
}

/// Decodes `annotations`, stopping at the first that doesn't decode.
pub fn decode(annotations: &[u8]) -> Site {
    let mut r = Reader::new(annotations);
    let mut site = Site::default();
    // Each line entry's start, and its length if one is given (else it
    // runs to the next entry's start).
    let mut entries: Vec<(u32, Option<u32>)> = Vec::new();
    let mut offset: u32 = 0;
    let mut line: i32 = 0;
    let mut file: Option<u32> = None;
    /// Starts a line entry at `at`.
    fn entry(
        site: &mut Site,
        entries: &mut Vec<(u32, Option<u32>)>,
        at: u32,
        len: Option<u32>,
        (line, file): (i32, Option<u32>),
    ) {
        entries.push((at, len));
        site.lines.push((at, line, file));
    }
    // (Offsets never wrap: a hostile one is clamped.)
    while let Some(code) = uncompress(&mut r) {
        match code {
            op::BA_OP_INVALID => break,
            op::BA_OP_CODE_OFFSET => {
                let Some(v) = uncompress(&mut r) else { break };
                offset = v;
                entry(&mut site, &mut entries, offset, None, (line, file));
            }
            op::BA_OP_CHANGE_CODE_OFFSET => {
                let Some(d) = uncompress(&mut r) else { break };
                offset = offset.saturating_add(d);
                entry(&mut site, &mut entries, offset, None, (line, file));
            }
            op::BA_OP_CHANGE_CODE_OFFSET_AND_LINE_OFFSET => {
                let Some(v) = uncompress(&mut r) else { break };
                offset = offset.saturating_add(v & CODE_DELTA_MASK);
                line = line.saturating_add(signed(v >> LINE_DELTA_SHIFT));
                entry(&mut site, &mut entries, offset, None, (line, file));
            }
            op::BA_OP_CHANGE_CODE_LENGTH => {
                let Some(len) = uncompress(&mut r) else { break };
                // The last entry's length; the code offset moves to its end
                // (the next jump is from there).
                match entries.last_mut() {
                    Some((at, l @ None)) => {
                        *l = Some(len);
                        offset = at.saturating_add(len);
                    }
                    _ => offset = offset.saturating_add(len),
                }
            }
            op::BA_OP_CHANGE_CODE_LENGTH_AND_CODE_OFFSET => {
                let (Some(len), Some(d)) = (uncompress(&mut r), uncompress(&mut r)) else {
                    break;
                };
                // An entry of its length, after a jump. The code offset
                // stays at its start: the next jump is from there (MSVC's
                // nested sites tile their caller's code so: `0C 03 00`
                // then `0C 05 06` are [0, 3) and [6, 0xB)).
                offset = offset.saturating_add(d);
                entry(&mut site, &mut entries, offset, Some(len), (line, file));
            }
            op::BA_OP_CHANGE_LINE_OFFSET => {
                let Some(v) = uncompress(&mut r) else { break };
                line = line.saturating_add(signed(v));
            }
            op::BA_OP_CHANGE_FILE => {
                let Some(v) = uncompress(&mut r) else { break };
                file = Some(v);
            }
            op::BA_OP_CHANGE_CODE_OFFSET_BASE
            | op::BA_OP_CHANGE_LINE_END_DELTA
            | op::BA_OP_CHANGE_RANGE_KIND
            | op::BA_OP_CHANGE_COLUMN_START
            | op::BA_OP_CHANGE_COLUMN_END_DELTA
            | op::BA_OP_CHANGE_COLUMN_END => {
                if uncompress(&mut r).is_none() {
                    break;
                }
            }
            _ => break,
        }
    }
    // The entries' code: each to its length, or to the next's start (the
    // last, without one, has none); touching ones joined.
    for (i, &(at, len)) in entries.iter().enumerate() {
        let end = match len {
            Some(n) => at.saturating_add(n),
            None => entries.get(i + 1).map_or(at, |n| n.0),
        };
        if end <= at {
            continue;
        }
        match site.ranges.last_mut() {
            Some((s, n)) if s.saturating_add(*n) == at => *n = end - *s,
            _ => site.ranges.push((at, end - at)),
        }
    }
    site
}

/// The largest value the compressed encoding holds (29 bits).
pub const MAX_COMPRESSED: u32 = 0x1FFF_FFFF;

/// Appends `v` compressed (cvinfo.h's `CVCompressData`), in the fewest
/// bytes; `None` if it is above [`MAX_COMPRESSED`].
pub fn compress(v: u32, out: &mut Vec<u8>) -> Option<()> {
    use compressed::*;
    let [b0, b1, b2, b3] = v.to_be_bytes();
    if v <= ONE_BYTE_MAX {
        out.push(b3);
    } else if v <= TWO_BYTE_MAX {
        out.extend_from_slice(&[(TWO_BYTE_PREFIX as u8) | b2, b3]);
    } else if v <= MAX_COMPRESSED {
        out.extend_from_slice(&[(FOUR_BYTE_PREFIX as u8) | b0, b1, b2, b3]);
    } else {
        return None;
    }
    Some(())
}

/// How many operands an opcode takes, or `None` for one that isn't known.
fn operands(code: u32) -> Option<usize> {
    match code {
        op::BA_OP_CHANGE_CODE_LENGTH_AND_CODE_OFFSET => Some(2),
        op::BA_OP_CODE_OFFSET..=op::BA_OP_CHANGE_COLUMN_END => Some(1),
        _ => None,
    }
}

/// Walks `annotations` to their end (or to `BA_OP_Invalid`, after which
/// only padding follows), calling `each(opcode, operands, bytes)` with each
/// annotation's position and bytes; the position where they stop, or
/// `None` if one doesn't decode.
fn walk(annotations: &[u8], mut each: impl FnMut(u32, &[u32], usize, &[u8])) -> Option<usize> {
    let mut r = Reader::new(annotations);
    while !r.is_empty() {
        let start = r.position();
        let code = uncompress(&mut r)?;
        if code == op::BA_OP_INVALID {
            return Some(start);
        }
        let n = operands(code)?;
        let mut values = [0u32; 2];
        for v in values.iter_mut().take(n) {
            *v = uncompress(&mut r)?;
        }
        each(code, &values[..n], start, &annotations[start..r.position()]);
    }
    Some(r.position())
}

/// The file checksum offsets `annotations` change to (`BA_OP_ChangeFile`'s
/// operands), in order; `None` if an annotation doesn't decode.
pub fn files(annotations: &[u8]) -> Option<Vec<u32>> {
    let mut out = Vec::new();
    walk(annotations, |code, v, _, _| {
        if code == op::BA_OP_CHANGE_FILE {
            out.push(v[0]);
        }
    })?;
    Some(out)
}

/// Each `BA_OP_ChangeFile`'s operand in `annotations`: where it starts,
/// how many bytes it takes, and its value (a file checksum offset); `None`
/// if an annotation doesn't decode.
pub fn file_operands(annotations: &[u8]) -> Option<Vec<(usize, usize, u32)>> {
    let mut out = Vec::new();
    walk(annotations, |code, v, start, bytes| {
        if code == op::BA_OP_CHANGE_FILE {
            // (The opcode is one byte: it is below 0x80.)
            out.push((start + 1, bytes.len() - 1, v[0]));
        }
    })?;
    Some(out)
}

/// Appends `annotations` to `out` with each `BA_OP_ChangeFile`'s file
/// (a checksum offset) replaced by `map` of it, everything else (padding
/// included) as it was. A changed offset can take more or fewer bytes, so
/// the result's length can differ. `None` (with `out` partly written) if
/// an annotation doesn't decode or a new offset doesn't fit
/// ([`MAX_COMPRESSED`]).
pub fn rewrite_files(
    annotations: &[u8],
    out: &mut Vec<u8>,
    mut map: impl FnMut(u32) -> u32,
) -> Option<()> {
    let mut fits = true;
    let end = walk(annotations, |code, v, _, bytes| {
        if code == op::BA_OP_CHANGE_FILE {
            out.push(bytes[0]);
            fits &= compress(map(v[0]), out).is_some();
        } else {
            out.extend_from_slice(bytes);
        }
    })?;
    out.extend_from_slice(&annotations[end..]);
    fits.then_some(())
}

/// One line entry of an inline site: its code (offsets from the enclosing
/// function's start) and where it came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Its code's start.
    pub start: u32,
    /// Its code's end: its start plus the length an annotation gave, or
    /// the next entry's start.
    pub end: u32,
    /// Its line, as a delta from the inlinee's first line.
    pub line: i32,
    /// Its file (a file checksum offset), if the annotations changed it
    /// from the inlinee's.
    pub file: Option<u32>,
}

/// How a compiler encodes an inline site's entries.
///
/// - **MSVC:** each entry's code offset is a delta from the previous
///   entry's start. An entry followed by a gap gives its length with its
///   jump (`BA_OP_ChangeCodeLengthAndCodeOffset`), after a
///   `BA_OP_ChangeLineOffset` if its line changed; one that runs to the
///   next is `BA_OP_ChangeCodeOffsetAndLineOffset` when the deltas fit (the
///   code's in 4 bits, the line's, signed, in 3), else
///   `BA_OP_ChangeLineOffset` (if the line changed) and
///   `BA_OP_ChangeCodeOffset`.
/// - **LLVM** (`MCCodeView::encodeInlineLineTable`): each entry starts the
///   same way, but its delta is from the previous entry's start or, after
///   a gap, the previous range's end; an entry followed by a gap ends with
///   `BA_OP_ChangeCodeLength`.
///
/// Both put a `BA_OP_ChangeFile` first where the file changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Style {
    /// MSVC's.
    Msvc,
    /// LLVM's (clang's).
    Llvm,
}

/// An inline site's entries, and the style they were encoded in.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Entries {
    /// The entries, in order.
    pub entries: Vec<Entry>,
    /// Whether an annotation gave a length alone (`BA_OP_ChangeCodeLength`),
    /// which LLVM writes and MSVC doesn't.
    pub length_alone: bool,
}

impl Entries {
    /// The style they were encoded in: LLVM's if an annotation gave a
    /// length alone, else MSVC's.
    pub fn style(&self) -> Style {
        if self.length_alone {
            Style::Llvm
        } else {
            Style::Msvc
        }
    }
}

/// Why an inline site's entries couldn't be read, or written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntriesError {
    /// An annotation doesn't decode (an unknown opcode, an operand cut
    /// short), an offset overflows, or bytes after `BA_OP_Invalid` aren't
    /// zeros.
    Malformed,
    /// An annotation this doesn't interpret: a code offset base
    /// (`BA_OP_ChangeCodeOffsetBase`), a line end, a range kind, or
    /// columns.
    Unsupported(u32),
    /// Entries overlap, or go back.
    Unordered,
    /// An entry's file is the inlinee's own, after one of another file, and
    /// the inlinee's file isn't known.
    InlineeFile,
    /// A value is too large to compress ([`MAX_COMPRESSED`]).
    TooLarge,
}

impl core::fmt::Display for EntriesError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            EntriesError::Malformed => write!(f, "annotations that don't decode"),
            EntriesError::Unsupported(op) => write!(f, "annotation opcode {op} isn't interpreted"),
            EntriesError::Unordered => write!(f, "annotations' entries overlap or go back"),
            EntriesError::InlineeFile => write!(f, "the inlinee's file isn't known"),
            EntriesError::TooLarge => write!(f, "a value too large to compress"),
        }
    }
}

/// The entries of `annotations`, as [`decode`] reads them, every one: an
/// annotation that doesn't decode, or one that changes what this doesn't
/// interpret, is an error, as are entries that overlap or go back. Entries
/// without code (the last, without a length) are kept.
pub fn entries(annotations: &[u8]) -> Result<Entries, EntriesError> {
    let bad = EntriesError::Malformed;
    let add = |a: u32, b: u32| a.checked_add(b).ok_or(bad);
    let mut r = Reader::new(annotations);
    // Each entry's start, its length if one is given, its line and file.
    let mut open: Vec<(u32, Option<u32>, i32, Option<u32>)> = Vec::new();
    let mut offset: u32 = 0;
    let mut line: i32 = 0;
    let mut file: Option<u32> = None;
    let mut length_alone = false;
    while !r.is_empty() {
        let code = uncompress(&mut r).ok_or(bad)?;
        let mut operand = || uncompress(&mut r).ok_or(bad);
        match code {
            op::BA_OP_INVALID => {
                if r.remaining().iter().any(|&b| b != 0) {
                    return Err(bad);
                }
                break;
            }
            op::BA_OP_CODE_OFFSET => {
                offset = operand()?;
                open.push((offset, None, line, file));
            }
            op::BA_OP_CHANGE_CODE_OFFSET => {
                offset = add(offset, operand()?)?;
                open.push((offset, None, line, file));
            }
            op::BA_OP_CHANGE_CODE_OFFSET_AND_LINE_OFFSET => {
                let v = operand()?;
                offset = add(offset, v & CODE_DELTA_MASK)?;
                line = line.checked_add(signed(v >> LINE_DELTA_SHIFT)).ok_or(bad)?;
                open.push((offset, None, line, file));
            }
            op::BA_OP_CHANGE_CODE_LENGTH => {
                let len = operand()?;
                length_alone = true;
                match open.last_mut() {
                    Some((at, l @ None, ..)) => {
                        *l = Some(len);
                        offset = add(*at, len)?;
                    }
                    _ => offset = add(offset, len)?,
                }
            }
            op::BA_OP_CHANGE_CODE_LENGTH_AND_CODE_OFFSET => {
                let len = operand()?;
                let d = operand()?;
                offset = add(offset, d)?;
                add(offset, len)?;
                open.push((offset, Some(len), line, file));
            }
            op::BA_OP_CHANGE_LINE_OFFSET => {
                line = line.checked_add(signed(operand()?)).ok_or(bad)?;
            }
            op::BA_OP_CHANGE_FILE => file = Some(operand()?),
            op::BA_OP_CHANGE_CODE_OFFSET_BASE
            | op::BA_OP_CHANGE_LINE_END_DELTA
            | op::BA_OP_CHANGE_RANGE_KIND
            | op::BA_OP_CHANGE_COLUMN_START
            | op::BA_OP_CHANGE_COLUMN_END_DELTA
            | op::BA_OP_CHANGE_COLUMN_END => {
                operand()?;
                return Err(EntriesError::Unsupported(code));
            }
            _ => return Err(bad),
        }
    }
    let mut out = Vec::with_capacity(open.len());
    let mut previous_end = 0u32;
    for (i, &(start, len, line, file)) in open.iter().enumerate() {
        // (A length was checked not to overflow as it was read.)
        let end = match len {
            Some(n) => start.saturating_add(n),
            None => open.get(i + 1).map_or(start, |n| n.0),
        };
        if end < start || start < previous_end {
            return Err(EntriesError::Unordered);
        }
        previous_end = end;
        out.push(Entry {
            start,
            end,
            line,
            file,
        });
    }
    Ok(Entries {
        entries: out,
        length_alone,
    })
}

/// A signed value as compressed (the inverse of `signed`), if it fits.
fn compress_signed(v: i64) -> Option<u32> {
    let magnitude = u32::try_from(v.unsigned_abs()).ok()?;
    let u = magnitude.checked_mul(2)? | u32::from(v < 0);
    (u <= MAX_COMPRESSED).then_some(u)
}

/// Appends an annotation: its opcode and operands.
fn push_annotation(out: &mut Vec<u8>, code: u32, operands: &[u32]) -> Result<(), EntriesError> {
    compress(code, out).ok_or(EntriesError::TooLarge)?;
    for &v in operands {
        compress(v, out).ok_or(EntriesError::TooLarge)?;
    }
    Ok(())
}

/// Appends `entries` (in order and apart; an entry without code, which
/// LLVM writes, is kept) as annotations in
/// `style` (see [`Style`]). An entry back in the inlinee's own file, after
/// one of another, changes to `inlinee_file` (its checksum offset). Of
/// [`entries`] of what MSVC or clang wrote, this gives their bytes again.
pub fn encode(
    entries: &[Entry],
    style: Style,
    inlinee_file: Option<u32>,
    out: &mut Vec<u8>,
) -> Result<(), EntriesError> {
    let mut cursor = 0u32;
    let mut line = 0i32;
    let mut file: Option<u32> = None;
    let mut previous_end = 0u32;
    for (i, e) in entries.iter().enumerate() {
        if e.end < e.start || e.start < previous_end || e.start < cursor {
            return Err(EntriesError::Unordered);
        }
        previous_end = e.end;
        let runs_on = entries.get(i + 1).is_some_and(|n| n.start == e.end);
        if e.file != file {
            let to = e.file.or(inlinee_file).ok_or(EntriesError::InlineeFile)?;
            push_annotation(out, op::BA_OP_CHANGE_FILE, &[to])?;
            file = e.file;
        }
        let line_delta = i64::from(e.line) - i64::from(line);
        let encoded_line = compress_signed(line_delta).ok_or(EntriesError::TooLarge)?;
        let code_delta = e.start - cursor;
        let length = e.end - e.start;
        if style == Style::Msvc && !runs_on {
            if line_delta != 0 {
                push_annotation(out, op::BA_OP_CHANGE_LINE_OFFSET, &[encoded_line])?;
            }
            push_annotation(
                out,
                op::BA_OP_CHANGE_CODE_LENGTH_AND_CODE_OFFSET,
                &[length, code_delta],
            )?;
        } else if encoded_line <= PACKED_LINE_DELTA_MAX && code_delta <= CODE_DELTA_MASK {
            push_annotation(
                out,
                op::BA_OP_CHANGE_CODE_OFFSET_AND_LINE_OFFSET,
                &[encoded_line << LINE_DELTA_SHIFT | code_delta],
            )?;
        } else {
            if line_delta != 0 {
                push_annotation(out, op::BA_OP_CHANGE_LINE_OFFSET, &[encoded_line])?;
            }
            push_annotation(out, op::BA_OP_CHANGE_CODE_OFFSET, &[code_delta])?;
        }
        cursor = e.start;
        if style == Style::Llvm && !runs_on {
            push_annotation(out, op::BA_OP_CHANGE_CODE_LENGTH, &[length])?;
            cursor = e.end;
        }
        line = e.line;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compressing_inverts_uncompressing() {
        for v in [
            0,
            1,
            0x7F,
            0x80,
            0x3FFF,
            0x4000,
            0x12_3456,
            MAX_COMPRESSED - 1,
            MAX_COMPRESSED,
        ] {
            let mut b = Vec::new();
            compress(v, &mut b).unwrap();
            let want = if v <= 0x7F {
                1
            } else if v <= 0x3FFF {
                2
            } else {
                4
            };
            assert_eq!(b.len(), want, "{v:#x}");
            assert_eq!(uncompress(&mut Reader::new(&b)), Some(v), "{v:#x}");
        }
        assert_eq!(compress(MAX_COMPRESSED + 1, &mut Vec::new()), None);
    }

    #[test]
    fn files_are_found_and_rewritten() {
        let a = [
            op::BA_OP_CHANGE_FILE as u8,
            0x18,
            op::BA_OP_CHANGE_CODE_LENGTH_AND_CODE_OFFSET as u8,
            0x03,
            0x00,
            op::BA_OP_CHANGE_FILE as u8,
            0x80,
            0x90, // 0x90, in two bytes
            op::BA_OP_CHANGE_LINE_OFFSET as u8,
            0x0A,
            0, // the end, then padding
            0,
        ];
        assert_eq!(files(&a), Some(vec![0x18, 0x90]));
        assert_eq!(file_operands(&a), Some(vec![(1, 1, 0x18), (6, 2, 0x90)]));
        // The same offsets: the same bytes.
        let mut same = Vec::new();
        rewrite_files(&a, &mut same, |f| f).unwrap();
        assert_eq!(same, a);
        // 0x18 to 0x4000 (four bytes), 0x90 to 0x10 (one).
        let mut out = Vec::new();
        rewrite_files(&a, &mut out, |f| if f == 0x18 { 0x4000 } else { 0x10 }).unwrap();
        assert_eq!(
            out,
            [5, 0xC0, 0x00, 0x40, 0x00, 12, 3, 0, 5, 0x10, 6, 0x0A, 0, 0]
        );
        assert_eq!(files(&out), Some(vec![0x4000, 0x10]));
        // Too large to compress.
        assert_eq!(rewrite_files(&a, &mut Vec::new(), |_| u32::MAX), None);
        // An unknown opcode, or a truncated operand: none.
        assert_eq!(files(&[0x0E, 1]), None);
        assert_eq!(files(&[op::BA_OP_CHANGE_FILE as u8]), None);
        assert_eq!(files(&[op::BA_OP_CHANGE_FILE as u8, 0x80]), None);
        assert_eq!(files(&[]), Some(vec![]));
    }

    #[test]
    fn compressed_integers() {
        let u = |b: &[u8]| uncompress(&mut Reader::new(b));
        assert_eq!(u(&[0x05]), Some(5));
        assert_eq!(u(&[0x7F]), Some(0x7F));
        assert_eq!(u(&[0x80, 0x80]), Some(0x80));
        assert_eq!(u(&[0xBF, 0xFF]), Some(0x3FFF));
        assert_eq!(u(&[0xC0, 0x00, 0x40, 0x00]), Some(0x4000));
        assert_eq!(u(&[0xDF, 0xFF, 0xFF, 0xFF]), Some(0x1FFF_FFFF));
        assert_eq!(u(&[0xE0]), None);
        assert_eq!(u(&[0x80]), None);
        assert_eq!(u(&[]), None);
        assert_eq!((signed(6), signed(7), signed(0)), (3, -3, 0));
    }

    #[test]
    fn ranges_and_lines() {
        // Code at 0x10 (line +0), 0x14 (line +2), 0x18 (line -1); 8 bytes
        // more: one range [0x10, 0x20). Then 0x10 further on, a range of
        // its own of 6 bytes.
        let a = [
            op::BA_OP_CHANGE_CODE_OFFSET as u8,
            0x10,
            op::BA_OP_CHANGE_CODE_OFFSET_AND_LINE_OFFSET as u8,
            0x44, // code +4, line +2
            op::BA_OP_CHANGE_CODE_OFFSET_AND_LINE_OFFSET as u8,
            0x34, // code +4, line -1
            op::BA_OP_CHANGE_CODE_LENGTH as u8,
            0x08,
            op::BA_OP_CHANGE_CODE_LENGTH_AND_CODE_OFFSET as u8,
            0x06,
            0x10,
        ];
        let s = decode(&a);
        assert_eq!(s.ranges, [(0x10, 0x10), (0x30, 6)]);
        assert_eq!(
            s.lines,
            [
                (0x10, 0, None),
                (0x14, 2, None),
                (0x18, 1, None),
                (0x30, 1, None)
            ]
        );
    }

    /// MSVC's nested sites (lines.exe's `square` in `sum_of_squares`): a
    /// jump after a range is from the range's start.
    #[test]
    fn length_and_offset_jumps_from_the_range_start() {
        let op = op::BA_OP_CHANGE_CODE_LENGTH_AND_CODE_OFFSET as u8;
        let s = decode(&[op, 0x03, 0x00, op, 0x05, 0x06, 0]);
        assert_eq!(s.ranges, [(0, 3), (6, 5)]);
        assert_eq!(s.lines, [(0, 0, None), (6, 0, None)]);
    }

    /// Entries without lengths run to the next's start (clang.pdb's sites,
    /// as DIA reads them).
    #[test]
    fn entries_run_to_the_next() {
        // An entry at 0xA48, then one of 6 bytes 0xA further on.
        let s = decode(&[
            0x06, 0x02, 0x03, 0x8A, 0x48, 0x06, 0x02, 0x0C, 0x06, 0x0A, 0, 0,
        ]);
        assert_eq!(s.ranges, [(0xA48, 0x10)]);
        assert_eq!(s.lines, [(0xA48, 1, None), (0xA52, 2, None)]);
        // 0x979 to 0x980 (the next), 0x980 to 0x983, 0x983 for 0x13; then
        // 0x9A0 for 0x25.
        let s = decode(&[
            0x06, 0x04, 0x03, 0x89, 0x79, 0x0B, 0x37, 0x06, 0x02, 0x0C, 0x13, 0x03, 0x06, 0x02,
            0x0C, 0x25, 0x1D, 0, 0, 0,
        ]);
        assert_eq!(s.ranges, [(0x979, 0x1D), (0x9A0, 0x25)]);
        // The last entry, without a length, has no code.
        let s = decode(&[op::BA_OP_CODE_OFFSET as u8, 0x10]);
        assert!(s.ranges.is_empty());
        assert_eq!(s.lines, [(0x10, 0, None)]);
    }

    #[test]
    fn files_and_other_annotations() {
        let a = [
            op::BA_OP_CHANGE_FILE as u8,
            0x18,
            op::BA_OP_CHANGE_LINE_OFFSET as u8,
            0x0A, // +5
            op::BA_OP_CHANGE_COLUMN_START as u8,
            3,
            op::BA_OP_CODE_OFFSET as u8,
            0x20,
            op::BA_OP_CHANGE_CODE_LENGTH as u8,
            4,
        ];
        let s = decode(&a);
        assert_eq!(s.ranges, [(0x20, 4)]);
        assert_eq!(s.lines, [(0x20, 5, Some(0x18))]);
    }

    /// Hostile input: truncated or nonsense annotations stop, never panic.
    #[test]
    fn hostile() {
        assert_eq!(decode(&[]), Site::default());
        assert_eq!(
            decode(&[op::BA_OP_CHANGE_CODE_LENGTH as u8]),
            Site::default()
        );
        assert_eq!(decode(&[0x7E, 1, 2]), Site::default());
        // Offsets that would wrap are clamped, not wrapped.
        let a = [
            op::BA_OP_CODE_OFFSET as u8,
            0xDF,
            0xFF,
            0xFF,
            0xFF,
            op::BA_OP_CHANGE_CODE_OFFSET as u8,
            0xDF,
            0xFF,
            0xFF,
            0xFF,
            op::BA_OP_CHANGE_CODE_LENGTH as u8,
            0xDF,
            0xFF,
            0xFF,
            0xFF,
        ];
        let s = decode(&a);
        assert!(s.ranges.iter().all(|&(o, l)| o.checked_add(l).is_some()));
        let mut x = 0x1234_5678u32;
        let mut bytes = vec![0u8; 4096];
        for b in &mut bytes {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            *b = x.to_le_bytes()[0];
        }
        decode(&bytes);
    }
}

//! A function's symbol records rebuilt over its moved code.

use super::{CodeMap, Error, Inserted, normalized};
use crate::annotations::{self, EntriesError, Entry};
use crate::symbol_refs::{self, Field};
use crate::symbols::SymbolRecord;
use crate::symbols::kind::*;
use std::borrow::Cow;

/// The longest range a def-range record is given: LLVM's limit
/// (`MaxDefRange` in `MCCodeView::encodeDefRange`), below the field's
/// 0xFFFF. Ranges and gaps that reach further are split into records.
pub const MAX_DEF_RANGE: u32 = 0xF000;

/// What rebuilding a function's records needs to know beyond them.
pub trait FunctionContext {
    /// Whether the address field `field` of the function's record `record`
    /// (its index in the records) is an address in the function's code: in
    /// an object, relocated against the function's symbol (as the
    /// procedure's own is); in a PDB, in the function's section. Others
    /// (data, another function's code) are left as they are.
    fn in_code(&self, record: usize, field: Field) -> bool;

    /// The file an inlined function's definition is in (its
    /// `DEBUG_S_INLINEELINES` entry's file checksum offset), which an inline
    /// site's annotations change back to after another file.
    fn inlinee_file(&self, inlinee: u32) -> Option<u32>;
}

/// A record of a rebuilt function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RebuiltRecord<'a> {
    /// Its kind.
    pub kind: u16,
    /// Its body: as it was (padding included) if unchanged, else without
    /// padding.
    pub body: Cow<'a, [u8]>,
    /// The record it comes from (its index in the function's records):
    /// its address fields are relocated as that record's are. A def-range
    /// split into several records has them all come from it.
    pub source: usize,
}

/// A lexical block that no longer covers one contiguous range, widened to
/// cover its pieces (offsets from the function's start).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Widening {
    /// The block's record (its index in the function's records).
    pub record: usize,
    /// Its code: start and end, in the old code.
    pub old: (u32, u32),
    /// Its code in the new code: ranges as start and end.
    pub pieces: Vec<(u32, u32)>,
    /// What it covers now: from the first piece's start to the last's end.
    pub new: (u32, u32),
}

/// A function's records, rebuilt.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RebuiltFunction<'a> {
    /// The records, in order.
    pub records: Vec<RebuiltRecord<'a>>,
    /// The lexical blocks widened.
    pub widenings: Vec<Widening>,
}

/// Where the function whose procedure record is `records[start]` ends: the
/// index after the record that closes its scope.
pub fn function_end(records: &[SymbolRecord<'_>], start: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (i, r) in records.iter().enumerate().skip(start) {
        if opens_scope(r.kind) {
            depth += 1;
        } else if closes_scope(r.kind) {
            depth = depth.checked_sub(1)?;
            if depth == 0 {
                return Some(i + 1);
            }
        }
        if depth == 0 {
            return None;
        }
    }
    None
}

fn u32_at(body: &[u8], at: usize) -> Option<u32> {
    turbonop_core::u32_le_at(body, at)
}

fn u16_at(body: &[u8], at: usize) -> Option<u16> {
    turbonop_core::u16_le_at(body, at)
}

fn set_u32(body: &mut [u8], at: usize, v: u32) {
    if let Some(b) = body.get_mut(at..at + 4) {
        b.copy_from_slice(&v.to_le_bytes());
    }
}

fn set_u16(body: &mut [u8], at: usize, v: u16) {
    if let Some(b) = body.get_mut(at..at + 2) {
        b.copy_from_slice(&v.to_le_bytes());
    }
}

/// The procedure kinds a function starts with.
fn is_procedure(kind: u16) -> bool {
    matches!(
        kind,
        S_GPROC32 | S_LPROC32 | S_GPROC32_ID | S_LPROC32_ID | S_LPROC32_DPC | S_LPROC32_DPC_ID
    )
}

/// A procedure's fields: its length, debug start and end (offsets from its
/// start), and its offset.
const PROCEDURE_LEN: usize = 12;
const PROCEDURE_DEBUG_START: usize = 16;
const PROCEDURE_DEBUG_END: usize = 20;
const PROCEDURE_OFFSET: usize = 28;

/// A lexical block's (`S_BLOCK32`, `S_WITH32`) length and address.
const BLOCK_LEN: usize = 8;
const BLOCK_OFFSET: usize = 12;
const BLOCK_SECTION: usize = 16;

/// An inline site's (`S_INLINESITE`, `S_INLINESITE2`) inlinee, and where
/// each kind's annotations start.
const INLINE_SITE_INLINEE: usize = 8;
const INLINE_SITE_ANNOTATIONS: usize = 12;
const INLINE_SITE2_ANNOTATIONS: usize = 16;

/// A `CV_LVAR_ADDR_RANGE`'s fields, from its start: its section, its
/// length (2 bytes), and its size (gaps follow it).
const RANGE_SECTION: usize = 4;
const RANGE_LENGTH: usize = 6;
const RANGE_SIZE: usize = 8;
/// A gap's size (`CV_LVAR_GAP`).
const GAP_SIZE: usize = 4;

/// Where a def-range's `CV_LVAR_ADDR_RANGE` starts (after its kind's own
/// fields), for the kinds whose range is followed by gaps.
fn def_range_header(kind: u16) -> Option<usize> {
    match kind {
        S_DEFRANGE | S_DEFRANGE_REGISTER | S_DEFRANGE_FRAMEPOINTER_REL => Some(4),
        S_DEFRANGE_SUBFIELD | S_DEFRANGE_SUBFIELD_REGISTER | S_DEFRANGE_REGISTER_REL => Some(8),
        S_DEFRANGE_REGISTER_REL_INDIR => Some(12),
        _ => None,
    }
}

/// Kinds whose code this doesn't move, when it is in the function: their
/// reason.
fn unsupported(kind: u16) -> Option<&'static str> {
    Some(match kind {
        S_SEPCODE => "separated code (moving code across functions comes later)",
        S_THUNK32 | S_TRAMPOLINE => "a thunk inside a function",
        S_GPROC32 | S_LPROC32 | S_GPROC32_ID | S_LPROC32_ID | S_LPROC32_DPC | S_LPROC32_DPC_ID
        | S_LPROCMIPS | S_GPROCMIPS | S_LPROCMIPS_ID | S_GPROCMIPS_ID | S_LPROCIA64
        | S_GPROCIA64 | S_LPROCIA64_ID | S_GPROCIA64_ID | S_GMANPROC | S_LMANPROC => {
            "a procedure inside a function"
        }
        S_COFFGROUP => "a COFF group inside a function",
        S_DEFRANGE_HLSL | S_DEFRANGE_DPC_PTR_TAG => "an HLSL or DPC def-range",
        _ => return None,
    })
}

/// The records of a function whose code moved by `map`: `records` from its
/// procedure (`S_GPROC32`, `S_LPROC32`, their `_ID` and `_DPC` forms)
/// through the record that ends it (see [`function_end`]). See the
/// [module](super)'s documentation for what changes; a record whose
/// meaning is unchanged keeps its bytes.
///
/// Records holding addresses of kinds this doesn't move (separated code,
/// thunks and procedures inside the function, HLSL def-ranges), or of
/// kinds whose fields aren't known, are errors unless the map is the
/// identity: the caller keeps such a function's code where it is.
pub fn rebuild_function<'a>(
    records: &[SymbolRecord<'a>],
    map: &CodeMap,
    context: &impl FunctionContext,
) -> Result<RebuiltFunction<'a>, Error> {
    let procedure = records
        .first()
        .filter(|r| is_procedure(r.kind))
        .ok_or(Error::NotAFunction { record: 0 })?;
    let malformed = |record: usize, kind: u16| Error::Malformed { record, kind };
    let len = u32_at(procedure.data, PROCEDURE_LEN).ok_or(malformed(0, procedure.kind))?;
    let base = u32_at(procedure.data, PROCEDURE_OFFSET).ok_or(malformed(0, procedure.kind))?;
    if len != map.old_len() {
        return Err(Error::Length {
            function: len,
            map: map.old_len(),
        });
    }
    let mut out = RebuiltFunction::default();
    out.records.reserve(records.len());
    // The procedure: its length, and its debug start and end.
    let mut body = procedure.data.to_vec();
    set_u32(&mut body, PROCEDURE_LEN, map.new_len());
    for at in [PROCEDURE_DEBUG_START, PROCEDURE_DEBUG_END] {
        let old = u32_at(&body, at).ok_or(malformed(0, procedure.kind))?;
        if let Some(new) = map.new_point(old) {
            set_u32(&mut body, at, new);
        }
    }
    push(&mut out, procedure, 0, body);
    let identity = map.is_identity();
    let function = Function { map, base, context };
    for (i, r) in records.iter().enumerate().skip(1) {
        match function.record(r, i) {
            Ok(Outcome::Keep) => keep(&mut out, r, i),
            Ok(Outcome::Bodies(bodies, widening)) => {
                for body in bodies {
                    push(&mut out, r, i, body);
                }
                out.widenings.extend(widening);
            }
            // Nothing moved: the record is as right as it was.
            Err(_) if identity => keep(&mut out, r, i),
            Err(e) => return Err(e),
        }
    }
    // A record grown too long to write.
    for record in &out.records {
        if 2 + record.body.len() > crate::write::MAX_RECORD_LEN {
            return Err(Error::TooLong {
                record: record.source,
                kind: record.kind,
            });
        }
    }
    Ok(out)
}

/// What becomes of a record.
enum Outcome {
    /// It keeps its bytes.
    Keep,
    /// It becomes records of these bodies, of its kind; a lexical block
    /// may have widened.
    Bodies(Vec<Vec<u8>>, Option<Widening>),
}

/// A function being rebuilt.
struct Function<'m, C> {
    map: &'m CodeMap,
    /// The procedure's offset field's value: what the function's other
    /// offsets are relative to.
    base: u32,
    context: &'m C,
}

impl<C: FunctionContext> Function<'_, C> {
    /// An offset in the function, from a field's value: of code `len`
    /// bytes long, all of it in the function.
    fn relative(&self, value: u32, len: u32, i: usize, kind: u16) -> Result<u32, Error> {
        value
            .checked_sub(self.base)
            .filter(|&o| {
                o.checked_add(len)
                    .is_some_and(|end| end <= self.map.old_len())
            })
            .ok_or(Error::Outside { record: i, kind })
    }

    /// A field's value for an offset in the function.
    fn value(&self, offset: u32, i: usize, kind: u16) -> Result<u32, Error> {
        self.base
            .checked_add(offset)
            .ok_or(Error::Outside { record: i, kind })
    }

    /// Record `i`, `r` (not the procedure).
    fn record(&self, r: &SymbolRecord<'_>, i: usize) -> Result<Outcome, Error> {
        let malformed = Error::Malformed {
            record: i,
            kind: r.kind,
        };
        let outside = Error::Outside {
            record: i,
            kind: r.kind,
        };
        let map = self.map;
        match r.kind {
            S_INLINESITE | S_INLINESITE2 => {
                let at = if r.kind == S_INLINESITE {
                    INLINE_SITE_ANNOTATIONS
                } else {
                    INLINE_SITE2_ANNOTATIONS
                };
                let (Some(annotations), Some(inlinee)) =
                    (r.data.get(at..), u32_at(r.data, INLINE_SITE_INLINEE))
                else {
                    return Err(malformed);
                };
                let file = self.context.inlinee_file(inlinee);
                match rebuild_annotations(annotations, map, file) {
                    Ok(None) => Ok(Outcome::Keep),
                    Ok(Some(new)) => {
                        let mut body = r.data[..at].to_vec();
                        body.extend_from_slice(&new);
                        Ok(Outcome::Bodies(vec![body], None))
                    }
                    Err(e) => Err(annotation_error(e, i, r.kind)),
                }
            }
            S_BLOCK32 | S_WITH32 => {
                let field = Field::Address {
                    offset: BLOCK_OFFSET as u32,
                    section: BLOCK_SECTION as u32,
                };
                if !self.context.in_code(i, field) {
                    return Ok(Outcome::Keep);
                }
                let (Some(len), Some(offset)) =
                    (u32_at(r.data, BLOCK_LEN), u32_at(r.data, BLOCK_OFFSET))
                else {
                    return Err(malformed);
                };
                let start = self.relative(offset, len, i, r.kind)?;
                let old = (start, start + len);
                let mut widening = None;
                let new = if len == 0 {
                    let at = map.new_point(start).ok_or(outside.clone())?;
                    (at, at)
                } else {
                    let pieces = map.new_ranges(&[old], Inserted::Preceding);
                    let (Some(first), Some(last)) = (pieces.first(), pieces.last()) else {
                        return Err(outside);
                    };
                    let new = (first.0, last.1);
                    if pieces.len() > 1 {
                        widening = Some(Widening {
                            record: i,
                            old,
                            pieces,
                            new,
                        });
                    }
                    new
                };
                if new == old {
                    return Ok(Outcome::Keep);
                }
                let mut body = r.data.to_vec();
                set_u32(&mut body, BLOCK_OFFSET, self.value(new.0, i, r.kind)?);
                set_u32(&mut body, BLOCK_LEN, new.1 - new.0);
                Ok(Outcome::Bodies(vec![body], widening))
            }
            k if def_range_header(k).is_some() => {
                let header = def_range_header(k).unwrap_or_default();
                let field = Field::Address {
                    offset: header as u32,
                    section: (header + RANGE_SECTION) as u32,
                };
                if !self.context.in_code(i, field) {
                    return Ok(Outcome::Keep);
                }
                let (Some(offset), Some(len), Some(gaps)) = (
                    u32_at(r.data, header),
                    u16_at(r.data, header + RANGE_LENGTH),
                    r.data.get(header + RANGE_SIZE..),
                ) else {
                    return Err(malformed);
                };
                if !gaps.len().is_multiple_of(GAP_SIZE) {
                    return Err(malformed);
                }
                let start = self.relative(offset, u32::from(len), i, r.kind)?;
                let old = def_range_code(start, u32::from(len), gaps);
                let new = map.new_ranges(&old, Inserted::Continuing);
                if new == old || old.is_empty() {
                    return Ok(Outcome::Keep);
                }
                let mut bodies = Vec::new();
                for range in def_range_records(&new, header) {
                    let mut body = r.data[..header + RANGE_SIZE].to_vec();
                    set_u32(&mut body, header, self.value(range.start, i, r.kind)?);
                    set_u16(&mut body, header + RANGE_LENGTH, range.len as u16);
                    for (at, n) in range.gaps {
                        body.extend_from_slice(&(at as u16).to_le_bytes());
                        body.extend_from_slice(&(n as u16).to_le_bytes());
                    }
                    bodies.push(body);
                }
                Ok(Outcome::Bodies(bodies, None))
            }
            _ => {
                let mut addresses: Vec<(u32, u32)> = Vec::new();
                symbol_refs::fields(r.kind, r.data, |f| {
                    if let Field::Address { offset, section } = f {
                        addresses.push((offset, section));
                    }
                })
                .map_err(|e| match e {
                    symbol_refs::FieldError::Malformed(_) => malformed.clone(),
                    _ => Error::Unsupported {
                        record: i,
                        kind: r.kind,
                        reason: "a kind whose fields aren't known",
                    },
                })?;
                let in_code: Vec<u32> = addresses
                    .iter()
                    .filter(|&&(offset, section)| {
                        self.context.in_code(i, Field::Address { offset, section })
                    })
                    .map(|a| a.0)
                    .collect();
                if in_code.is_empty() {
                    return Ok(Outcome::Keep);
                }
                if let Some(reason) = unsupported(r.kind) {
                    return Err(Error::Unsupported {
                        record: i,
                        kind: r.kind,
                        reason,
                    });
                }
                let mut body = r.data.to_vec();
                for at in in_code {
                    let value = u32_at(&body, at as usize).ok_or(malformed.clone())?;
                    let old = self.relative(value, 0, i, r.kind)?;
                    let new = map.new_point(old).ok_or(outside.clone())?;
                    set_u32(&mut body, at as usize, self.value(new, i, r.kind)?);
                }
                if body == r.data {
                    Ok(Outcome::Keep)
                } else {
                    Ok(Outcome::Bodies(vec![body], None))
                }
            }
        }
    }
}

fn keep<'a>(out: &mut RebuiltFunction<'a>, r: &SymbolRecord<'a>, i: usize) {
    out.records.push(RebuiltRecord {
        kind: r.kind,
        body: Cow::Borrowed(r.data),
        source: i,
    });
}

fn push<'a>(out: &mut RebuiltFunction<'a>, r: &SymbolRecord<'a>, i: usize, body: Vec<u8>) {
    out.records.push(RebuiltRecord {
        kind: r.kind,
        body: Cow::Owned(body),
        source: i,
    });
}

fn annotation_error(e: EntriesError, record: usize, kind: u16) -> Error {
    match e {
        EntriesError::Malformed | EntriesError::Unordered => Error::Malformed { record, kind },
        EntriesError::Unsupported(_) => Error::Unsupported {
            record,
            kind,
            reason: "an annotation of columns, a line end, a range kind, or a code offset base",
        },
        EntriesError::InlineeFile => Error::Unsupported {
            record,
            kind,
            reason: "the inlinee's file isn't known",
        },
        EntriesError::TooLarge => Error::TooLong { record, kind },
    }
}

/// An inline site's annotations over the moved code, or `None` if its
/// entries stay where they were.
fn rebuild_annotations(
    annotations: &[u8],
    map: &CodeMap,
    inlinee_file: Option<u32>,
) -> Result<Option<Vec<u8>>, EntriesError> {
    let decoded = annotations::entries(annotations)?;
    let runs: Vec<(u32, u32, u32)> = decoded
        .entries
        .iter()
        .enumerate()
        .filter(|(_, e)| e.start < e.end)
        .map(|(k, e)| (e.start, e.end, k as u32))
        .collect();
    if runs.last().is_some_and(|r| r.1 > map.old_len()) {
        return Err(EntriesError::Unordered);
    }
    let new = map.new_runs(&runs);
    let same = new.len() == runs.len()
        && new
            .iter()
            .zip(&runs)
            .all(|(n, o)| (n.new_start, n.new_end, n.id) == *o);
    if same {
        return Ok(None);
    }
    let entries: Vec<Entry> = new
        .iter()
        .filter_map(|n| {
            let e = decoded.entries.get(n.id as usize)?;
            Some(Entry {
                start: n.new_start,
                end: n.new_end,
                ..*e
            })
        })
        .collect();
    let mut out = Vec::new();
    annotations::encode(&entries, decoded.style(), inlinee_file, &mut out)?;
    Ok(Some(out))
}

/// A def-range's code: `len` bytes from `start` but its gaps (each an
/// offset from `start` and a length). `start + len` is in the function, but
/// a gap may reach past 2^32: it is clamped there, past the code's end.
fn def_range_code(start: u32, len: u32, gaps: &[u8]) -> Vec<(u32, u32)> {
    let end = start + len;
    let mut holes: Vec<(u32, u32)> = gaps
        .as_chunks::<GAP_SIZE>()
        .0
        .iter()
        .map(|g| {
            let at = start.saturating_add(u32::from(u16::from_le_bytes([g[0], g[1]])));
            (
                at,
                at.saturating_add(u32::from(u16::from_le_bytes([g[2], g[3]]))),
            )
        })
        .collect();
    holes = normalized(holes);
    let mut out = Vec::new();
    let mut at = start;
    for (s, e) in holes {
        if s > at {
            out.push((at, s.min(end)));
        }
        at = at.max(e);
        if at >= end {
            break;
        }
    }
    if at < end {
        out.push((at, end));
    }
    normalized(out)
}

/// One def-range record's range: its start and length, and its gaps (each
/// an offset from the start and a length).
struct DefRange {
    start: u32,
    len: u32,
    gaps: Vec<(u32, u32)>,
}

/// The records `code` (ranges, sorted and apart) takes, as LLVM splits
/// them: ranges joined into one record, with gaps, while it reaches no
/// further than [`MAX_DEF_RANGE`] and its gaps fit in a record; a longer
/// range in pieces of [`MAX_DEF_RANGE`]. `header` is the bytes of the
/// kind's own fields.
fn def_range_records(code: &[(u32, u32)], header: usize) -> Vec<DefRange> {
    // The record's length field counts its kind, the fields, the range,
    // and each gap (`CV_LVAR_GAP`: its offset and length, 2 bytes each).
    let max_gaps =
        (crate::write::MAX_RECORD_LEN - size_of::<u16>() - header - RANGE_SIZE) / GAP_SIZE;
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(&(begin, first_end)) = code.get(i) {
        if first_end - begin > MAX_DEF_RANGE {
            let mut at = begin;
            while at < first_end {
                let n = (first_end - at).min(MAX_DEF_RANGE);
                out.push(DefRange {
                    start: at,
                    len: n,
                    gaps: Vec::new(),
                });
                at += n;
            }
            i += 1;
            continue;
        }
        let mut j = i + 1;
        while let Some(&(_, e)) = code.get(j) {
            if e - begin > MAX_DEF_RANGE || j - i > max_gaps {
                break;
            }
            j += 1;
        }
        let gaps = code[i..j]
            .windows(2)
            .map(|w| (w[0].1 - begin, w[1].0 - w[0].1))
            .collect();
        out.push(DefRange {
            start: begin,
            len: code[j - 1].1 - begin,
            gaps,
        });
        i = j;
    }
    out
}

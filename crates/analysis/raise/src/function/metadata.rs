//! What each function owns of the module's data, found and held as
//! ranges: its `.pdata` entry, its unwind information and the handler data
//! reachable from it, and its `.debug$S` records. Read only as far as
//! finding them needs; interpreting them is the unwind and debug steps'.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use turbonop_coff::Machine;
use turbonop_isa::{Referent, SectionId};
use turbonop_isa_any::AnyField;
use turbonop_isa_code::{Data, DataReference};

use super::raise::{PdataEntry, Positions, pdata_size};
use super::{DataRange, Function, FunctionError, Handler, Unwind};
use crate::module::{Contents, Module, SectionKind};

/// The reference whose field starts at `offset` in `data`.
fn reference_at(data: &Data<AnyField>, offset: u32) -> Option<&DataReference<AnyField>> {
    let k = data
        .references
        .binary_search_by_key(&offset, |r| r.offset)
        .ok()?;
    data.references.get(k)
}

/// The little-endian word at `offset` in `bytes`.
fn word(bytes: &[u8], offset: u32) -> Option<u32> {
    let b = bytes.get(offset as usize..offset as usize + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// The little-endian halfword at `offset` in `bytes`.
fn halfword(bytes: &[u8], offset: usize) -> Option<u16> {
    let b = bytes.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

/// A section's data, if it is data.
fn data_of<'a>(module: &'a Module<'_>, section: SectionId) -> Option<&'a Data<AnyField>> {
    match &module.sections.get(section.0 as usize)?.contents {
        Contents::Data(d) => Some(d),
        _ => None,
    }
}

/// From `offset` in `section`'s data to its next label (or its end).
fn range_from(module: &Module<'_>, section: SectionId, offset: u32) -> Option<DataRange> {
    let d = data_of(module, section)?;
    let size = u32::try_from(d.bytes.len()).ok()?;
    if offset >= size {
        return None;
    }
    // (Sorted by offset.)
    let k = d.labels.partition_point(|&(_, o)| o <= offset);
    let end = d.labels.get(k).map_or(size, |&(_, o)| o);
    Some(DataRange {
        section,
        start: offset,
        end,
    })
}

/// Every `.pdata` entry: the function it names (in a section raised as
/// code), its range, and where its unwind information is.
pub(super) fn pdata(
    module: &Module<'_>,
    positions: &Positions,
    code: &[bool],
    machine: Machine,
) -> Result<Vec<PdataEntry>, FunctionError> {
    let Some(size) = pdata_size(machine) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for (i, s) in module.sections.iter().enumerate() {
        let (SectionKind::Unwind, Contents::Data(d)) = (s.kind, &s.contents) else {
            continue;
        };
        if !s.name.starts_with(b".pdata") {
            continue;
        }
        let section = SectionId(u32::try_from(i).unwrap_or(u32::MAX));
        let len = u32::try_from(d.bytes.len()).unwrap_or(u32::MAX);
        let mut e = 0u32;
        while e.checked_add(size).is_some_and(|x| x <= len) {
            let error = FunctionError::Pdata { section, offset: e };
            let place = |at: u32| {
                reference_at(d, at)
                    .and_then(|r| positions.of(&r.reference))
                    .ok_or(error.clone())
            };
            let (code_section, begin) = place(e)?;
            if !code.get(code_section.0 as usize).copied().unwrap_or(false) {
                e += size;
                continue;
            }
            let (end, information) = if size == 12 {
                let (s2, end) = place(e + 4)?;
                if s2 != code_section {
                    return Err(error);
                }
                (end, Some(place(e + 8)?))
            } else if let Some(r) = reference_at(d, e + 4) {
                // (ARM64: the length is the .xdata's first word's.)
                let (xs, u) = positions.of(&r.reference).ok_or(error.clone())?;
                let w = data_of(module, xs)
                    .and_then(|x| word(&x.bytes, u))
                    .ok_or(error.clone())?;
                (begin.saturating_add((w & 0x3_FFFF) * 4), Some((xs, u)))
            } else {
                // (Packed: the flag is 1 or 2; the length in its bits 2
                // to 12.)
                let w = word(&d.bytes, e + 4).ok_or(error.clone())?;
                if w & 3 == 0 {
                    return Err(error);
                }
                (begin.saturating_add(((w >> 2) & 0x7FF) * 4), None)
            };
            let code_size = positions.sizes.get(code_section.0 as usize).copied();
            if end <= begin || code_size.is_none_or(|z| end > z) {
                return Err(error);
            }
            out.push(PdataEntry {
                section: code_section,
                begin,
                end,
                entry: DataRange {
                    section,
                    start: e,
                    end: e + size,
                },
                information,
            });
            e += size;
        }
    }
    Ok(out)
}

/// Where unwind information at `u` in `bytes` ends, before any handler:
/// x64's `UNWIND_INFO` after its codes (and a chained entry), ARM64's
/// `.xdata` after its epilogue scopes and codes.
fn record_end(bytes: &[u8], u: u32, x64: bool) -> Option<u32> {
    if x64 {
        let flags = bytes.get(u as usize)? >> 3;
        let count = u32::from(*bytes.get(u as usize + 2)?);
        let codes = u + 4 + 2 * ((count + 1) & !1);
        Some(if flags & 4 != 0 { codes + 12 } else { codes })
    } else {
        let w = word(bytes, u)?;
        let single = (w >> 21) & 1 == 1;
        let (mut epilogues, mut words, mut header) = ((w >> 22) & 0x1F, (w >> 27) & 0x1F, 4);
        if epilogues == 0 && words == 0 {
            let w = word(bytes, u + 4)?;
            (epilogues, words, header) = (w & 0xFFFF, (w >> 16) & 0xFF, 8);
        }
        let scopes = if single { 0 } else { epilogues * 4 };
        Some(u + header + scopes + words * 4)
    }
}

/// Where unwind information at `u` in `bytes` names its handler, if it
/// does: x64's `UNWIND_INFO` (after its codes, if `UNW_FLAG_EHANDLER` or
/// `UNW_FLAG_UHANDLER`), ARM64's `.xdata` (after its epilogue scopes and
/// codes, if `X`).
fn handler_field(bytes: &[u8], u: u32, x64: bool) -> Option<u32> {
    if x64 {
        let flags = bytes.get(u as usize)? >> 3;
        let count = u32::from(*bytes.get(u as usize + 2)?);
        (flags & 3 != 0).then(|| u + 4 + 2 * ((count + 1) & !1))
    } else {
        let w = word(bytes, u)?;
        let exception = (w >> 20) & 1 == 1;
        let single = (w >> 21) & 1 == 1;
        let (mut epilogues, mut words, mut header) = ((w >> 22) & 0x1F, (w >> 27) & 0x1F, 4);
        if epilogues == 0 && words == 0 {
            let w = word(bytes, u + 4)?;
            (epilogues, words, header) = (w & 0xFFFF, (w >> 16) & 0xFF, 8);
        }
        let scopes = if single { 0 } else { epilogues * 4 };
        exception.then(|| u + header + scopes + words * 4)
    }
}

/// A function's unwind: its `.pdata` entry, its unwind information, and
/// its handler and the handler's data, as far as references reach in
/// `.xdata`.
pub(super) fn unwind(
    module: &Module<'_>,
    positions: &Positions,
    p: &PdataEntry,
    machine: Machine,
) -> Unwind {
    // (A label inside the record, an assembler's (`_xdata_prolog`, in an
    // image's PDB), doesn't end it: it reaches at least to its handler's
    // field's end.)
    let information = p.information.and_then(|(xs, u)| {
        let mut range = range_from(module, xs, u)?;
        let d = data_of(module, xs)?;
        let x64 = machine == Machine::AMD64;
        let end = match handler_field(&d.bytes, u, x64) {
            Some(field) => field.checked_add(4),
            None => record_end(&d.bytes, u, x64),
        };
        if let Some(end) = end
            && end > range.end
            && end as usize <= d.bytes.len()
        {
            range.end = end;
        }
        Some(range)
    });
    let handler = information.and_then(|info| {
        let d = data_of(module, info.section)?;
        let field = handler_field(&d.bytes, info.start, machine == Machine::AMD64)?;
        if field.checked_add(4)? > info.end {
            return None;
        }
        let symbol = reference_at(d, field).and_then(|r| match r.reference.referent {
            Referent::Symbol(s) => Some(s),
            _ => None,
        });
        // The handler's data: after the field, then what it reaches.
        let mut data = Vec::new();
        let mut seen: BTreeSet<(u32, u32)> = BTreeSet::new();
        if field + 4 < info.end {
            data.push(DataRange {
                section: info.section,
                start: field + 4,
                end: info.end,
            });
        }
        seen.insert((info.section.0, info.start));
        let mut next = 0;
        while next < data.len() {
            let r = data[next];
            next += 1;
            let Some(d) = data_of(module, r.section) else {
                continue;
            };
            let from = d.references.partition_point(|x| x.offset < r.start);
            for x in d.references[from..].iter().take_while(|x| x.offset < r.end) {
                let Some((s, o)) = positions.of(&x.reference) else {
                    continue;
                };
                let in_xdata = module.sections.get(s.0 as usize).is_some_and(|t| {
                    t.kind == SectionKind::Unwind && !t.name.starts_with(b".pdata")
                });
                if in_xdata
                    && seen.insert((s.0, o))
                    && let Some(range) = range_from(module, s, o)
                {
                    data.push(range);
                }
            }
        }
        Some(Handler {
            field: DataRange {
                section: info.section,
                start: field,
                end: field + 4,
            },
            symbol,
            data,
        })
    });
    Unwind {
        entry: p.entry,
        information,
        handler,
    }
}

/// CodeView: the C13 signature, a symbols subsection, a lines subsection.
const SIGNATURE: u32 = 4;
const SYMBOLS: u32 = 0xF1;
const LINES: u32 = 0xF2;
/// x86's frame data subsection.
const FRAMEDATA: u32 = 0xF5;

/// Procedure records: `S_LPROC32`, `S_GPROC32`, `S_LPROC32_ID`,
/// `S_GPROC32_ID`, `S_LPROC32_DPC`, `S_LPROC32_DPC_ID`.
const PROCEDURES: [u16; 6] = [0x110F, 0x1110, 0x1146, 0x1147, 0x1155, 0x1156];
/// Records that open a scope: the procedures, `S_THUNK32`, `S_BLOCK32`,
/// `S_WITH32`, `S_SEPCODE`, `S_INLINESITE`, `S_INLINESITE2`.
const OPENS: [u16; 12] = [
    0x110F, 0x1110, 0x1146, 0x1147, 0x1155, 0x1156, 0x1102, 0x1103, 0x1104, 0x1132, 0x114D, 0x115D,
];
/// Records that close one: `S_END`, `S_INLINESITE_END`, `S_PROC_ID_END`.
const CLOSES: [u16; 3] = [0x0006, 0x114E, 0x114F];
/// Where a procedure record's address is: past its length and kind, its
/// parent, end, and next pointers, its length, its debug start and end,
/// and its type.
const PROCEDURE_ADDRESS: usize = 32;

/// Each function's `.debug$S` records: the procedure records whose
/// address refers to its entry, each through the `S_END` closing it, and
/// the line tables and x86 frame data whose address does; and x86's FPO
/// records (`.debug$F`) whose start is in its code.
pub(super) fn debug(
    module: &Module<'_>,
    positions: &Positions,
    entries: &[(SectionId, u32)],
    functions: &mut [Function],
) {
    let by_entry: BTreeMap<(u32, u32), usize> = entries
        .iter()
        .enumerate()
        .map(|(k, &(s, o))| ((s.0, o), k))
        .collect();
    for (i, s) in module.sections.iter().enumerate() {
        let (SectionKind::Debug, Contents::Data(d)) = (s.kind, &s.contents) else {
            continue;
        };
        if &s.name[..] == b".debug$F" {
            fpo(i, d, positions, &by_entry, functions);
            continue;
        }
        if &s.name[..] != b".debug$S" || word(&d.bytes, 0) != Some(SIGNATURE) {
            continue;
        }
        let section = SectionId(u32::try_from(i).unwrap_or(u32::MAX));
        let function_at = |offset: usize| -> Option<usize> {
            let r = reference_at(d, u32::try_from(offset).ok()?)?;
            let (s, o) = positions.of(&r.reference)?;
            by_entry.get(&(s.0, o)).copied()
        };
        let function_holding = |offset: usize| -> Option<(usize, u32)> {
            let r = reference_at(d, u32::try_from(offset).ok()?)?;
            holding(positions.of(&r.reference)?, &by_entry)
        };
        let bytes = &d.bytes;
        let mut at = 4usize;
        while at + 8 <= bytes.len() {
            let Ok(here) = u32::try_from(at) else {
                break;
            };
            let (Some(kind), Some(size)) = (word(bytes, here), word(bytes, here + 4)) else {
                break;
            };
            let start = at + 8;
            let Some(end) = start
                .checked_add(size as usize)
                .filter(|&e| e <= bytes.len())
            else {
                break;
            };
            let range = |a: usize, b: usize| DataRange {
                section,
                start: u32::try_from(a).unwrap_or(u32::MAX),
                end: u32::try_from(b).unwrap_or(u32::MAX),
            };
            if kind == LINES
                && let Some(f) = function_at(start)
            {
                functions[f].debug.lines.push(range(at, end));
            }
            // (Frame data with a base: the base, then 32 bytes a record.
            // The base is in a function's code: an object relocates an
            // FPO record's start to where it is.)
            if kind == FRAMEDATA
                && size % 32 == 4
                && let Some((f, offset)) = function_holding(start)
            {
                functions[f].debug.frames.push((range(start, end), offset));
            }
            if kind == SYMBOLS {
                let mut r = start;
                while let Some(record) = record(bytes, r, end) {
                    if PROCEDURES.contains(&record.0)
                        && let Some(f) = function_at(r + PROCEDURE_ADDRESS)
                    {
                        functions[f]
                            .debug
                            .procedures
                            .push(range(r, scope_end(bytes, r, end)));
                    }
                    r = record.1;
                }
            }
            at = (end + 3) & !3;
        }
    }
}

/// x86: the FPO records (16 bytes each, their start relocated) of
/// `.debug$F` section `section`, by the function whose code their start
/// is in (the one whose entry is last at or before it, in its section).
fn fpo(
    section: usize,
    d: &Data<AnyField>,
    positions: &Positions,
    by_entry: &BTreeMap<(u32, u32), usize>,
    functions: &mut [Function],
) {
    let section = SectionId(u32::try_from(section).unwrap_or(u32::MAX));
    let Ok(len) = u32::try_from(d.bytes.len()) else {
        return;
    };
    for at in (0..len / FPO_SIZE).map(|k| k * FPO_SIZE) {
        if let Some((f, offset)) = reference_at(d, at)
            .and_then(|r| positions.of(&r.reference))
            .and_then(|p| holding(p, by_entry))
        {
            functions[f].debug.fpo.push((
                DataRange {
                    section,
                    start: at,
                    end: at + FPO_SIZE,
                },
                offset,
            ));
        }
    }
}

/// The function whose code `(section, offset)` is in (the one whose entry
/// is last at or before it, in its section), and the offset from its
/// entry.
fn holding(
    (section, offset): (SectionId, u32),
    by_entry: &BTreeMap<(u32, u32), usize>,
) -> Option<(usize, u32)> {
    let (&(s, entry), &f) = by_entry.range(..=(section.0, offset)).next_back()?;
    (s == section.0).then_some((f, offset - entry))
}

/// The size of an FPO record (`FPO_DATA`).
const FPO_SIZE: u32 = 16;

/// The record at `r` (before `end`): its kind, and where the next starts.
fn record(bytes: &[u8], r: usize, end: usize) -> Option<(u16, usize)> {
    if r + 4 > end {
        return None;
    }
    let length = usize::from(halfword(bytes, r)?);
    let kind = halfword(bytes, r + 2)?;
    let next = r + 2 + length;
    (length >= 2 && next <= end).then_some((kind, next))
}

/// The end of the record that closes the scope the record at `r` opens:
/// past it, or `end` if none does.
fn scope_end(bytes: &[u8], r: usize, end: usize) -> usize {
    let mut depth = 0usize;
    let mut at = r;
    while let Some((kind, next)) = record(bytes, at, end) {
        if OPENS.contains(&kind) {
            depth += 1;
        } else if CLOSES.contains(&kind) {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return next;
            }
        }
        at = next;
    }
    end
}

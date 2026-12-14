//! Functions' records rebuilt in place: in a buffer of symbol records (a
//! symbols subsection, a PDB module's symbols), and in a COFF object's
//! `.debug$S`.

use super::symbols::FunctionContext;
use super::{CodeMap, Error, Widening, function_end, rebuild_function, rebuild_lines};
use crate::c13::{self, InlineeLines, Lines};
use crate::lines::subsection;
use crate::symbol_refs::{self, Field};
use std::collections::{HashMap, HashSet};

/// A function whose code moved.
#[derive(Clone, Copy, Debug)]
pub struct MovedFunction<'m> {
    /// Where its procedure record starts: in the records' buffer
    /// ([`rebuild_symbols`]), or in the section ([`rebuild_debug_s`]).
    pub procedure: u32,
    /// Where its lines subsection (`DEBUG_S_LINES`) starts in the section
    /// (its kind's), if it has one ([`rebuild_debug_s`] only).
    pub lines: Option<u32>,
    /// Where its code went.
    pub map: &'m CodeMap,
}

/// A relocated field's place, before and after.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FieldMove {
    /// Where it was.
    pub old: u32,
    /// Where it is.
    pub new: u32,
}

/// Records, or a section, rebuilt.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RebuiltSection {
    /// The bytes.
    pub bytes: Vec<u8>,
    /// Where each field an object relocates went: every address's offset
    /// and section parts (`SECREL`, `SECTION`), and frame data's base
    /// (`ADDR32NB`), and managed code's metadata tokens (`TOKEN`). A
    /// field of a def-range split into several records is
    /// in each. The relocations at a field's old place go to its new ones,
    /// against the same symbols.
    pub field_moves: Vec<FieldMove>,
    /// The lexical blocks widened, each with its function's procedure
    /// offset (as [`MovedFunction::procedure`] gave it).
    pub widenings: Vec<(u32, Widening)>,
}

/// The places of the fields of a record of `kind` with `body` at `at`
/// that an object relocates.
fn relocated(kind: u16, body: &[u8], at: u32, mut each: impl FnMut(u32)) {
    let _ = symbol_refs::fields(kind, body, |f| match f {
        Field::Address { offset, section } => {
            each(at + 4 + offset);
            each(at + 4 + section);
        }
        Field::Rva(o) | Field::Token(o) => each(at + 4 + o),
        _ => {}
    });
}

struct Context<'f, F, I> {
    /// The function's records' offsets in their buffer.
    offsets: &'f [u32],
    in_code: &'f F,
    inlinee_file: &'f I,
}

impl<F: Fn(u32) -> bool, I: Fn(u32) -> Option<u32>> FunctionContext for Context<'_, F, I> {
    fn in_code(&self, record: usize, field: Field) -> bool {
        self.offsets
            .get(record)
            .is_some_and(|&at| (self.in_code)(at + 4 + field.offset()))
    }

    fn inlinee_file(&self, inlinee: u32) -> Option<u32> {
        (self.inlinee_file)(inlinee)
    }
}

/// The symbol records `data` (each with its length and kind) with the
/// functions `functions` name rebuilt ([`rebuild_function`]).
///
/// - `base` is where `data` starts in its stream: links between records
///   (a scope's parent and end, which a PDB's module stream fills in and an
///   object leaves 0) are offsets in it, and are remapped to where their
///   records went (a PDB module's symbols start at 4, after its
///   signature).
/// - `align` is what records are padded to (1 for MSVC's objects, 4 for
///   clang's and for PDBs): rebuilt records are padded so.
/// - `in_code(at)` says whether the address field whose offset part is at
///   `at` in `data` is an address in its function's code: relocated
///   against the function's symbol, in an object.
/// - `inlinee_file` gives an inlined function's file (see
///   [`FunctionContext`]).
pub fn rebuild_symbols(
    data: &[u8],
    base: u32,
    align: usize,
    functions: &[MovedFunction<'_>],
    in_code: impl Fn(u32) -> bool,
    inlinee_file: impl Fn(u32) -> Option<u32>,
) -> Result<RebuiltSection, Error> {
    let align = if align.is_power_of_two() { align } else { 1 };
    let records = c13::symbol_records(data).map_err(Error::Subsections)?;
    let by_offset: HashMap<u32, usize> = records
        .iter()
        .enumerate()
        .map(|(i, r)| (r.offset, i))
        .collect();
    let mut starts: HashMap<usize, &CodeMap> = HashMap::new();
    for f in functions {
        let i = *by_offset
            .get(&f.procedure)
            .ok_or(Error::NotFound { at: f.procedure })?;
        starts.insert(i, f.map);
    }
    let mut out = RebuiltSection {
        bytes: Vec::with_capacity(data.len() + data.len() / 8),
        ..RebuiltSection::default()
    };
    // Each old record's offset, and its first new record's.
    let mut moved: HashMap<u32, u32> = HashMap::new();
    let mut emit = |out: &mut RebuiltSection, kind: u16, body: &[u8], source: &[u8], old: u32| {
        let new = out.bytes.len() as u32;
        moved.entry(old).or_insert(new);
        // (A record too long was refused before.)
        let _ = crate::write::push_symbol(&mut out.bytes, kind, body, align);
        let mut olds = Vec::new();
        relocated(kind, source, old, |at| olds.push(at));
        let mut news = Vec::new();
        relocated(kind, body, new, |at| news.push(at));
        out.field_moves.extend(
            olds.iter()
                .zip(&news)
                .map(|(&old, &new)| FieldMove { old, new }),
        );
    };
    let mut i = 0;
    while let Some(r) = records.get(i) {
        let Some(map) = starts.get(&i) else {
            emit(&mut out, r.kind, r.data, r.data, r.offset);
            i += 1;
            continue;
        };
        let end = function_end(&records, i).ok_or(Error::NotAFunction { record: i })?;
        let function = &records[i..end];
        let offsets: Vec<u32> = function.iter().map(|r| r.offset).collect();
        let context = Context {
            offsets: &offsets,
            in_code: &in_code,
            inlinee_file: &inlinee_file,
        };
        let rebuilt = rebuild_function(function, map, &context)?;
        for record in &rebuilt.records {
            let source = &function[record.source];
            emit(
                &mut out,
                record.kind,
                &record.body,
                source.data,
                source.offset,
            );
        }
        out.widenings.extend(
            rebuilt
                .widenings
                .into_iter()
                .map(|w| (records[i].offset, w)),
        );
        i = end;
    }
    // Links to records that moved follow them.
    let mut links = Vec::new();
    for r in c13::symbol_records(&out.bytes).map_err(Error::Subsections)? {
        let _ = symbol_refs::fields(r.kind, r.data, |f| {
            if let Field::Link(o) = f {
                links.push(r.offset + 4 + o);
            }
        });
    }
    for at in links {
        let Some(value) = turbonop_core::u32_le_at(&out.bytes, at as usize) else {
            continue;
        };
        let Some(&new) = value.checked_sub(base).and_then(|old| moved.get(&old)) else {
            continue;
        };
        if value != 0
            && let Some(b) = out.bytes.get_mut(at as usize..at as usize + 4)
        {
            b.copy_from_slice(&(new + base).to_le_bytes());
        }
    }
    Ok(out)
}

/// What a buffer of records is padded to: 4 if every record ends on 4
/// bytes (clang's objects, PDBs), else 1 (MSVC's objects).
fn alignment(data: &[u8]) -> usize {
    match c13::symbol_records(data) {
        Ok(records) if records.iter().all(|r| (r.data.len() + 4).is_multiple_of(4)) => 4,
        _ => 1,
    }
}

/// A COFF object's `.debug$S` (C13) with the functions `functions` name
/// rebuilt: their records ([`rebuild_symbols`]) and their line tables
/// ([`rebuild_lines`]). `in_code(at)` says whether the address field whose
/// offset part is at `at` in the section is an address in its function's
/// code (relocated against the function's symbol, as its procedure's is).
/// Inline sites find their inlinees' files in the section's inlinee lines,
/// else by `inlinee_file` (clang puts every function's in one section).
/// Everything else is kept as it was.
pub fn rebuild_debug_s(
    section: &[u8],
    functions: &[MovedFunction<'_>],
    in_code: impl Fn(u32) -> bool,
    inlinee_file: impl Fn(u32) -> Option<u32>,
) -> Result<RebuiltSection, Error> {
    let subsections = c13::section_subsections(section).map_err(Error::Subsections)?;
    let mut inlinee_files: HashMap<u32, u32> = HashMap::new();
    for s in &subsections {
        if s.kind == subsection::DEBUG_S_INLINEELINES
            && let Ok(lines) = InlineeLines::parse(s.data)
        {
            for e in lines.entries {
                inlinee_files.entry(e.inlinee).or_insert(e.file);
            }
        }
    }
    let mut out = RebuiltSection {
        bytes: c13::CV_SIGNATURE_C13.to_le_bytes().to_vec(),
        ..RebuiltSection::default()
    };
    let mut found_procedures: HashSet<u32> = HashSet::new();
    let mut found_lines: HashSet<u32> = HashSet::new();
    let mut at = 4u32;
    for s in &subsections {
        let len = s.data.len() as u32;
        let old_data = at + 8;
        let new_data = out.bytes.len() as u32 + 8;
        let inside = |p: u32| (old_data..old_data + len).contains(&p);
        let here: Vec<MovedFunction<'_>> = functions
            .iter()
            .filter(|f| s.kind == subsection::DEBUG_S_SYMBOLS && inside(f.procedure))
            .map(|f| MovedFunction {
                procedure: f.procedure - old_data,
                ..*f
            })
            .collect();
        let lines = functions
            .iter()
            .find(|f| s.kind == subsection::DEBUG_S_LINES && f.lines == Some(at));
        let mut moves = Vec::new();
        if !here.is_empty() {
            found_procedures.extend(here.iter().map(|f| f.procedure + old_data));
            let rebuilt = rebuild_symbols(
                s.data,
                0,
                alignment(s.data),
                &here,
                |p| in_code(old_data + p),
                |inlinee| {
                    inlinee_files
                        .get(&inlinee)
                        .copied()
                        .or_else(|| inlinee_file(inlinee))
                },
            )?;
            c13::push_subsection(&mut out.bytes, s.kind, &rebuilt.bytes);
            moves.extend(rebuilt.field_moves.iter().map(|m| FieldMove {
                old: old_data + m.old,
                new: new_data + m.new,
            }));
            out.widenings.extend(
                rebuilt
                    .widenings
                    .into_iter()
                    .map(|(p, w)| (p + old_data, w)),
            );
        } else if let Some(f) = lines {
            found_lines.insert(at);
            let old = Lines::parse(s.data).map_err(Error::Subsections)?;
            let new = rebuild_lines(&old, f.map)?;
            let mut data = Vec::new();
            new.write(&mut data);
            c13::push_subsection(&mut out.bytes, s.kind, &data);
            // The header's address.
            for o in [0, 4] {
                moves.push(FieldMove {
                    old: old_data + o,
                    new: new_data + o,
                });
            }
        } else {
            c13::push_subsection(&mut out.bytes, s.kind, s.data);
            let _ = c13::fields(s.kind, s.data, |f| match f {
                Field::Address { offset, section } => {
                    for o in [offset, section] {
                        moves.push(FieldMove {
                            old: old_data + o,
                            new: new_data + o,
                        });
                    }
                }
                Field::Rva(o) | Field::Token(o) => moves.push(FieldMove {
                    old: old_data + o,
                    new: new_data + o,
                }),
                _ => {}
            });
        }
        out.field_moves.extend(moves);
        at = old_data + len + (len.wrapping_neg() & 3);
    }
    // Each function named was found: its procedure, and its lines.
    for f in functions {
        if !found_procedures.contains(&f.procedure) {
            return Err(Error::NotFound { at: f.procedure });
        }
        if let Some(l) = f.lines
            && !found_lines.contains(&l)
        {
            return Err(Error::NotFound { at: l });
        }
    }
    Ok(out)
}

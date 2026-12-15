//! Debug records rebuilt for a function whose code moved: its blocks
//! reordered inside it, with jumps added where a fall-through no longer
//! falls through.
//!
//! The new code is described by a [`CodeMap`]: pieces of the old code, each
//! contiguous and moved whole, the first (the entry, which holds the
//! prologue) still at 0, and bytes between pieces in the new code that come
//! from no old code (*inserted*: a jump after a piece, to where its code
//! went on). Every record that holds an offset in the function's code is
//! rebuilt over it:
//!
//! - **Line tables** ([`rebuild_lines`]): each line's code is where its
//!   pieces went, the entries sorted by offset and grouped into a block per
//!   run of one file.
//! - **Inline sites' annotations**: their code ranges and lines
//!   re-expressed over the pieces, as the compiler that wrote them encodes
//!   them ([`annotations::Style`](crate::annotations::Style)).
//! - **Def-ranges** (`S_DEFRANGE_*`): a variable's range becomes ranges
//!   with gaps, split into several records where one can't hold them.
//! - **Lexical blocks** (`S_BLOCK32`): one range each, so a block whose
//!   pieces are no longer contiguous widens to cover them, and the widening
//!   is reported ([`Widening`]).
//! - **Procedures**: the new length; the debug start and end (the
//!   prologue's end and the epilogue's start) moved with their code.
//! - **Points in the code** (`S_LABEL32`, `S_CALLSITEINFO`,
//!   `S_HEAPALLOCSITE`, `S_ANNOTATION`, `S_FRAMEPROC`'s handler, an
//!   `S_ARMSWITCHTABLE`'s branch, ...): moved with their code.
//!
//! **Inserted bytes.** A jump inserted after a piece continues that piece's
//! code: it has the line, inline frames, and lexical blocks of the piece's
//! last byte. No line entry starts at it, as none starts at a jump MSVC's
//! block layout adds: stepping runs through it to the code it jumps to,
//! which starts its own line as it did before. Variables, though, are where
//! they are at the code the jump goes to (the byte after the piece, in the
//! old code): the jump changes no register or slot, so the machine is in
//! the state that code starts in. (A variable whose range ends at the
//! piece's end was clobbered by its last instruction, and isn't live at the
//! jump.)
//!
//! **Fields.** Records hold offsets as the compiler wrote them: in an
//! object, relative to the symbol their relocations name (the function's,
//! with the procedure's own field 0); in a PDB, in the section. An offset
//! in the function is its record's value less the procedure's
//! ([`rebuild_function`]). Only the values change: the relocations stay on
//! the same fields, against the same symbols, and records added by
//! splitting a def-range copy its relocations ([`RebuiltRecord::source`]).
//! Which address fields are in the function's code (rather than data, or
//! another function's code) the caller says, from the relocations.
//!
//! A record whose meaning is unchanged keeps its bytes, so the identity map
//! gives the original bytes back.

// Offsets in a function's code are 32-bit.
#![allow(clippy::cast_possible_truncation)]

mod debug_s;
mod frames;
mod lines;
mod symbols;

pub use debug_s::{FieldMove, MovedFunction, RebuiltSection, rebuild_debug_s, rebuild_symbols};
pub use frames::{FramePart, FrameRange, rebuild_frames};
pub use lines::{HIDDEN_LINE, rebuild_lines};
pub use symbols::{
    FunctionContext, MAX_DEF_RANGE, RebuiltFunction, RebuiltRecord, Widening, function_end,
    rebuild_function,
};

/// A piece of a function's code: `len` bytes that were at `old_start` and
/// are now at `new_start` (offsets from the function's start).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Piece {
    /// Where it was.
    pub old_start: u32,
    /// Where it is.
    pub new_start: u32,
    /// Its length.
    pub len: u32,
}

impl Piece {
    fn old_end(&self) -> u32 {
        self.old_start + self.len
    }

    fn new_end(&self) -> u32 {
        self.new_start + self.len
    }
}

/// Why pieces don't describe a function's new code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeMapError {
    /// The pieces don't cover the old code once each, in order: nothing
    /// starts at this old offset, or two pieces do.
    NotCovered {
        /// The old offset.
        old: u32,
    },
    /// A piece is empty, at this old offset.
    EmptyPiece {
        /// The old offset.
        old: u32,
    },
    /// The first piece (the entry) isn't at 0 in the new code.
    EntryMoved,
    /// A piece overlaps another in the new code, or runs past its end: at
    /// this new offset.
    Overlap {
        /// The new offset.
        new: u32,
    },
}

impl core::fmt::Display for CodeMapError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            CodeMapError::NotCovered { old } => {
                write!(f, "the pieces don't cover the old code once at {old:#x}")
            }
            CodeMapError::EmptyPiece { old } => write!(f, "an empty piece at {old:#x}"),
            CodeMapError::EntryMoved => write!(f, "the entry piece isn't first"),
            CodeMapError::Overlap { new } => {
                write!(f, "pieces overlap or run past the end at {new:#x}")
            }
        }
    }
}

/// What a byte inserted after a piece is taken as: what it continues.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Inserted {
    /// The piece's last byte: for lines, inline frames, and lexical blocks.
    Preceding,
    /// The byte after the piece in the old code (where the jump goes): for
    /// variables. None, after the function's last byte.
    Continuing,
}

/// Where each piece of a function's old code is in its new code: a
/// permutation of contiguous pieces, the first still at 0, with bytes
/// inserted between them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeMap {
    old_len: u32,
    new_len: u32,
    /// By old start: they tile `[0, old_len)`.
    pieces: Vec<Piece>,
    /// The pieces' indices, by new start.
    new_order: Vec<u32>,
}

/// A stretch of the new code: a piece, or the bytes inserted after one.
#[derive(Clone, Copy, Debug)]
struct Segment {
    new_start: u32,
    len: u32,
    /// The piece, or the piece the bytes follow.
    piece: Piece,
    inserted: bool,
}

/// A run of old code with one value (an id: a line entry, an inline site's
/// entry), and where it went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NewRun {
    /// Where it starts in the new code.
    pub new_start: u32,
    /// Where it ends in the new code.
    pub new_end: u32,
    /// The run's value.
    pub id: u32,
    /// The old code the run's first byte came from.
    pub old_start: u32,
    /// The old offset after its last piece's code (inserted bytes after it
    /// don't move it).
    pub old_end: u32,
}

impl CodeMap {
    /// The map of `pieces` (in any order), from old code of `old_len`
    /// bytes to new code of `new_len`.
    pub fn new(old_len: u32, new_len: u32, mut pieces: Vec<Piece>) -> Result<Self, CodeMapError> {
        pieces.sort_unstable_by_key(|p| p.old_start);
        let mut at = 0u32;
        for p in &pieces {
            if p.old_start != at {
                return Err(CodeMapError::NotCovered {
                    old: at.min(p.old_start),
                });
            }
            if p.len == 0 {
                return Err(CodeMapError::EmptyPiece { old: p.old_start });
            }
            at = p
                .old_start
                .checked_add(p.len)
                .ok_or(CodeMapError::NotCovered { old: p.old_start })?;
        }
        if at != old_len {
            return Err(CodeMapError::NotCovered { old: at });
        }
        if pieces.first().is_some_and(|p| p.new_start != 0) {
            return Err(CodeMapError::EntryMoved);
        }
        if pieces.is_empty() && new_len != 0 {
            // (Inserted bytes follow a piece.)
            return Err(CodeMapError::Overlap { new: 0 });
        }
        let mut new_order: Vec<u32> = (0..pieces.len() as u32).collect();
        new_order.sort_unstable_by_key(|&i| pieces[i as usize].new_start);
        let mut end = 0u32;
        for &i in &new_order {
            let p = pieces[i as usize];
            if p.new_start < end {
                return Err(CodeMapError::Overlap { new: p.new_start });
            }
            end = p
                .new_start
                .checked_add(p.len)
                .filter(|&e| e <= new_len)
                .ok_or(CodeMapError::Overlap { new: p.new_start })?;
        }
        Ok(Self {
            old_len,
            new_len,
            pieces,
            new_order,
        })
    }

    /// Code of `len` bytes, unmoved.
    pub fn identity(len: u32) -> Self {
        let pieces = if len == 0 {
            Vec::new()
        } else {
            vec![Piece {
                old_start: 0,
                new_start: 0,
                len,
            }]
        };
        let new_order = (0..pieces.len() as u32).collect();
        Self {
            old_len: len,
            new_len: len,
            pieces,
            new_order,
        }
    }

    /// The old code's length.
    pub fn old_len(&self) -> u32 {
        self.old_len
    }

    /// The new code's length.
    pub fn new_len(&self) -> u32 {
        self.new_len
    }

    /// The pieces, by old start.
    pub fn pieces(&self) -> &[Piece] {
        &self.pieces
    }

    /// Whether every byte stays where it was (and none is inserted).
    pub fn is_identity(&self) -> bool {
        self.old_len == self.new_len && self.pieces.iter().all(|p| p.old_start == p.new_start)
    }

    /// The piece holding old byte `old`.
    fn piece_of(&self, old: u32) -> Option<&Piece> {
        let i = self.pieces.partition_point(|p| p.old_end() <= old);
        self.pieces.get(i).filter(|p| p.old_start <= old)
    }

    /// Where old byte `old` is now, if it is in the code.
    pub fn new_offset(&self, old: u32) -> Option<u32> {
        let p = self.piece_of(old)?;
        Some(old - p.old_start + p.new_start)
    }

    /// Where the code at old offset `old` starts now: a byte's new offset,
    /// or the new end for the old end.
    pub fn new_point(&self, old: u32) -> Option<u32> {
        if old == self.old_len {
            return Some(self.new_len);
        }
        self.new_offset(old)
    }

    /// The old byte new byte `new` stands for: where it came from, or, for
    /// an inserted byte, what `rule` takes it as.
    pub fn old_byte(&self, new: u32, rule: Inserted) -> Option<u32> {
        if new >= self.new_len {
            return None;
        }
        let k = self
            .new_order
            .partition_point(|&i| self.pieces[i as usize].new_start <= new);
        let p = self.pieces[*self.new_order.get(k.checked_sub(1)?)? as usize];
        if new < p.new_end() {
            return Some(new - p.new_start + p.old_start);
        }
        match rule {
            Inserted::Preceding => Some(p.old_end() - 1),
            Inserted::Continuing => (p.old_end() < self.old_len).then_some(p.old_end()),
        }
    }

    /// The new code's stretches, in order.
    fn segments(&self) -> impl Iterator<Item = Segment> + '_ {
        self.new_order.iter().enumerate().flat_map(move |(k, &i)| {
            let p = self.pieces[i as usize];
            let next = self
                .new_order
                .get(k + 1)
                .map_or(self.new_len, |&j| self.pieces[j as usize].new_start);
            let piece = Segment {
                new_start: p.new_start,
                len: p.len,
                piece: p,
                inserted: false,
            };
            let gap = Segment {
                new_start: p.new_end(),
                len: next - p.new_end(),
                piece: p,
                inserted: true,
            };
            std::iter::once(piece).chain((gap.len > 0).then_some(gap))
        })
    }

    /// The new code of old code `old` (ranges as start and end, sorted and
    /// apart: see [`normalized`]), with inserted bytes taken by `rule`:
    /// ranges as start and end, sorted, apart, and joined where they
    /// touch. Old code past the old end is ignored.
    pub fn new_ranges(&self, old: &[(u32, u32)], rule: Inserted) -> Vec<(u32, u32)> {
        let mut out: Vec<(u32, u32)> = Vec::new();
        let mut push = |s: u32, e: u32| {
            if s >= e {
                return;
            }
            match out.last_mut() {
                Some(last) if last.1 == s => last.1 = e,
                _ => out.push((s, e)),
            }
        };
        let contains = |at: u32| {
            let i = old.partition_point(|r| r.1 <= at);
            old.get(i).is_some_and(|r| r.0 <= at)
        };
        for seg in self.segments() {
            let p = seg.piece;
            if seg.inserted {
                let probe = match rule {
                    Inserted::Preceding => Some(p.old_end() - 1),
                    Inserted::Continuing => (p.old_end() < self.old_len).then_some(p.old_end()),
                };
                if probe.is_some_and(contains) {
                    push(seg.new_start, seg.new_start + seg.len);
                }
                continue;
            }
            let mut i = old.partition_point(|r| r.1 <= p.old_start);
            while let Some(&(s, e)) = old.get(i) {
                if s >= p.old_end() {
                    break;
                }
                let (s, e) = (s.max(p.old_start), e.min(p.old_end()));
                push(s - p.old_start + p.new_start, e - p.old_start + p.new_start);
                i += 1;
            }
        }
        out
    }

    /// Where runs of old code went (`runs`: start, end, and id; sorted and
    /// apart), inserted bytes taking the run of the byte before them. New
    /// runs that touch are one when they have the same id and their old
    /// code touched too (so the identity map gives the runs back).
    pub(crate) fn new_runs(&self, runs: &[(u32, u32, u32)]) -> Vec<NewRun> {
        let mut out: Vec<NewRun> = Vec::new();
        let run_of = |at: u32| {
            let i = runs.partition_point(|r| r.1 <= at);
            runs.get(i).filter(|r| r.0 <= at).map(|r| r.2)
        };
        for seg in self.segments() {
            let p = seg.piece;
            if seg.inserted {
                let Some(id) = run_of(p.old_end() - 1) else {
                    continue;
                };
                if let Some(last) = out.last_mut()
                    && last.id == id
                    && last.new_end == seg.new_start
                {
                    last.new_end += seg.len;
                }
                continue;
            }
            let mut i = runs.partition_point(|r| r.1 <= p.old_start);
            while let Some(&(s, e, id)) = runs.get(i) {
                if s >= p.old_end() {
                    break;
                }
                let (s, e) = (s.max(p.old_start), e.min(p.old_end()));
                let (ns, ne) = (s - p.old_start + p.new_start, e - p.old_start + p.new_start);
                match out.last_mut() {
                    Some(last) if last.id == id && last.new_end == ns && last.old_end == s => {
                        last.new_end = ne;
                        last.old_end = e;
                    }
                    _ => out.push(NewRun {
                        new_start: ns,
                        new_end: ne,
                        id,
                        old_start: s,
                        old_end: e,
                    }),
                }
                i += 1;
            }
        }
        out
    }
}

/// `ranges` (start and end) sorted, without empty ones, and joined where
/// they overlap or touch.
pub fn normalized(mut ranges: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    ranges.retain(|r| r.0 < r.1);
    ranges.sort_unstable();
    let mut out: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
    for (s, e) in ranges {
        match out.last_mut() {
            Some(last) if last.1 >= s => last.1 = last.1.max(e),
            _ => out.push((s, e)),
        }
    }
    out
}

/// Why a function's debug records could not be rebuilt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The record at this index isn't a procedure, or the records don't
    /// end its scope.
    NotAFunction {
        /// The record's index.
        record: usize,
    },
    /// The function's length (its procedure's, or its line table's code)
    /// isn't the code map's old length.
    Length {
        /// The function's.
        function: u32,
        /// The map's.
        map: u32,
    },
    /// A record is shorter than its kind's fields, or holds something
    /// that can't be read (annotations that don't decode, gaps cut short).
    Malformed {
        /// The record's index (or the subsection's, for a line table).
        record: usize,
        /// Its kind.
        kind: u16,
    },
    /// A record's code is outside the function.
    Outside {
        /// The record's index.
        record: usize,
        /// Its kind.
        kind: u16,
    },
    /// A record this can't rebuild over moved code: its reason.
    Unsupported {
        /// The record's index.
        record: usize,
        /// Its kind.
        kind: u16,
        /// Why.
        reason: &'static str,
    },
    /// A rebuilt record is too long to write.
    TooLong {
        /// The record's index.
        record: usize,
        /// Its kind.
        kind: u16,
    },
    /// The subsections couldn't be read.
    Subsections(crate::c13::Error),
    /// A function the caller named isn't in the section: no procedure
    /// record, or no lines subsection, at this offset.
    NotFound {
        /// The offset in the section.
        at: u32,
    },
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        use crate::symbols::kind::name;
        match self {
            Error::NotAFunction { record } => write!(f, "record {record} doesn't start a function"),
            Error::Length { function, map } => write!(
                f,
                "the function is {function:#x} bytes, the code map's old code {map:#x}"
            ),
            Error::Malformed { record, kind } => {
                write!(f, "record {record} ({}) is malformed", name(*kind))
            }
            Error::Outside { record, kind } => write!(
                f,
                "record {record} ({}) has code outside the function",
                name(*kind)
            ),
            Error::Unsupported {
                record,
                kind,
                reason,
            } => write!(f, "record {record} ({}): {reason}", name(*kind)),
            Error::TooLong { record, kind } => {
                write!(f, "record {record} ({}) would be too long", name(*kind))
            }
            Error::Subsections(e) => write!(f, "{e}"),
            Error::NotFound { at } => write!(f, "no function's record at {at:#x}"),
        }
    }
}

#[cfg(test)]
mod tests;

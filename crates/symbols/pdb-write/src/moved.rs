//! A PDB rewritten for its image's contents moved: every address in it
//! said again for the new layout, so that the image's new code and data
//! are described as its old ones were (docs/raising-images.md, "The PDB").
//!
//! The move is an [`AddressMap`]: stretches of the old image, each moved
//! whole to a place in the new one. [`rewrite`] reads the old PDB and
//! writes again only the streams with an address in them:
//!
//! - **Module streams**, in parallel: a function whose code moved as one
//!   piece has its addresses moved; one whose code moved in pieces is
//!   rebuilt over a [`CodeMap`] ([`rebuild_symbols`], [`rebuild_lines`]).
//!   Every other address (a static, another function, a lines subsection's
//!   start, frame data) is moved as a point. The linker module's
//!   `S_SECTION` records take the new section headers, and its
//!   `S_COFFGROUP` records their groups' new extents.
//! - **The DBI:** each module's contribution, the section contributions
//!   (sorted again by section and offset, those at one place in their old
//!   order), the section map's lengths, the modules' stream sizes, and the
//!   age.
//! - **The symbol records** (publics, and the globals' data), and the
//!   publics' address map, sorted again (stably: publics at one address
//!   keep their order). The hash tables are of names, so they stay.
//! - **The section headers** stream: the new image's.
//! - **FPO and frame data** (x86's): each record's start moved; in a
//!   function whose code moved in pieces, its records rebuilt over the
//!   function's map ([`rebuild_frames`]); sorted again.
//! - **The FIXUP stream**: the given one; with none given, an old one is
//!   dropped (its records name the old layout's places).
//! - **ARM64's range-extension thunks**, if lowering made them anew
//!   ([`Thunks`]): the linker module's `S_TRAMPOLINE` records of branch
//!   islands, and its section contributions of the rooms for them, are
//!   those of the new thunks and rooms.
//! - **The info stream**: the new GUID and age (and `/src/headerblock`'s
//!   age).
//!
//! Types, ids, names, and the other named streams are kept as they are,
//! copied block for block. The file is made again whole
//! ([`msf::compact`](fn@crate::msf::compact)): no dead blocks, its streams
//! in their old order. A PDB that describes its image through OMAP (its
//! sections' original headers, `OMAP_TO_SRC`), or that holds the image's
//! `.pdata` or `.xdata` as debug streams, is refused: the rewritten PDB is
//! clean, every stream in the new layout, never mapped.

use std::collections::HashMap;

use std::mem::offset_of;
use turbonop_codeview::c13::{self, Lines};
use turbonop_codeview::lines::subsection;
use turbonop_codeview::rebuild::{
    self, CodeMap, CodeMapError, FieldMove, FrameRange, MovedFunction, Piece, rebuild_frames,
    rebuild_lines, rebuild_symbols,
};
use turbonop_codeview::symbol_refs::{self, Field};
use turbonop_codeview::symbols::{SymbolIter, kind};
use turbonop_coff::raw::SectionHeader;
use turbonop_pdb::dbi::{
    FPO_RECORD_SIZE, FRAME_DATA_RECORD_SIZE, ModInfoHeader, SC_V2, SC_VER60, SectionContrib,
    SectionMapEntry, dbg_stream,
};
use turbonop_pdb::fixup::Fixup;
use turbonop_pdb::gsi::PsiHeader;
use turbonop_pdb::info::InfoHeader;
use turbonop_pdb::msf::SN_NIL;

use crate::gsi::public_field;
use crate::msf::{self, NewStream, UpdateError};

/// A stretch of the old image moved whole: `old_len` bytes at `old`, now
/// `new_len` bytes at `new`. The two lengths are the same but for a table
/// made again whole (the base relocations), whose start maps to its start
/// and end to its end.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Stretch {
    /// Its RVA in the old image.
    pub old: u32,
    /// Its RVA in the new image.
    pub new: u32,
    /// Its length in the old image.
    pub old_len: u32,
    /// Its length in the new image.
    pub new_len: u32,
}

impl Stretch {
    fn old_end(&self) -> u32 {
        self.old + self.old_len
    }

    fn new_end(&self) -> u32 {
        self.new + self.new_len
    }

    /// Where old byte `old` (in it) is now.
    fn byte(&self, old: u32) -> u32 {
        self.new + (old - self.old).min(self.new_len.saturating_sub(1))
    }
}

/// Where each address of an old image is in a new one: stretches of the
/// old image, each moved whole.
///
/// An address in no stretch moves as the stretches around it say: before
/// the first, it stays (the headers); at a stretch's end, it is the
/// stretch's new end; between two stretches (alignment padding), it keeps
/// its distance from the next one's start; past the last, from the last
/// one's end.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AddressMap {
    /// By old RVA, apart; neighbours that moved by the same distance
    /// joined.
    stretches: Vec<Stretch>,
}

/// Why stretches don't make an [`AddressMap`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapError {
    /// Two stretches overlap in the old image, at this RVA.
    Overlap(u32),
    /// A stretch runs past the end of the address space, at this RVA.
    TooLong(u32),
}

impl core::fmt::Display for MapError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            MapError::Overlap(at) => write!(f, "two stretches overlap at {at:#x}"),
            MapError::TooLong(at) => write!(f, "a stretch at {at:#x} runs past 4 GB"),
        }
    }
}

/// Where a function's code went.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionMove {
    /// Its new start.
    pub new: u32,
    /// Its code's map, if it moved in pieces; `None` if it moved whole.
    pub map: Option<CodeMap>,
}

impl AddressMap {
    /// The map of `stretches` (in any order; empty ones are dropped).
    ///
    /// # Errors
    ///
    /// Two stretches overlap in the old image, or one runs past 4 GB.
    pub fn new(mut stretches: Vec<Stretch>) -> Result<AddressMap, MapError> {
        stretches.retain(|s| s.old_len != 0);
        stretches.sort_unstable();
        let mut out: Vec<Stretch> = Vec::with_capacity(stretches.len());
        for s in stretches {
            if s.old.checked_add(s.old_len).is_none() || s.new.checked_add(s.new_len).is_none() {
                return Err(MapError::TooLong(s.old));
            }
            if let Some(last) = out.last_mut() {
                if s.old < last.old_end() {
                    return Err(MapError::Overlap(s.old));
                }
                let whole = |x: &Stretch| x.old_len == x.new_len;
                if whole(last) && whole(&s) && s.old == last.old_end() && s.new == last.new_end() {
                    last.old_len += s.old_len;
                    last.new_len += s.new_len;
                    continue;
                }
            }
            out.push(s);
        }
        Ok(AddressMap { stretches: out })
    }

    /// The stretches, by old RVA, neighbours that moved together joined.
    pub fn stretches(&self) -> &[Stretch] {
        &self.stretches
    }

    /// Whether nothing moved.
    pub fn is_identity(&self) -> bool {
        self.stretches
            .iter()
            .all(|s| s.old == s.new && s.old_len == s.new_len)
    }

    /// The stretch holding old byte `old`, by index.
    fn holding(&self, old: u32) -> Option<usize> {
        let k = self.stretches.partition_point(|s| s.old <= old);
        let k = k.checked_sub(1)?;
        (old < self.stretches[k].old_end()).then_some(k)
    }

    /// Where the old address `old` is now (see [`AddressMap`] for one in
    /// no stretch).
    pub fn point(&self, old: u32) -> u32 {
        let k = self.stretches.partition_point(|s| s.old <= old);
        if let Some(s) = k.checked_sub(1).map(|k| &self.stretches[k]) {
            if old < s.old_end() {
                return s.byte(old);
            }
            if old == s.old_end() {
                return s.new_end();
            }
            return match self.stretches.get(k) {
                Some(next) => next.new.saturating_sub(next.old - old),
                None => s.new_end().saturating_add(old - s.old_end()),
            };
        }
        // (Before the first stretch: the headers, which stay.)
        old
    }

    /// Where a range that ended at `old_end` (its last byte before it)
    /// ends now.
    pub fn end(&self, old_end: u32) -> u32 {
        let Some(last) = old_end.checked_sub(1) else {
            return self.point(0);
        };
        match self.holding(last) {
            Some(k) => {
                let s = &self.stretches[k];
                if old_end == s.old_end() {
                    s.new_end()
                } else {
                    s.byte(last) + 1
                }
            }
            None => self.point(old_end),
        }
    }

    /// Where the range of `len` bytes at `old` is now: its start and
    /// length.
    pub fn range(&self, old: u32, len: u32) -> (u32, u32) {
        let new = self.point(old);
        if len == 0 {
            return (new, 0);
        }
        (new, self.end(old.saturating_add(len)).saturating_sub(new))
    }

    /// Where the range of `len` bytes at `old` is now, as a whole whose
    /// parts moved within it: from where its first byte went to the end
    /// of the last of its parts. (A function's blocks, shuffled: the
    /// range is its new code.)
    pub fn span(&self, old: u32, len: u32) -> (u32, u32) {
        let new = self.point(old);
        let end = old.saturating_add(len);
        let mut last = self.end(end);
        let mut k = self.stretches.partition_point(|s| s.old_end() <= old);
        while let Some(s) = self.stretches.get(k).filter(|s| s.old < end) {
            last = last.max(if s.old_end() <= end {
                s.new_end()
            } else {
                s.byte(end - 1) + 1
            });
            k += 1;
        }
        (new, last.saturating_sub(new))
    }

    /// Where the code of the function of `len` bytes at `old` went: whole,
    /// or in pieces ([`CodeMap`]), its first byte (the entry) first.
    ///
    /// # Errors
    ///
    /// Its code isn't all in stretches that moved whole, or its pieces
    /// don't make a function's code (the entry isn't first, or pieces
    /// overlap).
    pub fn function(&self, old: u32, len: u32) -> Result<FunctionMove, CodeMapError> {
        let new = self.point(old);
        let end = old.saturating_add(len);
        let mut pieces = Vec::new();
        let mut at = old;
        let mut k = self.holding(old);
        while at < end {
            let Some(i) = k else {
                return Err(CodeMapError::NotCovered { old: at - old });
            };
            let s = self.stretches[i];
            if s.old > at || s.old_len != s.new_len {
                return Err(CodeMapError::NotCovered { old: at - old });
            }
            let stop = s.old_end().min(end);
            let start = s.byte(at);
            if start < new {
                return Err(CodeMapError::EntryMoved);
            }
            pieces.push(Piece {
                old_start: at - old,
                new_start: start - new,
                len: stop - at,
            });
            at = stop;
            k = (i + 1 < self.stretches.len()).then_some(i + 1);
        }
        if pieces.len() <= 1 {
            return Ok(FunctionMove { new, map: None });
        }
        let new_len = pieces
            .iter()
            .map(|p| p.new_start + p.len)
            .max()
            .unwrap_or(0);
        let map = CodeMap::new(len, new_len, pieces)?;
        Ok(FunctionMove {
            new,
            map: (!map.is_identity()).then_some(map),
        })
    }
}

/// The new image, for its PDB: where its contents went, its section
/// headers, and its identity.
#[derive(Clone, Copy, Debug)]
pub struct MovedImage<'a> {
    /// Where each old address is now.
    pub map: &'a AddressMap,
    /// The new image's section headers (40 bytes each), as many as the
    /// old image's.
    pub section_headers: &'a [u8],
    /// The new PDB's GUID (the image's CodeView entry's).
    pub guid: [u8; 16],
    /// The new PDB's age.
    pub age: u32,
    /// The new FIXUP stream's records, if the PDB is to have one; `None`
    /// drops an old one (its records name the old layout's places).
    pub fixups: Option<&'a [Fixup]>,
    /// Functions whose code moved in pieces, by their old RVA (sorted):
    /// each one's map. A procedure (and a lines subsection) that starts at
    /// one is rebuilt over it, rather than over the map the stretches give
    /// (which can't say where code was inserted after the last old byte).
    pub functions: &'a [(u32, CodeMap)],
    /// Contributions whose new place and size are known whole, by their
    /// old RVA (sorted): a section contribution at one's old place, of its
    /// old size, is moved to its new place and size (rather than to where
    /// the stretches say its bytes went: they can't say where code was
    /// inserted after the last old byte).
    pub contributions: &'a [Stretch],
    /// Contributions whose bytes changed, by their old RVA (sorted): their
    /// CRCs, of bytes the image no longer holds, are made 0 (as a linker
    /// leaves them when it doesn't know them).
    pub changed: &'a [u32],
    /// ARM64: the new image's range-extension thunks, if lowering placed
    /// them anew. The old PDB's records of branch islands (`S_TRAMPOLINE`,
    /// in a module with no procedures: the linker's) and its section
    /// contributions of the old rooms for them are replaced by the new
    /// thunks' and rooms'. (A PDB without them, as a linker that lists
    /// none writes, stays without.)
    pub thunks: Option<Thunks<'a>>,
}

/// ARM64's range-extension thunks, placed anew: [`MovedImage::thunks`].
#[derive(Clone, Copy, Debug, Default)]
pub struct Thunks<'a> {
    /// The old image's rooms for thunks: each one's RVA and size, sorted.
    pub old_rooms: &'a [(u32, u32)],
    /// The new image's rooms (none empty): each one's RVA and size,
    /// sorted.
    pub rooms: &'a [(u32, u32)],
    /// The new thunks: each one's RVA, size, and its target's RVA, sorted.
    pub thunks: &'a [(u32, u16, u32)],
}

/// `S_TRAMPOLINE`'s type of a branch island.
const TRAMPOLINE_BRANCH_ISLAND: u16 = 1;

/// An `S_TRAMPOLINE`'s length field: its kind and body (type, thunk's
/// size, thunk's and target's offsets, thunk's and target's sections).
const TRAMPOLINE_LENGTH: u16 = 2 + 2 + 2 + 4 + 4 + 2 + 2;

/// A section header's length.
const SECTION_HEADER_SIZE: usize = size_of::<SectionHeader>();

/// Where a section header has its size in the image (`VirtualSize`) and
/// its RVA.
const SECTION_VIRTUAL_SIZE: usize = offset_of!(SectionHeader, virtual_size);
const SECTION_RVA: usize = offset_of!(SectionHeader, virtual_address);

/// A symbol record's length and kind, before its body.
const RECORD_HEADER: usize = 4;

/// Where a section contribution has its section, offset, size and CRCs.
mod contribution {
    use std::mem::offset_of;
    use turbonop_pdb::dbi::SectionContrib;

    pub const SECTION: usize = offset_of!(SectionContrib, section);
    pub const OFFSET: usize = offset_of!(SectionContrib, offset);
    pub const SIZE: usize = offset_of!(SectionContrib, size);
    pub const CRCS: std::ops::Range<usize> =
        offset_of!(SectionContrib, data_crc)..size_of::<SectionContrib>();
}

/// A PDB, rewritten.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rewritten {
    /// The new PDB file.
    pub pdb: Vec<u8>,
    /// The streams written (changed, or new).
    pub streams_written: usize,
    /// The streams kept in their blocks.
    pub streams_kept: usize,
    /// The functions whose code moved in pieces, rebuilt.
    pub functions_rebuilt: usize,
    /// The lexical blocks those widened.
    pub blocks_widened: usize,
    /// The addresses moved.
    pub addresses: usize,
}

/// Why a PDB can't be rewritten.
#[derive(Debug)]
pub enum RewriteError {
    /// The old PDB doesn't read: a stream, by what it is.
    Read(&'static str, turbonop_core::Error),
    /// Something the old PDB holds that a rewrite doesn't handle: what.
    Unsupported(&'static str),
    /// The new section headers don't match the old PDB's.
    Sections,
    /// A function's records couldn't be rebuilt: its module, and why.
    Function {
        /// The module's index.
        module: usize,
        /// Why.
        error: rebuild::Error,
    },
    /// A function's code didn't move as a function's can: its module, its
    /// old RVA, and why.
    Code {
        /// The module's index.
        module: usize,
        /// The function's old RVA.
        rva: u32,
        /// Why.
        error: CodeMapError,
    },
    /// A rebuilt module stream is too large.
    TooLarge,
    /// The new MSF file couldn't be made.
    Msf(UpdateError),
}

impl core::fmt::Display for RewriteError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            RewriteError::Read(what, e) => write!(f, "the PDB's {what}: {e}"),
            RewriteError::Unsupported(what) => write!(f, "the PDB holds {what}"),
            RewriteError::Sections => {
                write!(f, "the new section headers aren't the old PDB's sections")
            }
            RewriteError::Function { module, error } => write!(f, "module {module}: {error}"),
            RewriteError::Code { module, rva, error } => {
                write!(f, "module {module}, the function at {rva:#x}: {error}")
            }
            RewriteError::TooLarge => write!(f, "a module stream would be too large"),
            RewriteError::Msf(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for RewriteError {}

/// The bytes of a FIXUP stream of `fixups`, in their order.
pub fn fixup_stream(fixups: &[Fixup]) -> Vec<u8> {
    let mut out = Vec::with_capacity(fixups.len() * Fixup::SIZE);
    for f in fixups {
        out.extend_from_slice(&f.kind.to_le_bytes());
        out.extend_from_slice(&f.flags.to_le_bytes());
        out.extend_from_slice(&f.site.to_le_bytes());
        out.extend_from_slice(&f.target.to_le_bytes());
    }
    out
}

/// The old and new images' sections: where each starts.
struct Sections {
    old: Vec<u32>,
    /// The old sections' sizes.
    old_sizes: Vec<u32>,
    new: Vec<u32>,
    /// The new headers.
    headers: Vec<[u8; SECTION_HEADER_SIZE]>,
}

impl Sections {
    /// The new place of `section:offset` (sections from 1; 0 and those
    /// past the last are absolute, and stay).
    fn moved(&self, map: &AddressMap, section: u16, offset: u32) -> (u16, u32) {
        let Some(k) = usize::from(section).checked_sub(1) else {
            return (section, offset);
        };
        let (Some(&old), Some(&new)) = (self.old.get(k), self.new.get(k)) else {
            return (section, offset);
        };
        let rva = map.point(old.wrapping_add(offset));
        self.at(section, new, rva)
    }

    /// `rva` as a section and offset: in `section` (starting at `start`)
    /// if it is at or after its start, else in the section holding it.
    fn at(&self, section: u16, start: u32, rva: u32) -> (u16, u32) {
        let k = self.new.partition_point(|&s| s <= rva);
        if rva >= start {
            // (Unless it went to a section the image gained, after the
            // old ones: lowering's overflow.)
            return match k.checked_sub(1) {
                Some(i) if i >= self.old.len() && self.new[i] > start => {
                    (u16::try_from(i + 1).unwrap_or(section), rva - self.new[i])
                }
                _ => (section, rva - start),
            };
        }
        match k.checked_sub(1) {
            Some(i) => (u16::try_from(i + 1).unwrap_or(section), rva - self.new[i]),
            None => (section, rva.wrapping_sub(start)),
        }
    }

    /// The old RVA of `section:offset`, if it is in a section.
    fn old_rva(&self, section: u16, offset: u32) -> Option<u32> {
        let k = usize::from(section).checked_sub(1)?;
        Some(self.old.get(k)?.wrapping_add(offset))
    }

    /// The section (from 1) and offset of new RVA `rva`: in the last
    /// section starting at or before it.
    fn place(&self, rva: u32) -> (u16, u32) {
        let k = self.new.partition_point(|&s| s <= rva);
        match k.checked_sub(1) {
            Some(i) => (u16::try_from(i + 1).unwrap_or(0), rva - self.new[i]),
            None => (0, rva),
        }
    }

    /// The new start of section `section` (from 1).
    fn new_start(&self, section: u16) -> Option<u32> {
        self.new.get(usize::from(section).checked_sub(1)?).copied()
    }
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn put16(b: &mut [u8], at: usize, v: u16) {
    if let Some(s) = b.get_mut(at..at + 2) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

fn put32(b: &mut [u8], at: usize, v: u32) {
    if let Some(s) = b.get_mut(at..at + 4) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

/// Moves the address whose offset is at `offset` and section at `section`
/// in `b`, by `map`: whether it was there to move.
fn move_address(
    b: &mut [u8],
    offset: usize,
    section: usize,
    sections: &Sections,
    map: &AddressMap,
) -> bool {
    let (Some(o), Some(s)) = (u32_at(b, offset), u16_at(b, section)) else {
        return false;
    };
    let (new_section, new_offset) = sections.moved(map, s, o);
    put32(b, offset, new_offset);
    put16(b, section, new_section);
    true
}

/// Records' addresses moved in place (`records`: whole records, each with
/// its length and kind): every address field, `S_COFFGROUP`'s size, and
/// `S_SECTION`'s place and size. `in_function` gives the new value of an
/// address (by its offset part's place) that is in its function's moved
/// code: (the function's old RVA, its new RVA). How many moved.
fn move_records(
    records: &mut [u8],
    sections: &Sections,
    map: &AddressMap,
    in_function: &HashMap<u32, (u32, u32)>,
) -> usize {
    let mut moved = 0;
    let mut at = 0usize;
    while at + RECORD_HEADER <= records.len() {
        let len = usize::from(u16_at(records, at).unwrap_or(0));
        let kind = u16_at(records, at + 2).unwrap_or(0);
        let end = at + 2 + len;
        if len < 2 || end > records.len() {
            break;
        }
        let body = at + RECORD_HEADER;
        let mut fields: Vec<(u32, u32)> = Vec::new();
        let _ = symbol_refs::fields(kind, &records[body..end], |f| {
            if let Field::Address { offset, section } = f {
                fields.push((offset, section));
            }
        });
        match kind {
            kind::S_SECTION => {
                // isec(2) align(1) reserved(1) rva(4) cb(4) characteristics(4)
                // (Its size is the section's, as the linker knew it: for
                // the base relocations, link.exe's is more than the
                // table. It grows or shrinks as the section did.)
                if let Some(k) = u16_at(records, body).and_then(|i| usize::from(i).checked_sub(1))
                    && let (Some(h), Some(&old_size)) =
                        (sections.headers.get(k), sections.old_sizes.get(k))
                {
                    let size = u32_at(h, SECTION_VIRTUAL_SIZE).unwrap_or(0);
                    let rva = u32_at(h, SECTION_RVA).unwrap_or(0);
                    let cb = u32_at(records, body + 8).unwrap_or(0);
                    put32(records, body + 4, rva);
                    put32(
                        records,
                        body + 8,
                        cb.wrapping_add(size).wrapping_sub(old_size),
                    );
                    moved += 1;
                }
            }
            kind::S_COFFGROUP => {
                // cb(4) characteristics(4) off(4) seg(2)
                const SIZE: usize = 0;
                const OFFSET: usize = 8;
                const SECTION: usize = 12;
                let (Some(size), Some(offset), Some(section)) = (
                    u32_at(records, body + SIZE),
                    u32_at(records, body + OFFSET),
                    u16_at(records, body + SECTION),
                ) else {
                    at = end;
                    continue;
                };
                if let (Some(rva), Some(start)) = (
                    sections.old_rva(section, offset),
                    sections.new_start(section),
                ) {
                    let (new, new_size) = map.range(rva, size);
                    let (new_section, new_offset) = sections.at(section, start, new);
                    put32(records, body + SIZE, new_size);
                    put32(records, body + OFFSET, new_offset);
                    put16(records, body + SECTION, new_section);
                    moved += 1;
                }
            }
            _ => {
                for (offset, section) in fields {
                    let (o, s) = (body + offset as usize, body + section as usize);
                    if let Some(&(old, new)) = in_function.get(&u32::try_from(o).unwrap_or(0)) {
                        let (Some(value), Some(sec)) = (u32_at(records, o), u16_at(records, s))
                        else {
                            continue;
                        };
                        if let (Some(rva), Some(start)) =
                            (sections.old_rva(sec, value), sections.new_start(sec))
                        {
                            let (new_section, new_offset) =
                                sections.at(sec, start, rva.wrapping_sub(old).wrapping_add(new));
                            put32(records, o, new_offset);
                            put16(records, s, new_section);
                            moved += 1;
                        }
                    } else if move_address(records, o, s, sections, map) {
                        moved += 1;
                    }
                }
            }
        }
        at = end;
    }
    moved
}

/// A procedure in a module's symbols: its record's offset in them, and
/// its code's old RVA and length.
#[derive(Clone, Copy, Debug)]
struct Procedure {
    record: u32,
    /// Its scope's end: the offset after its last record.
    end: u32,
    rva: u32,
    len: u32,
}

/// Where a procedure's record's body has its code's length, offset and
/// section (after `pParent`, `pEnd`, `pNext`; before them, the debug
/// start and end and the type).
mod procedure_field {
    pub const LEN: usize = 12;
    pub const OFFSET: usize = 28;
    pub const SECTION: usize = 32;
}

fn is_procedure(kind: u16) -> bool {
    matches!(
        kind,
        kind::S_GPROC32
            | kind::S_LPROC32
            | kind::S_GPROC32_ID
            | kind::S_LPROC32_ID
            | kind::S_LPROC32_DPC
            | kind::S_LPROC32_DPC_ID
    )
}

/// A module stream, rewritten.
struct ModuleOut {
    bytes: Option<Vec<u8>>,
    symbols_len: u32,
    c13_len: u32,
    /// Old record offsets (in the stream) and new, for records that
    /// moved within it: so that references to them follow.
    record_moves: Vec<(u32, u32)>,
    functions_rebuilt: usize,
    blocks_widened: usize,
    addresses: usize,
}

/// Module `index`'s stream (`data`: its symbols' size first, then its C11
/// and C13 sizes), rewritten.
fn module_stream(
    index: usize,
    data: &[u8],
    sizes: (usize, usize, usize),
    sections: &Sections,
    map: &AddressMap,
    functions: &[(u32, CodeMap)],
    thunks: Option<&Thunks<'_>>,
) -> Result<ModuleOut, RewriteError> {
    let (symbols_len, c11_len, c13_len) = sizes;
    // Where a function's code went: its own map, if it was given one.
    let function = |rva: u32, len: u32| -> Result<FunctionMove, CodeMapError> {
        match functions.binary_search_by_key(&rva, |f| f.0) {
            Ok(k) => Ok(FunctionMove {
                new: map.point(rva),
                map: Some(functions[k].1.clone()),
            }),
            Err(_) => map.function(rva, len),
        }
    };
    let too_short = || RewriteError::Read("module stream", truncated());
    if c11_len != 0 {
        return Err(RewriteError::Unsupported("C11 line numbers"));
    }
    let symbols = data.get(4..symbols_len).ok_or_else(too_short)?;
    let c13_start = symbols_len + c11_len;
    let c13 = data
        .get(c13_start..c13_start + c13_len)
        .ok_or_else(too_short)?;
    let rest = &data[c13_start + c13_len..];

    // The procedures, and the ones whose code moved in pieces.
    let mut procedures: Vec<Procedure> = Vec::new();
    let mut open: Vec<usize> = Vec::new();
    let mut depth = 0usize;
    for r in SymbolIter::new(symbols, 0) {
        let end = r.offset + 4 + u32::try_from(r.data.len()).unwrap_or(0);
        if is_procedure(r.kind) && depth == 0 {
            let (Some(len), Some(offset), Some(section)) = (
                u32_at(r.data, procedure_field::LEN),
                u32_at(r.data, procedure_field::OFFSET),
                u16_at(r.data, procedure_field::SECTION),
            ) else {
                continue;
            };
            if let Some(rva) = sections.old_rva(section, offset) {
                procedures.push(Procedure {
                    record: r.offset,
                    end,
                    rva,
                    len,
                });
                open.push(procedures.len() - 1);
            }
        }
        if kind::opens_scope(r.kind) {
            depth += 1;
        } else if matches!(
            r.kind,
            kind::S_END | kind::S_PROC_ID_END | kind::S_INLINESITE_END
        ) {
            depth = depth.saturating_sub(1);
            if depth == 0
                && let Some(p) = open.pop()
            {
                procedures[p].end = end;
            }
        }
    }
    let mut maps: Vec<(usize, u32, CodeMap)> = Vec::new();
    let mut new_starts: Vec<u32> = Vec::with_capacity(procedures.len());
    for (k, p) in procedures.iter().enumerate() {
        let moved = function(p.rva, p.len).map_err(|error| RewriteError::Code {
            module: index,
            rva: p.rva,
            error,
        })?;
        new_starts.push(moved.new);
        if let Some(m) = moved.map {
            maps.push((k, p.record, m));
        }
    }

    let mut out = ModuleOut {
        bytes: None,
        symbols_len: u32::try_from(symbols_len).map_err(|_| RewriteError::TooLarge)?,
        c13_len: u32::try_from(c13_len).map_err(|_| RewriteError::TooLarge)?,
        record_moves: Vec::new(),
        functions_rebuilt: maps.len(),
        blocks_widened: 0,
        addresses: 0,
    };

    // The symbols: rebuilt where code moved in pieces, then every address
    // moved.
    let mut in_function: HashMap<u32, (u32, u32)> = HashMap::new();
    let mut new_symbols = if maps.is_empty() {
        symbols.to_vec()
    } else {
        // Each address field's offset part and its record, in the old
        // records.
        let mut address_of: HashMap<u32, (u32, u32)> = HashMap::new(); // offset place -> (section place, record)
        for r in SymbolIter::new(symbols, 0) {
            let _ = symbol_refs::fields(r.kind, r.data, |f| {
                if let Field::Address { offset, section } = f {
                    address_of.insert(r.offset + 4 + offset, (r.offset + 4 + section, r.offset));
                }
            });
        }
        // Which procedure a record is in.
        let procedure_of = |record: u32| -> Option<usize> {
            let k = procedures.partition_point(|p| p.record <= record);
            let k = k.checked_sub(1)?;
            (record < procedures[k].end).then_some(k)
        };
        let in_code = |at: u32| -> Option<usize> {
            let &(section_at, record) = address_of.get(&at)?;
            let k = procedure_of(record)?;
            let p = &procedures[k];
            let value = u32_at(symbols, at as usize)?;
            let section = u16_at(symbols, section_at as usize)?;
            let rva = sections.old_rva(section, value)?;
            // (Its end too: a label after its last instruction.)
            rva.checked_sub(p.rva)
                .is_some_and(|d| d <= p.len)
                .then_some(k)
        };
        // The inlinees' files, from the module's inlinee lines.
        let mut inlinee_files: HashMap<u32, u32> = HashMap::new();
        for s in c13::subsections(c13).unwrap_or_default() {
            if s.kind == subsection::DEBUG_S_INLINEELINES
                && let Ok(lines) = c13::InlineeLines::parse(s.data)
            {
                for e in lines.entries {
                    inlinee_files.entry(e.inlinee).or_insert(e.file);
                }
            }
        }
        let moved: Vec<MovedFunction<'_>> = maps
            .iter()
            .map(|(_, record, m)| MovedFunction {
                procedure: *record,
                lines: None,
                map: m,
            })
            .collect();
        let rebuilt = rebuild_symbols(
            symbols,
            4,
            4,
            &moved,
            |at| in_code(at).is_some(),
            |inlinee| inlinee_files.get(&inlinee).copied(),
        )
        .map_err(|error| RewriteError::Function {
            module: index,
            error,
        })?;
        out.blocks_widened = rebuilt.widenings.len();
        // An address in its function's code moves with the function: the
        // rebuilt value is its new offset from the old start.
        for &FieldMove { old, new } in &rebuilt.field_moves {
            if let Some(k) = in_code(old) {
                in_function.insert(new, (procedures[k].rva, new_starts[k]));
            }
        }
        // Each record that holds an address, where it went (for the
        // globals' references to it).
        let mut field_new: HashMap<u32, u32> = HashMap::new();
        for m in &rebuilt.field_moves {
            field_new.entry(m.old).or_insert(m.new);
        }
        let mut firsts: Vec<(u32, u32)> = Vec::new(); // (record, its first address's offset place)
        for (&at, &(_, record)) in &address_of {
            firsts.push((record, at));
        }
        firsts.sort_unstable();
        firsts.dedup_by_key(|f| f.0);
        for (record, at) in firsts {
            if let Some(&new) = field_new.get(&at) {
                let shift = at - record;
                if new - shift != record {
                    // (Offsets in the stream: the records start at 4.)
                    out.record_moves.push((record + 4, new - shift + 4));
                }
            }
        }
        rebuilt.bytes
    };
    out.addresses += move_records(&mut new_symbols, sections, map, &in_function);
    // ARM64's branch islands, placed anew: in a module with no procedures
    // (whose records nothing refers to by offset).
    if let Some(thunks) = thunks
        && procedures.is_empty()
    {
        new_symbols = trampolines(&new_symbols, thunks, sections);
    }

    // The C13 subsections: lines rebuilt or moved, every other address
    // moved.
    let subsections = c13::subsections(c13)
        .map_err(|_| RewriteError::Read("module stream's C13 lines", truncated()))?;
    let mut new_c13 = Vec::with_capacity(c13.len());
    for s in &subsections {
        let mut data = s.data.to_vec();
        if s.kind == subsection::DEBUG_S_LINES {
            let lines = Lines::parse(s.data)
                .map_err(|_| RewriteError::Read("module stream's lines", truncated()))?;
            let Some(rva) = sections.old_rva(lines.segment, lines.offset) else {
                c13::push_subsection(&mut new_c13, s.kind, &data);
                continue;
            };
            let moved = function(rva, lines.code_size).map_err(|error| RewriteError::Code {
                module: index,
                rva,
                error,
            })?;
            let mut new_lines = match &moved.map {
                Some(m) => rebuild_lines(&lines, m).map_err(|error| RewriteError::Function {
                    module: index,
                    error,
                })?,
                None => lines.clone(),
            };
            let new_end = match &moved.map {
                Some(m) => moved.new + m.new_len(),
                None => map.end(rva.saturating_add(lines.code_size)),
            };
            let start = sections.new_start(lines.segment).unwrap_or(0);
            let (new_section, new_offset) = sections.at(lines.segment, start, moved.new);
            new_lines.segment = new_section;
            new_lines.offset = new_offset;
            new_lines.code_size = new_end.saturating_sub(moved.new);
            data.clear();
            new_lines.write(&mut data);
            out.addresses += 1;
        } else if s.kind == subsection::DEBUG_S_FRAMEDATA
            && let Ok(frames) = c13::FrameData::parse(s.data)
            && frames.frames.iter().any(|f| {
                let start = frames.base.unwrap_or(0).wrapping_add(f.rva_start);
                let k = functions.partition_point(|g| g.0 <= start);
                k.checked_sub(1)
                    .is_some_and(|k| start - functions[k].0 < functions[k].1.old_len())
            })
        {
            // (Only where a function moved in pieces: otherwise the
            // records stay, in their order, and only the base moves.)
            // x86's frame data: each record's start (from the base, if it
            // has one) moved, or rebuilt where its function moved in
            // pieces; then from the base's new place.
            let base = frames.base.unwrap_or(0);
            let head = usize::from(frames.base.is_some()) * 4;
            let records: Vec<(u32, &[u8])> = s.data[head..]
                .as_chunks::<32>()
                .0
                .iter()
                .map(|r| (base.wrapping_add(u32_at(r, 0).unwrap_or(0)), &r[..]))
                .collect();
            let new_base = if frames.base.is_some() {
                map.point(base)
            } else {
                0
            };
            data.truncate(head);
            if frames.base.is_some() {
                put32(&mut data, 0, new_base);
            }
            for (at, mut r) in move_frames(&records, map, functions) {
                put32(&mut r, 0, at.wrapping_sub(new_base));
                data.extend_from_slice(&r);
            }
            out.addresses += records.len() + usize::from(frames.base.is_some());
        } else {
            let mut places: Vec<(Option<usize>, usize)> = Vec::new();
            let _ = c13::fields(s.kind, s.data, |f| match f {
                Field::Address { offset, section } => {
                    places.push((Some(section as usize), offset as usize));
                }
                Field::Rva(o) => places.push((None, o as usize)),
                _ => {}
            });
            for (section, offset) in places {
                match section {
                    Some(section) => {
                        if move_address(&mut data, offset, section, sections, map) {
                            out.addresses += 1;
                        }
                    }
                    None => {
                        if let Some(rva) = u32_at(&data, offset) {
                            put32(&mut data, offset, map.point(rva));
                            out.addresses += 1;
                        }
                    }
                }
            }
        }
        c13::push_subsection(&mut new_c13, s.kind, &data);
    }

    let mut bytes = Vec::with_capacity(data.len() + new_symbols.len() - symbols.len());
    bytes.extend_from_slice(&data[..4]);
    bytes.extend_from_slice(&new_symbols);
    bytes.extend_from_slice(&new_c13);
    bytes.extend_from_slice(rest);
    out.symbols_len = u32::try_from(4 + new_symbols.len()).map_err(|_| RewriteError::TooLarge)?;
    out.c13_len = u32::try_from(new_c13.len()).map_err(|_| RewriteError::TooLarge)?;
    if bytes != data {
        out.bytes = Some(bytes);
    }
    Ok(out)
}

/// `records` with their `S_TRAMPOLINE` records of branch islands
/// replaced, where the first one was, by records of `thunks`' thunks, by
/// their targets (if it has any such records).
fn trampolines(records: &[u8], thunks: &Thunks<'_>, sections: &Sections) -> Vec<u8> {
    let is_island = |kind: u16, data: &[u8]| {
        kind == kind::S_TRAMPOLINE && u16_at(data, 0) == Some(TRAMPOLINE_BRANCH_ISLAND)
    };
    if !SymbolIter::new(records, 0).any(|r| is_island(r.kind, r.data)) {
        return records.to_vec();
    }
    // (In their targets' order, as link.exe writes them.)
    let mut by_target = thunks.thunks.to_vec();
    by_target.sort_by_key(|&(rva, _, target)| (target, rva));
    let mut out = Vec::with_capacity(records.len() + 20 * thunks.thunks.len());
    let mut written = false;
    for r in SymbolIter::new(records, 0) {
        let start = r.offset as usize;
        let end = start + 4 + r.data.len();
        if !is_island(r.kind, r.data) {
            out.extend_from_slice(&records[start..end]);
            continue;
        }
        if core::mem::replace(&mut written, true) {
            continue;
        }
        for &(rva, size, target) in &by_target {
            // type(2) cbThunk(2) offThunk(4) offTarget(4) sectThunk(2)
            // sectTarget(2)
            let (thunk_section, thunk_offset) = sections.place(rva);
            let (target_section, target_offset) = sections.place(target);
            out.extend_from_slice(&TRAMPOLINE_LENGTH.to_le_bytes());
            out.extend_from_slice(&kind::S_TRAMPOLINE.to_le_bytes());
            out.extend_from_slice(&TRAMPOLINE_BRANCH_ISLAND.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&thunk_offset.to_le_bytes());
            out.extend_from_slice(&target_offset.to_le_bytes());
            out.extend_from_slice(&thunk_section.to_le_bytes());
            out.extend_from_slice(&target_section.to_le_bytes());
        }
    }
    // (Anything after the last whole record.)
    let whole = SymbolIter::new(records, 0)
        .last()
        .map_or(0, |r| r.offset as usize + 4 + r.data.len());
    out.extend_from_slice(&records[whole..]);
    out
}

fn truncated() -> turbonop_core::Error {
    turbonop_core::Error::new(turbonop_core::ErrorKind::Truncated, 0, "a stream")
}

/// The DBI header's fields' places.
mod dbi_header {
    use std::mem::offset_of;
    use turbonop_pdb::dbi::DbiHeader;

    pub const AGE: usize = offset_of!(DbiHeader, age);
    pub const MODULE_INFO_SIZE: usize = offset_of!(DbiHeader, mod_info_size);
    pub const CONTRIBUTIONS_SIZE: usize = offset_of!(DbiHeader, section_contribution_size);
    pub const SECTION_MAP_SIZE: usize = offset_of!(DbiHeader, section_map_size);
    pub const SOURCE_INFO_SIZE: usize = offset_of!(DbiHeader, source_info_size);
    pub const TYPE_SERVER_MAP_SIZE: usize = offset_of!(DbiHeader, type_server_map_size);
    pub const DEBUG_HEADER_SIZE: usize = offset_of!(DbiHeader, optional_dbg_header_size);
    pub const EC_SIZE: usize = offset_of!(DbiHeader, ec_substream_size);
    pub const SIZE: usize = size_of::<DbiHeader>();
}

/// A section contribution (its first 28 bytes) moved in place.
/// (One known whole goes where it went; one whose bytes changed loses
/// its CRCs, if `c` holds them.)
fn move_contribution(
    c: &mut [u8],
    sections: &Sections,
    map: &AddressMap,
    known: &[Stretch],
    changed: &[u32],
) {
    let (Some(section), Some(offset), Some(size)) = (
        u16_at(c, contribution::SECTION),
        u32_at(c, contribution::OFFSET),
        u32_at(c, contribution::SIZE),
    ) else {
        return;
    };
    let (Some(rva), Some(start)) = (
        sections.old_rva(section, offset),
        sections.new_start(section),
    ) else {
        return;
    };
    let (new, new_size) = match known.binary_search_by_key(&rva, |c| c.old) {
        Ok(k) if known[k].old_len == size => (known[k].new, known[k].new_len),
        _ => map.span(rva, size),
    };
    if changed.binary_search(&rva).is_ok()
        && let Some(crcs) = c.get_mut(contribution::CRCS)
    {
        crcs.fill(0);
    }
    let (new_section, new_offset) = sections.at(section, start, new);
    put16(c, contribution::SECTION, new_section);
    put32(c, contribution::OFFSET, new_offset);
    put32(c, contribution::SIZE, new_size);
}

/// The DBI stream, rewritten: the age, each module's contribution and
/// stream sizes, the section contributions, and the section map; and the
/// FIXUP stream's number, if it is new.
fn dbi_stream(
    old: &[u8],
    modules: &[ModuleOut],
    sections: &Sections,
    image: &MovedImage<'_>,
    fixup_stream: Option<u16>,
) -> Result<Vec<u8>, RewriteError> {
    let (map, known, changed, age) = (image.map, image.contributions, image.changed, image.age);
    let bad = || RewriteError::Read("DBI stream", truncated());
    let mut out = old.to_vec();
    if out.len() < dbi_header::SIZE {
        return Err(bad());
    }
    put32(&mut out, dbi_header::AGE, age);
    let size = |at: usize| -> Result<usize, RewriteError> {
        usize::try_from(u32_at(old, at).ok_or_else(bad)?).map_err(|_| bad())
    };
    let module_info = size(dbi_header::MODULE_INFO_SIZE)?;
    let contributions = size(dbi_header::CONTRIBUTIONS_SIZE)?;
    let section_map = size(dbi_header::SECTION_MAP_SIZE)?;
    let module_start = dbi_header::SIZE;
    let contributions_start = module_start + module_info;
    let section_map_start = contributions_start + contributions;
    let after_map = section_map_start + section_map;
    if after_map > old.len() {
        return Err(bad());
    }

    // Each module: its contribution, and its stream's sizes.
    const MODULE_HEADER: usize = size_of::<ModInfoHeader>();
    const CONTRIBUTION: usize = offset_of!(ModInfoHeader, section_contrib);
    const SYMBOLS_SIZE: usize = offset_of!(ModInfoHeader, sym_byte_size);
    const C13_SIZE: usize = offset_of!(ModInfoHeader, c13_byte_size);
    let mut at = module_start;
    let mut index = 0;
    while at + MODULE_HEADER <= contributions_start {
        let contribution = at + CONTRIBUTION..at + CONTRIBUTION + size_of::<SectionContrib>();
        move_contribution(&mut out[contribution], sections, map, known, changed);
        if let Some(m) = modules.get(index) {
            put32(&mut out, at + SYMBOLS_SIZE, m.symbols_len);
            put32(&mut out, at + C13_SIZE, m.c13_len);
        }
        // (Its two names, then padding to 4.)
        let mut end = at + MODULE_HEADER;
        for _ in 0..2 {
            let n = old[end..contributions_start]
                .iter()
                .position(|&b| b == 0)
                .ok_or_else(bad)?;
            end += n + 1;
        }
        at = (end + 3) & !3;
        index += 1;
    }

    // The section contributions, moved, and sorted again (stably). (ARM64's
    // rooms for thunks, if placed anew, are replaced last: the stream's
    // size changes.)
    let mut new_contributions: Option<(usize, Vec<u8>)> = None;
    if contributions >= 4 {
        let stride = match u32_at(old, contributions_start) {
            Some(SC_VER60) => size_of::<SectionContrib>(),
            Some(SC_V2) => size_of::<SectionContrib>() + 4,
            _ => 0,
        };
        if stride == 0 {
            return Err(RewriteError::Unsupported(
                "a section contribution version other than V60 and V2",
            ));
        }
        let entries = &mut out[contributions_start + 4..section_map_start];
        let whole = entries.len() / stride * stride;
        // (Which are the old rooms', by their old places.)
        let rooms: Option<Vec<bool>> = image.thunks.as_ref().and_then(|thunks| {
            let rooms: Vec<bool> = entries[..whole]
                .chunks(stride)
                .map(|c| is_room(c, sections, thunks))
                .collect();
            rooms.contains(&true).then_some(rooms)
        });
        for c in entries[..whole].chunks_mut(stride) {
            move_contribution(c, sections, map, known, changed);
        }
        if let (Some(rooms), Some(thunks)) = (rooms, &image.thunks) {
            new_contributions = Some((
                whole,
                rooms_replaced(&entries[..whole], stride, &rooms, sections, thunks),
            ));
        }
        let mut order: Vec<(u16, u32, u32)> = entries[..whole]
            .chunks(stride)
            .enumerate()
            .map(|(i, c)| {
                let i = u32::try_from(i).unwrap_or(u32::MAX);
                (
                    u16_at(c, contribution::SECTION).unwrap_or(0),
                    u32_at(c, contribution::OFFSET).unwrap_or(0),
                    i,
                )
            })
            .collect();
        if !order.is_sorted() {
            order.sort_unstable();
            let moved = entries[..whole].to_vec();
            for (slot, &(_, _, i)) in entries[..whole].chunks_mut(stride).zip(&order) {
                let i = i as usize * stride;
                slot.copy_from_slice(&moved[i..i + stride]);
            }
        }
    }

    // The section map (its two counts, then its entries): each section's
    // length.
    const MAP_HEADER: usize = 4;
    const ENTRY: usize = size_of::<SectionMapEntry>();
    const FRAME: usize = offset_of!(SectionMapEntry, frame);
    const LENGTH: usize = offset_of!(SectionMapEntry, section_length);
    if section_map >= MAP_HEADER {
        let count = usize::from(u16_at(old, section_map_start).unwrap_or(0));
        for i in 0..count {
            let e = section_map_start + MAP_HEADER + ENTRY * i;
            if e + ENTRY > after_map {
                break;
            }
            let frame = u16_at(old, e + FRAME).unwrap_or(0);
            let length = u32_at(old, e + LENGTH).unwrap_or(0);
            if let Some(h) = usize::from(frame)
                .checked_sub(1)
                .filter(|&k| k < sections.old.len())
                .and_then(|k| sections.headers.get(k))
                && length != u32::MAX
            {
                put32(
                    &mut out,
                    e + LENGTH,
                    u32_at(h, SECTION_VIRTUAL_SIZE).unwrap_or(length),
                );
            }
        }
    }

    // The FIXUP stream's number, if it is new.
    if let Some(stream) = fixup_stream {
        let debug_header = size(dbi_header::DEBUG_HEADER_SIZE)?;
        let start = after_map
            + size(dbi_header::SOURCE_INFO_SIZE)?
            + size(dbi_header::TYPE_SERVER_MAP_SIZE)?
            + size(dbi_header::EC_SIZE)?;
        let slot = start + 2 * dbg_stream::FIXUP;
        if slot + 2 > start + debug_header {
            return Err(RewriteError::Unsupported(
                "an optional debug header too short for a FIXUP stream",
            ));
        }
        put16(&mut out, slot, stream);
    }

    // The sections the image gained after its old ones (lowering's
    // overflow): an entry each in the section map, as the old section
    // with the same characteristics has, before the absolute entry.
    let added = sections.headers.len().saturating_sub(sections.old.len());
    if added > 0 {
        let short = || RewriteError::Unsupported("a section map without the image's sections");
        if section_map < 4 {
            return Err(short());
        }
        let count = usize::from(u16_at(old, section_map_start).ok_or_else(bad)?);
        let logical = u16_at(old, section_map_start + 2).ok_or_else(bad)?;
        if 4 + 20 * count > section_map {
            return Err(bad());
        }
        // (From `out`: the lengths are the new ones.)
        let entry = |i: usize| -> [u8; 20] {
            let e = section_map_start + 4 + 20 * i;
            out[e..e + 20].try_into().unwrap_or([0; 20])
        };
        let n = sections.old.len();
        let frame_of = |e: &[u8; 20]| usize::from(u16::from_le_bytes([e[6], e[7]]));
        let mut entries: Vec<[u8; 20]> = (0..count).map(entry).collect();
        let at = entries
            .iter()
            .position(|e| frame_of(e) > n)
            .unwrap_or(entries.len());
        let mut new_entries = Vec::with_capacity(added);
        for (j, h) in sections.headers[n..].iter().enumerate() {
            let characteristics = u32_at(h, 36).unwrap_or(0);
            let like = sections.headers[..n]
                .iter()
                .position(|o| u32_at(o, 36) == Some(characteristics))
                .and_then(|k| entries.iter().find(|e| frame_of(e) == k + 1))
                .ok_or_else(short)?;
            let mut e = *like;
            let frame = u16::try_from(n + j + 1).map_err(|_| RewriteError::TooLarge)?;
            e[6..8].copy_from_slice(&frame.to_le_bytes());
            e[12..16].copy_from_slice(&0u32.to_le_bytes());
            e[16..20].copy_from_slice(&u32_at(h, 8).unwrap_or(0).to_le_bytes());
            new_entries.push(e);
        }
        // (The absolute entry, and any past the sections, after them.)
        for e in &mut entries[at..] {
            let frame = frame_of(e) + added;
            let frame = u16::try_from(frame).map_err(|_| RewriteError::TooLarge)?;
            e[6..8].copy_from_slice(&frame.to_le_bytes());
        }
        entries.splice(at..at, new_entries);
        let more = u16::try_from(added).map_err(|_| RewriteError::TooLarge)?;
        let total = u16::try_from(entries.len()).map_err(|_| RewriteError::TooLarge)?;
        let mut map_bytes = Vec::with_capacity(section_map + 20 * added);
        map_bytes.extend_from_slice(&total.to_le_bytes());
        map_bytes.extend_from_slice(&logical.wrapping_add(more).to_le_bytes());
        for e in &entries {
            map_bytes.extend_from_slice(e);
        }
        // (Anything after the entries, as it was.)
        map_bytes.extend_from_slice(&out[section_map_start + 4 + 20 * count..after_map]);
        let size = u32::try_from(map_bytes.len()).map_err(|_| RewriteError::TooLarge)?;
        out.splice(section_map_start..after_map, map_bytes);
        put32(&mut out, dbi_header::SECTION_MAP_SIZE, size);
    }

    // ARM64's rooms for thunks, placed anew.
    if let Some((whole, entries)) = new_contributions {
        let start = contributions_start + 4;
        let size = u32::try_from(contributions - whole + entries.len())
            .map_err(|_| RewriteError::TooLarge)?;
        out.splice(start..start + whole, entries);
        put32(&mut out, dbi_header::CONTRIBUTIONS_SIZE, size);
    }
    Ok(out)
}

/// Whether the (old) section contribution `c` is an old room's for thunks.
fn is_room(c: &[u8], sections: &Sections, thunks: &Thunks<'_>) -> bool {
    let (Some(section), Some(offset), Some(size)) = (
        u16_at(c, contribution::SECTION),
        u32_at(c, contribution::OFFSET),
        u32_at(c, contribution::SIZE),
    ) else {
        return false;
    };
    sections
        .old_rva(section, offset)
        .is_some_and(|rva| thunks.old_rooms.binary_search(&(rva, size)).is_ok())
}

/// The section contributions `entries` (moved, each `stride` bytes) with
/// the old rooms' for thunks (`rooms`, by index) replaced by the new
/// rooms', sorted (stably) by section and offset. (A new room's
/// contribution is the first old room's but for its place and size, and
/// CRCs of 0.)
fn rooms_replaced(
    entries: &[u8],
    stride: usize,
    rooms: &[bool],
    sections: &Sections,
    thunks: &Thunks<'_>,
) -> Vec<u8> {
    let template = entries
        .chunks(stride)
        .zip(rooms)
        .find(|(_, room)| **room)
        .map(|(c, _)| c.to_vec())
        .unwrap_or_default();
    let mut out: Vec<Vec<u8>> = entries
        .chunks(stride)
        .zip(rooms)
        .filter(|(_, room)| !**room)
        .map(|(c, _)| c.to_vec())
        .collect();
    for &(rva, size) in thunks.rooms {
        let mut c = template.clone();
        let (section, offset) = sections.place(rva);
        put16(&mut c, contribution::SECTION, section);
        put32(&mut c, contribution::OFFSET, offset);
        put32(&mut c, contribution::SIZE, size);
        if let Some(crcs) = c.get_mut(contribution::CRCS) {
            crcs.fill(0);
        }
        out.push(c);
    }
    out.sort_by_key(|c| {
        (
            u16_at(c, contribution::SECTION).unwrap_or(0),
            u32_at(c, contribution::OFFSET).unwrap_or(0),
        )
    });
    out.concat()
}

/// The FPO (16 bytes each) or frame data (32) records `data`, each start
/// (its first word, an RVA) moved, sorted again by it: a record in a
/// function whose code moved in pieces rebuilt over its map
/// ([`move_frames`]).
fn frames(data: &[u8], stride: usize, map: &AddressMap, functions: &[(u32, CodeMap)]) -> Vec<u8> {
    let whole = data.len() / stride * stride;
    let records: Vec<(u32, &[u8])> = data[..whole]
        .chunks(stride)
        .map(|r| (u32_at(r, 0).unwrap_or(0), r))
        .collect();
    let mut out: Vec<u8> = move_frames(&records, map, functions)
        .into_iter()
        .flat_map(|(_, r)| r)
        .collect();
    out.extend_from_slice(&data[whole..]);
    out
}

/// x86's frame records (FPO data's 16 bytes, frame data's 32), each with
/// its start as an old RVA, moved: each one's start moved as a point, but
/// a record in a function whose code moved in pieces is rebuilt over the
/// function's map, a part for each run of code where the old code found
/// it, as each range of that run went ([`rebuild_frames`]); a part but
/// the first has no prolog, and isn't a function's start. The records come
/// back with their new starts, sorted by them (and, at one start, by their
/// old starts, then in their order).
fn move_frames(
    records: &[(u32, &[u8])],
    map: &AddressMap,
    functions: &[(u32, CodeMap)],
) -> Vec<(u32, Vec<u8>)> {
    // The function holding an old RVA, by its index in `functions`.
    let function_of = |rva: u32| -> Option<usize> {
        let k = functions.partition_point(|f| f.0 <= rva).checked_sub(1)?;
        let (start, m) = &functions[k];
        (rva - start < m.old_len()).then_some(k)
    };
    // (new start, old start, order, bytes)
    let mut out: Vec<(u32, u32, usize, Vec<u8>)> = Vec::with_capacity(records.len());
    let mut grouped: HashMap<usize, Vec<usize>> = HashMap::new();
    for (k, &(start, bytes)) in records.iter().enumerate() {
        match function_of(start) {
            Some(f) => grouped.entry(f).or_default().push(k),
            None => {
                let mut r = bytes.to_vec();
                put32(&mut r, 0, map.point(start));
                out.push((map.point(start), start, k, r));
            }
        }
    }
    for (f, members) in grouped {
        let (old, m) = &functions[f];
        let new = map.point(*old);
        let ranges: Vec<FrameRange> = members
            .iter()
            .map(|&k| {
                let (start, bytes) = records[k];
                FrameRange {
                    start: start - old,
                    size: u32_at(bytes, 4).unwrap_or(0),
                }
            })
            .collect();
        for part in rebuild_frames(&ranges, m) {
            let k = members[part.record];
            let (start, bytes) = records[k];
            let mut r = bytes.to_vec();
            let at = new.saturating_add(part.start);
            put32(&mut r, 0, at);
            put32(&mut r, 4, part.size);
            if !part.first {
                if r.len() == 32 {
                    // (FRAMEDATA: cbProlog, and fIsFunctionStart.)
                    r[24..26].fill(0);
                    let flags = u32_at(&r, 28).unwrap_or(0) & !4;
                    put32(&mut r, 28, flags);
                } else if let Some(prolog) = r.get_mut(14) {
                    // (FPO_DATA: cbProlog.)
                    *prolog = 0;
                }
            }
            out.push((at, start, k, r));
        }
    }
    out.sort_by_key(|r| (r.0, r.1, r.2));
    out.into_iter().map(|(at, _, _, r)| (at, r)).collect()
}

/// The publics stream with its address map sorted again by the records'
/// new addresses (`records`: the new symbol records), stably.
fn publics_stream(old: &[u8], records: &[u8]) -> Result<Vec<u8>, RewriteError> {
    let bad = || RewriteError::Read("publics stream", truncated());
    let hash = u32_at(old, offset_of!(PsiHeader, sym_hash_size)).ok_or_else(bad)? as usize;
    let map_size = u32_at(old, offset_of!(PsiHeader, addr_map_size)).ok_or_else(bad)? as usize;
    if u32_at(old, offset_of!(PsiHeader, num_thunks)).ok_or_else(bad)? != 0 {
        return Err(RewriteError::Unsupported(
            "incremental linking's thunks in the publics",
        ));
    }
    let start = size_of::<PsiHeader>().checked_add(hash).ok_or_else(bad)?;
    let end = start.checked_add(map_size).ok_or_else(bad)?;
    let mut out = old.to_vec();
    let entries = out.get_mut(start..end).ok_or_else(bad)?;
    let key = |offset: u32| -> (u16, u32) {
        let o = offset as usize;
        (
            u16_at(records, o + public_field::SECTION).unwrap_or(u16::MAX),
            u32_at(records, o + public_field::OFFSET).unwrap_or(u32::MAX),
        )
    };
    let mut offsets: Vec<u32> = entries
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
        .collect();
    offsets.sort_by_key(|&o| key(o));
    for (slot, o) in entries.as_chunks_mut::<4>().0.iter_mut().zip(offsets) {
        slot.copy_from_slice(&o.to_le_bytes());
    }
    Ok(out)
}

/// The symbol records stream rewritten, how many addresses moved in
/// it, and the publics stream rewritten (if the PDB has one).
struct RecordsAndPublics {
    records: Vec<u8>,
    addresses: usize,
    publics: Option<Vec<u8>>,
}

/// References to module records that moved in their streams
/// (`record_moves`, by module index) in the symbol records `records`,
/// made to follow them.
fn follow_record_moves(records: &mut [u8], record_moves: &[Vec<(u32, u32)>]) {
    let mut at = 0usize;
    while at + 4 <= records.len() {
        let len = usize::from(u16_at(records, at).unwrap_or(0));
        let kind = u16_at(records, at + 2).unwrap_or(0);
        if len < 2 {
            break;
        }
        if matches!(
            kind,
            kind::S_PROCREF | kind::S_LPROCREF | kind::S_DATAREF | kind::S_ANNOTATIONREF
        ) {
            // sumName(4) ibSym(4) imod(2)
            const RECORD_OFFSET: usize = RECORD_HEADER + 4;
            const MODULE: usize = RECORD_OFFSET + 4;
            let module = u16_at(records, at + MODULE).and_then(|m| usize::from(m).checked_sub(1));
            if let (Some(moves), Some(offset)) = (
                module.and_then(|m| record_moves.get(m)),
                u32_at(records, at + RECORD_OFFSET),
            ) && let Ok(k) = moves.binary_search_by_key(&offset, |m| m.0)
            {
                put32(records, at + RECORD_OFFSET, moves[k].1);
            }
        }
        at += 2 + len;
    }
}

/// `old` (a PDB file's bytes), rewritten for its image moved as `image`
/// says (see the module's documentation), on every core.
///
/// # Errors
///
/// [`RewriteError`]: the PDB doesn't read, holds what a rewrite doesn't
/// handle (OMAP, C11 lines, incremental thunks), names other sections than
/// the new headers, or a function's code moved as code can't (its entry
/// not first, or in stretches that change length).
#[allow(clippy::too_many_lines)]
pub fn rewrite(old: &[u8], image: &MovedImage<'_>) -> Result<Rewritten, RewriteError> {
    let mut lap = crate::laps("    PDB rewrite");
    let read = |what: &'static str| move |e| RewriteError::Read(what, e);
    let pdb = turbonop_pdb::Pdb::parse(old).map_err(read("MSF"))?;
    let msf = pdb.msf();
    let dbi = pdb.dbi().map_err(read("DBI stream"))?;
    for (slot, what) in [
        (dbg_stream::OMAP_TO_SRC, "OMAP"),
        (dbg_stream::OMAP_FROM_SRC, "OMAP"),
        (
            dbg_stream::SECTION_HEADERS_ORIG,
            "its image's original sections (OMAP)",
        ),
        (dbg_stream::PDATA, "a copy of its image's .pdata"),
        (dbg_stream::XDATA, "a copy of its image's .xdata"),
        (dbg_stream::EXCEPTION, "an exception data stream"),
    ] {
        if dbi.debug_stream(slot).is_some() {
            return Err(RewriteError::Unsupported(what));
        }
    }

    // The sections, old and new.
    let old_sections = pdb.sections().map_err(read("section headers"))?;
    let (headers, rest) = image.section_headers.as_chunks::<SECTION_HEADER_SIZE>();
    // (Sections the image gained come after its old ones.)
    if !rest.is_empty() || headers.len() < old_sections.len() || headers.is_empty() {
        return Err(RewriteError::Sections);
    }
    let sections = Sections {
        old: old_sections.iter().map(|s| s.0).collect(),
        old_sizes: old_sections.iter().map(|s| s.1).collect(),
        new: headers
            .iter()
            .map(|h| u32_at(h, SECTION_RVA).unwrap_or(0))
            .collect(),
        headers: headers.to_vec(),
    };
    let map = image.map;

    // The modules' streams, in parallel, beside the symbol records and the
    // publics; then the DBI.
    let modules = dbi.modules();
    let publics_index = dbi.publics_stream();
    let module_streams = || {
        turbonop_par::map_balanced(modules, 4, |m| -> Result<ModuleOut, RewriteError> {
            let h = m.header;
            let sizes = (
                h.sym_byte_size.get() as usize,
                h.c11_byte_size.get() as usize,
                h.c13_byte_size.get() as usize,
            );
            let Some(stream) = m.stream() else {
                return Ok(ModuleOut {
                    bytes: None,
                    symbols_len: h.sym_byte_size.get(),
                    c13_len: h.c13_byte_size.get(),
                    record_moves: Vec::new(),
                    functions_rebuilt: 0,
                    blocks_widened: 0,
                    addresses: 0,
                });
            };
            let data = msf.stream(stream).map_err(read("module stream"))?;
            module_stream(
                m.index,
                &data,
                sizes,
                &sections,
                map,
                image.functions,
                image.thunks.as_ref(),
            )
        })
    };
    let records_and_publics = || -> Result<RecordsAndPublics, RewriteError> {
        let mut records = pdb.symbol_records().to_vec();
        let moved = move_records(&mut records, &sections, map, &HashMap::new());
        let publics = if publics_index == u32::from(SN_NIL) {
            None
        } else {
            let old_publics = msf.stream(publics_index).map_err(read("publics stream"))?;
            Some(publics_stream(&old_publics, &records)?)
        };
        Ok(RecordsAndPublics {
            records,
            addresses: moved,
            publics,
        })
    };
    let (rewritten, records_and_publics) = turbonop_par::join(module_streams, records_and_publics);
    let modules_out: Vec<ModuleOut> = rewritten.into_iter().collect::<Result<_, _>>()?;
    let RecordsAndPublics {
        mut records,
        addresses: record_addresses,
        publics,
    } = records_and_publics?;
    lap("module streams, symbol records, and publics");
    let record_moves: Vec<Vec<(u32, u32)>> = modules_out
        .iter()
        .map(|m| {
            let mut v = m.record_moves.clone();
            v.sort_unstable();
            v
        })
        .collect();
    if record_moves.iter().any(|m| !m.is_empty()) {
        follow_record_moves(&mut records, &record_moves);
    }
    let fixup_old = dbi.debug_stream(dbg_stream::FIXUP);
    let stream_count = u32::try_from(msf.stream_count()).map_err(|_| RewriteError::TooLarge)?;
    let fixup_new = match (image.fixups, fixup_old) {
        (Some(_), None) => Some(u16::try_from(stream_count).map_err(|_| RewriteError::TooLarge)?),
        // (Dropped: no stream in the slot.)
        (None, Some(_)) => Some(u16::MAX),
        _ => None,
    };
    let old_dbi = msf
        .stream(turbonop_pdb::stream::DBI)
        .map_err(read("DBI stream"))?;
    let new_dbi = dbi_stream(&old_dbi, &modules_out, &sections, image, fixup_new)?;
    lap("DBI");

    // The other streams with addresses.
    let mut info = msf
        .stream(turbonop_pdb::stream::INFO)
        .map_err(read("info stream"))?
        .into_owned();
    if info.len() < size_of::<InfoHeader>() {
        return Err(RewriteError::Read("info stream", truncated()));
    }
    put32(&mut info, offset_of!(InfoHeader, age), image.age);
    let guid = offset_of!(InfoHeader, guid);
    info[guid..guid + image.guid.len()].copy_from_slice(&image.guid);
    let header_block = pdb
        .info()
        .named_stream("/src/headerblock")
        .map(|s| -> Result<(u32, Vec<u8>), RewriteError> {
            let mut b = msf
                .stream(s)
                .map_err(read("/src/headerblock"))?
                .into_owned();
            put32(&mut b, crate::streams::SOURCE_HEADER_AGE, image.age);
            Ok((s, b))
        })
        .transpose()?;
    let fixup_bytes = image.fixups.map(fixup_stream);
    let section_header_stream = dbi.debug_stream(dbg_stream::SECTION_HEADERS);
    let mut frame_streams: Vec<(u32, Vec<u8>)> = Vec::new();
    for (slot, stride) in [
        (dbg_stream::FPO, FPO_RECORD_SIZE),
        (dbg_stream::NEW_FPO, FRAME_DATA_RECORD_SIZE),
    ] {
        if let Some(s) = dbi.debug_stream(slot) {
            let data = msf.stream(s).map_err(read("FPO or frame data"))?;
            frame_streams.push((s, frames(&data, stride, map, image.functions)));
        }
    }

    // Which streams changed.
    let mut changed: HashMap<u32, &[u8]> = HashMap::new();
    let module_streams: Vec<(u32, &Vec<u8>)> = modules
        .iter()
        .zip(&modules_out)
        .filter_map(|(m, o)| Some((m.stream()?, o.bytes.as_ref()?)))
        .collect();
    // (A module stream is given only if it changed.)
    let module_stream_numbers: std::collections::HashSet<u32> =
        module_streams.iter().map(|m| m.0).collect();
    for (s, b) in &module_streams {
        changed.insert(*s, b);
    }
    changed.insert(turbonop_pdb::stream::DBI, &new_dbi);
    changed.insert(turbonop_pdb::stream::INFO, &info);
    changed.insert(dbi.symbol_records_stream(), &records);
    if let Some(p) = &publics {
        changed.insert(publics_index, p);
    }
    if let Some((s, b)) = &header_block {
        changed.insert(*s, b);
    }
    if let Some(s) = section_header_stream {
        changed.insert(s, image.section_headers);
    }
    match (fixup_old, &fixup_bytes) {
        (Some(s), Some(b)) => {
            changed.insert(s, b);
        }
        (Some(s), None) => {
            changed.insert(s, &[]);
        }
        _ => {}
    }
    for (s, b) in &frame_streams {
        changed.insert(*s, b);
    }
    let mut streams: Vec<NewStream<'_>> = Vec::with_capacity(stream_count as usize + 1);
    let (mut written, mut kept) = (0, 0);
    for i in 0..stream_count {
        if i == 0 {
            // The directory before last: dead, so dropped.
            streams.push(NewStream::Fresh(Vec::new()));
            if msf.stream_size(0).is_some_and(|n| n != 0) {
                written += 1;
            } else {
                kept += 1;
            }
            continue;
        }
        let same = |b: &[u8]| {
            !module_stream_numbers.contains(&i) && msf.stream(i).is_ok_and(|old| *old == *b)
        };
        match changed.get(&i) {
            Some(b) if !same(b) => {
                streams.push(NewStream::Replace {
                    old: i,
                    pieces: vec![b],
                });
                written += 1;
            }
            _ => {
                streams.push(NewStream::Keep(i));
                kept += 1;
            }
        }
    }
    if let (Some(_), None, Some(b)) = (fixup_new, fixup_old, &fixup_bytes) {
        streams.push(NewStream::Fresh(vec![b]));
        written += 1;
    }
    lap("the other streams, and which changed");
    let (pdb_out, _) = msf::compact(old, &streams).map_err(RewriteError::Msf)?;
    lap("the file");
    Ok(Rewritten {
        pdb: pdb_out,
        streams_written: written,
        streams_kept: kept,
        functions_rebuilt: modules_out.iter().map(|m| m.functions_rebuilt).sum(),
        blocks_widened: modules_out.iter().map(|m| m.blocks_widened).sum(),
        addresses: modules_out.iter().map(|m| m.addresses).sum::<usize>() + record_addresses,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An `S_GPROC32` of code `len` bytes long at `offset` in section 1,
    /// and its `S_END`.
    fn procedure(offset: u32, len: u32) -> Vec<u8> {
        // pParent pEnd pNext len dbgStart dbgEnd type off seg flags, name
        let mut body = vec![0u8; 35];
        put32(&mut body, procedure_field::LEN, len);
        put32(&mut body, procedure_field::OFFSET, offset);
        put16(&mut body, procedure_field::SECTION, 1);
        body.extend_from_slice(b"f\0\0");
        let mut out = u16::try_from(2 + body.len())
            .unwrap()
            .to_le_bytes()
            .to_vec();
        out.extend_from_slice(&kind::S_GPROC32.to_le_bytes());
        out.extend_from_slice(&body);
        out.extend_from_slice(&[2, 0, 0x06, 0]);
        out
    }

    /// A procedure whose code is said to run past 4 GB, beside one moved
    /// in pieces: its addresses are told apart from the other's without
    /// a panic.
    #[test]
    fn a_procedure_past_4_gb_is_no_panic() {
        let mut data = 4u32.to_le_bytes().to_vec();
        data.extend_from_slice(&procedure(0, 0x20));
        data.extend_from_slice(&procedure(0x1000, u32::MAX - 0x1800));
        let sections = Sections {
            old: vec![0x1000],
            old_sizes: vec![0x1000],
            new: vec![0x1000],
            headers: vec![[0; SECTION_HEADER_SIZE]],
        };
        let map = AddressMap::new(vec![Stretch {
            old: 0x1000,
            new: 0x1000,
            old_len: u32::MAX - 0x1000,
            new_len: u32::MAX - 0x1000,
        }])
        .unwrap();
        let pieces = vec![
            Piece {
                old_start: 0,
                new_start: 0,
                len: 0x10,
            },
            Piece {
                old_start: 0x10,
                new_start: 0x20,
                len: 0x10,
            },
        ];
        let functions = [(0x1000, CodeMap::new(0x20, 0x30, pieces).unwrap())];
        let out = module_stream(
            0,
            &data,
            (data.len(), 0, 0),
            &sections,
            &map,
            &functions,
            None,
        )
        .expect("rewritten");
        assert_eq!(out.functions_rebuilt, 1);
    }

    /// A frame data record: start, size, prolog, flags (the rest 0).
    fn frame_data(start: u32, size: u32, prolog: u16, flags: u32) -> Vec<u8> {
        let mut r = vec![0u8; 32];
        r[..4].copy_from_slice(&start.to_le_bytes());
        r[4..8].copy_from_slice(&size.to_le_bytes());
        r[24..26].copy_from_slice(&prolog.to_le_bytes());
        r[28..32].copy_from_slice(&flags.to_le_bytes());
        r
    }

    /// Old code at 0x1000: entry `0..0x10`, then `0x10..0x20`, then
    /// `0x20..0x30`; new, at 0x2000: entry, the last piece, 2 inserted
    /// bytes, the middle piece.
    fn moved() -> (AddressMap, Vec<(u32, CodeMap)>) {
        let piece = |old_start, new_start, len| Piece {
            old_start,
            new_start,
            len,
        };
        let code = CodeMap::new(
            0x30,
            0x32,
            vec![
                piece(0, 0, 0x10),
                piece(0x10, 0x22, 0x10),
                piece(0x20, 0x10, 0x10),
            ],
        )
        .unwrap();
        let map = AddressMap::new(vec![Stretch {
            old: 0x1000,
            new: 0x2000,
            old_len: 0x30,
            new_len: 0x32,
        }])
        .unwrap();
        (map, vec![(0x1000, code)])
    }

    #[test]
    fn frame_records_of_a_function_moved_in_pieces_are_rebuilt() {
        let (map, functions) = moved();
        // The function's record (a 3-byte prolog, the function-start
        // flag), and a block's in the middle and last pieces.
        let function = frame_data(0x1000, 0x30, 3, 4);
        let block = frame_data(0x1018, 0x10, 0, 0);
        let records = [(0x1000, &function[..]), (0x1018, &block[..])];
        let out = move_frames(&records, &map, &functions);
        let got: Vec<(u32, u32, u16, u32)> = out
            .iter()
            .map(|(at, r)| {
                (
                    *at,
                    u32_at(r, 4).unwrap(),
                    u16::from_le_bytes([r[24], r[25]]),
                    u32_at(r, 28).unwrap(),
                )
            })
            .collect();
        assert_eq!(
            got,
            vec![
                // (The function's from its entry to the block; the
                // block's 0x20..0x28, now at 0x10; the function's after
                // the block with the inserted jump and its 0x10..0x18; the
                // block's start, now at 0x2a.)
                (0x2000, 0x10, 3, 4),
                (0x2010, 8, 0, 0),
                (0x2018, 0x12, 0, 0),
                (0x202a, 8, 0, 0),
            ]
        );
        for (at, r) in &out {
            assert_eq!(u32_at(r, 0), Some(*at));
        }
    }

    #[test]
    fn an_fpo_record_but_its_first_part_has_no_prolog() {
        let (map, functions) = moved();
        let mut fpo = [0u8; 16];
        fpo[..4].copy_from_slice(&0x1000u32.to_le_bytes());
        fpo[4..8].copy_from_slice(&0x30u32.to_le_bytes());
        fpo[14] = 3;
        let out = move_frames(&[(0x1000, &fpo[..])], &map, &functions);
        let got: Vec<(u32, u8)> = out.iter().map(|(at, r)| (*at, r[14])).collect();
        // (Its whole code: the entry's piece, then the rest, as one.)
        assert_eq!(got, vec![(0x2000, 3)]);
        assert_eq!(u32_at(&out[0].1, 4), Some(0x32));
    }

    #[test]
    fn a_record_outside_the_functions_moves_as_a_point() {
        let (map, functions) = moved();
        let record = frame_data(0x1004, 4, 1, 0);
        // (No function holds it: the map moves its start.)
        let out = move_frames(&[(0x1004, &record[..])], &map, &[]);
        assert_eq!(out[0].0, 0x2004);
        assert_eq!(u32_at(&out[0].1, 4), Some(4));
        let _ = functions;
    }
}

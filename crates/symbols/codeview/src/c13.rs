//! C13 debug subsections (`DEBUG_S_*`), read into editable forms and
//! written back byte for byte.
//!
//! A COFF object's `.debug$S` is [`CV_SIGNATURE_C13`] and then
//! subsections, each a kind, a length, the contents, and zeros to the next
//! multiple of 4 ([`subsections`], [`push_subsection`]). A PDB module
//! stream's C13 part is the same subsections without the signature.
//! Before C13, a `.debug$S` held symbol records directly after its
//! signature ([`CV_SIGNATURE_C7`], [`CV_SIGNATURE_C11`]); `link.exe` still
//! writes import libraries' descriptor objects so ([`read_debug_s`]).
//!
//! [`Contents`] reads every kind cvinfo.h defines: symbols, lines, the
//! string table, file checksums, frame data, inlinee lines (both
//! signatures), cross-scope imports and exports, IL lines, the function
//! and type metadata-token maps, merged assembly input, and COFF symbol
//! RVAs. Others, and kinds marked `DEBUG_S_IGNORE`, are kept as their
//! bytes. [`fields`] finds where each kind refers outside itself: type and
//! id indices, addresses, string-table and file-checksum offsets (the same
//! [`Field`]s as symbol records').

mod files;
mod frames;
mod inlinees;
mod line_blocks;
mod references;

use crate::lines::subsection;
use crate::lines::{CV_LINES_HAVE_COLUMNS, FileChecksum, LinesHeader};
use crate::symbol_refs::{self, Field, FieldError};
use crate::symbols::SymbolRecord;
use turbonop_core::Reader;

pub use files::{StringTableBuilder, file_checksums, push_file_checksum, strings};
use frames::{FRAME_FUNC_OFFSET, FRAME_SIZE};
pub use frames::{Frame, FrameData};
pub use inlinees::{
    CV_INLINEE_SOURCE_LINE_SIGNATURE, CV_INLINEE_SOURCE_LINE_SIGNATURE_EX, InlineeLines,
    InlineeSource,
};
use line_blocks::line_block_size;
pub use line_blocks::{LineBlock, Lines};
use references::write_pairs;
pub use references::{
    CrossScopeImport, MergedAssembly, TokenMap, cross_scope_imports, merged_assemblies, pairs,
    write_cross_scope_imports, write_merged_assemblies,
};

/// What `.debug$S` and `.debug$T` start with: C13 CodeView.
pub const CV_SIGNATURE_C13: u32 = 4;
/// A `.debug$S` of symbol records, without subsections (C7).
pub const CV_SIGNATURE_C7: u32 = 1;
/// A `.debug$S` of symbol records, without subsections (C11).
pub const CV_SIGNATURE_C11: u32 = 2;

/// Why subsections could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The data ends inside something: a subsection of `kind` (`u32::MAX`
    /// for the subsections' framing), at `at` in its contents.
    Truncated {
        /// The subsection's kind.
        kind: u32,
        /// Where, in its contents.
        at: usize,
    },
    /// A value the format doesn't allow: a signature, padding that isn't
    /// zero, bytes past a subsection's last entry, a count that doesn't
    /// fit.
    Malformed {
        /// The subsection's kind.
        kind: u32,
        /// Where, in its contents.
        at: usize,
    },
    /// A symbol record's fields: at `at` in its symbols subsection.
    Symbol {
        /// Where the record starts, in the subsection's contents.
        at: usize,
        /// What was wrong with it.
        error: FieldError,
    },
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Truncated { kind, at } => {
                write!(f, "subsection {kind:#x} truncated at {at:#x}")
            }
            Error::Malformed { kind, at } => {
                write!(f, "subsection {kind:#x} malformed at {at:#x}")
            }
            Error::Symbol { at, error } => write!(f, "symbol at {at:#x}: {error}"),
        }
    }
}

/// The kind used in errors about the framing of subsections.
pub(crate) const FRAMING: u32 = u32::MAX;

/// One subsection: its kind and its contents (without the padding after
/// them).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Subsection<'a> {
    /// `DEBUG_S_*`, with `DEBUG_S_IGNORE` if it is set.
    pub kind: u32,
    /// The contents.
    pub data: &'a [u8],
}

/// How many zeros pad contents of `len` bytes to 4.
pub(crate) fn padding(len: usize) -> usize {
    len.wrapping_neg() & 3
}

/// The subsections of `c13` (a `.debug$S` after its signature, or a PDB
/// module stream's C13 part). Each must be padded to 4 bytes with zeros,
/// the last too.
pub fn subsections(c13: &[u8]) -> Result<Vec<Subsection<'_>>, Error> {
    let mut r = Reader::new(c13);
    let mut out = Vec::new();
    while !r.is_empty() {
        let at = r.position();
        let truncated = Error::Truncated { kind: FRAMING, at };
        let kind = r.u32_le().map_err(|_| truncated)?;
        let len = r.u32_le().map_err(|_| truncated)? as usize;
        let data = r.bytes(len).map_err(|_| Error::Truncated {
            kind,
            at: r.remaining().len(),
        })?;
        let pad_at = r.position();
        let pad = r.bytes(padding(len)).map_err(|_| Error::Truncated {
            kind: FRAMING,
            at: pad_at,
        })?;
        if pad.iter().any(|&b| b != 0) {
            return Err(Error::Malformed {
                kind: FRAMING,
                at: pad_at,
            });
        }
        out.push(Subsection { kind, data });
    }
    Ok(out)
}

/// The subsections of a `.debug$S` section (its [`CV_SIGNATURE_C13`]
/// first).
pub fn section_subsections(section: &[u8]) -> Result<Vec<Subsection<'_>>, Error> {
    let malformed = Error::Malformed {
        kind: FRAMING,
        at: 0,
    };
    let signature = section.get(..4).ok_or(Error::Truncated {
        kind: FRAMING,
        at: 0,
    })?;
    if signature != CV_SIGNATURE_C13.to_le_bytes() {
        return Err(malformed);
    }
    subsections(&section[4..])
}

/// A `.debug$S` section's contents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DebugS<'a> {
    /// C13: subsections.
    C13(Vec<Subsection<'a>>),
    /// C7 or C11 (its signature): symbol records, directly.
    Symbols(u32, Vec<SymbolRecord<'a>>),
}

/// Reads a `.debug$S` section: C13 subsections, or the symbol records of
/// an older signature.
pub fn read_debug_s(section: &[u8]) -> Result<DebugS<'_>, Error> {
    let signature = section
        .get(..4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or(Error::Truncated {
            kind: FRAMING,
            at: 0,
        })?;
    match signature {
        CV_SIGNATURE_C13 => subsections(&section[4..]).map(DebugS::C13),
        CV_SIGNATURE_C7 | CV_SIGNATURE_C11 => {
            symbol_records(&section[4..]).map(|r| DebugS::Symbols(signature, r))
        }
        _ => Err(Error::Malformed {
            kind: FRAMING,
            at: 0,
        }),
    }
}

/// Appends a `.debug$S` section: its signature, then its subsections or
/// records.
pub fn write_debug_s(d: &DebugS<'_>, out: &mut Vec<u8>) {
    match d {
        DebugS::C13(subs) => {
            out.extend_from_slice(&CV_SIGNATURE_C13.to_le_bytes());
            for s in subs {
                push_subsection(out, s.kind, s.data);
            }
        }
        DebugS::Symbols(signature, records) => {
            out.extend_from_slice(&signature.to_le_bytes());
            Contents::Symbols(records.clone()).write(out);
        }
    }
}

/// Appends a subsection: its kind, length, contents, and zeros to 4 bytes
/// (from the subsection's start, which must itself be at a multiple of 4).
pub fn push_subsection(out: &mut Vec<u8>, kind: u32, data: &[u8]) {
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
    out.resize(out.len() + padding(data.len()), 0);
}

/// Reads a symbols subsection's contents: its records, each at its offset
/// in them. Bytes after the last record are an error.
pub fn symbol_records(data: &[u8]) -> Result<Vec<SymbolRecord<'_>>, Error> {
    let kind = subsection::DEBUG_S_SYMBOLS;
    let mut out = Vec::new();
    let mut at = 0;
    while at < data.len() {
        let truncated = Error::Truncated { kind, at };
        let len = data
            .get(at..at + 2)
            .map(|b| usize::from(u16::from_le_bytes([b[0], b[1]])))
            .ok_or(truncated)?;
        if len < 2 {
            return Err(Error::Malformed { kind, at });
        }
        let body = data.get(at + 2..at + 2 + len).ok_or(truncated)?;
        out.push(SymbolRecord {
            offset: at as u32,
            kind: u16::from_le_bytes([body[0], body[1]]),
            data: &body[2..],
        });
        at += 2 + len;
    }
    Ok(out)
}

/// A subsection's contents, read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Contents<'a> {
    /// `DEBUG_S_SYMBOLS`: symbol records (written back unpadded, as they
    /// were: each record's padding is part of its body).
    Symbols(Vec<SymbolRecord<'a>>),
    /// `DEBUG_S_LINES`.
    Lines(Lines),
    /// `DEBUG_S_IL_LINES`: laid out as lines.
    IlLines(Lines),
    /// `DEBUG_S_STRINGTABLE`: zero-terminated strings, by offset.
    StringTable(&'a [u8]),
    /// `DEBUG_S_FILECHKSMS`.
    FileChecksums(Vec<FileChecksum<'a>>),
    /// `DEBUG_S_FRAMEDATA`.
    FrameData(FrameData),
    /// `DEBUG_S_INLINEELINES`.
    InlineeLines(InlineeLines),
    /// `DEBUG_S_CROSSSCOPEIMPORTS`.
    CrossScopeImports(Vec<CrossScopeImport>),
    /// `DEBUG_S_CROSSSCOPEEXPORTS`: (local id, global id) pairs.
    CrossScopeExports(Vec<(u32, u32)>),
    /// `DEBUG_S_FUNC_MDTOKEN_MAP`.
    FuncTokenMap(TokenMap<'a>),
    /// `DEBUG_S_TYPE_MDTOKEN_MAP`.
    TypeTokenMap(TokenMap<'a>),
    /// `DEBUG_S_MERGED_ASSEMBLYINPUT`.
    MergedAssemblyInput(Vec<MergedAssembly<'a>>),
    /// `DEBUG_S_COFF_SYMBOL_RVA`: RVAs (LLVM's reading: undocumented in
    /// cvinfo.h).
    CoffSymbolRva(Vec<u32>),
    /// Any other kind, or one marked `DEBUG_S_IGNORE`: its bytes.
    Other(&'a [u8]),
}

impl<'a> Contents<'a> {
    /// Reads the contents of a subsection of `kind`.
    pub fn parse(kind: u32, data: &'a [u8]) -> Result<Self, Error> {
        Ok(match kind {
            subsection::DEBUG_S_SYMBOLS => Contents::Symbols(symbol_records(data)?),
            subsection::DEBUG_S_LINES => Contents::Lines(Lines::parse(data)?),
            subsection::DEBUG_S_IL_LINES => {
                Contents::IlLines(Lines::parse(data).map_err(|e| match e {
                    Error::Truncated { at, .. } => Error::Truncated { kind, at },
                    Error::Malformed { at, .. } => Error::Malformed { kind, at },
                    e => e,
                })?)
            }
            subsection::DEBUG_S_STRINGTABLE => Contents::StringTable(data),
            subsection::DEBUG_S_FILECHKSMS => {
                Contents::FileChecksums(file_checksums(data)?.into_iter().map(|(_, c)| c).collect())
            }
            subsection::DEBUG_S_FRAMEDATA => Contents::FrameData(FrameData::parse(data)?),
            subsection::DEBUG_S_INLINEELINES => Contents::InlineeLines(InlineeLines::parse(data)?),
            subsection::DEBUG_S_CROSSSCOPEIMPORTS => {
                Contents::CrossScopeImports(cross_scope_imports(data)?)
            }
            subsection::DEBUG_S_CROSSSCOPEEXPORTS => {
                Contents::CrossScopeExports(pairs(kind, data)?)
            }
            subsection::DEBUG_S_FUNC_MDTOKEN_MAP => {
                Contents::FuncTokenMap(TokenMap::parse(kind, data)?)
            }
            subsection::DEBUG_S_TYPE_MDTOKEN_MAP => {
                Contents::TypeTokenMap(TokenMap::parse(kind, data)?)
            }
            subsection::DEBUG_S_MERGED_ASSEMBLYINPUT => {
                Contents::MergedAssemblyInput(merged_assemblies(data)?)
            }
            subsection::DEBUG_S_COFF_SYMBOL_RVA => {
                if !data.len().is_multiple_of(4) {
                    return Err(Error::Malformed {
                        kind,
                        at: data.len() / 4 * 4,
                    });
                }
                Contents::CoffSymbolRva(
                    data.as_chunks::<4>()
                        .0
                        .iter()
                        .map(|&c| u32::from_le_bytes(c))
                        .collect(),
                )
            }
            _ => Contents::Other(data),
        })
    }

    /// Appends the contents (without the subsection's header or padding).
    pub fn write(&self, out: &mut Vec<u8>) {
        match self {
            Contents::Symbols(records) => {
                for r in records {
                    // (A record read is never too long to write.)
                    let _ = crate::write::push_symbol(out, r.kind, r.data, 1);
                }
            }
            Contents::Lines(l) | Contents::IlLines(l) => l.write(out),
            Contents::StringTable(b) | Contents::Other(b) => out.extend_from_slice(b),
            Contents::FileChecksums(entries) => {
                for e in entries {
                    push_file_checksum(out, e);
                }
            }
            Contents::FrameData(f) => f.write(out),
            Contents::InlineeLines(i) => i.write(out),
            Contents::CrossScopeImports(i) => write_cross_scope_imports(i, out),
            Contents::CrossScopeExports(p) => write_pairs(p, out),
            Contents::FuncTokenMap(m) | Contents::TypeTokenMap(m) => m.write(out),
            Contents::MergedAssemblyInput(m) => write_merged_assemblies(m, out),
            Contents::CoffSymbolRva(rvas) => {
                for r in rvas {
                    out.extend_from_slice(&r.to_le_bytes());
                }
            }
        }
    }
}

/// Calls `visit` with each field of a subsection of `kind` whose contents
/// are `data`, at its offset in them: for symbols, each record's
/// [`symbol_refs`] fields; for lines, the code's address and each block's
/// file; for file checksums, each file's name; for inlinee lines, each
/// function's id and files; for frame data, its base ([`Field::Rva`]) and
/// each frame's program; for cross-scope imports, each module's name, and
/// for exports each local id. Other kinds have none (token maps hold
/// tokens and offsets this doesn't know the meaning of; the string table,
/// merged assembly input, and COFF symbol RVAs refer to nothing).
pub fn fields(kind: u32, data: &[u8], mut visit: impl FnMut(Field)) -> Result<(), Error> {
    let at = |v: usize| v as u32;
    match kind {
        subsection::DEBUG_S_SYMBOLS => {
            for r in symbol_records(data)? {
                let base = r.offset + 4;
                symbol_refs::fields(r.kind, r.data, |f| visit(f.shifted(base))).map_err(
                    |error| Error::Symbol {
                        at: r.offset as usize,
                        error,
                    },
                )?;
            }
        }
        subsection::DEBUG_S_LINES | subsection::DEBUG_S_IL_LINES => {
            let lines = Lines::parse(data)?;
            visit(Field::Address {
                offset: core::mem::offset_of!(LinesHeader, offset) as u32,
                section: core::mem::offset_of!(LinesHeader, segment) as u32,
            });
            let columns = lines.flags & CV_LINES_HAVE_COLUMNS != 0;
            let mut pos = size_of::<LinesHeader>();
            for b in &lines.blocks {
                visit(Field::Checksum(at(pos)));
                pos += line_block_size(b.lines.len(), columns);
            }
        }
        subsection::DEBUG_S_FILECHKSMS => {
            for (offset, _) in file_checksums(data)? {
                visit(Field::String(offset));
            }
        }
        subsection::DEBUG_S_INLINEELINES => {
            let lines = InlineeLines::parse(data)?;
            let mut pos = 4;
            for e in &lines.entries {
                visit(Field::Id(at(pos)));
                visit(Field::Checksum(at(pos + 4)));
                pos += 12;
                if lines.extended {
                    pos += 4;
                    for _ in &e.extra_files {
                        visit(Field::Checksum(at(pos)));
                        pos += 4;
                    }
                }
            }
        }
        subsection::DEBUG_S_FRAMEDATA => {
            let f = FrameData::parse(data)?;
            let mut pos = 0;
            if f.base.is_some() {
                visit(Field::Rva(0));
                pos = 4;
            }
            for _ in &f.frames {
                visit(Field::String(at(pos + FRAME_FUNC_OFFSET)));
                pos += FRAME_SIZE;
            }
        }
        subsection::DEBUG_S_CROSSSCOPEIMPORTS => {
            let mut pos = 0;
            for i in cross_scope_imports(data)? {
                visit(Field::String(at(pos)));
                pos += 8 + 4 * i.ids.len();
            }
        }
        subsection::DEBUG_S_CROSSSCOPEEXPORTS => {
            for i in 0..pairs(kind, data)?.len() {
                visit(Field::Id(at(8 * i)));
            }
        }
        _ => {
            // (Checked as they are read, for the same errors.)
            Contents::parse(kind, data)?;
        }
    }
    Ok(())
}

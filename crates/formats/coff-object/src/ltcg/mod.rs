//! Visual C++ link-time code generation objects (`cl /GL`): an anonymous
//! object header (version 1, class ID [`LTCG_CLASS_ID`]) around a COFF object
//! whose sections hold the compiler's intermediate language, which
//! `link /LTCG` hands to the back end (the c2.dll that `.drectve` names).
//!
//! The IL is undocumented. What is read here was worked out from objects
//! MSVC 14.5x writes (small sources varied one thing at a time, and some
//! four hundred objects built from this repository's test sources for
//! x64, x86, and ARM64), and checked against what the tools show of them
//! (lib.exe's symbol index, the sources' SHA-256 digests, the CodeView
//! records' framing) and against the sections' agreement with one
//! another. The format, field by field with the evidence for each, is in
//! docs/ltcg-il.md.
//!
//! - `.drectve`: `-compiler:"<path of c2.dll>"`.
//! - `.cil$fg`: the back end's command line (a count, then strings).
//! - `.cil$gl` ([`Globals`]): the global symbol table, a header and then
//!   records one after another, each led by a tag: source files,
//!   sections, namespaces, named types, attributes, constants, variables,
//!   functions (declared, and with a body), and last the linker
//!   directives. Every record is walked in turn.
//! - `.cil$ex` ([`IlUnits`]): each function's IL, one unit after another
//!   (the bytecode itself is not decoded).
//! - `.cil$sy` ([`Locals`]): each function's scopes and local symbols, a
//!   stream per IL unit, in the same order.
//! - `.cil$in` ([`Initializers`]): the variables' initial values.
//! - `.cil$db` ([`Types`]): the CodeView type and id records (a header,
//!   then records each framed by a tag and a compressed length).

use alloc::vec::Vec;
use core::mem::offset_of;
use turbonop_coff::raw::{
    AnonymousHeader, FileHeader, NAME_SIZE, SYMBOL_SIZE, SectionHeader, Symbol, name_field_text,
    symbol_name_offset,
};
use turbonop_coff::{ANONYMOUS_SIGNATURE, LTCG_CLASS_ID, Machine};
use turbonop_core::{Error, ErrorKind, Result, u16_le_at, u32_le_at};

mod code;
mod globals;
mod init;
mod locals;

pub use code::IlUnits;
pub use globals::*;
pub use init::{InitItem, Initializer, Initializers};
pub use locals::{FunctionLocals, Local, LocalItem, LocalKind, Locals, Scope};

/// The IL object's sections' names.
pub mod stream_name {
    /// The linker directives: the back end to load.
    pub const DIRECTIVES: &[u8] = b".drectve";
    /// The back end's command line.
    pub const BACKEND_ARGS: &[u8] = b".cil$fg";
    /// The global symbol table ([`super::Globals`]).
    pub const GLOBALS: &[u8] = b".cil$gl";
    /// The functions' IL ([`super::IlUnits`]).
    pub const IL: &[u8] = b".cil$ex";
    /// The functions' scopes and local symbols ([`super::Locals`]).
    pub const LOCALS: &[u8] = b".cil$sy";
    /// The variables' initial values ([`super::Initializers`]).
    pub const INITIALIZERS: &[u8] = b".cil$in";
    /// The CodeView type and id records ([`super::Types`]).
    pub const TYPES: &[u8] = b".cil$db";
}

/// The size of `.cil$fg`'s argument count, which leads it.
const BACKEND_ARG_COUNT_SIZE: usize = size_of::<u32>();

/// The size of the anonymous object header (version 1).
pub const HEADER_SIZE: usize = size_of::<AnonymousHeader>();

/// The size of the IL object's file header.
const FILE_HEADER_SIZE: usize = size_of::<FileHeader>();
/// The size of one of the IL object's section headers.
const SECTION_HEADER_SIZE: usize = size_of::<SectionHeader>();

/// A section of the IL object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stream<'data> {
    /// The section's name.
    pub name: &'data [u8],
    /// Its offset in the file.
    pub offset: u64,
    /// Its bytes.
    pub data: &'data [u8],
}

/// One of the IL object's COFF symbols (`@comp.id`, `@feat.00`, and its
/// sections').
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoffSymbol<'data> {
    /// Its name.
    pub name: &'data [u8],
    /// `Value`.
    pub value: u32,
    /// `SectionNumber`.
    pub section: i16,
    /// `StorageClass`.
    pub storage_class: u8,
}

/// An LTCG object.
#[derive(Clone, Debug)]
pub struct LtcgObject<'data> {
    /// The anonymous header's version (1).
    pub version: u16,
    /// The machine the code is for.
    pub machine: Machine,
    /// `TimeDateStamp`.
    pub time_date_stamp: u32,
    /// [`LTCG_CLASS_ID`].
    pub class_id: [u8; 16],
    /// The size of what follows the header (the IL object).
    pub size_of_data: u32,
    /// The IL object's file header's machine field, which is not a
    /// machine (0x0C13 from MSVC 14.5x): the IL's version, it seems.
    pub il_version: u16,
    /// The IL object's size of optional header and section headers' end:
    /// where its first section's data may start (its headers' extent).
    pub headers_end: usize,
    /// Where the IL object's COFF symbol table starts, and its size with
    /// its string table (offsets in the file).
    pub symbol_table: (u64, u64),
    streams: Vec<Stream<'data>>,
    symbols: Vec<CoffSymbol<'data>>,
}

impl<'data> LtcgObject<'data> {
    /// Whether `data` starts with an LTCG object's header.
    pub fn is_ltcg(data: &[u8]) -> bool {
        const CLASS_ID: usize = offset_of!(AnonymousHeader, class_id);
        data.len() >= HEADER_SIZE
            && data.starts_with(&ANONYMOUS_SIGNATURE)
            && u16_le_at(data, offset_of!(AnonymousHeader, version)) == Some(1)
            && data[CLASS_ID..CLASS_ID + LTCG_CLASS_ID.len()] == LTCG_CLASS_ID
    }

    /// Reads an LTCG object's header, the IL object's section table, and
    /// its COFF symbols; the IL itself is read on demand.
    pub fn parse(data: &'data [u8]) -> Result<Self> {
        if !Self::is_ltcg(data) {
            return Err(Error::new(ErrorKind::BadMagic, 0, "LTCG object header"));
        }
        let truncated =
            |at: usize, what: &'static str| Error::new(ErrorKind::Truncated, at as u64, what);
        let size_of_data = u32_le_at(data, offset_of!(AnonymousHeader, size_of_data)).unwrap_or(0);
        let end = HEADER_SIZE
            .saturating_add(usize::try_from(size_of_data).unwrap_or(usize::MAX))
            .min(data.len());
        let il = &data[HEADER_SIZE..end];
        let truncated_header = || truncated(HEADER_SIZE, "IL object header");
        const MACHINE: usize = offset_of!(FileHeader, machine);
        const SECTIONS: usize = offset_of!(FileHeader, number_of_sections);
        const SYMBOL_TABLE: usize = offset_of!(FileHeader, pointer_to_symbol_table);
        const SYMBOLS: usize = offset_of!(FileHeader, number_of_symbols);
        const OPTIONAL: usize = offset_of!(FileHeader, size_of_optional_header);
        let il_version = u16_le_at(il, MACHINE).ok_or_else(truncated_header)?;
        let count = usize::from(u16_le_at(il, SECTIONS).ok_or_else(truncated_header)?);
        let symbols_at = u32_le_at(il, SYMBOL_TABLE).ok_or_else(truncated_header)? as usize;
        let symbol_count = u32_le_at(il, SYMBOLS).ok_or_else(truncated_header)? as usize;
        let optional = usize::from(u16_le_at(il, OPTIONAL).unwrap_or(0));
        let strings_at = symbols_at.saturating_add(symbol_count.saturating_mul(SYMBOL_SIZE));
        let string = |offset: usize| -> &'data [u8] {
            let text = il.get(strings_at.saturating_add(offset)..).unwrap_or(&[]);
            &text[..text.iter().position(|&b| b == 0).unwrap_or(text.len())]
        };
        let short = |raw: &'data [u8]| -> &'data [u8] {
            match symbol_name_offset(raw) {
                Some(offset) => string(offset as usize),
                None => name_field_text(raw),
            }
        };
        let mut streams = Vec::with_capacity(count);
        for index in 0..count {
            let at = FILE_HEADER_SIZE + optional + index * SECTION_HEADER_SIZE;
            let header = il
                .get(at..at + SECTION_HEADER_SIZE)
                .ok_or(truncated(HEADER_SIZE + at, "IL section headers"))?;
            let raw_name = &header[..NAME_SIZE];
            let name = if raw_name[0] == b'/' {
                // ("/<offset>": a long name in the string table.)
                core::str::from_utf8(&raw_name[1..])
                    .ok()
                    .and_then(|text| text.trim_end_matches('\0').parse::<usize>().ok())
                    .map_or(raw_name, &string)
            } else {
                name_field_text(raw_name)
            };
            let size = u32_le_at(header, offset_of!(SectionHeader, size_of_raw_data)).unwrap_or(0)
                as usize;
            let ptr = u32_le_at(header, offset_of!(SectionHeader, pointer_to_raw_data)).unwrap_or(0)
                as usize;
            let body = il.get(ptr..ptr.saturating_add(size)).ok_or_else(|| {
                Error::new(
                    ErrorKind::Truncated,
                    HEADER_SIZE as u64 + ptr as u64,
                    "IL section",
                )
            })?;
            streams.push(Stream {
                name,
                offset: (HEADER_SIZE + ptr) as u64,
                data: body,
            });
        }
        let mut symbols = Vec::new();
        let mut index = 0;
        while index < symbol_count {
            let Some(at) = index
                .checked_mul(SYMBOL_SIZE)
                .and_then(|offset| offset.checked_add(symbols_at))
            else {
                break;
            };
            let Some(record) = il.get(at..at.saturating_add(SYMBOL_SIZE)) else {
                break;
            };
            const SECTION_NUMBER: usize = offset_of!(Symbol, section_number);
            symbols.push(CoffSymbol {
                name: short(&record[..NAME_SIZE]),
                value: u32_le_at(record, offset_of!(Symbol, value)).unwrap_or(0),
                section: i16::from_le_bytes([record[SECTION_NUMBER], record[SECTION_NUMBER + 1]]),
                storage_class: record[offset_of!(Symbol, storage_class)],
            });
            index += 1 + usize::from(record[offset_of!(Symbol, number_of_aux_symbols)]);
        }
        // (The string table: its size leads it.)
        let strings = il
            .get(strings_at..)
            .and_then(|text| u32_le_at(text, 0))
            .map_or(0, |size| {
                (size as usize).min(il.len().saturating_sub(strings_at))
            });
        let symbol_table = if symbols_at == 0 || symbols_at >= il.len() {
            (0, 0)
        } else {
            let len = strings_at.min(il.len()).saturating_sub(symbols_at) + strings;
            ((HEADER_SIZE + symbols_at) as u64, len as u64)
        };
        Ok(Self {
            version: 1,
            machine: Machine(u16_le_at(data, offset_of!(AnonymousHeader, machine)).unwrap_or(0)),
            time_date_stamp: u32_le_at(data, offset_of!(AnonymousHeader, time_date_stamp))
                .unwrap_or(0),
            class_id: LTCG_CLASS_ID,
            size_of_data,
            il_version,
            headers_end: (HEADER_SIZE + FILE_HEADER_SIZE + optional + count * SECTION_HEADER_SIZE)
                .min(data.len()),
            symbol_table,
            streams,
            symbols,
        })
    }

    /// The IL object's sections, in order.
    pub fn streams(&self) -> &[Stream<'data>] {
        &self.streams
    }

    /// The section named `name`'s bytes.
    pub fn stream(&self, name: &[u8]) -> Option<&'data [u8]> {
        self.streams.iter().find(|s| s.name == name).map(|s| s.data)
    }

    /// The section named `name`'s offset in the file.
    pub fn stream_offset(&self, name: &[u8]) -> Option<u64> {
        self.streams
            .iter()
            .find(|s| s.name == name)
            .map(|s| s.offset)
    }

    /// The IL object's COFF symbols (other than auxiliary records).
    pub fn coff_symbols(&self) -> &[CoffSymbol<'data>] {
        &self.symbols
    }

    /// `@comp.id`'s value: the compiler's product id (high half) and build.
    pub fn comp_id(&self) -> Option<u32> {
        self.symbols
            .iter()
            .find(|s| s.name == b"@comp.id")
            .map(|s| s.value)
    }

    /// `@feat.00`'s value (its bits: `/GS`, `/guard:cf`, `/sdl`, ...).
    pub fn feat_00(&self) -> Option<u32> {
        self.symbols
            .iter()
            .find(|s| s.name == b"@feat.00")
            .map(|s| s.value)
    }

    /// The back end the linker is to load: `.drectve`'s `-compiler:` path.
    pub fn compiler(&self) -> Option<&'data [u8]> {
        let directives = self.stream(stream_name::DIRECTIVES)?;
        let key = b"-compiler:";
        let at = directives.windows(key.len()).position(|w| w == key)? + key.len();
        let rest = &directives[at..];
        Some(match rest.strip_prefix(b"\"") {
            Some(quoted) => {
                &quoted[..quoted
                    .iter()
                    .position(|&b| b == b'"')
                    .unwrap_or(quoted.len())]
            }
            None => &rest[..rest.iter().position(|&b| b == b' ').unwrap_or(rest.len())],
        })
    }

    /// The back end's command line (`.cil$fg`): its arguments.
    pub fn backend_args(&self) -> Vec<&'data [u8]> {
        let Some(arguments) = self.stream(stream_name::BACKEND_ARGS) else {
            return Vec::new();
        };
        let count = u32_le_at(arguments, 0).unwrap_or(0) as usize;
        arguments
            .get(BACKEND_ARG_COUNT_SIZE..)
            .unwrap_or(&[])
            .split(|&b| b == 0)
            .take(count)
            .collect()
    }

    /// The global symbol table (`.cil$gl`).
    pub fn globals(&self) -> Result<Globals<'data>> {
        let section = self.stream(stream_name::GLOBALS).ok_or(Error::new(
            ErrorKind::Malformed,
            0,
            "no .cil$gl section",
        ))?;
        Globals::parse(section)
    }

    /// The CodeView type and id records (`.cil$db`), in index order.
    pub fn types(&self) -> Result<Types<'data>> {
        let section = self.stream(stream_name::TYPES).ok_or(Error::new(
            ErrorKind::Malformed,
            0,
            "no .cil$db section",
        ))?;
        Types::parse(section)
    }

    /// The functions' scopes and local symbols (`.cil$sy`), a stream per
    /// IL unit (none if the object has no such section).
    pub fn locals(&self) -> Result<Locals<'data>> {
        Locals::parse(self.stream(stream_name::LOCALS).unwrap_or(&[]))
    }

    /// The variables' initial values (`.cil$in`; none if the object has no
    /// such section).
    pub fn initializers(&self) -> Result<Initializers<'data>> {
        Initializers::parse(self.stream(stream_name::INITIALIZERS).unwrap_or(&[]))
    }

    /// Where each function's IL starts and ends in `.cil$ex`.
    pub fn il_units(&self) -> IlUnits {
        IlUnits::find(self.stream(stream_name::IL).unwrap_or(&[]))
    }
}

/// A compressed value's first byte when the value follows it in full (a
/// byte below it is the value).
pub(crate) const COMPRESSED_32: u8 = 0x80;
/// An id's first 16-bit unit's bit that says a second unit follows.
const ID_CONTINUES: u16 = 0x8000;
/// How many of an id's bits its first unit holds.
const ID_FIRST_BITS: u32 = 15;

/// A reader of the IL's encodings, every read bounds-checked.
#[derive(Clone)]
pub(crate) struct Reader<'a> {
    /// The bytes read.
    pub(crate) data: &'a [u8],
    /// Where the next read starts.
    pub(crate) position: usize,
}

impl<'a> Reader<'a> {
    /// A reader of `data` from `position`.
    pub(crate) fn new(data: &'a [u8], position: usize) -> Self {
        Self { data, position }
    }

    pub(crate) fn u8(&mut self) -> Option<u8> {
        let byte = *self.data.get(self.position)?;
        self.position += 1;
        Some(byte)
    }

    pub(crate) fn u16(&mut self) -> Option<u16> {
        let value = u16_le_at(self.data, self.position)?;
        self.position += 2;
        Some(value)
    }

    pub(crate) fn u32(&mut self) -> Option<u32> {
        let value = u32_le_at(self.data, self.position)?;
        self.position += 4;
        Some(value)
    }

    pub(crate) fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let bytes = self
            .data
            .get(self.position..self.position.checked_add(n)?)?;
        self.position += n;
        Some(bytes)
    }

    /// An id: a 16-bit unit, and another when the first's top bit is set.
    pub(crate) fn id(&mut self) -> Option<u32> {
        let first = self.u16()?;
        if first & ID_CONTINUES == 0 {
            return Some(first.into());
        }
        let high = self.u16()?;
        Some(u32::from(first & !ID_CONTINUES) | (u32::from(high) << ID_FIRST_BITS))
    }

    /// A compressed 16-bit value: a byte below 0x80, else 0x80 and the
    /// value.
    pub(crate) fn compressed_u16(&mut self) -> Option<u16> {
        match self.u8()? {
            byte if byte < COMPRESSED_32 => Some(byte.into()),
            COMPRESSED_32 => self.u16(),
            _ => None,
        }
    }

    /// A compressed 32-bit value.
    pub(crate) fn compressed_u32(&mut self) -> Option<u32> {
        match self.u8()? {
            byte if byte < COMPRESSED_32 => Some(byte.into()),
            COMPRESSED_32 => self.u32(),
            _ => None,
        }
    }

    /// An unsigned LEB128 value (at most 32 bits).
    pub(crate) fn uleb128(&mut self) -> Option<u32> {
        let mut value = 0u32;
        for shift in [0, 7, 14, 21, 28] {
            let byte = self.u8()?;
            let bits = u32::from(byte & 0x7F);
            if shift == 28 && bits > 0x0F {
                return None;
            }
            value |= bits << shift;
            if byte < 0x80 {
                return Some(value);
            }
        }
        None
    }

    /// A NUL-terminated string (without its NUL).
    pub(crate) fn c_string(&mut self) -> Option<&'a [u8]> {
        let rest = self.data.get(self.position..)?;
        let len = rest.iter().position(|&b| b == 0)?;
        self.position += len + 1;
        Some(&rest[..len])
    }

    /// A string led by its compressed length.
    pub(crate) fn counted_string(&mut self) -> Option<&'a [u8]> {
        let len = self.compressed_u16()?;
        self.take(len.into())
    }
}

/// The size of `.cil$db`'s header.
const TYPES_HEADER: usize = 10;
/// The tag of a `.cil$db` CodeView record (a compressed length follows).
const TYPE_RECORD: u8 = 0x0B;
/// The tags of the four lists of ids between the types and the ids, in
/// order.
const ID_LISTS: [u8; 4] = [0x18, 0x1C, 0x1D, 0x1E];
/// The size of a CodeView record's leaf kind.
const LEAF_KIND_SIZE: usize = size_of::<u16>();

/// `.cil$db`'s CodeView records.
#[derive(Clone, Debug)]
pub struct Types<'data> {
    /// The type records (numbered from 0x1000), then the id records
    /// (numbered on from the types), each its leaf kind and the bytes
    /// after it.
    pub records: Vec<(u16, &'data [u8])>,
    /// How many of `records` are types (the rest are ids).
    pub type_count: usize,
}

impl<'data> Types<'data> {
    /// The first record's index.
    pub const FIRST_INDEX: u32 = 0x1000;

    /// Reads `.cil$db`'s records up to what follows the ids (which is not
    /// read). Fails if the section is shorter than its header, or a record
    /// or an id list is cut short.
    pub fn parse(section: &'data [u8]) -> Result<Self> {
        let bad = |at: usize, what: &'static str| Error::new(ErrorKind::Malformed, at as u64, what);
        let mut reader = Reader::new(section, TYPES_HEADER);
        if section.len() < TYPES_HEADER {
            return Err(Error::new(ErrorKind::Truncated, 0, ".cil$db header"));
        }
        let mut records = Vec::new();
        let mut type_count = None;
        while reader.position < section.len() {
            let at = reader.position;
            match reader.u8() {
                Some(TYPE_RECORD) => {
                    let len =
                        usize::from(reader.compressed_u16().ok_or(bad(at, ".cil$db record"))?);
                    let record = reader
                        .take(len)
                        .filter(|record| record.len() >= LEAF_KIND_SIZE)
                        .ok_or(bad(at, ".cil$db record"))?;
                    let (kind, rest) = record.split_at(LEAF_KIND_SIZE);
                    records.push((u16::from_le_bytes([kind[0], kind[1]]), rest));
                }
                // Four lists of ids, between the types and the ids.
                Some(first) if first == ID_LISTS[0] && type_count.is_none() => {
                    type_count = Some(records.len());
                    reader.position = at;
                    for list_tag in ID_LISTS {
                        if reader.u8() != Some(list_tag) {
                            return Err(bad(reader.position - 1, ".cil$db id lists"));
                        }
                        let count = reader
                            .compressed_u16()
                            .ok_or(bad(reader.position, ".cil$db id lists"))?;
                        for _ in 0..count {
                            reader
                                .id()
                                .ok_or(bad(reader.position, ".cil$db id lists"))?;
                        }
                    }
                }
                // (What follows the ids is not read.)
                _ => break,
            }
        }
        let type_count = type_count.unwrap_or(records.len());
        Ok(Self {
            records,
            type_count,
        })
    }
}

#[cfg(test)]
mod tests;

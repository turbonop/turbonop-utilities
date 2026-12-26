//! DWARF debug information, versions 2 to 5, 32- and 64-bit, either byte
//! order: units of `.debug_info` and `.debug_types`, abbreviation tables,
//! DIEs and their attributes, string and address indirection
//! (`.debug_str`, `.debug_line_str`, `.debug_str_offsets`, `.debug_addr`),
//! range lists (`.debug_ranges`, `.debug_rnglists`), location lists
//! (`.debug_loc`), address ranges (`.debug_aranges`), and name tables
//! (`.debug_pubnames`, `.debug_pubtypes`, GNU's, and Apple's:
//! [`accelerators`]); macros (`.debug_macro`, `.debug_macinfo`:
//! [`macros`]); call frame information
//! (`.eh_frame`, `.debug_frame`: [`cfi`]); and expression evaluation
//! ([`expr`]).
//!
//! Everything works on borrowed section bytes ([`Sections`]) and reports
//! where in them each thing lies, so that size analysis can charge bytes
//! to what they describe. Malformed data ends iteration (or yields `None`);
//! nothing panics.

#![no_std]

#[cfg(test)]
use turbonop_global_alloc as _;

extern crate alloc;

use turbonop_core::Endian;

mod abbrev;
pub mod accelerators;
pub mod cfi;
pub mod consts;
mod die;
pub mod exception_table;
pub mod expr;
mod line;
mod lists;
pub mod macros;
pub mod names;
pub mod ops;
mod reader;
pub mod registers;
mod scan;
pub mod spelling;
mod tables;

pub use abbrev::{Abbrev, Abbrevs, AttrSpec};
pub use die::{Attr, Die, DieReader};
pub use line::{FileEntry, LineProgram, Row, line_header, line_program};
pub use reader::Reader;
pub(crate) use reader::sext;
pub use scan::Scan;
pub use tables::{ArangeEntry, NameSet, aranges, contribution, name_sets};

use consts::*;

/// The DWARF sections of a file (empty when absent).
#[derive(Clone, Copy, Debug)]
pub struct Sections<'d> {
    pub endian: Endian,
    pub info: &'d [u8],
    pub types: &'d [u8],
    pub abbrev: &'d [u8],
    pub str: &'d [u8],
    pub line_str: &'d [u8],
    pub str_offsets: &'d [u8],
    pub addr: &'d [u8],
    pub ranges: &'d [u8],
    pub rnglists: &'d [u8],
    pub loc: &'d [u8],
    pub loclists: &'d [u8],
    pub line: &'d [u8],
    pub aranges: &'d [u8],
    pub pubnames: &'d [u8],
    pub pubtypes: &'d [u8],
    /// `.debug_names`.
    pub names: &'d [u8],
    /// `.debug_macro`.
    pub macros: &'d [u8],
    pub macinfo: &'d [u8],
    pub gnu_pubnames: &'d [u8],
    pub gnu_pubtypes: &'d [u8],
    pub apple_names: &'d [u8],
    pub apple_types: &'d [u8],
    pub apple_namespaces: &'d [u8],
    pub apple_objc: &'d [u8],
}

impl<'d> Sections<'d> {
    pub fn new(endian: Endian) -> Self {
        Self {
            endian,
            info: &[],
            types: &[],
            abbrev: &[],
            str: &[],
            line_str: &[],
            str_offsets: &[],
            addr: &[],
            ranges: &[],
            rnglists: &[],
            loc: &[],
            loclists: &[],
            line: &[],
            aranges: &[],
            pubnames: &[],
            pubtypes: &[],
            names: &[],
            macros: &[],
            macinfo: &[],
            gnu_pubnames: &[],
            gnu_pubtypes: &[],
            apple_names: &[],
            apple_types: &[],
            apple_namespaces: &[],
            apple_objc: &[],
        }
    }

    /// Sets the section `name` names (`.debug_info`, `__debug_info`,
    /// `.zdebug_info` style prefixes stripped by the caller: `info`,
    /// `abbrev`, ...). Returns whether the name is one of ours.
    pub fn set(&mut self, name: &[u8], data: &'d [u8]) -> bool {
        let slot = match name {
            b"info" => &mut self.info,
            b"types" => &mut self.types,
            b"abbrev" => &mut self.abbrev,
            b"str" => &mut self.str,
            b"line_str" => &mut self.line_str,
            b"str_offsets" | b"str_offs" => &mut self.str_offsets,
            b"addr" => &mut self.addr,
            b"ranges" => &mut self.ranges,
            b"rnglists" => &mut self.rnglists,
            b"loc" => &mut self.loc,
            b"loclists" => &mut self.loclists,
            b"line" => &mut self.line,
            b"aranges" => &mut self.aranges,
            b"pubnames" => &mut self.pubnames,
            b"pubtypes" => &mut self.pubtypes,
            b"names" => &mut self.names,
            b"macro" => &mut self.macros,
            b"macinfo" => &mut self.macinfo,
            b"gnu_pubnames" => &mut self.gnu_pubnames,
            b"gnu_pubtypes" => &mut self.gnu_pubtypes,
            _ => return false,
        };
        *slot = data;
        true
    }
}

/// Which string section a string offset refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StrSection {
    Str,
    LineStr,
}

/// An attribute's value, as encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Value<'d> {
    /// Constants, offsets, references, flags.
    Uint(u64),
    Sint(i64),
    Addr(u64),
    /// An index into `.debug_addr`.
    AddrIndex(u64),
    /// `DW_FORM_dataN` bytes.
    Data(&'d [u8]),
    /// A block or expression.
    Block(&'d [u8]),
    /// An inline string.
    Str(&'d [u8]),
    /// An offset into a string section.
    StrOffset(StrSection, u64),
    /// An index into `.debug_str_offsets`.
    StrIndex(u64),
    /// A `DW_FORM_rnglistx` or `DW_FORM_loclistx` index.
    ListIndex(u64),
}

/// A resolved string, and where it lies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StrRef<'d> {
    pub bytes: &'d [u8],
    /// The string section and offset of an indirect string; `None` for an
    /// inline one.
    pub at: Option<(StrSection, u64)>,
}

/// Which section a unit is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnitSection {
    Info,
    Types,
}

/// A unit header and the bases its attributes are relative to.
#[derive(Clone, Copy, Debug)]
pub struct Unit<'d> {
    pub section: UnitSection,
    /// Where the unit (with its initial length) starts and ends.
    pub offset: u64,
    pub end: u64,
    pub version: u16,
    pub dwarf64: bool,
    pub address_size: u8,
    pub unit_type: u8,
    pub abbrev_offset: u64,
    /// Where the first DIE starts.
    pub dies: u64,
    pub addr_base: u64,
    pub str_offsets_base: u64,
    pub rnglists_base: u64,
    pub loclists_base: u64,
    /// The unit's `DW_AT_low_pc`: the base of its range lists.
    pub low_pc: u64,
    /// Whether this is a split unit (of a `.dwo` file or a `.dwp`
    /// package): set from the unit type in DWARF 5, by the caller for
    /// GNU's DWARF 4 extension, whose location lists then have the split
    /// form (and `loclists_base` is the unit's `.debug_loc.dwo`
    /// contribution).
    pub split: bool,
    /// The ID of a skeleton or split compile unit (DWARF 5's header field).
    pub dwo_id: Option<u64>,
    /// Which of the caller's files the unit was read from (0 unless the
    /// caller says otherwise); the reader doesn't use it.
    pub source: u32,
    data: &'d [u8],
    s: Sections<'d>,
}

impl<'d> Unit<'d> {
    /// The units of `.debug_info` (or `.debug_types`), from `start`.
    pub fn iter(
        s: Sections<'d>,
        section: UnitSection,
        start: u64,
    ) -> impl Iterator<Item = Unit<'d>> {
        let data = match section {
            UnitSection::Info => s.info,
            UnitSection::Types => s.types,
        };
        let mut pos = usize::try_from(start).unwrap_or(usize::MAX);
        core::iter::from_fn(move || {
            if pos >= data.len() {
                return None;
            }
            let u = Self::parse(s, section, data, pos)?;
            pos = usize::try_from(u.end).ok()?;
            Some(u)
        })
    }

    /// The unit at `offset` of `.debug_info`.
    pub fn at(s: Sections<'d>, offset: u64) -> Option<Self> {
        Self::parse(s, UnitSection::Info, s.info, usize::try_from(offset).ok()?)
    }

    fn parse(s: Sections<'d>, section: UnitSection, data: &'d [u8], pos: usize) -> Option<Self> {
        let mut r = Reader::new(data, pos, s.endian);
        let (start, end, dwarf64) = r.initial_length()?;
        r.data = &data[..end];
        let _ = start;
        let version = u16::try_from(r.uint(2)?).ok()?;
        if !(2..=5).contains(&version) {
            return None;
        }
        let (unit_type, address_size, abbrev_offset);
        let mut dwo_id = None;
        if version == 5 {
            unit_type = r.u8()?;
            address_size = r.u8()?;
            abbrev_offset = r.offset(dwarf64)?;
            match unit_type {
                DW_UT_SKELETON | DW_UT_SPLIT_COMPILE => {
                    dwo_id = Some(r.uint(8)?);
                }
                DW_UT_TYPE | DW_UT_SPLIT_TYPE => {
                    r.uint(8)?;
                    r.offset(dwarf64)?;
                }
                _ => {}
            }
        } else {
            abbrev_offset = r.offset(dwarf64)?;
            address_size = r.u8()?;
            unit_type = if section == UnitSection::Types {
                r.uint(8)?;
                r.offset(dwarf64)?;
                DW_UT_TYPE
            } else {
                DW_UT_COMPILE
            };
        }
        if address_size != 4 && address_size != 8 {
            return None;
        }
        Some(Self {
            section,
            offset: pos as u64,
            end: end as u64,
            version,
            dwarf64,
            address_size,
            unit_type,
            abbrev_offset,
            dies: r.pos as u64,
            addr_base: if version >= 5 { 8 } else { 0 },
            str_offsets_base: if version >= 5 { 8 } else { 0 },
            rnglists_base: 0,
            loclists_base: 0,
            low_pc: 0,
            split: unit_type == DW_UT_SPLIT_COMPILE || unit_type == DW_UT_SPLIT_TYPE,
            dwo_id,
            source: 0,
            data: &data[..end],
            s,
        })
    }

    pub fn sections(&self) -> &Sections<'d> {
        &self.s
    }

    /// A reader of the unit's DIEs from the one at `offset` (an offset as
    /// [`DieReader::offset`] gives them), its depth counted from 0 there:
    /// the DIE and its subtree, then (at depths below 0) what follows.
    pub fn dies_at(&self, offset: u64) -> DieReader<'d> {
        let at = offset.clamp(self.dies, self.end.max(self.dies));
        DieReader {
            r: Reader::new(
                self.data,
                usize::try_from(at).unwrap_or(usize::MAX),
                self.s.endian,
            ),
            depth: 0,
            offset: 0,
        }
    }

    /// A reader of the unit's DIEs.
    pub fn dies(&self) -> DieReader<'d> {
        DieReader {
            r: Reader::new(
                self.data,
                usize::try_from(self.dies).unwrap_or(usize::MAX),
                self.s.endian,
            ),
            depth: 0,
            offset: 0,
        }
    }

    /// Records the bases of the unit's top DIE attributes
    /// (`DW_AT_addr_base` and the like), which later attributes use.
    pub fn set_bases(&mut self, attrs: &[Attr<'d>]) {
        for a in attrs {
            if let Value::Uint(v) = a.value {
                match a.name {
                    DW_AT_ADDR_BASE | DW_AT_GNU_ADDR_BASE => self.addr_base = v,
                    DW_AT_STR_OFFSETS_BASE => self.str_offsets_base = v,
                    DW_AT_RNGLISTS_BASE => self.rnglists_base = v,
                    DW_AT_LOCLISTS_BASE => self.loclists_base = v,
                    _ => {}
                }
            }
        }
        // The base address, which may be indexed through the address base.
        if let Some(a) = attrs.iter().find(|a| a.name == DW_AT_LOW_PC) {
            self.low_pc = self.uint(&a.value).unwrap_or(0);
        }
    }

    pub fn max_address(&self) -> u64 {
        if self.address_size == 8 {
            u64::MAX
        } else {
            u64::from(u32::MAX)
        }
    }

    /// Whether `addr` is a real address (not 0 or the all-ones tombstone
    /// of discarded code).
    pub fn is_valid_address(&self, addr: u64) -> bool {
        addr != 0 && addr != self.max_address()
    }

    /// The address at `index` of `.debug_addr`.
    pub fn indexed_address(&self, index: u64) -> Option<u64> {
        let n = u64::from(self.address_size);
        let at = self.addr_base.checked_add(index.checked_mul(n)?)?;
        Reader::new(self.s.addr, usize::try_from(at).ok()?, self.s.endian)
            .uint(usize::from(self.address_size))
    }

    /// A string value, resolved.
    pub fn string(&self, v: &Value<'d>) -> Option<StrRef<'d>> {
        let (sec, off) = match *v {
            Value::Str(b) => return Some(StrRef { bytes: b, at: None }),
            Value::StrOffset(sec, off) => (sec, off),
            Value::StrIndex(i) => {
                let w: u64 = if self.dwarf64 { 8 } else { 4 };
                let at = self.str_offsets_base.checked_add(i.checked_mul(w)?)?;
                let off = Reader::new(self.s.str_offsets, usize::try_from(at).ok()?, self.s.endian)
                    .uint(usize::try_from(w).ok()?)?;
                (StrSection::Str, off)
            }
            _ => return None,
        };
        let data = match sec {
            StrSection::Str => self.s.str,
            StrSection::LineStr => self.s.line_str,
        };
        let bytes = Reader::new(data, usize::try_from(off).ok()?, self.s.endian).cstr()?;
        Some(StrRef {
            bytes,
            at: Some((sec, off)),
        })
    }

    /// An unsigned value (constants, addresses, `DW_FORM_dataN` as
    /// numbers), resolved through `.debug_addr` for indexed addresses.
    pub fn uint(&self, v: &Value<'d>) -> Option<u64> {
        match *v {
            Value::Uint(x) | Value::Addr(x) => Some(x),
            Value::Sint(x) => Some(x as u64),
            Value::AddrIndex(i) => self.indexed_address(i),
            Value::Data(b) if matches!(b.len(), 1 | 2 | 4 | 8) => {
                Reader::new(b, 0, self.s.endian).uint(b.len())
            }
            _ => None,
        }
    }

    /// Reads one attribute value of `form`.
    pub fn read_value(&self, r: &mut Reader<'d>, form: u16, implicit: i64) -> Option<Value<'d>> {
        let w = if self.dwarf64 { 8 } else { 4 };
        Some(match form {
            DW_FORM_ADDR => Value::Addr(r.uint(usize::from(self.address_size))?),
            DW_FORM_BLOCK1 => {
                let n = r.uint(1)?;
                Value::Block(r.bytes(n)?)
            }
            DW_FORM_BLOCK2 => {
                let n = r.uint(2)?;
                Value::Block(r.bytes(n)?)
            }
            DW_FORM_BLOCK4 => {
                let n = r.uint(4)?;
                Value::Block(r.bytes(n)?)
            }
            DW_FORM_BLOCK | DW_FORM_EXPRLOC => {
                let n = r.uleb()?;
                Value::Block(r.bytes(n)?)
            }
            DW_FORM_DATA1 => Value::Data(r.bytes(1)?),
            DW_FORM_DATA2 => Value::Data(r.bytes(2)?),
            DW_FORM_DATA4 => Value::Data(r.bytes(4)?),
            DW_FORM_DATA8 => Value::Data(r.bytes(8)?),
            DW_FORM_DATA16 => Value::Data(r.bytes(16)?),
            DW_FORM_STRING => Value::Str(r.cstr()?),
            DW_FORM_FLAG => Value::Uint(r.uint(1)?),
            DW_FORM_FLAG_PRESENT => Value::Uint(1),
            DW_FORM_SDATA => Value::Sint(r.sleb()?),
            DW_FORM_UDATA | DW_FORM_REF_UDATA => Value::Uint(r.uleb()?),
            DW_FORM_STRP => Value::StrOffset(StrSection::Str, r.uint(w)?),
            DW_FORM_LINE_STRP => Value::StrOffset(StrSection::LineStr, r.uint(w)?),
            DW_FORM_STRP_SUP | DW_FORM_GNU_STRP_ALT => Value::Uint(r.uint(w)?),
            DW_FORM_REF_SUP4 => Value::Uint(r.uint(4)?),
            DW_FORM_REF_SUP8 => Value::Uint(r.uint(8)?),
            DW_FORM_REF_ADDR => {
                if self.version <= 2 {
                    Value::Uint(r.uint(usize::from(self.address_size))?)
                } else {
                    Value::Uint(r.uint(w)?)
                }
            }
            DW_FORM_SEC_OFFSET | DW_FORM_GNU_REF_ALT => Value::Uint(r.uint(w)?),
            DW_FORM_REF1 => Value::Uint(r.uint(1)?),
            DW_FORM_REF2 => Value::Uint(r.uint(2)?),
            DW_FORM_REF4 => Value::Uint(r.uint(4)?),
            DW_FORM_REF8 | DW_FORM_REF_SIG8 => Value::Uint(r.uint(8)?),
            DW_FORM_STRX | DW_FORM_GNU_STR_INDEX => Value::StrIndex(r.uleb()?),
            DW_FORM_STRX1 => Value::StrIndex(r.uint(1)?),
            DW_FORM_STRX2 => Value::StrIndex(r.uint(2)?),
            DW_FORM_STRX3 => Value::StrIndex(r.uint(3)?),
            DW_FORM_STRX4 => Value::StrIndex(r.uint(4)?),
            DW_FORM_ADDRX | DW_FORM_GNU_ADDR_INDEX => Value::AddrIndex(r.uleb()?),
            DW_FORM_ADDRX1 => Value::AddrIndex(r.uint(1)?),
            DW_FORM_ADDRX2 => Value::AddrIndex(r.uint(2)?),
            DW_FORM_ADDRX3 => Value::AddrIndex(r.uint(3)?),
            DW_FORM_ADDRX4 => Value::AddrIndex(r.uint(4)?),
            DW_FORM_LOCLISTX | DW_FORM_RNGLISTX => Value::ListIndex(r.uleb()?),
            DW_FORM_IMPLICIT_CONST => Value::Sint(implicit),
            DW_FORM_INDIRECT => {
                let f = u16::try_from(r.uleb()?).ok()?;
                if f == DW_FORM_INDIRECT {
                    return None;
                }
                return self.read_value(r, f, implicit);
            }
            _ => return None,
        })
    }
}

/// The extent of the line-number program at `offset` of `.debug_line`
/// (its unit, initial length included).
pub fn line_program_len(data: &[u8], offset: u64, endian: Endian) -> Option<u64> {
    let start = usize::try_from(offset).ok()?;
    let mut r = Reader::new(data, start, endian);
    let (_, end, _) = r.initial_length()?;
    Some((end - start) as u64)
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation)]
mod cfi_tests;
#[cfg(test)]
mod expr_tests;
#[cfg(test)]
mod tests;

//! Reading an object into the model, and recording its layout.

use alloc::borrow::Cow;
use alloc::vec::Vec;

use turbonop_coff::raw::{
    self, BigObjHeader as RawBigObjHeader, EXTENDED_RELOCATION_COUNT, FileHeader, NAME_SIZE,
    SectionHeader, name_field_text,
};
use turbonop_coff::section_characteristics as scn;
use turbonop_coff::{FileKind, Machine, StorageClass, file_kind, section_number};
use turbonop_core::{Error, ErrorKind, Result, from_bytes, slice_from_bytes};

use crate::auxiliary::{self, Primary, Resolve};
use crate::layout::{Layout, Placement};
use crate::object::{
    BigObjHeader, Format, LineNumber, LineNumberRef, Name, Object, Relocation, Section,
    SectionData, SectionId, SectionNumber, Style, Symbol, SymbolId,
};
use crate::strings;

/// The size of a section header.
pub(crate) const SECTION_HEADER_SIZE: usize = size_of::<SectionHeader>();
/// The size of a relocation.
pub(crate) const RELOCATION_SIZE: usize = size_of::<raw::Relocation>();
/// The size of a line number record.
pub(crate) const LINE_NUMBER_SIZE: usize = size_of::<raw::LineNumber>();

fn range(
    data: &[u8],
    offset: u64,
    len: u64,
    what: &'static str,
) -> Result<core::ops::Range<usize>> {
    let end = offset
        .checked_add(len)
        .ok_or(Error::new(ErrorKind::Overflow, offset, what))?;
    if end > data.len() as u64 {
        return Err(Error::new(ErrorKind::Truncated, offset, what));
    }
    // Both fit, being at most the data's length.
    Ok(offset as usize..end as usize)
}

/// The `count` records of type `T` at `offset` in `data`, which must hold
/// them all.
fn records<'data, T: turbonop_core::Pod>(
    data: &'data [u8],
    offset: u64,
    count: usize,
    what: &'static str,
) -> Result<&'data [T]> {
    let at = range(data, offset, count as u64 * size_of::<T>() as u64, what)?;
    slice_from_bytes(&data[at], count).ok_or(Error::new(ErrorKind::Truncated, offset, what))
}

/// The record of type `T` at `offset` in `data`, which must hold it.
fn record<'data, T: turbonop_core::Pod>(
    data: &'data [u8],
    offset: u64,
    what: &'static str,
) -> Result<&'data T> {
    let at = range(data, offset, size_of::<T>() as u64, what)?;
    from_bytes(&data[at]).ok_or(Error::new(ErrorKind::Truncated, offset, what))
}

/// A symbol's primary record's fields.
struct PrimaryRecord {
    name: [u8; NAME_SIZE],
    value: u32,
    /// The section number, the reserved ones negative.
    section_number: i32,
    kind: u16,
    storage_class: StorageClass,
}

impl PrimaryRecord {
    /// The fields of `record`, a symbol record of `format`'s size.
    fn read(record: &[u8], format: Format) -> Option<Self> {
        Some(match format {
            Format::Regular => {
                let symbol: &raw::Symbol = from_bytes(record)?;
                // (Up to 65,279, a section's; above, the reserved numbers,
                // negative.)
                let number = symbol.section_number.get().cast_unsigned();
                PrimaryRecord {
                    name: symbol.name,
                    value: symbol.value.get(),
                    section_number: if number <= section_number::MAX_REGULAR {
                        i32::from(number)
                    } else {
                        i32::from(number.cast_signed())
                    },
                    kind: symbol.kind.get(),
                    storage_class: StorageClass(symbol.storage_class),
                }
            }
            Format::BigObj => {
                let symbol: &raw::SymbolEx = from_bytes(record)?;
                PrimaryRecord {
                    name: symbol.name,
                    value: symbol.value.get(),
                    section_number: symbol.section_number.get(),
                    kind: symbol.kind.get(),
                    storage_class: StorageClass(symbol.storage_class),
                }
            }
        })
    }
}

/// The fields of either header.
struct Header {
    format: Format,
    machine: Machine,
    time_date_stamp: u32,
    characteristics: u16,
    optional_header: core::ops::Range<usize>,
    bigobj: BigObjHeader,
    sections: u32,
    symbol_table: u32,
    symbols: u32,
    /// Where the section table starts.
    section_table: usize,
}

fn header(data: &[u8]) -> Result<Header> {
    let truncated = || Error::new(ErrorKind::Truncated, 0, "COFF header");
    match file_kind(data) {
        Some(FileKind::Object) => {
            let h: &FileHeader = from_bytes(data).ok_or_else(truncated)?;
            let optional = usize::from(h.size_of_optional_header.get());
            let optional_header = range(
                data,
                size_of::<FileHeader>() as u64,
                optional as u64,
                "optional header",
            )?;
            Ok(Header {
                format: Format::Regular,
                machine: Machine(h.machine.get()),
                time_date_stamp: h.time_date_stamp.get(),
                characteristics: h.characteristics.get(),
                optional_header,
                bigobj: BigObjHeader::default(),
                sections: u32::from(h.number_of_sections.get()),
                symbol_table: h.pointer_to_symbol_table.get(),
                symbols: h.number_of_symbols.get(),
                section_table: size_of::<FileHeader>() + optional,
            })
        }
        Some(FileKind::BigObj) => {
            let h: &RawBigObjHeader = from_bytes(data).ok_or_else(truncated)?;
            Ok(Header {
                format: Format::BigObj,
                machine: Machine(h.machine.get()),
                time_date_stamp: h.time_date_stamp.get(),
                characteristics: 0,
                optional_header: 0..0,
                bigobj: BigObjHeader {
                    version: h.version.get(),
                    size_of_data: h.size_of_data.get(),
                    flags: h.flags.get(),
                    meta_data_size: h.meta_data_size.get(),
                    meta_data_offset: h.meta_data_offset.get(),
                },
                sections: h.number_of_sections.get(),
                symbol_table: h.pointer_to_symbol_table.get(),
                symbols: h.number_of_symbols.get(),
                section_table: size_of::<RawBigObjHeader>(),
            })
        }
        Some(FileKind::Image) => Err(Error::new(
            ErrorKind::Unsupported,
            0,
            "a PE image, not a COFF object",
        )),
        Some(FileKind::Import) => Err(Error::new(
            ErrorKind::Unsupported,
            0,
            "an import object, not a COFF object",
        )),
        Some(FileKind::Ltcg | FileKind::Anonymous) => Err(Error::new(
            ErrorKind::Unsupported,
            0,
            "an anonymous object that is not big-obj",
        )),
        None => Err(truncated()),
    }
}

/// The section's name: through the string table for `/<offset>`, if the
/// table has that offset, and otherwise the field itself up to its NUL.
pub(crate) fn section_name<'data>(
    field: &[u8; 8],
    strings: Option<&'data [u8]>,
) -> Option<&'data [u8]> {
    strings::section_name_offset(field).and_then(|o| strings::get(strings?, o))
}

/// Detects which tool's conventions a file follows, from what the two
/// styles do differently.
struct StyleDetector {
    /// The string-table names: symbols' (offset, length), and sections'.
    symbols: Vec<(u32, usize)>,
    sections: Vec<(u32, usize)>,
    llvm: bool,
}

impl StyleDetector {
    /// Whether the file follows LLVM's conventions: an empty section that
    /// has a data pointer, or strings that aren't in MSVC's order (one
    /// after another as they are used, symbols' then sections').
    fn llvm(&self) -> bool {
        // (The first string follows the table's size field.)
        let mut next = strings::SIZE_FIELD as u32;
        for &(offset, len) in self.symbols.iter().chain(&self.sections) {
            match offset.cmp(&next) {
                // (A string of 4 GiB or more, in a file past 4 GiB, ends
                // past every offset.)
                core::cmp::Ordering::Equal => {
                    let len = u32::try_from(len).unwrap_or(u32::MAX);
                    next = next.saturating_add(len).saturating_add(1);
                }
                core::cmp::Ordering::Greater => return true,
                core::cmp::Ordering::Less => {}
            }
        }
        self.llvm
    }
}

struct Resolver<'a> {
    /// The symbol at each table index (`u32::MAX` for auxiliary records).
    ids: &'a [u32],
    sections: u32,
    /// Each section's line numbers: (file offset, count, section), by
    /// offset.
    lines: &'a [(u32, u32, u32)],
}

impl Resolve for Resolver<'_> {
    fn symbol(&self, index: u32) -> Option<SymbolId> {
        let id = *self.ids.get(usize::try_from(index).ok()?)?;
        (id != u32::MAX).then_some(SymbolId(id))
    }

    fn section(&self, number: u32) -> Option<SectionId> {
        (1..=self.sections)
            .contains(&number)
            .then(|| SectionId(number - 1))
    }

    fn line_number(&self, offset: u32) -> Option<LineNumberRef> {
        let at = self
            .lines
            .partition_point(|l| l.0 <= offset)
            .checked_sub(1)?;
        let (start, count, section) = self.lines[at];
        let delta = offset - start;
        let index = delta / LINE_NUMBER_SIZE as u32;
        (delta.is_multiple_of(LINE_NUMBER_SIZE as u32) && index < count).then_some(LineNumberRef {
            section: SectionId(section),
            index,
        })
    }
}

impl<'data> Object<'data> {
    /// Reads a COFF object, regular or big-obj.
    ///
    /// Import objects and other anonymous objects (`/GL` objects) are not
    /// COFF objects; see [`File`](crate::File) to pass them through.
    pub fn parse(data: &'data [u8]) -> Result<Self> {
        Self::parse_with(data, |_| true)
    }

    /// Reads a COFF object as [`parse`](Self::parse) does, but reads the
    /// relocations only of the sections whose names `relocations` accepts
    /// (the others are left without any, though their ranges are still
    /// checked). For readers that never look at some sections'
    /// relocations (`.debug$S`'s are most of a `/Z7` object's); an object
    /// read so isn't written back as it was ([`has_recorded_layout`]
    /// is false).
    ///
    /// [`has_recorded_layout`]: Object::has_recorded_layout
    pub fn parse_with(data: &'data [u8], relocations: impl Fn(&[u8]) -> bool) -> Result<Self> {
        let h = header(data)?;
        let format = h.format;
        let stride = format.record_size();
        let count = h.sections as usize;
        let raw: &[SectionHeader] = records(data, h.section_table as u64, count, "section table")?;

        // The symbol table, and the string table after it.
        if h.symbol_table == 0 && h.symbols != 0 {
            return Err(Error::new(
                ErrorKind::Malformed,
                0,
                "symbol count without a symbol table",
            ));
        }
        let symbol_range = range(
            data,
            u64::from(h.symbol_table),
            u64::from(h.symbols) * stride as u64,
            "symbol table",
        )?;
        let symbol_records = &data[symbol_range.clone()];
        let strings_at = symbol_range.end;
        let strings: Option<&'data [u8]> = if h.symbol_table != 0
            && let Some(declared) = turbonop_core::u32_le_at(data, strings_at)
        {
            let end = strings_at
                .saturating_add((declared as usize).max(strings::SIZE_FIELD))
                .min(data.len());
            Some(&data[strings_at..end])
        } else {
            None
        };

        let mut style = StyleDetector {
            symbols: Vec::new(),
            sections: Vec::new(),
            llvm: false,
        };

        // Sections' names, data, and line numbers (relocations need the
        // symbols).
        let mut sections = Vec::with_capacity(count);
        let mut placements = Vec::with_capacity(count);
        let mut lines = Vec::new();
        for (i, r) in raw.iter().enumerate() {
            let (size, at_data) = (r.size_of_raw_data.get(), r.pointer_to_raw_data.get());
            let characteristics = r.characteristics.get();
            let (line_numbers, line_count) = (
                r.pointer_to_linenumbers.get(),
                r.number_of_linenumbers.get(),
            );
            let relocations_at = r.pointer_to_relocations.get();
            let name = match section_name(&r.name, strings) {
                Some(long) => {
                    if let Some(o) = strings::section_name_offset(&r.name) {
                        style.sections.push((o, long.len()));
                    }
                    Name::stored(long, r.name)
                }
                None => {
                    let at = h.section_table + i * SECTION_HEADER_SIZE;
                    Name::stored(name_field_text(&data[at..at + NAME_SIZE]), r.name)
                }
            };
            let uninitialized = size > 0 && at_data == 0;
            let section_data = if uninitialized {
                SectionData::Uninitialized(size)
            } else if size == 0 {
                if at_data != 0 && characteristics & scn::CNT_UNINITIALIZED_DATA == 0 {
                    style.llvm = true;
                }
                SectionData::Bytes(Cow::Borrowed(&[]))
            } else {
                let at = range(data, u64::from(at_data), u64::from(size), "section data")?;
                SectionData::Bytes(Cow::Borrowed(&data[at]))
            };
            if line_count > 0 {
                range(
                    data,
                    u64::from(line_numbers),
                    u64::from(line_count) * LINE_NUMBER_SIZE as u64,
                    "line numbers",
                )?;
                lines.push((line_numbers, u32::from(line_count), i as u32));
            }
            let extended = characteristics & scn::LNK_NRELOC_OVFL != 0
                && r.number_of_relocations.get() == EXTENDED_RELOCATION_COUNT;
            let (relocation_count, extended) = if extended {
                let first: &raw::Relocation =
                    record(data, u64::from(relocations_at), "relocations")?;
                let total = first.virtual_address.get();
                let count = total.checked_sub(1).ok_or(Error::new(
                    ErrorKind::Malformed,
                    u64::from(relocations_at),
                    "extended relocation count",
                ))?;
                (
                    count,
                    Some((first.symbol_table_index.get(), first.kind.get())),
                )
            } else {
                (u32::from(r.number_of_relocations.get()), None)
            };
            placements.push(Placement {
                data: at_data,
                relocations: relocations_at,
                line_numbers,
                size,
                uninitialized,
                relocation_count,
                line_count: u32::from(line_count),
                extended,
            });
            sections.push(Section {
                name,
                virtual_size: r.virtual_size.get(),
                virtual_address: r.virtual_address.get(),
                characteristics,
                data: section_data,
                relocations: Vec::new(),
                line_numbers: Vec::with_capacity(usize::from(line_count)),
            });
        }
        lines.sort_unstable();

        // The symbols' primary records, and which record is whose.
        let total = h.symbols as usize;
        let mut ids = alloc::vec![u32::MAX; total];
        let mut primaries: Vec<(usize, u8)> = Vec::new();
        let mut i = 0;
        while i < total {
            let r = &symbol_records[i * stride..(i + 1) * stride];
            let aux = usize::from(r[stride - 1]);
            if i + aux >= total {
                return Err(Error::new(
                    ErrorKind::Malformed,
                    (symbol_range.start + i * stride) as u64,
                    "auxiliary records past the symbol table",
                ));
            }
            ids[i] = primaries.len() as u32;
            primaries.push((i, r[stride - 1]));
            i += 1 + aux;
        }
        let resolver = Resolver {
            ids: &ids,
            sections: h.sections,
            lines: &lines,
        };
        let mut symbols = Vec::with_capacity(primaries.len());
        for &(index, aux_count) in &primaries {
            let at = symbol_range.start + index * stride;
            let record = PrimaryRecord::read(&data[at..at + stride], format).ok_or(Error::new(
                ErrorKind::Truncated,
                at as u64,
                "symbol",
            ))?;
            let field = record.name;
            let name = if field[..4] == [0; 4] {
                let offset = u32::from_le_bytes([field[4], field[5], field[6], field[7]]);
                let name = strings
                    .and_then(|t| strings::get(t, offset))
                    .or_else(|| (offset == 0).then_some(&[][..]))
                    .ok_or(Error::new(
                        ErrorKind::Malformed,
                        at as u64,
                        "symbol name offset",
                    ))?;
                if offset != 0 {
                    style.symbols.push((offset, name.len()));
                }
                name
            } else {
                name_field_text(&data[at..at + NAME_SIZE])
            };
            let section = match record.section_number {
                section_number::UNDEFINED => SectionNumber::Undefined,
                section_number::ABSOLUTE => SectionNumber::Absolute,
                section_number::DEBUG => SectionNumber::Debug,
                n if n > 0 && n as u32 <= h.sections => {
                    SectionNumber::Section(SectionId(n as u32 - 1))
                }
                n => SectionNumber::Other(n),
            };
            let primary = Primary {
                value: record.value,
                section,
                kind: record.kind,
                storage_class: record.storage_class,
            };
            let aux_count = usize::from(aux_count);
            let aux_bytes = &data[at + stride..at + stride * (1 + aux_count)];
            let aux = auxiliary::decode(&primary, aux_bytes, aux_count, format, &resolver);
            symbols.push(Symbol {
                name: Name::stored(name, field),
                value: primary.value,
                section: primary.section,
                kind: primary.kind,
                storage_class: primary.storage_class,
                aux,
            });
        }

        // Relocations and line numbers, which name symbols.
        let mut skipped = false;
        for (section, (r, p)) in sections.iter_mut().zip(raw.iter().zip(&placements)) {
            if p.relocation_count == 0 {
                read_line_numbers(section, r, data, &resolver)?;
                continue;
            }
            let first = u64::from(r.pointer_to_relocations.get())
                + if p.extended.is_some() {
                    RELOCATION_SIZE as u64
                } else {
                    0
                };
            let relocation_records: &[raw::Relocation] =
                records(data, first, p.relocation_count as usize, "relocations")?;
            if !relocations(section.name.as_bytes()) {
                skipped = true;
                read_line_numbers(section, r, data, &resolver)?;
                continue;
            }
            section
                .relocations
                .reserve_exact(p.relocation_count as usize);
            for (k, rel) in relocation_records.iter().enumerate() {
                let symbol = resolver
                    .symbol(rel.symbol_table_index.get())
                    .ok_or(Error::new(
                        ErrorKind::Malformed,
                        first + (k * RELOCATION_SIZE) as u64,
                        "relocation's symbol index",
                    ))?;
                section.relocations.push(Relocation {
                    offset: rel.virtual_address.get(),
                    symbol,
                    kind: rel.kind.get(),
                });
            }
            read_line_numbers(section, r, data, &resolver)?;
        }

        // (Not for an object read without some relocations: it isn't
        // written back as it was.)
        let layout = (data.len() <= u32::MAX as usize && !skipped).then(|| {
            let fill = fill(
                data,
                &h,
                &placements,
                &symbol_range,
                strings.map_or(0, <[u8]>::len),
            );
            Layout {
                format,
                optional_header: h.optional_header.len(),
                sections: placements,
                symbol_table: h.symbol_table,
                symbol_records: h.symbols,
                strings: strings.map(Cow::Borrowed),
                // A file the reader accepted is addressed by 32-bit offsets,
                // but may run past 4 GiB; such a file is not laid out again.
                len: u32::try_from(data.len()).unwrap_or(u32::MAX),
                fill,
            }
        });
        Ok(Object {
            format,
            machine: h.machine,
            time_date_stamp: h.time_date_stamp,
            characteristics: h.characteristics,
            optional_header: Cow::Borrowed(&data[h.optional_header]),
            bigobj: h.bigobj,
            sections,
            symbols,
            style: if style.llvm() {
                Style::Llvm
            } else {
                Style::Msvc
            },
            layout,
        })
    }
}

/// Reads the line numbers of the section whose header is `header` (whose
/// range has been checked).
fn read_line_numbers(
    section: &mut Section<'_>,
    header: &SectionHeader,
    data: &[u8],
    resolver: &Resolver<'_>,
) -> Result<()> {
    let count = usize::from(header.number_of_linenumbers.get());
    if count == 0 {
        return Ok(());
    }
    let line_records: &[raw::LineNumber] = records(
        data,
        u64::from(header.pointer_to_linenumbers.get()),
        count,
        "line numbers",
    )?;
    for record in line_records {
        let first = record.symbol_or_address.get();
        let number = record.line.get();
        section
            .line_numbers
            .push(match (number, resolver.symbol(first)) {
                (0, Some(symbol)) => LineNumber::Function(symbol),
                _ => LineNumber::Line {
                    address: first,
                    number,
                },
            });
    }
    Ok(())
}

/// The bytes outside every part that aren't all zero.
fn fill<'data>(
    data: &'data [u8],
    h: &Header,
    placements: &[Placement],
    symbols: &core::ops::Range<usize>,
    strings: usize,
) -> Vec<(u32, Cow<'data, [u8]>)> {
    let mut parts: Vec<(usize, usize)> = Vec::with_capacity(placements.len() * 2 + 3);
    parts.push((0, h.section_table + placements.len() * SECTION_HEADER_SIZE));
    for p in placements {
        if !p.uninitialized && p.size > 0 {
            parts.push((p.data as usize, p.data as usize + p.size as usize));
        }
        let relocations = p.relocation_count as usize + usize::from(p.extended.is_some());
        if relocations > 0 {
            let at = p.relocations as usize;
            parts.push((at, at + relocations * RELOCATION_SIZE));
        }
        if p.line_count > 0 {
            let at = p.line_numbers as usize;
            parts.push((at, at + p.line_count as usize * LINE_NUMBER_SIZE));
        }
    }
    parts.push((symbols.start, symbols.end));
    parts.push((symbols.end, symbols.end + strings));
    parts.sort_unstable();
    let mut fill = Vec::new();
    let mut gap = |from: usize, to: usize| {
        let bytes = &data[from..to];
        if bytes.iter().any(|&b| b != 0) {
            fill.push((from as u32, Cow::Borrowed(bytes)));
        }
    };
    let mut at = 0;
    for (start, end) in parts {
        if start > at {
            gap(at, start);
        }
        at = at.max(end);
    }
    if at < data.len() {
        gap(at, data.len());
    }
    fill
}

#[cfg(test)]
#[path = "read_tests.rs"]
mod tests;

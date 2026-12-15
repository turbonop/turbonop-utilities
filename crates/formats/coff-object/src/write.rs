//! Writing an object: in the layout it was read with, if it still fits,
//! and otherwise afresh.

use alloc::borrow::Cow;
use alloc::vec::Vec;
use core::mem::offset_of;

use turbonop_coff::raw::{
    self, BigObjHeader as RawBigObjHeader, EXTENDED_RELOCATION_COUNT, FileHeader, NAME_SIZE,
    SectionHeader, name_field_text, symbol_name_offset,
};
use turbonop_coff::section_characteristics as scn;
use turbonop_coff::{ANONYMOUS_SIG1, ANONYMOUS_SIG2, BIGOBJ_CLASS_ID, section_number};
use turbonop_core::{Error, ErrorKind, Result, U16Le, U32Le, as_bytes};

use crate::auxiliary::{self, Place};
use crate::layout::{Layout, Placement};
use crate::object::{
    Aux, Format, LineNumber, LineNumberRef, Name, Object, SectionData, SectionId, SectionNumber,
    Style, SymbolId,
};
use crate::read::{LINE_NUMBER_SIZE, RELOCATION_SIZE, SECTION_HEADER_SIZE};
use crate::strings::{self, Request};

/// A symbol record's `Value` (the same in both formats).
const SYMBOL_VALUE: usize = offset_of!(raw::Symbol, value);
/// A symbol record's `SectionNumber` (the same in both formats; 16 bits
/// in a regular object, 32 in big-obj).
const SYMBOL_SECTION_NUMBER: usize = offset_of!(raw::Symbol, section_number);
/// Where a name field holds a string-table offset (after four zero
/// bytes).
const NAME_OFFSET: usize = 4;
/// A line number record's `Linenumber`.
const LINE_NUMBER_LINE: usize = offset_of!(raw::LineNumber, line);

/// A symbol record's last fields' offsets in `format`: `Type`,
/// `StorageClass`, and `NumberOfAuxSymbols`.
fn symbol_tail(format: Format) -> (usize, usize, usize) {
    match format {
        Format::Regular => (
            offset_of!(raw::Symbol, kind),
            offset_of!(raw::Symbol, storage_class),
            offset_of!(raw::Symbol, number_of_aux_symbols),
        ),
        Format::BigObj => (
            offset_of!(raw::SymbolEx, kind),
            offset_of!(raw::SymbolEx, storage_class),
            offset_of!(raw::SymbolEx, number_of_aux_symbols),
        ),
    }
}

fn invalid(what: &'static str) -> Error {
    Error::new(ErrorKind::Malformed, 0, what)
}

fn too_big(what: &'static str) -> Error {
    Error::new(ErrorKind::Overflow, 0, what)
}

/// How a name is written: its field as read, a fresh inline field, or a
/// string-table request.
enum NameField {
    Field([u8; NAME_SIZE]),
    /// A request in the string table (its index), and the field as read if
    /// it may be kept (it is, if the request gets the same offset).
    Table(usize, Option<[u8; NAME_SIZE]>),
}

/// Where the object's parts go.
struct Plan {
    sections: Vec<Placement>,
    symbol_table: u32,
    len: usize,
}

/// Where each hole is, and its bytes.
type Holes<'data> = Vec<(usize, &'data [u8])>;

/// An object written but for its larger borrowed section data: the file's
/// other bytes, and where each piece of that data goes. The pieces put
/// between the bytes, each at its offset, are the file [`Object::write`]
/// makes, without a copy of the data the object borrows (and without
/// memory set aside for it: only the bytes written are held).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Skeleton<'data> {
    /// The file without the holes: the bytes before the first hole, then
    /// those between it and the next, and so on.
    pub bytes: Vec<u8>,
    /// Each hole's offset in the file, and the bytes that fill it, in
    /// order of offset.
    pub holes: Vec<(usize, &'data [u8])>,
    /// Where the symbol table (and the string table after it) is in
    /// [`bytes`](Self::bytes): the headers are where the file has them,
    /// but holes may come before the symbol table.
    pub symbol_table: u32,
}

impl Skeleton<'_> {
    /// The file's length.
    pub fn len(&self) -> usize {
        self.bytes.len() + self.holes.iter().map(|h| h.1.len()).sum::<usize>()
    }

    /// Whether the file is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The file as pieces in order: the stretches of [`bytes`](Self::bytes)
    /// between holes, and the holes' bytes.
    pub fn parts(&self) -> Vec<&[u8]> {
        skeleton_parts(&self.bytes, &self.holes)
    }

    /// The file, gathered.
    pub fn to_file(&self) -> Vec<u8> {
        self.parts().concat()
    }
}

/// The pieces of a file whose bytes but `holes` (sorted, at their offsets
/// in the file) are `bytes`, in order (see [`Skeleton`]).
pub fn skeleton_parts<'a>(bytes: &'a [u8], holes: &[(usize, &'a [u8])]) -> Vec<&'a [u8]> {
    let mut out = Vec::with_capacity(holes.len() * 2 + 1);
    // The file's offset, and the bytes'.
    let (mut at, mut taken) = (0, 0);
    for &(start, piece) in holes {
        if start > at {
            out.push(&bytes[taken..taken + (start - at)]);
            taken += start - at;
        }
        if !piece.is_empty() {
            out.push(piece);
        }
        at = start + piece.len();
    }
    if taken < bytes.len() {
        out.push(&bytes[taken..]);
    }
    out
}

/// Where writes go: the file, or the file without its holes (each write
/// at a file offset is moved back by the holes before it; none falls in
/// one).
struct Out<'o> {
    file: &'o mut [u8],
    /// Each hole's offset and length, in order, and the total length of
    /// the holes before each.
    holes: Vec<(usize, usize)>,
    before: Vec<usize>,
}

impl Out<'_> {
    /// The length of the holes before `offset`.
    fn shift(&self, offset: usize) -> usize {
        let after = self.holes.partition_point(|h| h.0 <= offset);
        match after.checked_sub(1) {
            None => 0,
            Some(previous) => self.before[previous] + self.holes[previous].1,
        }
    }

    fn at(&mut self, offset: usize, len: usize) -> &mut [u8] {
        let after = self.holes.partition_point(|h| h.0 <= offset);
        debug_assert!(
            after == 0 || self.holes[after - 1].0 + self.holes[after - 1].1 <= offset || len == 0,
            "a write in a hole"
        );
        debug_assert!(
            self.holes
                .get(after)
                .is_none_or(|&(h, _)| offset + len <= h),
            "a write across a hole"
        );
        let at = offset - self.shift(offset);
        &mut self.file[at..at + len]
    }
}

impl<'data> Object<'data> {
    /// The object as a file.
    pub fn write(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.write_to(&mut out)?;
        Ok(out)
    }

    /// The object as a file but for section data it borrows of at least
    /// `min` bytes, which is left to fill in (see [`Skeleton`]).
    pub fn write_skeleton(&self, min: usize) -> Result<Skeleton<'data>> {
        let mut out = Vec::new();
        let mut holes = Vec::new();
        let symbol_table = self.write_impl(&mut out, Some((min, &mut holes)))?;
        Ok(Skeleton {
            bytes: out,
            holes,
            symbol_table,
        })
    }

    /// The object's length if it were laid out afresh now (as after
    /// [`forget_layout`](Object::forget_layout)), in its
    /// [`Style`](crate::Style), without writing it.
    pub fn fresh_len(&self) -> Result<usize> {
        let stride = self.format.record_size();
        let mut records = 0usize;
        for s in &self.symbols {
            records += 1 + s.aux.count(stride);
        }
        let records = u32::try_from(records).map_err(|_| too_big("symbol table"))?;
        let mut requests = Vec::new();
        for s in &self.symbols {
            symbol_name(&s.name, None, &mut requests);
        }
        for s in &self.sections {
            section_name(&s.name, None, &mut requests);
        }
        let (table, _) = strings::build(&requests, None, self.style);
        Ok(self.fresh_plan(records, table.len())?.len)
    }

    /// Appends the object, as a file, to `out`.
    ///
    /// The object is laid out as it was read if every part still has its
    /// size then (and the string table still holds every name it did), and
    /// otherwise afresh in its [`Style`](crate::Style). Fails if the
    /// object can't be written: references to sections or symbols that
    /// don't exist, a name with a NUL, more sections than the format
    /// allows, a header field the format lacks, or a file past 4 GiB.
    pub fn write_to(&self, out: &mut Vec<u8>) -> Result<()> {
        self.write_impl(out, None).map(|_| ())
    }

    /// Returns where the symbol table went in `out` (from the start of
    /// what was written: not where the file has it, if holes come before
    /// it).
    fn write_impl(
        &self,
        out: &mut Vec<u8>,
        mut holes: Option<(usize, &mut Holes<'data>)>,
    ) -> Result<u32> {
        self.check()?;
        let format = self.format;
        let stride = format.record_size();

        // Each symbol's table index.
        let mut indices = Vec::with_capacity(self.symbols.len());
        let mut records = 0usize;
        for s in &self.symbols {
            indices.push(u32::try_from(records).map_err(|_| too_big("symbol table"))?);
            records += 1 + s.aux.count(stride);
        }
        let records = u32::try_from(records).map_err(|_| too_big("symbol table"))?;

        // The names, and the string table.
        let recorded = self.layout.as_ref().and_then(|l| l.strings.as_deref());
        let mut requests = Vec::new();
        // MSVC's order: symbols' names, then sections'.
        let symbol_names: Vec<NameField> = self
            .symbols
            .iter()
            .map(|s| symbol_name(&s.name, recorded, &mut requests))
            .collect();
        let section_names: Vec<NameField> = self
            .sections
            .iter()
            .map(|s| section_name(&s.name, recorded, &mut requests))
            .collect();
        let (table, offsets) = strings::build(&requests, recorded, self.style);
        // With no table as read and no long names, a recorded layout that
        // had no string table keeps none.
        let fits = self
            .layout
            .as_ref()
            .filter(|l| self.fits(l, records, &table, &requests));
        let table: &[u8] = match fits {
            Some(l) if l.strings.is_none() => &[],
            _ => &table,
        };

        let plan = match fits {
            Some(l) => Plan {
                sections: l.sections.clone(),
                symbol_table: l.symbol_table,
                len: l.len as usize,
            },
            None => self.fresh_plan(records, table.len())?,
        };

        // The holes: each borrowed piece of section data of `min` bytes or
        // more, which isn't written (none among the headers, which stay
        // where the file has them), and which no other part overlaps (a
        // recorded layout's parts can overlap, as a damaged file's do: a
        // hole holds its piece alone).
        let headers = self.section_table_offset() + self.sections.len() * SECTION_HEADER_SIZE;
        let candidate = |s: &crate::object::Section<'_>, p: &Placement, min: usize| {
            matches!(&s.data, SectionData::Bytes(Cow::Borrowed(bytes))
                if bytes.len() >= min && !bytes.is_empty() && p.data as usize >= headers)
        };
        let mut is_hole = alloc::vec![false; self.sections.len()];
        let mut gaps = Vec::new();
        if let Some((min, holes)) = &mut holes {
            // Every part's range: the candidates', and the others'.
            let mut parts: Vec<(usize, usize, Option<usize>)> = Vec::new();
            for (index, (s, p)) in self.sections.iter().zip(&plan.sections).enumerate() {
                let size = s.data.size() as usize;
                let hole = candidate(s, p, *min).then_some(index);
                parts.push((p.data as usize, size, hole));
                let count = s.relocations.len() + usize::from(p.extended.is_some());
                parts.push((p.relocations as usize, count * RELOCATION_SIZE, None));
                parts.push((
                    p.line_numbers as usize,
                    s.line_numbers.len() * LINE_NUMBER_SIZE,
                    None,
                ));
            }
            parts.push((0, headers, None));
            parts.push((
                plan.symbol_table as usize,
                records as usize * stride + table.len(),
                None,
            ));
            if let Some(l) = fits {
                parts.extend(l.fill.iter().map(|(at, b)| (*at as usize, b.len(), None)));
            }
            parts.retain(|p| p.1 > 0);
            parts.sort_unstable();
            // A candidate is a hole if no other part overlaps it: none
            // before it ends past its start (`end`, the furthest end so
            // far), and the next starts after its end (sorted by start, any
            // later one that overlaps it overlaps the next too).
            let mut end = 0usize;
            for (part_index, &(at, len, hole)) in parts.iter().enumerate() {
                if let Some(index) = hole {
                    is_hole[index] = at >= end
                        && parts
                            .get(part_index + 1)
                            .is_none_or(|next| next.0 >= at + len);
                }
                end = end.max(at + len);
            }
            for (index, (s, p)) in self.sections.iter().zip(&plan.sections).enumerate() {
                if let SectionData::Bytes(Cow::Borrowed(bytes)) = &s.data
                    && is_hole[index]
                {
                    holes.push((p.data as usize, *bytes));
                }
            }
            holes.sort_unstable_by_key(|hole| hole.0);
            gaps = holes.iter().map(|hole| (hole.0, hole.1.len())).collect();
        }
        let mut before = Vec::with_capacity(gaps.len());
        let mut total = 0;
        for &(_, hole_len) in &gaps {
            before.push(total);
            total += hole_len;
        }
        let start = out.len();
        out.resize(start + plan.len - total, 0);
        let mut file = Out {
            file: &mut out[start..],
            holes: gaps,
            before,
        };
        let header = self.section_table_offset();
        self.write_header(file.at(0, header), &plan, records);
        let put16 = |b: &mut [u8], o: usize, v: u16| b[o..o + 2].copy_from_slice(&v.to_le_bytes());
        let put32 = |b: &mut [u8], o: usize, v: u32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());

        // The section table, data, relocations, and line numbers.
        let table_at = self.section_table_offset();
        for (index, (s, p)) in self.sections.iter().zip(&plan.sections).enumerate() {
            let header_bytes = file.at(table_at + index * SECTION_HEADER_SIZE, SECTION_HEADER_SIZE);
            let field = match section_names[index] {
                NameField::Field(f) => f,
                NameField::Table(request, kept) => match kept {
                    Some(f) if strings::section_name_offset(&f) == Some(offsets[request]) => f,
                    _ => strings::section_name_field(offsets[request]),
                },
            };
            let extended = p.extended.is_some();
            let mut characteristics = s.characteristics;
            if fits.is_none() {
                characteristics &= !scn::LNK_NRELOC_OVFL;
                if extended {
                    characteristics |= scn::LNK_NRELOC_OVFL;
                }
            }
            let header = SectionHeader {
                name: field,
                virtual_size: U32Le::new(s.virtual_size),
                virtual_address: U32Le::new(s.virtual_address),
                size_of_raw_data: U32Le::new(s.size()),
                pointer_to_raw_data: U32Le::new(p.data),
                pointer_to_relocations: U32Le::new(p.relocations),
                pointer_to_linenumbers: U32Le::new(p.line_numbers),
                // Counts were checked against the format (and a recorded
                // layout's counts are the counts).
                number_of_relocations: U16Le::new(if extended {
                    EXTENDED_RELOCATION_COUNT
                } else {
                    s.relocations.len() as u16
                }),
                number_of_linenumbers: U16Le::new(s.line_numbers.len() as u16),
                characteristics: U32Le::new(characteristics),
            };
            header_bytes.copy_from_slice(as_bytes(&header));

            match &s.data {
                // A hole.
                _ if is_hole[index] => {}
                SectionData::Bytes(bytes) if !bytes.is_empty() => {
                    file.at(p.data as usize, bytes.len()).copy_from_slice(bytes);
                }
                _ => {}
            }
            let mut at = p.relocations as usize;
            let mut put_relocation = |at: usize, relocation: raw::Relocation| {
                file.at(at, RELOCATION_SIZE)
                    .copy_from_slice(as_bytes(&relocation));
            };
            if let Some((symbol, kind)) = p.extended {
                // (The first relocation holds the count, itself included.)
                put_relocation(
                    at,
                    raw::Relocation {
                        virtual_address: U32Le::new(s.relocations.len() as u32 + 1),
                        symbol_table_index: U32Le::new(symbol),
                        kind: U16Le::new(kind),
                    },
                );
                at += RELOCATION_SIZE;
            }
            for relocation in &s.relocations {
                put_relocation(
                    at,
                    raw::Relocation {
                        virtual_address: U32Le::new(relocation.offset),
                        symbol_table_index: U32Le::new(indices[relocation.symbol.index()]),
                        kind: U16Le::new(relocation.kind),
                    },
                );
                at += RELOCATION_SIZE;
            }
            let mut at = p.line_numbers as usize;
            for line in &s.line_numbers {
                let record = file.at(at, LINE_NUMBER_SIZE);
                match *line {
                    LineNumber::Function(symbol) => put32(record, 0, indices[symbol.index()]),
                    LineNumber::Line { address, number } => {
                        put32(record, 0, address);
                        put16(record, LINE_NUMBER_LINE, number);
                    }
                }
                at += LINE_NUMBER_SIZE;
            }
        }

        // The symbol table.
        let place = Placer {
            indices: &indices,
            sections: &plan.sections,
        };
        let mut at = plan.symbol_table as usize;
        let symbol_table = (at - file.shift(at)) as u32;
        let (kind_at, storage_class_at, aux_count_at) = symbol_tail(format);
        for (s, name) in self.symbols.iter().zip(&symbol_names) {
            let record = file.at(at, stride);
            match *name {
                NameField::Field(f) => record[..NAME_SIZE].copy_from_slice(&f),
                NameField::Table(request, _) => put32(record, NAME_OFFSET, offsets[request]),
            }
            put32(record, SYMBOL_VALUE, s.value);
            match format {
                // The number was checked to fit.
                Format::Regular => put16(record, SYMBOL_SECTION_NUMBER, s.section.raw() as u16),
                Format::BigObj => put32(record, SYMBOL_SECTION_NUMBER, s.section.raw() as u32),
            }
            put16(record, kind_at, s.kind);
            record[storage_class_at] = s.storage_class.0;
            let count = s.aux.count(stride);
            record[aux_count_at] = count as u8;
            at += stride;
            auxiliary::encode(&s.aux, format, &place, file.at(at, count * stride));
            at += count * stride;
        }
        file.at(at, table.len()).copy_from_slice(table);

        if let Some(l) = fits {
            for (at, bytes) in &l.fill {
                file.at(*at as usize, bytes.len()).copy_from_slice(bytes);
            }
        }
        Ok(symbol_table)
    }

    fn section_table_offset(&self) -> usize {
        self.format.header_size() + self.optional_header.len()
    }

    /// Whether the object still fits `layout`: every part is the size it
    /// was, and the string table is the one read.
    fn fits(
        &self,
        layout: &Layout<'_>,
        records: u32,
        table: &[u8],
        requests: &[Request<'_>],
    ) -> bool {
        let strings_fit = match &layout.strings {
            Some(s) => s.len() == table.len(),
            None => requests.is_empty(),
        };
        layout.format == self.format
            && layout.optional_header == self.optional_header.len()
            && layout.sections.len() == self.sections.len()
            && layout.symbol_records == records
            && strings_fit
            && self.sections.iter().zip(&layout.sections).all(|(s, p)| {
                p.size == s.size()
                    && p.uninitialized == matches!(s.data, SectionData::Uninitialized(_))
                    && p.relocation_count as usize == s.relocations.len()
                    && p.line_count as usize == s.line_numbers.len()
            })
    }

    /// A fresh layout: the headers, then each section's data, relocations,
    /// and line numbers, then the symbol and string tables.
    fn fresh_plan(&self, records: u32, strings: usize) -> Result<Plan> {
        let mut at =
            (self.section_table_offset() + self.sections.len() * SECTION_HEADER_SIZE) as u64;
        let offset = |at: u64| u32::try_from(at).map_err(|_| too_big("object past 4 GiB"));
        let mut sections = Vec::with_capacity(self.sections.len());
        for s in &self.sections {
            let data = match &s.data {
                SectionData::Bytes(b) if !b.is_empty() => true,
                SectionData::Bytes(_) => {
                    self.style == Style::Llvm
                        && s.characteristics & scn::CNT_UNINITIALIZED_DATA == 0
                }
                SectionData::Uninitialized(_) => false,
            };
            let data_at = if data { offset(at)? } else { 0 };
            at += s.bytes().len() as u64;
            let extended = s.needs_extended_relocations();
            let relocations = if s.relocations.is_empty() {
                0
            } else {
                offset(at)?
            };
            at += (s.relocations.len() + usize::from(extended)) as u64 * RELOCATION_SIZE as u64;
            let line_numbers = if s.line_numbers.is_empty() {
                0
            } else {
                offset(at)?
            };
            at += s.line_numbers.len() as u64 * LINE_NUMBER_SIZE as u64;
            sections.push(Placement {
                data: data_at,
                relocations,
                line_numbers,
                size: s.size(),
                uninitialized: matches!(s.data, SectionData::Uninitialized(_)),
                relocation_count: s.relocations.len() as u32,
                line_count: s.line_numbers.len() as u32,
                extended: extended.then_some((0, 0)),
            });
        }
        let symbol_table = offset(at)?;
        at += u64::from(records) * self.format.record_size() as u64;
        at += strings as u64;
        offset(at)?;
        Ok(Plan {
            sections,
            symbol_table,
            len: at as usize,
        })
    }

    /// Writes the header (and a regular object's optional header) into
    /// `file`, which is their size.
    fn write_header(&self, file: &mut [u8], plan: &Plan, records: u32) {
        // Counts were checked to fit.
        let sections = self.sections.len() as u32;
        match self.format {
            Format::Regular => {
                let header = FileHeader {
                    machine: U16Le::new(self.machine.0),
                    number_of_sections: U16Le::new(sections as u16),
                    time_date_stamp: U32Le::new(self.time_date_stamp),
                    pointer_to_symbol_table: U32Le::new(plan.symbol_table),
                    number_of_symbols: U32Le::new(records),
                    size_of_optional_header: U16Le::new(self.optional_header.len() as u16),
                    characteristics: U16Le::new(self.characteristics),
                };
                let (header_bytes, optional) = file.split_at_mut(size_of::<FileHeader>());
                header_bytes.copy_from_slice(as_bytes(&header));
                optional.copy_from_slice(&self.optional_header);
            }
            Format::BigObj => {
                let header = RawBigObjHeader {
                    sig1: U16Le::new(ANONYMOUS_SIG1),
                    sig2: U16Le::new(ANONYMOUS_SIG2),
                    version: U16Le::new(self.bigobj.version),
                    machine: U16Le::new(self.machine.0),
                    time_date_stamp: U32Le::new(self.time_date_stamp),
                    class_id: BIGOBJ_CLASS_ID,
                    size_of_data: U32Le::new(self.bigobj.size_of_data),
                    flags: U32Le::new(self.bigobj.flags),
                    meta_data_size: U32Le::new(self.bigobj.meta_data_size),
                    meta_data_offset: U32Le::new(self.bigobj.meta_data_offset),
                    number_of_sections: U32Le::new(sections),
                    pointer_to_symbol_table: U32Le::new(plan.symbol_table),
                    number_of_symbols: U32Le::new(records),
                };
                file.copy_from_slice(as_bytes(&header));
            }
        }
    }

    /// Checks that the object can be written: that its references name
    /// sections and symbols that exist, and that it fits its format.
    fn check(&self) -> Result<()> {
        let format = self.format;
        let stride = format.record_size();
        let sections = self.sections.len();
        let max_sections = match format {
            Format::Regular => usize::from(section_number::MAX_REGULAR),
            Format::BigObj => i32::MAX as usize,
        };
        if sections > max_sections {
            return Err(too_big("more sections than the format allows"));
        }
        match format {
            Format::Regular => {
                if self.optional_header.len() > usize::from(u16::MAX) {
                    return Err(too_big("optional header"));
                }
            }
            Format::BigObj => {
                if self.characteristics != 0 || !self.optional_header.is_empty() {
                    return Err(Error::new(
                        ErrorKind::Unsupported,
                        0,
                        "a big-obj header has no characteristics or optional header",
                    ));
                }
            }
        }
        let section = |id: SectionId| {
            (id.index() < sections)
                .then_some(())
                .ok_or(invalid("a reference to a section that doesn't exist"))
        };
        let symbol = |id: SymbolId| {
            (id.index() < self.symbols.len())
                .then_some(())
                .ok_or(invalid("a reference to a symbol that doesn't exist"))
        };
        let lines = |at: LineNumberRef| {
            section(at.section)?;
            ((at.index as usize) < self.sections[at.section.index()].line_numbers.len())
                .then_some(())
                .ok_or(invalid("a reference to a line number that doesn't exist"))
        };
        for s in &self.sections {
            check_name(&s.name)?;
            if s.bytes().len() > u32::MAX as usize {
                return Err(too_big("section data"));
            }
            if s.relocations.len() >= u32::MAX as usize {
                return Err(too_big("relocations"));
            }
            if s.line_numbers.len() > usize::from(u16::MAX) {
                return Err(too_big("line numbers"));
            }
            for r in &s.relocations {
                symbol(r.symbol)?;
            }
            for l in &s.line_numbers {
                if let LineNumber::Function(id) = *l {
                    symbol(id)?;
                }
            }
        }
        for s in &self.symbols {
            check_name(&s.name)?;
            match s.section {
                SectionNumber::Section(id) => section(id)?,
                SectionNumber::Other(n) => {
                    let fits = match format {
                        Format::Regular => (section_number::MIN_REGULAR
                            ..=i32::from(section_number::MAX_REGULAR))
                            .contains(&n),
                        Format::BigObj => true,
                    };
                    if !fits {
                        return Err(invalid("a section number the format can't hold"));
                    }
                }
                _ => {}
            }
            if s.aux.count(stride) > usize::from(u8::MAX) {
                return Err(too_big("auxiliary records"));
            }
            match &s.aux {
                Aux::None => {}
                Aux::Function(f) => {
                    f.tag.map_or(Ok(()), symbol)?;
                    f.next.map_or(Ok(()), symbol)?;
                    f.line_numbers.map_or(Ok(()), lines)?;
                }
                Aux::BeginEnd(b) => b.next.map_or(Ok(()), symbol)?,
                Aux::WeakExternal(w) => symbol(w.tag)?,
                Aux::File { name, .. } => {
                    if name.contains(&0) {
                        return Err(invalid("a file name with a NUL"));
                    }
                }
                Aux::Section(d) => d.number.map_or(Ok(()), section)?,
                Aux::ClrToken(c) => symbol(c.symbol)?,
                Aux::Raw(bytes) => {
                    if bytes.len() % stride != 0 {
                        return Err(invalid(
                            "auxiliary records that aren't a whole number of records",
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

fn check_name(name: &Name<'_>) -> Result<()> {
    if name.as_bytes().contains(&0) {
        return Err(invalid("a name with a NUL"));
    }
    if name.as_bytes().len() > u32::MAX as usize / 2 {
        return Err(too_big("a name"));
    }
    Ok(())
}

/// How a section's name is written. A field as read is kept if it still
/// gives the name: inline, or through the string table as read.
fn section_name<'a>(
    name: &'a Name<'_>,
    recorded: Option<&[u8]>,
    requests: &mut Vec<Request<'a>>,
) -> NameField {
    let bytes = name.as_bytes();
    if let Some(field) = name.stored {
        match crate::read::section_name(&field, recorded) {
            Some(long) if long == bytes => {
                requests.push(Request {
                    name: bytes,
                    hint: strings::section_name_offset(&field),
                });
                return NameField::Table(requests.len() - 1, Some(field));
            }
            Some(_) => {}
            // An inline name that looks like a long one is kept only with
            // the table it was read with (where it gave no name).
            None if (strings::section_name_offset(&field).is_none() || recorded.is_some())
                && name_field_text(&field) == bytes =>
            {
                return NameField::Field(field);
            }
            None => {}
        }
    }
    if bytes.len() <= NAME_SIZE && strings::section_name_offset(&inline_field(bytes)).is_none() {
        NameField::Field(inline_field(bytes))
    } else {
        requests.push(Request {
            name: bytes,
            hint: None,
        });
        NameField::Table(requests.len() - 1, None)
    }
}

/// How a symbol's name is written. A field as read is kept if it still
/// gives the name.
fn symbol_name<'a>(
    name: &'a Name<'_>,
    recorded: Option<&[u8]>,
    requests: &mut Vec<Request<'a>>,
) -> NameField {
    let bytes = name.as_bytes();
    if let Some(field) = name.stored {
        if let Some(offset) = symbol_name_offset(&field) {
            if offset == 0 && bytes.is_empty() {
                return NameField::Field(field);
            }
            if recorded.and_then(|t| strings::get(t, offset)) == Some(bytes) {
                requests.push(Request {
                    name: bytes,
                    hint: Some(offset),
                });
                return NameField::Table(requests.len() - 1, Some(field));
            }
        } else {
            if name_field_text(&field) == bytes {
                return NameField::Field(field);
            }
        }
    }
    if bytes.len() <= NAME_SIZE {
        NameField::Field(inline_field(bytes))
    } else {
        requests.push(Request {
            name: bytes,
            hint: None,
        });
        NameField::Table(requests.len() - 1, None)
    }
}

fn inline_field(bytes: &[u8]) -> [u8; NAME_SIZE] {
    let mut field = [0u8; NAME_SIZE];
    field[..bytes.len()].copy_from_slice(bytes);
    field
}

struct Placer<'a> {
    indices: &'a [u32],
    sections: &'a [Placement],
}

impl Place for Placer<'_> {
    fn symbol(&self, id: SymbolId) -> u32 {
        self.indices[id.index()]
    }

    fn line_number(&self, at: LineNumberRef) -> u32 {
        self.sections[at.section.index()].line_numbers + at.index * LINE_NUMBER_SIZE as u32
    }
}

#[cfg(test)]
#[path = "write_tests.rs"]
mod tests;

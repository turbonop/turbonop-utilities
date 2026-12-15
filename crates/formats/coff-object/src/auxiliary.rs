//! Auxiliary records: which form a symbol's records take, and their
//! encoding.
//!
//! The layouts (the first 18 bytes; a big-obj record has 2 more, unused):
//!
//! | Form | Fields |
//! |---|---|
//! | Function definition | `TagIndex` 0, `TotalSize` 4, `PointerToLinenumber` 8, `PointerToNextFunction` 12 |
//! | `.bf` / `.ef` | `Linenumber` 4, `PointerToNextFunction` 12 |
//! | Weak external | `TagIndex` 0, `Characteristics` 4 |
//! | File | the name, across all the records |
//! | Section definition | `Length` 0, `NumberOfRelocations` 4, `NumberOfLinenumbers` 6, `CheckSum` 8, `Number` 12, `Selection` 14, `HighNumber` 16 (big-obj only) |
//! | CLR token | `bAuxType` 0, `SymbolTableIndex` 2 |
//!
//! Every other byte is unused, and a record is read in its typed form only
//! if those bytes are zero, but a section definition's: it keeps its unused
//! bytes, which a tool has been seen to fill (see
//! [`SectionDefinition::unused`]).

use alloc::borrow::Cow;
use core::mem::offset_of;

use crate::object::{
    Aux, BeginEnd, ClrToken, Format, FunctionDefinition, LineNumberRef, SectionDefinition,
    SectionId, SectionNumber, SymbolId, WeakExternal,
};
use turbonop_coff::raw::{SectionAuxiliary, WeakAuxiliary};
use turbonop_coff::{ComdatSelection, StorageClass, symbol_type};

use turbonop_core::{u16_le_at, u32_le_at};

/// A function definition's fields' offsets.
mod function_definition {
    /// `TagIndex`.
    pub const TAG_INDEX: usize = 0;
    /// `TotalSize`.
    pub const TOTAL_SIZE: usize = 4;
    /// `PointerToLinenumber`.
    pub const POINTER_TO_LINENUMBER: usize = 8;
    /// `PointerToNextFunction`.
    pub const POINTER_TO_NEXT_FUNCTION: usize = 12;
}

/// A `.bf` or `.ef` record's fields' offsets.
mod begin_end {
    /// `Linenumber`.
    pub const LINENUMBER: usize = 4;
    /// `PointerToNextFunction`.
    pub const POINTER_TO_NEXT_FUNCTION: usize = 12;
}

/// A CLR token's record's fields' offsets.
mod clr_token {
    /// `bAuxType`.
    pub const AUX_TYPE: usize = 0;
    /// `bReserved`.
    pub const RESERVED: usize = 1;
    /// `SymbolTableIndex`.
    pub const SYMBOL_TABLE_INDEX: usize = 2;
}

/// Where the fields of a function definition and of a `.bf` or `.ef`
/// record end: the bytes after are unused.
const FUNCTION_FIELDS_END: usize = 16;

// A section definition's fields' offsets: the regular form's are the
// big-obj form's, but that it has its unused bytes where the big-obj form
// has `HighNumber`.
/// A section definition's `Length`.
const SECTION_LENGTH: usize = offset_of!(SectionAuxiliary, length);
/// A section definition's `NumberOfRelocations`.
const SECTION_RELOCATIONS: usize = offset_of!(SectionAuxiliary, number_of_relocations);
/// A section definition's `NumberOfLinenumbers`.
const SECTION_LINE_NUMBERS: usize = offset_of!(SectionAuxiliary, number_of_linenumbers);
/// A section definition's `CheckSum`.
const SECTION_CHECKSUM: usize = offset_of!(SectionAuxiliary, checksum);
/// A section definition's `Number` (its low half, in big-obj).
pub(crate) const SECTION_NUMBER: usize = offset_of!(SectionAuxiliary, number);
/// A section definition's `Selection`.
pub(crate) const SECTION_SELECTION: usize = offset_of!(SectionAuxiliary, selection);
/// A section definition's `bReserved`.
const SECTION_RESERVED: usize = offset_of!(SectionAuxiliary, reserved);
/// A big-obj section definition's `HighNumber`; a regular one's unused
/// bytes.
pub(crate) const SECTION_HIGH_NUMBER: usize = offset_of!(SectionAuxiliary, high_number);
/// A big-obj section definition's unused bytes after `HighNumber`.
const SECTION_BIGOBJ_UNUSED: usize = offset_of!(SectionAuxiliary, unused);
/// How far `HighNumber` shifts the section number.
pub(crate) const SECTION_HIGH_NUMBER_SHIFT: u32 = 16;

/// A weak external's `TagIndex`.
pub(crate) const WEAK_TAG_INDEX: usize = offset_of!(WeakAuxiliary, tag_index);
/// A weak external's `Characteristics`.
pub(crate) const WEAK_CHARACTERISTICS: usize = offset_of!(WeakAuxiliary, characteristics);
/// Where a weak external's fields end: the bytes after are unused.
pub(crate) const WEAK_FIELDS_END: usize = offset_of!(WeakAuxiliary, unused);

/// Whether `bytes` is all zero.
fn zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&x| x == 0)
}

/// What a symbol's primary record says about the form of its auxiliary
/// records.
pub(crate) struct Primary {
    /// `Value`.
    pub value: u32,
    /// `SectionNumber`.
    pub section: SectionNumber,
    /// `Type`.
    pub kind: u16,
    /// `StorageClass`.
    pub storage_class: StorageClass,
}

/// How the reader turns the file's references into the model's.
pub(crate) trait Resolve {
    /// The symbol whose primary record is at table index `index`.
    fn symbol(&self, index: u32) -> Option<SymbolId>;
    /// The section with 1-based number `number`.
    fn section(&self, number: u32) -> Option<SectionId>;
    /// The line number record at file offset `offset`.
    fn line_number(&self, offset: u32) -> Option<LineNumberRef>;
}

/// The typed form of a symbol's auxiliary records `aux` (`count` records
/// of `format`'s size), or [`Aux::Raw`].
pub(crate) fn decode<'data>(
    primary: &Primary,
    aux: &'data [u8],
    count: usize,
    format: Format,
    resolve: &impl Resolve,
) -> Aux<'data> {
    if count == 0 {
        return Aux::None;
    }
    decode_typed(primary, aux, count, format, resolve).unwrap_or(Aux::Raw(Cow::Borrowed(aux)))
}

fn decode_typed<'data>(
    primary: &Primary,
    aux: &'data [u8],
    count: usize,
    format: Format,
    resolve: &impl Resolve,
) -> Option<Aux<'data>> {
    let stride = format.record_size();
    if primary.storage_class == StorageClass::FILE {
        let len = aux.iter().position(|&b| b == 0).unwrap_or(aux.len());
        let name = &aux[..len];
        let extra_records = u8::try_from(count - len.div_ceil(stride)).ok()?;
        return (len > 0 && zero(&aux[len..])).then_some(Aux::File {
            name: Cow::Borrowed(name),
            extra_records,
        });
    }
    if count != 1 {
        return None;
    }
    let record = aux;
    let tail_zero = zero(&record[FUNCTION_FIELDS_END..]);
    let optional = |index: u32| match index {
        0 => Some(None),
        i => resolve.symbol(i).map(Some),
    };
    match primary.storage_class {
        StorageClass::FUNCTION => {
            use begin_end::{LINENUMBER, POINTER_TO_NEXT_FUNCTION};
            let ok = zero(&record[..LINENUMBER])
                && zero(&record[LINENUMBER + size_of::<u16>()..POINTER_TO_NEXT_FUNCTION])
                && tail_zero;
            ok.then_some(())?;
            Some(Aux::BeginEnd(BeginEnd {
                line: u16_le_at(record, LINENUMBER)?,
                next: optional(u32_le_at(record, POINTER_TO_NEXT_FUNCTION)?)?,
            }))
        }
        StorageClass::CLR_TOKEN => {
            use clr_token::{AUX_TYPE, RESERVED, SYMBOL_TABLE_INDEX};
            let end = SYMBOL_TABLE_INDEX + size_of::<u32>();
            (record[RESERVED] == 0 && zero(&record[end..])).then_some(())?;
            Some(Aux::ClrToken(ClrToken {
                aux_type: record[AUX_TYPE],
                symbol: resolve.symbol(u32_le_at(record, SYMBOL_TABLE_INDEX)?)?,
            }))
        }
        _ if is_weak_external(primary) => {
            zero(&record[WEAK_FIELDS_END..]).then_some(())?;
            Some(Aux::WeakExternal(WeakExternal {
                tag: resolve.symbol(u32_le_at(record, WEAK_TAG_INDEX)?)?,
                search: u32_le_at(record, WEAK_CHARACTERISTICS)?,
            }))
        }
        _ if is_function_definition(primary) => {
            use function_definition::{
                POINTER_TO_LINENUMBER, POINTER_TO_NEXT_FUNCTION, TAG_INDEX, TOTAL_SIZE,
            };
            tail_zero.then_some(())?;
            let line_numbers = match u32_le_at(record, POINTER_TO_LINENUMBER)? {
                0 => None,
                offset => Some(resolve.line_number(offset)?),
            };
            Some(Aux::Function(FunctionDefinition {
                tag: optional(u32_le_at(record, TAG_INDEX)?)?,
                total_size: u32_le_at(record, TOTAL_SIZE)?,
                line_numbers,
                next: optional(u32_le_at(record, POINTER_TO_NEXT_FUNCTION)?)?,
            }))
        }
        _ if is_section_definition(primary.storage_class, primary.section) => {
            let reserved = record[SECTION_RESERVED];
            let (high, unused) = match format {
                Format::Regular => (
                    0,
                    [
                        reserved,
                        record[SECTION_HIGH_NUMBER],
                        record[SECTION_HIGH_NUMBER + 1],
                    ],
                ),
                Format::BigObj => (
                    u32::from(u16_le_at(record, SECTION_HIGH_NUMBER)?),
                    [
                        reserved,
                        record[SECTION_BIGOBJ_UNUSED],
                        record[SECTION_BIGOBJ_UNUSED + 1],
                    ],
                ),
            };
            let low = u32::from(u16_le_at(record, SECTION_NUMBER)?);
            let number = match low | (high << SECTION_HIGH_NUMBER_SHIFT) {
                0 => None,
                n => Some(resolve.section(n)?),
            };
            Some(Aux::Section(SectionDefinition {
                length: u32_le_at(record, SECTION_LENGTH)?,
                relocations: u16_le_at(record, SECTION_RELOCATIONS)?,
                line_numbers: u16_le_at(record, SECTION_LINE_NUMBERS)?,
                checksum: u32_le_at(record, SECTION_CHECKSUM)?,
                number,
                selection: ComdatSelection(record[SECTION_SELECTION]),
                unused,
            }))
        }
        _ => None,
    }
}

/// A weak external: storage class `WEAK_EXTERNAL`, or (the form the PE
/// specification gives) an undefined external of value 0 with an
/// auxiliary record.
fn is_weak_external(primary: &Primary) -> bool {
    primary.storage_class == StorageClass::WEAK_EXTERNAL
        || (primary.storage_class == StorageClass::EXTERNAL
            && primary.section == SectionNumber::Undefined
            && primary.value == 0)
}

/// A function definition: a function defined in a section, external (as
/// the PE specification has it) or a label (as `armasm64` writes for some).
fn is_function_definition(primary: &Primary) -> bool {
    matches!(
        primary.storage_class,
        StorageClass::EXTERNAL | StorageClass::LABEL
    ) && primary.kind & symbol_type::COMPLEX_MASK == symbol_type::FUNCTION
        && matches!(primary.section, SectionNumber::Section(_))
}

/// Whether a symbol of `storage_class` in `section` with an auxiliary
/// record is a section definition: a static symbol, or (as C++/CLI writes
/// for an appdomain global) an absolute external.
pub(crate) fn is_section_definition(storage_class: StorageClass, section: SectionNumber) -> bool {
    storage_class == StorageClass::STATIC
        || (storage_class == StorageClass::EXTERNAL && section == SectionNumber::Absolute)
}

/// How the writer turns the model's references into the file's.
pub(crate) trait Place {
    /// The table index of symbol `id`.
    fn symbol(&self, id: SymbolId) -> u32;
    /// The file offset of a line number record.
    fn line_number(&self, at: LineNumberRef) -> u32;
}

/// Writes `aux` into `out` (exactly its records' bytes, zeroed).
pub(crate) fn encode(aux: &Aux<'_>, format: Format, place: &impl Place, out: &mut [u8]) {
    let put16 = |out: &mut [u8], o: usize, v: u16| out[o..o + 2].copy_from_slice(&v.to_le_bytes());
    let put32 = |out: &mut [u8], o: usize, v: u32| out[o..o + 4].copy_from_slice(&v.to_le_bytes());
    let optional = |id: Option<SymbolId>| id.map_or(0, |id| place.symbol(id));
    match aux {
        Aux::None => {}
        Aux::Function(f) => {
            use function_definition::{
                POINTER_TO_LINENUMBER, POINTER_TO_NEXT_FUNCTION, TAG_INDEX, TOTAL_SIZE,
            };
            put32(out, TAG_INDEX, optional(f.tag));
            put32(out, TOTAL_SIZE, f.total_size);
            let line_numbers = f.line_numbers.map_or(0, |at| place.line_number(at));
            put32(out, POINTER_TO_LINENUMBER, line_numbers);
            put32(out, POINTER_TO_NEXT_FUNCTION, optional(f.next));
        }
        Aux::BeginEnd(b) => {
            put16(out, begin_end::LINENUMBER, b.line);
            put32(out, begin_end::POINTER_TO_NEXT_FUNCTION, optional(b.next));
        }
        Aux::WeakExternal(w) => {
            put32(out, WEAK_TAG_INDEX, place.symbol(w.tag));
            put32(out, WEAK_CHARACTERISTICS, w.search);
        }
        Aux::File { name, .. } => out[..name.len()].copy_from_slice(name),
        Aux::Section(s) => {
            let number = s.number.map_or(0, SectionId::number);
            put32(out, SECTION_LENGTH, s.length);
            put16(out, SECTION_RELOCATIONS, s.relocations);
            put16(out, SECTION_LINE_NUMBERS, s.line_numbers);
            put32(out, SECTION_CHECKSUM, s.checksum);
            // The writer has checked that the number fits the format.
            put16(out, SECTION_NUMBER, number as u16);
            out[SECTION_SELECTION] = s.selection.0;
            out[SECTION_RESERVED] = s.unused[0];
            match format {
                Format::Regular => out[SECTION_HIGH_NUMBER..SECTION_HIGH_NUMBER + 2]
                    .copy_from_slice(&s.unused[1..]),
                Format::BigObj => {
                    put16(
                        out,
                        SECTION_HIGH_NUMBER,
                        (number >> SECTION_HIGH_NUMBER_SHIFT) as u16,
                    );
                    out[SECTION_BIGOBJ_UNUSED..SECTION_BIGOBJ_UNUSED + 2]
                        .copy_from_slice(&s.unused[1..]);
                }
            }
        }
        Aux::ClrToken(c) => {
            out[clr_token::AUX_TYPE] = c.aux_type;
            put32(out, clr_token::SYMBOL_TABLE_INDEX, place.symbol(c.symbol));
        }
        Aux::Raw(bytes) => out.copy_from_slice(bytes),
    }
}

#[cfg(test)]
#[path = "auxiliary_tests.rs"]
mod tests;

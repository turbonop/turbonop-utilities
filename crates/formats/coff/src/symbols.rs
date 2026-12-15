//! The COFF symbol table and string table.
//!
//! Records are 18 bytes ([`SYMBOL_SIZE`], `IMAGE_SYMBOL`), or 20 in
//! `/bigobj` objects ([`BIGOBJ_SYMBOL_SIZE`], `IMAGE_SYMBOL_EX`, with a
//! 32-bit section number); auxiliary records are the same size as the
//! symbols they follow.

use turbonop_core::{U32Le, bytes_at, read_at};

use core::mem::offset_of;

use crate::raw::{BIGOBJ_SYMBOL_SIZE, NAME_SIZE, SYMBOL_SIZE, SectionAuxiliary, Symbol};
use crate::{ComdatSelection, StorageClass, section_number};

/// Where a symbol record's `Value` is.
const VALUE: usize = offset_of!(Symbol, value);
/// Where a symbol record's `SectionNumber` is.
const SECTION_NUMBER: usize = offset_of!(Symbol, section_number);
/// How far from a symbol record's end its `Type` is: the same in both
/// sizes of record, whose last fields are `Type`, `StorageClass`, and
/// `NumberOfAuxSymbols`.
const KIND_FROM_END: usize = SYMBOL_SIZE - offset_of!(Symbol, kind);
const _: () = assert!(KIND_FROM_END == BIGOBJ_SYMBOL_SIZE - offset_of!(crate::raw::SymbolEx, kind));

/// The COFF string table, which holds long section and symbol names.
///
/// Offsets into it count from the start of its 4-byte size field.
#[derive(Clone, Copy, Debug, Default)]
pub struct StringTable<'data> {
    data: &'data [u8],
}

impl<'data> StringTable<'data> {
    /// Locates the string table at `offset` in `file`. A missing or
    /// malformed table yields an empty one, since it is only consulted for
    /// names that refer to it.
    pub fn parse(file: &'data [u8], offset: u64) -> Self {
        let data = read_at::<U32Le>(file, offset)
            .ok()
            .and_then(|size| {
                // Clamp a truncated table rather than discarding it.
                let size = u64::from(size.get()).min((file.len() as u64).saturating_sub(offset));
                bytes_at(file, offset, size).ok()
            })
            .unwrap_or_default();
        Self { data }
    }

    /// The string at `offset`: to its NUL, or to the table's end (a
    /// damaged table's last string, as the object model reads it).
    pub fn get(&self, offset: u32) -> Option<&'data [u8]> {
        if offset < 4 {
            return None;
        }
        let rest = self.data.get(usize::try_from(offset).ok()?..)?;
        if rest.is_empty() {
            return None;
        }
        Some(&rest[..turbonop_core::find_nul(rest).unwrap_or(rest.len())])
    }

    /// Whether the table holds no string (no more than its size field).
    pub fn is_empty(&self) -> bool {
        self.data.len() <= 4
    }

    /// The table's size, its size field included.
    pub fn size(&self) -> usize {
        self.data.len()
    }
}

/// One primary symbol record and its auxiliary records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoffSymbol<'data> {
    /// Its index in the table (counting auxiliary records).
    pub index: usize,
    /// The name field: the name (padded with NULs), or four zero bytes and
    /// an offset into the string table.
    pub raw_name: &'data [u8],
    /// `Value`: an offset in its section, a common symbol's size, or an
    /// absolute value.
    pub value: u32,
    /// 1-based section number, or 0 (undefined), -1 (absolute), -2 (debug).
    pub section: i32,
    /// `Type` ([`symbol_type`](crate::symbol_type)).
    pub kind: u16,
    /// `StorageClass`: what kind of symbol it is.
    pub storage_class: StorageClass,
    /// The auxiliary records, each the size of a symbol record.
    auxiliary: &'data [u8],
    /// The size of a record: [`SYMBOL_SIZE`] or [`BIGOBJ_SYMBOL_SIZE`].
    record_size: usize,
}

/// A section definition's auxiliary record (`IMAGE_AUX_SYMBOL.Section`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectionDefinition {
    /// `Length`: the section's size.
    pub length: u32,
    /// `NumberOfRelocations`.
    pub relocations: u16,
    /// `NumberOfLinenumbers`.
    pub line_numbers: u16,
    /// `CheckSum`: a COMDAT's checksum of its data.
    pub checksum: u32,
    /// For an associative COMDAT, the 1-based number of the section it is
    /// associated with (its high 16 bits from `HighNumber` in `/bigobj`).
    pub number: u32,
    /// For COMDAT sections, how the linker chooses among those of the
    /// same name.
    pub selection: ComdatSelection,
}

impl<'data> CoffSymbol<'data> {
    /// The number of auxiliary records.
    pub fn aux_count(&self) -> usize {
        self.auxiliary.len() / self.record_size
    }

    /// The auxiliary records' bytes, one record each.
    pub fn aux(&self) -> impl Iterator<Item = &'data [u8]> + 'data {
        self.auxiliary.chunks_exact(self.record_size)
    }

    /// The section definition, if this is a section's symbol (static, value
    /// 0, with an auxiliary record).
    pub fn section_definition(&self) -> Option<SectionDefinition> {
        if self.storage_class != StorageClass::STATIC || self.value != 0 || self.section <= 0 {
            return None;
        }
        let record = self.aux().next()?;
        let u16_at = |at: usize| u16::from_le_bytes([record[at], record[at + 1]]);
        let u32_at = |at: usize| {
            u32::from_le_bytes([record[at], record[at + 1], record[at + 2], record[at + 3]])
        };
        // (The fields are where a big-obj record has them, the same as a
        // regular record's but for `HighNumber`, a big-obj record's alone:
        // a regular one's bytes there are unused.)
        Some(SectionDefinition {
            length: u32_at(offset_of!(SectionAuxiliary, length)),
            relocations: u16_at(offset_of!(SectionAuxiliary, number_of_relocations)),
            line_numbers: u16_at(offset_of!(SectionAuxiliary, number_of_linenumbers)),
            checksum: u32_at(offset_of!(SectionAuxiliary, checksum)),
            number: u32::from(u16_at(offset_of!(SectionAuxiliary, number)))
                | if self.record_size == BIGOBJ_SYMBOL_SIZE {
                    u32::from(u16_at(offset_of!(SectionAuxiliary, high_number))) << 16
                } else {
                    0
                },
            selection: ComdatSelection(record[offset_of!(SectionAuxiliary, selection)]),
        })
    }
}

/// The COFF symbol table of an object (or, rarely, an image).
#[derive(Clone, Copy, Debug, Default)]
pub struct SymbolTable<'data> {
    /// The records (`count` × `record_size` bytes, or fewer if truncated).
    data: &'data [u8],
    /// The size of a record: [`SYMBOL_SIZE`] or [`BIGOBJ_SYMBOL_SIZE`] (0
    /// in a default table, which has none).
    record_size: usize,
    strings: StringTable<'data>,
}

impl<'data> SymbolTable<'data> {
    /// The records' bytes and the string table's, as they are in the file.
    pub fn bytes(&self) -> [&'data [u8]; 2] {
        [self.data, self.strings.data]
    }

    /// The table at `offset` in `file` of `count` records of 18 bytes, or
    /// 20 if `bigobj`. A truncated table keeps the records that fit; the
    /// string table follows the records.
    pub(crate) fn parse(
        file: &'data [u8],
        offset: u64,
        count: u64,
        bigobj: bool,
    ) -> turbonop_core::Result<Self> {
        let record_size = if bigobj {
            BIGOBJ_SYMBOL_SIZE
        } else {
            SYMBOL_SIZE
        };
        let size = count.saturating_mul(record_size as u64);
        let data = bytes_at(file, offset, size)?;
        let strings = StringTable::parse(file, offset.saturating_add(size));
        Ok(Self {
            data,
            record_size,
            strings,
        })
    }

    /// The number of records, auxiliary records included.
    #[inline]
    pub fn len(&self) -> usize {
        self.data.len() / self.record_size.max(1)
    }

    /// Whether the table has no records.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The size of each record (18, or 20 for `/bigobj`).
    pub fn record_size(&self) -> usize {
        self.record_size
    }

    /// The string table after the records.
    #[inline]
    pub fn strings(&self) -> StringTable<'data> {
        self.strings
    }

    /// The record at `index` (counting auxiliary records), read as a
    /// primary symbol, with the auxiliary records it claims (as many as
    /// remain).
    pub fn get(&self, index: usize) -> Option<CoffSymbol<'data>> {
        let size = self.record_size;
        // (No table: a default one, of an object without symbols.)
        if size == 0 {
            return None;
        }
        let record = self.data.get(index.checked_mul(size)?..)?.get(..size)?;
        let section = if size == BIGOBJ_SYMBOL_SIZE {
            i32::from_le_bytes([
                record[SECTION_NUMBER],
                record[SECTION_NUMBER + 1],
                record[SECTION_NUMBER + 2],
                record[SECTION_NUMBER + 3],
            ])
        } else {
            // (Up to 65,279, a section's; above, the reserved numbers,
            // negative: as the object model and LLVM read them.)
            let number = u16::from_le_bytes([record[SECTION_NUMBER], record[SECTION_NUMBER + 1]]);
            if number <= section_number::MAX_REGULAR {
                i32::from(number)
            } else {
                i32::from(number.cast_signed())
            }
        };
        // `Type` (2 bytes), `StorageClass`, `NumberOfAuxSymbols`.
        let tail = size - KIND_FROM_END;
        let auxiliary_count = usize::from(record[tail + 3]);
        let auxiliary_start = (index + 1) * size;
        let auxiliary_end = auxiliary_start
            .saturating_add(auxiliary_count * size)
            .min(self.data.len() / size * size);
        Some(CoffSymbol {
            index,
            raw_name: &record[..NAME_SIZE],
            value: u32::from_le_bytes([
                record[VALUE],
                record[VALUE + 1],
                record[VALUE + 2],
                record[VALUE + 3],
            ]),
            section,
            kind: u16::from_le_bytes([record[tail], record[tail + 1]]),
            storage_class: StorageClass(record[tail + 2]),
            auxiliary: self.data.get(auxiliary_start..auxiliary_end).unwrap_or(&[]),
            record_size: size,
        })
    }

    /// The primary symbols, skipping auxiliary records.
    pub fn iter(&self) -> impl Iterator<Item = CoffSymbol<'data>> + 'data {
        let table = *self;
        let mut index = 0;
        core::iter::from_fn(move || {
            let symbol = table.get(index)?;
            index = index + 1 + symbol.aux_count();
            Some(symbol)
        })
    }

    /// A symbol's name.
    pub fn name(&self, symbol: &CoffSymbol<'data>) -> Option<&'data [u8]> {
        let field = symbol.raw_name;
        if field[..4] == [0; 4] {
            self.strings
                .get(u32::from_le_bytes([field[4], field[5], field[6], field[7]]))
        } else {
            let len = field.iter().position(|&b| b == 0).unwrap_or(NAME_SIZE);
            Some(&field[..len])
        }
    }

    /// The COMDAT symbol of the 1-based section `section`: the first symbol
    /// defined in that section after its section-definition symbol.
    pub fn comdat_symbol(&self, section: i32) -> Option<CoffSymbol<'data>> {
        let mut seen_definition = false;
        for symbol in self.iter() {
            if symbol.section != section {
                continue;
            }
            if !seen_definition && symbol.section_definition().is_some() {
                seen_definition = true;
            } else if seen_definition {
                return Some(symbol);
            }
        }
        None
    }

    /// The COMDAT symbols of every section, by 1-based section number, in
    /// one pass (index 0 unused).
    pub fn comdat_symbols(&self, sections: usize) -> alloc::vec::Vec<Option<CoffSymbol<'data>>> {
        let mut out = alloc::vec![None; sections + 1];
        let mut defined = alloc::vec![false; sections + 1];
        for symbol in self.iter() {
            let Ok(number) = usize::try_from(symbol.section) else {
                continue;
            };
            if number == 0 || number > sections {
                continue;
            }
            if !defined[number] && symbol.section_definition().is_some() {
                defined[number] = true;
            } else if defined[number] && out[number].is_none() {
                out[number] = Some(symbol);
            }
        }
        out
    }
}

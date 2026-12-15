//! What every COFF file has, image or object: its file header, its section
//! table, and the symbol and string tables the header locates.

use turbonop_core::{Result, U32Le, read_at, read_slice_at};

use crate::Machine;
use crate::raw::{
    BIGOBJ_SYMBOL_SIZE, EXTENDED_RELOCATION_COUNT, FileHeader, Relocation, SYMBOL_SIZE,
    SectionHeader,
};
use crate::section_characteristics as scn;
use crate::symbols::{StringTable, SymbolTable};

/// The parts of a COFF file images and objects share, read in place: the
/// file header, the section table, and through them the symbol table, the
/// string table, and an object's relocations.
///
/// An image (`turbonop-pe-image`'s `ImageFile`) or an object
/// (`turbonop-coff-object`'s `ObjectFile`) holds one; code that reads only
/// these parts takes it, whichever the file is.
#[derive(Clone, Copy, Debug)]
pub struct Coff<'data> {
    data: &'data [u8],
    /// The file header (for `/bigobj`, the equivalent fields of its
    /// header; the section count is `sections.len()`).
    file_header: FileHeader,
    /// A `/bigobj` object: 20-byte symbol records.
    bigobj: bool,
    sections: &'data [SectionHeader],
    strings: StringTable<'data>,
}

impl<'data> Coff<'data> {
    /// The parts of the file `data` whose file header is `file_header` (a
    /// `/bigobj` object's: its header's equivalent fields), with
    /// `section_count` section headers at `sections_offset`, and symbol
    /// records of 20 bytes if `bigobj`, else 18. The string table is located
    /// after the symbol table; a missing one is empty.
    pub fn new(
        data: &'data [u8],
        file_header: FileHeader,
        sections_offset: u64,
        section_count: u64,
        bigobj: bool,
    ) -> Result<Self> {
        let sections = read_slice_at(data, sections_offset, section_count)?;
        let mut coff = Self {
            data,
            file_header,
            bigobj,
            sections,
            strings: StringTable::default(),
        };
        if file_header.pointer_to_symbol_table.get() != 0 {
            coff = coff.with_symbol_table(file_header.pointer_to_symbol_table.get());
        }
        Ok(coff)
    }

    /// The same file, with its symbol table (and its string table, after
    /// it) at `offset` in its data rather than where its header says.
    pub fn with_symbol_table(mut self, offset: u32) -> Self {
        self.file_header.pointer_to_symbol_table = U32Le::new(offset);
        self.strings = StringTable::parse(
            self.data,
            u64::from(offset)
                + u64::from(self.file_header.number_of_symbols.get()) * self.record_size(),
        );
        self
    }

    fn record_size(&self) -> u64 {
        if self.bigobj {
            BIGOBJ_SYMBOL_SIZE as u64
        } else {
            SYMBOL_SIZE as u64
        }
    }

    /// The file's bytes.
    #[inline]
    pub fn data(&self) -> &'data [u8] {
        self.data
    }

    /// The COFF file header. For a `/bigobj` object, its header's
    /// equivalent fields (with the section count capped at 0xFFFF:
    /// [`Coff::sections`] has them all).
    #[inline]
    pub fn file_header(&self) -> &FileHeader {
        &self.file_header
    }

    /// The machine the file is for.
    #[inline]
    pub fn machine(&self) -> Machine {
        Machine(self.file_header.machine.get())
    }

    /// Whether this is a `/bigobj` object (`ANON_OBJECT_HEADER_BIGOBJ`).
    #[inline]
    pub fn is_bigobj(&self) -> bool {
        self.bigobj
    }

    /// The section table.
    #[inline]
    pub fn sections(&self) -> &'data [SectionHeader] {
        self.sections
    }

    /// The string table (empty if there is none).
    #[inline]
    pub fn strings(&self) -> StringTable<'data> {
        self.strings
    }

    /// A section's name, with `/offset` long names resolved through the
    /// string table. Falls back to the raw name if it cannot be resolved.
    pub fn section_name(&self, section: &'data SectionHeader) -> &'data [u8] {
        let raw = section.raw_name();
        section_name_offset(raw)
            .and_then(|offset| self.strings.get(offset))
            .unwrap_or(raw)
    }

    /// The section named `name` (its long name resolved), the first if
    /// several are.
    pub fn section_by_name(&self, name: &[u8]) -> Option<&'data SectionHeader> {
        self.sections
            .iter()
            .find(|section| self.section_name(section) == name)
    }

    /// A section's raw data: empty for uninitialized data
    /// (`CNT_UNINITIALIZED_DATA`), or if the file doesn't hold it all.
    pub fn section_data(&self, section: &SectionHeader) -> &'data [u8] {
        if section.characteristics.get() & scn::CNT_UNINITIALIZED_DATA != 0 {
            return &[];
        }
        let at = u64::from(section.pointer_to_raw_data.get());
        let len = u64::from(section.size_of_raw_data.get());
        turbonop_core::bytes_at(self.data, at, len).unwrap_or(&[])
    }

    /// The COFF symbol table, if the file has one.
    pub fn symbols(&self) -> Result<Option<SymbolTable<'data>>> {
        let offset = self.file_header.pointer_to_symbol_table.get();
        if offset == 0 {
            return Ok(None);
        }
        SymbolTable::parse(
            self.data,
            u64::from(offset),
            u64::from(self.file_header.number_of_symbols.get()),
            self.bigobj,
        )
        .map(Some)
    }

    /// The COFF relocations of a section (an object's: an image's sections
    /// have none). Those beyond the file's end are left out.
    pub fn relocations(&self, section: &SectionHeader) -> &'data [Relocation] {
        let offset = u64::from(section.pointer_to_relocations.get());
        let mut count = u64::from(section.number_of_relocations.get());
        // (Where the pointer says, 0 too, as the object model reads them:
        // a count is what says there are some.)
        if count == 0 {
            return &[];
        }
        let mut start = offset;
        // With more than 0xFFFF relocations, the first one holds the count
        // (itself included).
        if section.characteristics.get() & scn::LNK_NRELOC_OVFL != 0
            && count == u64::from(EXTENDED_RELOCATION_COUNT)
            && let Ok(first) = read_at::<Relocation>(self.data, offset)
        {
            count = u64::from(first.virtual_address.get()).saturating_sub(1);
            start += size_of::<Relocation>() as u64;
        }
        read_slice_at(self.data, start, count).unwrap_or(&[])
    }
}

/// The string-table offset a section's name (its name field's text)
/// refers to, if it is of the form `/<decimal>` or, for offsets too large
/// for seven decimal digits, LLVM's `//<base 64>`.
#[inline]
pub fn section_name_offset(name: &[u8]) -> Option<u32> {
    match name {
        [b'/', b'/', rest @ ..] => decode_base64_offset(rest),
        [b'/', rest @ ..] => decode_decimal_offset(rest),
        _ => None,
    }
}

/// Decodes the decimal offset in a `/nnnnnnn` section name.
fn decode_decimal_offset(digits: &[u8]) -> Option<u32> {
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0u32, |offset, &digit| {
        digit
            .is_ascii_digit()
            .then(|| offset.checked_mul(10)?.checked_add(u32::from(digit - b'0')))?
    })
}

/// Decodes the base-64 offset in a `//AAAAAA` section name (used by LLVM for
/// offsets too large for seven decimal digits).
fn decode_base64_offset(digits: &[u8]) -> Option<u32> {
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0u32, |offset, &digit| {
        let value = match digit {
            b'A'..=b'Z' => digit - b'A',
            b'a'..=b'z' => digit - b'a' + 26,
            b'0'..=b'9' => digit - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        offset.checked_mul(64)?.checked_add(u32::from(value))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offsets() {
        assert_eq!(decode_decimal_offset(b"1234"), Some(1234));
        assert_eq!(decode_decimal_offset(b""), None);
        assert_eq!(decode_decimal_offset(b"12a"), None);
        assert_eq!(decode_decimal_offset(b"99999999999"), None);
        assert_eq!(decode_base64_offset(b"AAAAAB"), Some(1));
        assert_eq!(decode_base64_offset(b"AAABAA"), Some(64 * 64));
        assert_eq!(decode_base64_offset(b"//"), Some(63 * 64 + 63));
        assert_eq!(decode_base64_offset(b"A*"), None);
    }
}

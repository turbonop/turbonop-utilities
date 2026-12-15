//! COFF's on-disk structures, as laid out in the file: those images and
//! objects share.

use turbonop_core::{I16Le, I32Le, U16Le, U32Le, pod};

/// The size of a section's or a symbol's name field.
pub const NAME_SIZE: usize = 8;

pod! {
    /// `IMAGE_FILE_HEADER`: the COFF header shared by images and objects.
    #[derive(Debug)]
    pub struct FileHeader {
        pub machine: U16Le,
        pub number_of_sections: U16Le,
        pub time_date_stamp: U32Le,
        pub pointer_to_symbol_table: U32Le,
        pub number_of_symbols: U32Le,
        pub size_of_optional_header: U16Le,
        pub characteristics: U16Le,
    }

    /// `ANON_OBJECT_HEADER`: the header of an anonymous object (an LTCG
    /// object's, version 1), in place of the file header. Its signature
    /// fields are [`ANONYMOUS_SIGNATURE`](crate::ANONYMOUS_SIGNATURE).
    #[derive(Debug)]
    pub struct AnonymousHeader {
        /// `IMAGE_FILE_MACHINE_UNKNOWN` (0).
        pub sig1: U16Le,
        /// 0xFFFF.
        pub sig2: U16Le,
        /// 1 or later (0 is an import object's).
        pub version: U16Le,
        pub machine: U16Le,
        pub time_date_stamp: U32Le,
        /// What kind of object it is ([`LTCG_CLASS_ID`](crate::LTCG_CLASS_ID),
        /// [`BIGOBJ_CLASS_ID`](crate::BIGOBJ_CLASS_ID)).
        pub class_id: [u8; 16],
        /// The size of what follows the header.
        pub size_of_data: U32Le,
    }

    /// `IMPORT_OBJECT_HEADER`: a short import object's header (an
    /// anonymous header of version 0).
    #[derive(Debug)]
    pub struct ImportHeader {
        /// `IMAGE_FILE_MACHINE_UNKNOWN` (0).
        pub sig1: U16Le,
        /// 0xFFFF.
        pub sig2: U16Le,
        /// 0.
        pub version: U16Le,
        pub machine: U16Le,
        pub time_date_stamp: U32Le,
        /// The size of the names after the header.
        pub size_of_data: U32Le,
        pub ordinal_or_hint: U16Le,
        /// The import's type (2 bits), its name type (3 bits), and 11
        /// reserved bits.
        pub type_bits: U16Le,
    }

    /// `ANON_OBJECT_HEADER_BIGOBJ`: a `/bigobj` object's header, in place
    /// of the file header.
    #[derive(Debug)]
    pub struct BigObjHeader {
        /// `IMAGE_FILE_MACHINE_UNKNOWN` (0).
        pub sig1: U16Le,
        /// 0xFFFF.
        pub sig2: U16Le,
        /// [`BIGOBJ_VERSION`](crate::BIGOBJ_VERSION) or later.
        pub version: U16Le,
        pub machine: U16Le,
        pub time_date_stamp: U32Le,
        /// [`BIGOBJ_CLASS_ID`](crate::BIGOBJ_CLASS_ID).
        pub class_id: [u8; 16],
        pub size_of_data: U32Le,
        pub flags: U32Le,
        pub meta_data_size: U32Le,
        pub meta_data_offset: U32Le,
        pub number_of_sections: U32Le,
        pub pointer_to_symbol_table: U32Le,
        pub number_of_symbols: U32Le,
    }

    /// `IMAGE_SECTION_HEADER`.
    #[derive(Debug)]
    pub struct SectionHeader {
        pub name: [u8; NAME_SIZE],
        /// `VirtualSize` in images; `PhysicalAddress` (normally 0) in objects.
        pub virtual_size: U32Le,
        pub virtual_address: U32Le,
        pub size_of_raw_data: U32Le,
        pub pointer_to_raw_data: U32Le,
        pub pointer_to_relocations: U32Le,
        pub pointer_to_linenumbers: U32Le,
        pub number_of_relocations: U16Le,
        pub number_of_linenumbers: U16Le,
        pub characteristics: U32Le,
    }

    /// `IMAGE_SYMBOL`: one COFF symbol table record (or auxiliary record).
    #[derive(Debug)]
    pub struct Symbol {
        /// Either the name itself (padded with NULs), or four zero bytes
        /// followed by an offset into the string table.
        pub name: [u8; NAME_SIZE],
        pub value: U32Le,
        /// 1-based section number, or one of the [`section_number`](crate::section_number)
        /// constants: up to [`MAX_REGULAR`](crate::section_number::MAX_REGULAR),
        /// a section's; above, negative.
        pub section_number: I16Le,
        pub kind: U16Le,
        pub storage_class: u8,
        pub number_of_aux_symbols: u8,
    }

    /// `IMAGE_SYMBOL_EX`: a `/bigobj` object's symbol record, with a 32-bit
    /// section number.
    #[derive(Debug)]
    pub struct SymbolEx {
        pub name: [u8; NAME_SIZE],
        pub value: U32Le,
        pub section_number: I32Le,
        pub kind: U16Le,
        pub storage_class: u8,
        pub number_of_aux_symbols: u8,
    }

    /// `IMAGE_AUX_SYMBOL_EX.Section`: a section definition's auxiliary
    /// record in a `/bigobj` object ([`SectionDefinition`](crate::SectionDefinition)
    /// is what one says).
    #[derive(Debug)]
    pub struct SectionAuxiliary {
        pub length: U32Le,
        pub number_of_relocations: U16Le,
        pub number_of_linenumbers: U16Le,
        pub checksum: U32Le,
        /// The low half of the number of the section an associative one goes
        /// with.
        pub number: U16Le,
        pub selection: u8,
        pub reserved: u8,
        /// Its high half.
        pub high_number: U16Le,
        pub unused: [u8; 2],
    }

    /// `IMAGE_AUX_SYMBOL_EX.Sym`: a weak external's auxiliary record in a
    /// `/bigobj` object.
    #[derive(Debug)]
    pub struct WeakAuxiliary {
        /// Its default, a symbol.
        pub tag_index: U32Le,
        /// How it's searched for.
        pub characteristics: U32Le,
        pub unused: [u8; 12],
    }

    /// `IMAGE_RELOCATION`: one COFF object relocation.
    #[derive(Debug)]
    pub struct Relocation {
        /// The offset of the location within the section.
        pub virtual_address: U32Le,
        pub symbol_table_index: U32Le,
        /// `IMAGE_REL_<machine>_*` (see [`relocation`](crate::relocation)).
        pub kind: U16Le,
    }

    /// `IMAGE_LINENUMBER`: a COFF line number record.
    #[derive(Debug)]
    pub struct LineNumber {
        /// For line 0, the symbol table index of the function; else the
        /// address (an object's: the offset in its section).
        pub symbol_or_address: U32Le,
        /// The line, counting from the function's start; 0 for the
        /// record that names the function.
        pub line: U16Le,
    }
}

/// The size of a regular object's symbol record ([`Symbol`]), and of each
/// of its auxiliary records.
pub const SYMBOL_SIZE: usize = size_of::<Symbol>();

/// The size of a `/bigobj` object's symbol record ([`SymbolEx`]), and of
/// each of its auxiliary records.
pub const BIGOBJ_SYMBOL_SIZE: usize = size_of::<SymbolEx>();

/// A section header's `NumberOfRelocations` when its relocation count
/// doesn't fit in 16 bits: with `LNK_NRELOC_OVFL` set, the first
/// relocation's `VirtualAddress` holds the count (itself included).
pub const EXTENDED_RELOCATION_COUNT: u16 = 0xFFFF;

impl SectionHeader {
    /// The name field, up to the first NUL. For long names this is a
    /// `/offset` reference; use [`Coff::section_name`](crate::Coff::section_name)
    /// to resolve it.
    pub fn raw_name(&self) -> &[u8] {
        name_field_text(&self.name)
    }
}

/// A name field's text (a section's or a symbol's that holds the name
/// itself): up to its first NUL, or all of it without one.
#[inline]
pub fn name_field_text(field: &[u8]) -> &[u8] {
    match field.iter().position(|&b| b == 0) {
        Some(len) => &field[..len],
        None => field,
    }
}

/// The string-table offset a symbol's name field holds, if the name is in
/// the string table (the field is four zero bytes, then the offset); `None`
/// for a name in the field itself (or a field shorter than
/// [`NAME_SIZE`]).
#[inline]
pub fn symbol_name_offset(field: &[u8]) -> Option<u32> {
    match *field {
        [0, 0, 0, 0, b0, b1, b2, b3, ..] => Some(u32::from_le_bytes([b0, b1, b2, b3])),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        assert_eq!(size_of::<FileHeader>(), 20);
        assert_eq!(size_of::<AnonymousHeader>(), 32);
        assert_eq!(size_of::<ImportHeader>(), 20);
        assert_eq!(size_of::<BigObjHeader>(), 56);
        assert_eq!(size_of::<SectionHeader>(), 40);
        assert_eq!(size_of::<Symbol>(), 18);
        assert_eq!(size_of::<SymbolEx>(), 20);
        assert_eq!(size_of::<SectionAuxiliary>(), size_of::<SymbolEx>());
        assert_eq!(size_of::<WeakAuxiliary>(), size_of::<SymbolEx>());
        assert_eq!(size_of::<Relocation>(), 10);
        assert_eq!(size_of::<LineNumber>(), 6);
    }

    #[test]
    fn symbol_name_offsets() {
        assert_eq!(symbol_name_offset(&[0, 0, 0, 0, 4, 1, 0, 0]), Some(0x104));
        assert_eq!(symbol_name_offset(&[0; 8]), Some(0));
        assert_eq!(symbol_name_offset(b"main\0\0\0\0"), None);
        assert_eq!(symbol_name_offset(&[0, 0, 0, 0, 4]), None);
    }
}

//! The records of the COFF objects the linker makes: an import library's
//! descriptors, an export object, and the stand-ins for `/GL` objects.

use turbonop_coff::raw::{FileHeader, Relocation, SectionHeader, Symbol};
use turbonop_coff::{Machine, StorageClass, file_characteristics};
use turbonop_core::as_bytes;

/// The sizes of the records.
pub(crate) const FILE_HEADER: usize = size_of::<FileHeader>();
pub(crate) const SECTION_HEADER: usize = size_of::<SectionHeader>();
pub(crate) const SYMBOL: usize = size_of::<Symbol>();
pub(crate) const RELOCATION: usize = size_of::<Relocation>();

/// A string table: its size, then the names longer than 8 bytes.
pub(crate) struct Strings(Vec<u8>);

impl Strings {
    pub(crate) fn new() -> Strings {
        Strings(vec![0; 4])
    }

    /// `name` as a record's 8 bytes have it: itself, or where it is in the
    /// table (the largest offset past 4 GB: [`Strings::finish`] refuses it).
    pub(crate) fn name(&mut self, name: &[u8]) -> [u8; 8] {
        let mut field = [0u8; 8];
        if name.len() <= 8 {
            field[..name.len()].copy_from_slice(name);
        } else {
            let at = u32::try_from(self.0.len()).unwrap_or(u32::MAX);
            field[4..].copy_from_slice(&at.to_le_bytes());
            self.0.extend_from_slice(name);
            self.0.push(0);
        }
        field
    }

    /// The table's bytes, unless they are more than 4 GB.
    pub(crate) fn finish(mut self) -> Option<Vec<u8>> {
        let size = u32::try_from(self.0.len()).ok()?;
        self.0[..4].copy_from_slice(&size.to_le_bytes());
        Some(self.0)
    }
}

/// An object's file header; `symbols`: where they are, and how many.
pub(crate) fn file_header(
    out: &mut Vec<u8>,
    machine: Machine,
    sections: usize,
    time_stamp: u32,
    symbols: (usize, usize),
) {
    // (x86's: IMAGE_FILE_32BIT_MACHINE, as link.exe's.)
    let characteristics = if machine == Machine::I386 {
        file_characteristics::MACHINE_32BIT
    } else {
        0
    };
    out.extend_from_slice(as_bytes(&FileHeader {
        machine: machine.0.into(),
        number_of_sections: crate::n16(sections).into(),
        time_date_stamp: time_stamp.into(),
        pointer_to_symbol_table: crate::n32(symbols.0).into(),
        number_of_symbols: crate::n32(symbols.1).into(),
        size_of_optional_header: 0.into(),
        characteristics: characteristics.into(),
    }));
}

/// A section of an object: its name, and its contents' size and place; its
/// relocations' place and number (the most the header can say, if more).
pub(crate) struct Section {
    pub name: [u8; 8],
    pub size: u32,
    pub at: u32,
    pub relocations_at: u32,
    pub relocations: usize,
    pub characteristics: u32,
}

impl Section {
    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(as_bytes(&SectionHeader {
            name: self.name,
            virtual_size: 0.into(),
            virtual_address: 0.into(),
            size_of_raw_data: self.size.into(),
            pointer_to_raw_data: self.at.into(),
            pointer_to_relocations: self.relocations_at.into(),
            pointer_to_linenumbers: 0.into(),
            number_of_relocations: u16::try_from(self.relocations).unwrap_or(u16::MAX).into(),
            number_of_linenumbers: 0.into(),
            characteristics: self.characteristics.into(),
        }));
    }
}

/// A symbol (`section`: 1-based; 0 undefined, -1 absolute).
pub(crate) fn symbol(
    out: &mut Vec<u8>,
    name: [u8; 8],
    value: u32,
    section: i16,
    class: StorageClass,
) {
    out.extend_from_slice(as_bytes(&Symbol {
        name,
        value: value.into(),
        section_number: section.into(),
        kind: 0.into(),
        storage_class: class.0,
        number_of_aux_symbols: 0,
    }));
}

pub(crate) fn relocation(out: &mut Vec<u8>, at: u32, symbol: u32, kind: u16) {
    out.extend_from_slice(as_bytes(&Relocation {
        virtual_address: at.into(),
        symbol_table_index: symbol.into(),
        kind: kind.into(),
    }));
}

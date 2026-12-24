//! Objects read in place: [`ObjectFile`].

use alloc::vec::Vec;

use turbonop_coff::raw::{BigObjHeader, FileHeader, Relocation, SectionHeader};
use turbonop_coff::section_characteristics as scn;
use turbonop_coff::{
    ANONYMOUS_SIGNATURE, BIGOBJ_CLASS_ID, Coff, FileKind, Machine, SymbolTable, file_kind,
};
use turbonop_core::{Error, ErrorKind, Result, U16Le, read_at};

/// Where an object's first section is laid out (see
/// [`ObjectFile::section_addresses`]): a page in, as a linker would put
/// code.
pub const OBJECT_BASE: u64 = 0x1000;

/// A COFF object, regular or big-obj, read in place: parsing it reads only
/// its header and section table; everything else is located on demand.
///
/// Import objects and `/GL` objects are not COFF objects: see
/// [`ImportObject`](crate::import_object::ImportObject) and
/// [`LtcgObject`](crate::ltcg::LtcgObject), and
/// [`turbonop_coff::file_kind`] to tell which a file is.
#[derive(Clone, Copy, Debug)]
pub struct ObjectFile<'data> {
    coff: Coff<'data>,
}

impl<'data> ObjectFile<'data> {
    /// Reads a COFF object: a regular one (`IMAGE_FILE_HEADER`), or a
    /// `/bigobj` one (`ANON_OBJECT_HEADER_BIGOBJ`, version 2 or later with
    /// the big-obj class ID). Other anonymous objects (import objects, LTCG
    /// objects), and PE images, are refused.
    pub fn parse(data: &'data [u8]) -> Result<Self> {
        if file_kind(data) == Some(FileKind::Image) {
            return Err(Error::new(
                ErrorKind::Unsupported,
                0,
                "a PE image, not a COFF object",
            ));
        }
        let file_header: &FileHeader = read_at(data, 0)?;
        // `ANON_OBJECT_HEADER` (import objects, bigobj) has machine 0 and
        // 0xFFFF in the section count's position.
        if data.starts_with(&ANONYMOUS_SIGNATURE) {
            return Self::parse_anonymous(data);
        }
        let sections_offset =
            size_of::<FileHeader>() as u64 + u64::from(file_header.size_of_optional_header.get());
        let count = u64::from(file_header.number_of_sections.get());
        Coff::new(data, *file_header, sections_offset, count, false).map(|coff| Self { coff })
    }

    /// An object whose symbol table (and string table, after it) is at
    /// `symbol_table` in `data` rather than where its header says: `data`
    /// holds the object's headers where they are, but not all of what
    /// follows them (an object written without its larger section data,
    /// as [`Skeleton`](crate::Skeleton) holds one). Only the headers, the
    /// section table, and the symbol and string tables are then read.
    pub fn parse_at(data: &'data [u8], symbol_table: u32) -> Result<Self> {
        let mut file = Self::parse(data)?;
        if file.coff.file_header().pointer_to_symbol_table.get() != 0 {
            file.coff = file.coff.with_symbol_table(symbol_table);
        }
        Ok(file)
    }

    /// A `/bigobj` object.
    fn parse_anonymous(data: &'data [u8]) -> Result<Self> {
        let header: &BigObjHeader = read_at(data, 0)?;
        if header.version.get() < 2 || header.class_id != BIGOBJ_CLASS_ID {
            return Err(Error::new(
                ErrorKind::Unsupported,
                0,
                "anonymous object header (an import object or an LTCG object)",
            ));
        }
        let count = header.number_of_sections.get();
        let file_header = FileHeader {
            machine: header.machine,
            number_of_sections: U16Le::new(u16::try_from(count).unwrap_or(u16::MAX)),
            time_date_stamp: header.time_date_stamp,
            pointer_to_symbol_table: header.pointer_to_symbol_table,
            number_of_symbols: header.number_of_symbols,
            size_of_optional_header: U16Le::new(0),
            characteristics: U16Le::new(0),
        };
        let sections_offset = size_of::<BigObjHeader>() as u64;
        Coff::new(data, file_header, sections_offset, u64::from(count), true)
            .map(|coff| Self { coff })
    }

    /// What it shares with images: its headers, sections, and symbols.
    #[inline]
    pub fn coff(&self) -> &Coff<'data> {
        &self.coff
    }

    /// The file's bytes.
    #[inline]
    pub fn data(&self) -> &'data [u8] {
        self.coff.data()
    }

    /// Reads `data` if it is a COFF object, for telling what a file of any
    /// kind is. An object has no magic number, and [`ObjectFile::parse`]
    /// reads any data whose first bytes give few enough sections for its
    /// size (a ZIP archive's give 1,027: one of 41 KB or more reads), so
    /// this takes only machines that have a name.
    pub fn detect(data: &'data [u8]) -> Option<Self> {
        let object = Self::parse(data).ok()?;
        object.machine().name().is_some().then_some(object)
    }

    /// The file header (see [`Coff::file_header`]).
    #[inline]
    pub fn file_header(&self) -> &FileHeader {
        self.coff.file_header()
    }

    /// The machine it is for.
    #[inline]
    pub fn machine(&self) -> Machine {
        self.coff.machine()
    }

    /// Whether this is a `/bigobj` object (`ANON_OBJECT_HEADER_BIGOBJ`).
    #[inline]
    pub fn is_bigobj(&self) -> bool {
        self.coff.is_bigobj()
    }

    /// The section table.
    #[inline]
    pub fn sections(&self) -> &'data [SectionHeader] {
        self.coff.sections()
    }

    /// A section's name (see [`Coff::section_name`]).
    #[inline]
    pub fn section_name(&self, section: &'data SectionHeader) -> &'data [u8] {
        self.coff.section_name(section)
    }

    /// The section named `name` (see [`Coff::section_by_name`]).
    #[inline]
    pub fn section_by_name(&self, name: &[u8]) -> Option<&'data SectionHeader> {
        self.coff.section_by_name(name)
    }

    /// A section's raw data (see [`Coff::section_data`]).
    #[inline]
    pub fn section_data(&self, section: &SectionHeader) -> &'data [u8] {
        self.coff.section_data(section)
    }

    /// The symbol table, if it has one.
    #[inline]
    pub fn symbols(&self) -> Result<Option<SymbolTable<'data>>> {
        self.coff.symbols()
    }

    /// A section's relocations.
    #[inline]
    pub fn relocations(&self, section: &SectionHeader) -> &'data [Relocation] {
        self.coff.relocations(section)
    }

    /// Each section's address, by its index, as a linker would lay its
    /// sections out: those it keeps in the image (not discardable or the
    /// linker's information) in order from [`OBJECT_BASE`], each at the
    /// alignment it asks for; the others at 0. (An object's sections have
    /// no addresses, and its symbols' values are offsets in their
    /// sections.)
    pub fn section_addresses(&self) -> Vec<u64> {
        let mut next = OBJECT_BASE;
        self.sections()
            .iter()
            .map(|header| {
                let characteristics = header.characteristics.get();
                if characteristics & (scn::LNK_REMOVE | scn::LNK_INFO | scn::MEM_DISCARDABLE) != 0 {
                    return 0;
                }
                let align =
                    u64::from(scn::alignment(characteristics).unwrap_or(scn::DEFAULT_ALIGNMENT));
                let at = next.checked_next_multiple_of(align).unwrap_or(next);
                next = at.saturating_add(u64::from(header.size_of_raw_data.get()));
                at
            })
            .collect()
    }
}

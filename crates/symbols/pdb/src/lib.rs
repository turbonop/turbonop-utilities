//! A zero-copy PDB reader.
//!
//! [`Pdb`] borrows a mapped PDB file. Streams are borrowed directly when
//! their blocks are contiguous (the common case for files written by
//! link.exe) and gathered once otherwise. Each part (DBI, TPI, IPI, the
//! symbol hashes, ...) is parsed on first use and cached. Lookups use the
//! PDB's own hash tables and address maps rather than scanning:
//!
//! - types and ids by index: the TPI/IPI hash stream's index offsets;
//! - UDTs by name: the TPI hash buckets;
//! - globals and publics by name: the GSI/PSI hash tables;
//! - publics by address: the PSI address map;
//! - lines by address: the DBI section contributions, then the module's
//!   C13 line tables.

// Stream sizes and offsets are 32-bit in the MSF format, so positions
// within a stream fit in u32.
#![allow(clippy::cast_possible_truncation)]

#[cfg(test)]
use turbonop_global_alloc as _;

pub mod dbi;
pub mod fixup;
pub mod gsi;
pub mod hash;
pub mod info;
pub mod module;
pub mod msf;
pub mod names;
pub mod tpi;

use std::sync::OnceLock;

use turbonop_codeview::symbols::SymbolRecord;
use turbonop_coff::raw::SectionHeader;
use turbonop_core::{Error, ErrorKind, Result};

pub use dbi::{DbiStream, Module};
pub use gsi::{PublicsStream, SymbolHash};
pub use info::InfoStream;
pub use module::ModuleStream;
pub use msf::{Msf, StreamData};
pub use names::StringTable;
pub use tpi::{LazyTypeStream, TypeStream};

/// The high half of the versions the DBI stream's substreams and the symbol
/// hashes' headers give, set apart from older versions' (which are dates
/// alone): the version is this plus a date.
pub(crate) const VERSION_TAG: u32 = 0xEFFE_0000;

/// Fixed stream indexes.
pub mod stream {
    /// The stream directory as it was before the last write (unused when
    /// read).
    pub const OLD_DIRECTORY: u32 = 0;
    /// The PDB info stream ([`crate::info`]).
    pub const INFO: u32 = 1;
    /// The type stream ([`crate::tpi`]).
    pub const TPI: u32 = 2;
    /// The debug info stream ([`crate::dbi`]).
    pub const DBI: u32 = 3;
    /// The id stream ([`crate::tpi`]).
    pub const IPI: u32 = 4;
}

/// A PDB file.
pub struct Pdb<'data> {
    msf: Msf<'data>,
    info: StreamData<'data>,
    dbi_data: StreamData<'data>,
    names_data: OnceLock<StreamData<'data>>,
    records_data: OnceLock<StreamData<'data>>,
    publics_data: OnceLock<StreamData<'data>>,
    globals_data: OnceLock<StreamData<'data>>,
    tpi: OnceLock<TypeStream<'data>>,
    ipi: OnceLock<TypeStream<'data>>,
}

impl<'data> Pdb<'data> {
    /// The PDB whose (mapped) bytes are `data`: its MSF and info stream
    /// read, the rest as it is asked for.
    pub fn parse(data: &'data [u8]) -> Result<Self> {
        Self::of(Msf::parse(data)?)
    }

    /// The PDB a source reads (by range: a file not mapped), its streams
    /// read as they are asked for.
    pub fn parse_source(source: &'data dyn turbonop_core::Source) -> Result<Self> {
        let mut head = [0u8; SIGNATURE_BYTES];
        let n = (source.len() as usize).min(head.len());
        if !source.fill(0, &mut head[..n]) {
            return Err(Error::new(ErrorKind::Truncated, 0, "PDB"));
        }
        check(&head[..n])?;
        Self::of(Msf::parse_source(source)?)
    }

    /// The PDB of `msf`.
    fn of(msf: Msf<'data>) -> Result<Self> {
        let info = msf.stream(stream::INFO)?;
        InfoStream::parse(&info)?;
        let dbi_data = msf.stream_or_empty(stream::DBI)?;
        Ok(Self {
            msf,
            info,
            dbi_data,
            names_data: OnceLock::new(),
            records_data: OnceLock::new(),
            publics_data: OnceLock::new(),
            globals_data: OnceLock::new(),
            tpi: OnceLock::new(),
            ipi: OnceLock::new(),
        })
    }

    /// The MSF container.
    pub fn msf(&self) -> &Msf<'data> {
        &self.msf
    }

    /// The info stream (read once when parsed: this never fails).
    pub fn info(&self) -> InfoStream<'_> {
        InfoStream::parse(&self.info).expect("validated in parse")
    }

    /// The DBI stream: modules, section contributions, other streams.
    pub fn dbi(&self) -> Result<DbiStream<'_>> {
        DbiStream::parse(&self.dbi_data)
    }

    /// Stream `index` (empty if none, or unreadable), read into `cell` once.
    fn cached<'a>(&'a self, cell: &'a OnceLock<StreamData<'data>>, index: Option<u32>) -> &'a [u8] {
        cell.get_or_init(|| {
            index
                .and_then(|i| self.msf.stream_or_empty(i).ok())
                .unwrap_or_default()
        })
    }

    /// The `/names` string table.
    pub fn names(&self) -> Result<StringTable<'_>> {
        let index = self.info().named_stream("/names");
        StringTable::parse(self.cached(&self.names_data, index))
    }

    /// The symbol record stream shared by the global and public hashes.
    pub fn symbol_records(&self) -> &[u8] {
        let index = self.dbi().ok().map(|d| d.symbol_records_stream());
        self.cached(&self.records_data, index)
    }

    /// The shared symbol records the global or public hash refers to, in
    /// stream order: the image's global and public symbols. (An
    /// incremental link's update of its PDB leaves records nothing refers
    /// to any more, such as a moved function's old public, in the stream.)
    /// Every record, if neither hash can be read.
    pub fn live_symbol_records(&self) -> Vec<SymbolRecord<'_>> {
        let data = self.symbol_records();
        let mut offsets: Vec<u32> = Vec::new();
        let mut read = false;
        let mut add = |h: &SymbolHash<'_>| {
            read = true;
            offsets.extend(
                h.records()
                    .iter()
                    .filter_map(|r| u32::try_from(r.offset.get()).ok()?.checked_sub(1)),
            );
        };
        if let Ok(g) = self.globals() {
            add(&g);
        }
        if let Ok(p) = self.publics() {
            add(&p.hash);
        }
        if !read {
            return turbonop_codeview::symbols::SymbolIter::new(data, 0).collect();
        }
        offsets.sort_unstable();
        offsets.dedup();
        offsets
            .into_iter()
            .filter_map(|o| {
                turbonop_codeview::symbols::SymbolIter::new(data.get(o as usize..)?, o).next()
            })
            .collect()
    }

    /// The public symbols' hash and address map (the PSI).
    pub fn publics(&self) -> Result<PublicsStream<'_>> {
        let index = self.dbi().ok().map(|d| d.publics_stream());
        PublicsStream::parse(self.cached(&self.publics_data, index))
    }

    /// The global symbols' hash (the GSI).
    pub fn globals(&self) -> Result<SymbolHash<'_>> {
        let index = self.dbi().ok().map(|d| d.globals_stream());
        SymbolHash::parse(self.cached(&self.globals_data, index))
    }

    /// Type stream `index` (the TPI or IPI): its header, records and hash stream.
    fn type_stream(&self, index: u32) -> Result<TypeStream<'data>> {
        // The header read first, then the records alone gathered (not the
        // whole stream, then moved down over its header).
        if index != u32::from(msf::SN_NIL) && self.msf.stream_size(index).is_some() {
            let size = std::mem::size_of::<tpi::TpiHeader>();
            let head = self.msf.read(index, 0, size as u64)?;
            if let Ok(&header) = turbonop_core::read_at::<tpi::TpiHeader>(&head, 0) {
                let hash = match header.hash_stream_index.get() {
                    msf::SN_NIL => StreamData::Borrowed(&[]),
                    h => self.msf.stream_or_empty(u32::from(h))?,
                };
                let start = header.header_size.get() as usize;
                let end = start.saturating_add(header.type_record_bytes.get() as usize);
                let records = self.msf.stream_range(index, start, end)?;
                return TypeStream::from_records(header, records, hash);
            }
        }
        let data = self.msf.stream_or_empty(index)?;
        let hash = match tpi::hash_stream_of(&data) {
            Some(h) => self.msf.stream_or_empty(h)?,
            None => StreamData::Borrowed(&[]),
        };
        TypeStream::parse(data, hash)
    }

    /// The type stream (TPI).
    pub fn types(&self) -> Result<&TypeStream<'data>> {
        if let Some(t) = self.tpi.get() {
            return Ok(t);
        }
        let t = self.type_stream(stream::TPI)?;
        Ok(self.tpi.get_or_init(|| t))
    }

    /// The id stream (IPI): function ids, build info, string ids, ...
    pub fn ids(&self) -> Result<&TypeStream<'data>> {
        if let Some(t) = self.ipi.get() {
            return Ok(t);
        }
        let t = self.type_stream(stream::IPI)?;
        Ok(self.ipi.get_or_init(|| t))
    }

    /// The type stream's (TPI's) records, whole, read where they lie (see
    /// [`tpi::whole_records_in_place`]).
    pub fn whole_type_records(&self) -> Result<Vec<StreamData<'data>>> {
        tpi::whole_records_in_place(&self.msf, stream::TPI)
    }

    /// The id stream's (IPI's) records, whole, read where they lie.
    pub fn whole_id_records(&self) -> Result<Vec<StreamData<'data>>> {
        tpi::whole_records_in_place(&self.msf, stream::IPI)
    }

    /// The type stream's (TPI's) records, packed (see
    /// [`tpi::PackedRecords`]).
    pub fn packed_type_records(&self) -> Result<tpi::PackedRecords> {
        tpi::whole_records_packed(&self.msf, stream::TPI)
    }

    /// The id stream's (IPI's) records, packed.
    pub fn packed_id_records(&self) -> Result<tpi::PackedRecords> {
        tpi::whole_records_packed(&self.msf, stream::IPI)
    }

    /// The type stream (TPI), read a record at a time (see
    /// [`LazyTypeStream`]).
    pub fn lazy_types(&self) -> Result<LazyTypeStream<'_, 'data>> {
        LazyTypeStream::new(&self.msf, stream::TPI)
    }

    /// The id stream (IPI), read a record at a time.
    pub fn lazy_ids(&self) -> Result<LazyTypeStream<'_, 'data>> {
        LazyTypeStream::new(&self.msf, stream::IPI)
    }

    /// A module's symbol and line stream.
    pub fn module_stream(&self, module: &Module<'_>) -> Result<Option<ModuleStream<'data>>> {
        let Some(index) = module.stream() else {
            return Ok(None);
        };
        Ok(Some(ModuleStream::new(self.msf.stream(index)?, module)))
    }

    /// Finds global symbols named `name` (via the GSI hash).
    pub fn find_globals(&self, name: &str) -> Result<Vec<SymbolRecord<'_>>> {
        Ok(self.find_in(&self.globals()?, name).collect())
    }

    /// Finds the symbols of `hash` ([`Self::globals`], kept by a caller that
    /// looks up many) named `name`.
    pub fn find_in<'a, 'name>(
        &'a self,
        hash: &'name SymbolHash<'_>,
        name: &'name str,
    ) -> impl Iterator<Item = SymbolRecord<'a>> + use<'a, 'name, 'data> {
        let records = self.symbol_records();
        hash.bucket(name.as_bytes())
            .filter_map(|off| gsi::symbol_at(records, off))
            .filter(|s| s.name() == Some(name.as_bytes()))
    }

    /// Finds a public symbol by name (via the PSI hash).
    pub fn find_public(&self, name: &str) -> Result<Option<SymbolRecord<'_>>> {
        let publics = self.publics()?;
        let records = self.symbol_records();
        Ok(publics
            .hash
            .bucket(name.as_bytes())
            .filter_map(|off| gsi::symbol_at(records, off))
            .find(|s| s.name() == Some(name.as_bytes())))
    }

    /// The public symbol at or before `section:offset`, and the distance
    /// from it.
    pub fn public_at(&self, section: u16, offset: u32) -> Result<Option<(SymbolRecord<'_>, u32)>> {
        let publics = self.publics()?;
        Ok(gsi::public_at(
            &publics,
            self.symbol_records(),
            section,
            offset,
        ))
    }

    /// The image's section headers, from the DBI's optional debug header:
    /// each is (virtual address, virtual size, name).
    pub fn sections(&self) -> Result<Vec<(u32, u32, [u8; 8])>> {
        let dbi = self.dbi()?;
        let Some(index) = dbi.debug_stream(dbi::dbg_stream::SECTION_HEADERS) else {
            return Ok(Vec::new());
        };
        let data = self.msf.stream(index)?;
        let count = data.len() / size_of::<SectionHeader>();
        let headers: &[SectionHeader] = turbonop_core::read_slice_at(&data, 0, count as u64)?;
        Ok(headers
            .iter()
            .map(|h| (h.virtual_address.get(), h.virtual_size.get(), h.name))
            .collect())
    }

    /// The FIXUP stream's records ([`fixup`]): `None` when the PDB has
    /// none (the linker wasn't given `/DEBUGTYPE:FIXUP`).
    pub fn fixups(&self) -> Result<Option<Vec<fixup::Fixup>>> {
        let dbi = self.dbi()?;
        let Some(index) = dbi.debug_stream(dbi::dbg_stream::FIXUP) else {
            return Ok(None);
        };
        fixup::parse(&self.msf.stream(index)?).map(Some)
    }

    /// Converts `section:offset` (1-based section) to an RVA.
    pub fn rva(&self, sections: &[(u32, u32, [u8; 8])], section: u16, offset: u32) -> Option<u32> {
        if section == 0 {
            // Section 0 holds absolute symbols such as __ImageBase.
            return Some(offset);
        }
        let (va, _, _) = sections.get(usize::from(section) - 1)?;
        va.checked_add(offset)
    }

    /// The source file and line for `section:offset`.
    pub fn line_at(&self, section: u16, offset: u32) -> Result<Option<SourceLine>> {
        let dbi = self.dbi()?;
        let Some(contrib) = dbi.contribution_at(section, offset) else {
            return Ok(None);
        };
        let Some(module) = dbi.modules().get(usize::from(contrib.module_index.get())) else {
            return Ok(None);
        };
        let Some(stream) = self.module_stream(module)? else {
            return Ok(None);
        };
        let Some((block, line)) = stream.line_at(section, offset) else {
            return Ok(None);
        };
        let file = stream
            .file_checksum(block.file)
            .and_then(|c| {
                self.names()
                    .ok()?
                    .get(c.name)
                    .map(|n| String::from_utf8_lossy(n).into_owned())
            })
            .unwrap_or_default();
        Ok(Some(SourceLine {
            file,
            line: line.line(),
            offset: block.offset + line.offset.get(),
        }))
    }
}

/// A resolved source location.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceLine {
    pub file: String,
    pub line: u32,
    /// The section offset where the line's code starts.
    pub offset: u32,
}

/// Enough of a file's start to hold either signature [`check`] looks for.
const SIGNATURE_BYTES: usize = if msf::MAGIC.len() > msf::OLD_MAGIC.len() {
    msf::MAGIC.len()
} else {
    msf::OLD_MAGIC.len()
};

/// Returns an error if `data` does not look like a PDB.
pub fn check(data: &[u8]) -> Result<()> {
    if data.starts_with(msf::MAGIC) {
        Ok(())
    } else if data.starts_with(msf::OLD_MAGIC) {
        Err(Error::new(
            ErrorKind::Unsupported,
            0,
            "MSF 2.00 (old-format PDB)",
        ))
    } else {
        Err(Error::new(ErrorKind::BadMagic, 0, "PDB"))
    }
}

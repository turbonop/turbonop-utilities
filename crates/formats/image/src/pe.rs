//! The PE/COFF backend: [`PeImage`] and [`CoffObject`].

use alloc::vec::Vec;
use std::sync::OnceLock;

use turbonop_coff::Coff;
use turbonop_coff::raw::SectionHeader;
use turbonop_coff::section_characteristics as sc;
use turbonop_coff_object::ObjectFile;
use turbonop_core::{Endian, Rva};
use turbonop_pe_image::{CodeView, ImageFile};

use crate::view::{CodeId, Export, ExportTarget, InitializerList, Library, LibraryKind};
use crate::view::{Mapping, Segment, UnwindKind, UnwindTable};
use crate::{
    Arch, DebugId, FileType, Format, Hybrid, ImageSymbol, ImageView, ImportSlot, PointerSlot,
    Section, SectionFlags,
};

/// A PE image's view (see [`ImageView`]): its reader, and what the view
/// makes of it, once.
#[derive(Clone, Debug)]
pub struct PeImage<'data> {
    file: ImageFile<'data>,
    sections: OnceLock<Vec<Section<'data>>>,
    segments: OnceLock<Vec<Segment<'data>>>,
    unwind: OnceLock<Vec<UnwindTable<'data>>>,
}

impl<'data> PeImage<'data> {
    pub(crate) fn new(file: ImageFile<'data>) -> Self {
        Self {
            file,
            sections: OnceLock::new(),
            segments: OnceLock::new(),
            unwind: OnceLock::new(),
        }
    }

    /// The image's reader.
    pub fn file(&self) -> &ImageFile<'data> {
        &self.file
    }
}

/// A COFF object's view (see [`ImageView`]), with its sections laid out (see
/// [`ObjectFile::section_addresses`]) once.
#[derive(Clone, Debug)]
pub struct CoffObject<'data> {
    file: ObjectFile<'data>,
    addresses: Vec<u64>,
    sections: OnceLock<Vec<Section<'data>>>,
    unwind: OnceLock<Vec<UnwindTable<'data>>>,
    placement: OnceLock<turbonop_object_placed::Placement<'data>>,
}

impl<'data> CoffObject<'data> {
    pub(crate) fn new(file: ObjectFile<'data>) -> Self {
        let addresses = file.section_addresses();
        Self {
            file,
            addresses,
            sections: OnceLock::new(),
            unwind: OnceLock::new(),
            placement: OnceLock::new(),
        }
    }

    /// Its relocations, applied where its sections are laid out (see
    /// [`crate::AnyImage::placement`]).
    pub fn placement(&self) -> &turbonop_object_placed::Placement<'data> {
        self.placement
            .get_or_init(|| crate::placed::place(self, &self.file))
    }

    /// Says its relocations are applied already: `placement`'s.
    pub(crate) fn set_placement(&self, placement: turbonop_object_placed::Placement<'data>) {
        // (Asked for of an object just parsed: nothing has set it.)
        let _ = self.placement.set(placement);
    }

    /// The object's reader.
    pub fn file(&self) -> &ObjectFile<'data> {
        &self.file
    }

    /// Each section's address, by its index (see
    /// [`ObjectFile::section_addresses`]).
    pub fn section_addresses(&self) -> &[u64] {
        &self.addresses
    }
}

impl<'data> ImageView<'data> for PeImage<'data> {
    fn data(&self) -> &'data [u8] {
        self.file.data()
    }

    fn format(&self) -> Format {
        Format::Pe
    }

    fn kind(&self) -> FileType {
        if debug_only(&self.file) {
            FileType::Debug
        } else {
            FileType::Linked
        }
    }

    fn arch(&self) -> Arch {
        self.file.machine().of_dotnet().0.arch()
    }

    fn hybrid(&self) -> Option<Hybrid> {
        Hybrid::from_coff_machine(self.file.machine())
    }

    fn endian(&self) -> Endian {
        Endian::Little
    }

    fn symbol_prefix(&self) -> &'static str {
        ""
    }

    fn sections(&self) -> &[Section<'data>] {
        self.sections.get_or_init(|| image_sections(&self.file))
    }

    fn section_alignment(&self) -> Option<u64> {
        Some(u64::from(self.file.optional_header().section_alignment()))
    }

    fn file_alignment(&self) -> Option<u64> {
        Some(u64::from(self.file.optional_header().file_alignment()))
    }

    fn image_base(&self) -> u64 {
        self.file.optional_header().image_base().get()
    }

    fn bytes_at(&self, addr: u64, len: u64) -> Option<&'data [u8]> {
        image_bytes_at(&self.file, addr, len)
    }

    fn address_to_offset(&self, addr: u64) -> Option<u64> {
        self.file.rva_to_offset(Rva(u32::try_from(addr).ok()?))
    }

    fn entry(&self) -> Option<u64> {
        if self.kind() != FileType::Linked {
            return None;
        }
        let at = u64::from(self.file.optional_header().address_of_entry_point());
        crate::common::entry_point(at, self.arch())
    }

    fn segments(&self) -> &[Segment<'data>] {
        self.segments.get_or_init(|| {
            let headers = u64::from(self.file.optional_header().size_of_headers());
            let mut out = Vec::with_capacity(self.sections().len() + 1);
            out.push(Segment {
                name: b"",
                address: 0,
                vm_size: headers,
                file_offset: 0,
                file_size: headers,
                flags: SectionFlags(SectionFlags::READ),
            });
            for s in self.sections() {
                // (A PE section's file data may be padded past its size in
                // memory.)
                let file_size = if s.vm_size == 0 {
                    s.file_size
                } else {
                    s.file_size.min(s.vm_size)
                };
                out.push(Segment {
                    name: s.name,
                    address: s.address,
                    vm_size: s.vm_size,
                    file_offset: s.file_offset,
                    file_size,
                    flags: SectionFlags(
                        s.flags.0
                            & (SectionFlags::READ | SectionFlags::WRITE | SectionFlags::EXECUTE),
                    ),
                });
            }
            out
        })
    }

    fn mapping(&self) -> Option<Mapping> {
        Some(Mapping {
            file_address: 0,
            size: u64::from(self.file.optional_header().size_of_image()),
        })
    }

    fn extent(&self) -> Option<(u64, u64)> {
        let h = self.file.optional_header();
        let base = h.image_base().get();
        Some((base, base.checked_add(u64::from(h.size_of_image()))?))
    }

    fn code_id(&self) -> Option<CodeId<'data>> {
        let h = self.file.optional_header();
        Some(CodeId::Pe {
            time_date_stamp: self.file.file_header().time_date_stamp.get(),
            size_of_image: h.size_of_image(),
            check_sum: h.check_sum(),
        })
    }

    fn debug_ids(&self) -> Vec<DebugId<'data>> {
        debug_ids(&self.file)
    }

    fn symbols(&self) -> Vec<ImageSymbol<'data>> {
        crate::symbols::finish(self, crate::symbols::pe_symbols(&self.file))
    }

    fn libraries(&self) -> Vec<Library<'data>> {
        let mut out: Vec<Library<'data>> = self
            .file
            .imports()
            .map(|d| Library {
                name: d.name,
                kind: LibraryKind::Needed,
            })
            .collect();
        out.extend(self.file.delay_imports().map(|d| Library {
            name: d.name,
            kind: LibraryKind::DelayLoad,
        }));
        out
    }

    fn exports(&self) -> Vec<Export<'data>> {
        use turbonop_pe_image::exports::ExportTarget as Target;
        let Some(table) = self.file.exports() else {
            return Vec::new();
        };
        table
            .iter()
            .map(|e| Export {
                name: e.name.map(alloc::borrow::Cow::Borrowed),
                ordinal: Some(e.ordinal),
                target: match e.target {
                    Target::Rva(rva) => ExportTarget::Address(u64::from(rva.0)),
                    Target::Forwarder(f) => ExportTarget::Forwarder(f),
                },
            })
            .collect()
    }

    fn import_slots(&self) -> Vec<ImportSlot<'data>> {
        crate::imports::finish(crate::imports::pe_slots(&self.file))
    }

    fn pointer_slots(&self) -> Vec<PointerSlot> {
        let mut out = pointer_slots(&self.file);
        // (A PE image's imports are bound without relocations: its import
        // address tables.)
        out.extend(self.import_slots().into_iter().map(|s| PointerSlot {
            address: s.address,
            width: s.width,
            target: None,
        }));
        crate::common::finish_slots(out)
    }

    fn initializers(&self) -> Vec<InitializerList> {
        Vec::new()
    }

    fn tls_callbacks(&self) -> Vec<u64> {
        let base = self.image_base();
        self.file
            .tls_callbacks()
            .map(|va| va.get().wrapping_sub(base))
            .collect()
    }

    fn unwind_tables(&self) -> &[UnwindTable<'data>] {
        self.unwind.get_or_init(|| {
            use turbonop_pe_image::directory::EXCEPTION;
            let mut out = Vec::new();
            if let Some(dir) = self.file.data_directory(EXCEPTION) {
                let (at, size) = (dir.virtual_address.get(), dir.size.get());
                out.push(UnwindTable {
                    kind: UnwindKind::Pdata,
                    address: u64::from(at),
                    data: self.file.bytes_at_rva(Rva(at), size).unwrap_or_default(),
                });
            }
            crate::common::cfi_tables(self, &mut out);
            out
        })
    }
}

impl<'data> ImageView<'data> for CoffObject<'data> {
    fn data(&self) -> &'data [u8] {
        self.file.data()
    }

    fn format(&self) -> Format {
        Format::Coff
    }

    fn kind(&self) -> FileType {
        FileType::Object
    }

    fn arch(&self) -> Arch {
        self.file.machine().arch()
    }

    fn hybrid(&self) -> Option<Hybrid> {
        Hybrid::from_coff_machine(self.file.machine())
    }

    fn endian(&self) -> Endian {
        Endian::Little
    }

    fn symbol_prefix(&self) -> &'static str {
        ""
    }

    fn sections(&self) -> &[Section<'data>] {
        self.sections.get_or_init(|| object_sections(self))
    }

    fn section_alignment(&self) -> Option<u64> {
        None
    }

    fn file_alignment(&self) -> Option<u64> {
        None
    }

    fn image_base(&self) -> u64 {
        0
    }

    fn bytes_at(&self, addr: u64, len: u64) -> Option<&'data [u8]> {
        object_bytes_at(self, addr, len)
    }

    fn address_to_offset(&self, addr: u64) -> Option<u64> {
        crate::common::section_offset(self.sections(), addr)
    }

    fn entry(&self) -> Option<u64> {
        None
    }

    fn segments(&self) -> &[Segment<'data>] {
        &[]
    }

    fn mapping(&self) -> Option<Mapping> {
        None
    }

    fn extent(&self) -> Option<(u64, u64)> {
        crate::common::object_extent(self.format(), self.sections())
    }

    fn code_id(&self) -> Option<CodeId<'data>> {
        None
    }

    fn debug_ids(&self) -> Vec<DebugId<'data>> {
        // (A `.gnu_debuglink` section, should an object have one.)
        gnu_debuglink(self.file.coff()).into_iter().collect()
    }

    fn symbols(&self) -> Vec<ImageSymbol<'data>> {
        let mut out = Vec::new();
        crate::symbols::coff_symbols(self.file.coff(), Some(&self.addresses), &mut out);
        crate::symbols::finish(self, out)
    }

    fn libraries(&self) -> Vec<Library<'data>> {
        Vec::new()
    }

    fn exports(&self) -> Vec<Export<'data>> {
        Vec::new()
    }

    fn import_slots(&self) -> Vec<ImportSlot<'data>> {
        let width = self.arch().pointer_size().unwrap_or(8);
        crate::placed::import_slots(self.placement(), width)
    }

    fn pointer_slots(&self) -> Vec<PointerSlot> {
        let width = self.arch().pointer_size().unwrap_or(8);
        crate::placed::pointer_slots(self.placement(), width)
    }

    fn initializers(&self) -> Vec<InitializerList> {
        Vec::new()
    }

    fn tls_callbacks(&self) -> Vec<u64> {
        Vec::new()
    }

    fn unwind_tables(&self) -> &[UnwindTable<'data>] {
        self.unwind.get_or_init(|| {
            let mut out = Vec::new();
            crate::common::cfi_tables(self, &mut out);
            out
        })
    }
}

/// Translates PE section characteristics to [`SectionFlags`].
pub fn coff_section_flags(characteristics: u32) -> SectionFlags {
    const MAP: [(u32, u32); 9] = [
        (sc::MEM_READ, SectionFlags::READ),
        (sc::MEM_WRITE, SectionFlags::WRITE),
        (sc::MEM_EXECUTE, SectionFlags::EXECUTE),
        (sc::CNT_CODE, SectionFlags::CODE),
        (sc::CNT_INITIALIZED_DATA, SectionFlags::DATA),
        (sc::CNT_UNINITIALIZED_DATA, SectionFlags::ZERO_FILL),
        // Discardable sections (debug info, relocations of drivers) and
        // linker-only sections (`.drectve`) are not part of the loaded
        // image's lasting state.
        (
            sc::MEM_DISCARDABLE | sc::LNK_REMOVE | sc::LNK_INFO,
            SectionFlags::NOT_LOADED,
        ),
        (sc::LNK_COMDAT, SectionFlags::COMDAT),
        (sc::LNK_INFO, SectionFlags::LINKER_INFO),
    ];
    SectionFlags(
        MAP.iter()
            .filter(|(pe_bits, _)| characteristics & pe_bits != 0)
            .fold(0, |acc, (_, flag)| acc | flag),
    )
}

/// A section of either kind: its address and size in memory given.
fn section<'data>(
    coff: &Coff<'data>,
    index: usize,
    h: &'data SectionHeader,
    addr: u64,
    vm_size: u64,
) -> Section<'data> {
    let raw_size = u64::from(h.size_of_raw_data.get());
    let characteristics = h.characteristics.get();
    // Zero-fill object sections have a size but no data.
    let file_size = if h.pointer_to_raw_data.get() == 0 {
        0
    } else {
        raw_size
    };
    Section {
        index,
        name: coff.section_name(h),
        segment: b"",
        address: addr,
        vm_size,
        file_offset: u64::from(h.pointer_to_raw_data.get()),
        file_size,
        flags: coff_section_flags(characteristics),
        raw_flags: characteristics,
    }
}

fn image_sections<'data>(pe: &ImageFile<'data>) -> Vec<Section<'data>> {
    pe.sections()
        .iter()
        .enumerate()
        .map(|(index, h)| {
            // A virtual size of 0 means the raw size (old linkers).
            let vm_size = match h.virtual_size.get() {
                0 => u64::from(h.size_of_raw_data.get()),
                v => u64::from(v),
            };
            section(
                pe.coff(),
                index,
                h,
                u64::from(h.virtual_address.get()),
                vm_size,
            )
        })
        .collect()
}

fn object_sections<'data>(o: &CoffObject<'data>) -> Vec<Section<'data>> {
    o.file
        .sections()
        .iter()
        .enumerate()
        .map(|(index, h)| {
            // (Laid out as a linker would: `section_addresses`.)
            let addr = o.addresses.get(index).copied().unwrap_or(0);
            section(
                o.file.coff(),
                index,
                h,
                addr,
                u64::from(h.size_of_raw_data.get()),
            )
        })
        .collect()
}

fn debug_ids<'data>(pe: &ImageFile<'data>) -> Vec<DebugId<'data>> {
    let mut out: Vec<DebugId<'data>> = pe
        .debug_entries()
        .filter_map(|e| match e.codeview()? {
            CodeView::Rsds { guid, age, path } => Some(DebugId::Pdb { guid, age, path }),
            CodeView::Nb10 {
                signature,
                age,
                path,
                ..
            } => Some(DebugId::Pdb20 {
                signature,
                age,
                path,
            }),
            // (Other forms, and forms yet to come, name no PDB.)
            _ => None,
        })
        .collect();
    // A MinGW image's separate DWARF, as `objcopy --add-gnu-debuglink`
    // names it: the file's name, NUL-padded to 4 bytes, and its CRC-32.
    if let Some(link) = gnu_debuglink(pe.coff()) {
        out.push(link);
    }
    out
}

/// A `.gnu_debuglink` section's file and CRC.
fn gnu_debuglink<'data>(pe: &Coff<'data>) -> Option<DebugId<'data>> {
    let s = pe
        .sections()
        .iter()
        .find(|s| pe.section_name(s) == b".gnu_debuglink")?;
    let at = usize::try_from(s.pointer_to_raw_data.get()).ok()?;
    let size = s.virtual_size.get().min(s.size_of_raw_data.get());
    let bytes = pe
        .data()
        .get(at..at.checked_add(usize::try_from(size).ok()?)?)?;
    let nul = bytes.iter().position(|&b| b == 0)?;
    let crc_at = (nul + 1).next_multiple_of(4);
    let crc = bytes.get(crc_at..crc_at + 4)?;
    (nul > 0).then(|| DebugId::DebugLink {
        path: &bytes[..nul],
        crc: Some(u32::from_le_bytes([crc[0], crc[1], crc[2], crc[3]])),
    })
}

/// Whether it is a separate debug file of a MinGW image (`objcopy
/// --only-keep-debug`'s): its sections' contents gone but its DWARF's (and
/// its build ID's).
fn debug_only(pe: &ImageFile<'_>) -> bool {
    let mut emptied = false;
    let mut dwarf = false;
    for s in pe.sections() {
        let name = pe.section_name(s);
        if name.starts_with(b".debug_") {
            dwarf = true;
        } else if name == b".buildid" || name == b".gnu_debuglink" {
        } else if s.virtual_size.get() > 0 {
            if s.size_of_raw_data.get() != 0 {
                return false;
            }
            emptied = true;
        }
    }
    emptied && dwarf
}

fn pointer_slots(pe: &ImageFile<'_>) -> Vec<PointerSlot> {
    use turbonop_pe_image::relocation::base_relocation_type;
    let base = pe.optional_header().image_base().get();
    pe.base_relocations()
        .filter_map(|r| {
            let width: u8 = match r.kind {
                base_relocation_type::DIR64 => 8,
                base_relocation_type::HIGHLOW => 4,
                _ => return None,
            };
            let at = u64::from(r.rva.0);
            // The address the file holds, at the image's preferred base.
            let target = image_bytes_at(pe, at, u64::from(width)).and_then(|b| {
                let va = b.iter().rev().fold(0u64, |v, &x| (v << 8) | u64::from(x));
                va.checked_sub(base)
            });
            Some(PointerSlot {
                address: at,
                width,
                target,
            })
        })
        .collect()
}

fn object_bytes_at<'data>(o: &CoffObject<'data>, addr: u64, len: u64) -> Option<&'data [u8]> {
    // (Where its sections are laid out: `section_addresses`.)
    let (h, &base) = o
        .file
        .sections()
        .iter()
        .zip(&o.addresses)
        .find(|(h, base)| {
            let size = u64::from(h.size_of_raw_data.get());
            **base != 0
                && h.pointer_to_raw_data.get() != 0
                && addr >= **base
                && addr - **base < size
                && len <= size - (addr - **base)
        })?;
    let at = usize::try_from(u64::from(h.pointer_to_raw_data.get()) + (addr - base)).ok()?;
    o.file
        .data()
        .get(at..at.checked_add(usize::try_from(len).ok()?)?)
}

fn image_bytes_at<'data>(pe: &ImageFile<'data>, addr: u64, len: u64) -> Option<&'data [u8]> {
    let rva = u32::try_from(addr).ok()?;
    let len = u32::try_from(len).ok()?;
    pe.bytes_at_rva(Rva(rva), len).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_flags() {
        let f = coff_section_flags(sc::CNT_CODE | sc::MEM_EXECUTE | sc::MEM_READ);
        assert!(f.contains(SectionFlags::CODE | SectionFlags::EXECUTE | SectionFlags::READ));
        assert!(!f.contains(SectionFlags::WRITE));
        assert!(!f.contains(SectionFlags::NOT_LOADED));
    }

    #[test]
    fn bss_flags() {
        let f = coff_section_flags(sc::CNT_UNINITIALIZED_DATA | sc::MEM_READ | sc::MEM_WRITE);
        assert!(f.contains(SectionFlags::ZERO_FILL | SectionFlags::WRITE));
        assert!(!f.contains(SectionFlags::DATA));
    }

    #[test]
    fn linker_only_sections_are_not_loaded() {
        assert!(
            coff_section_flags(sc::LNK_INFO | sc::LNK_REMOVE).contains(SectionFlags::NOT_LOADED)
        );
        assert!(
            coff_section_flags(sc::LNK_INFO)
                .contains(SectionFlags::NOT_LOADED | SectionFlags::LINKER_INFO)
        );
        assert!(coff_section_flags(sc::LNK_REMOVE).contains(SectionFlags::NOT_LOADED));
        assert!(!coff_section_flags(sc::LNK_REMOVE).contains(SectionFlags::LINKER_INFO));
        assert!(coff_section_flags(sc::MEM_DISCARDABLE).contains(SectionFlags::NOT_LOADED));
        assert!(coff_section_flags(sc::LNK_COMDAT).contains(SectionFlags::COMDAT));
        assert_eq!(coff_section_flags(0), SectionFlags(0));
    }
}

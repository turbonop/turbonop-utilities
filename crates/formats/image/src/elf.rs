//! The ELF backend: [`ElfImage`] and [`ElfObject`].

use alloc::borrow::Cow;
use alloc::vec::Vec;
use std::sync::OnceLock;

use turbonop_core::Endian;
use turbonop_elf::{AddressRelocation, Class, Elf};
use turbonop_elf::{
    DynamicTag, Machine, SectionType, SegmentType, SymbolBinding, SymbolVisibility, group_flags,
    relocation, section_flags, section_index, segment_flags,
};
use turbonop_elf_image::ImageFile;
use turbonop_elf_object::ObjectFile;

use crate::view::{CodeId, Export, ExportTarget, InitializerList, Library, LibraryKind};
use crate::view::{Mapping, Segment, UnwindKind, UnwindTable};
use crate::{
    Arch, DebugId, FileType, Format, Hybrid, ImageSymbol, ImageView, ImportSlot, PointerSlot,
    Section, SectionFlags,
};

/// An ELF image's view (an executable's, a shared object's, a core
/// file's: see [`ImageView`]): its reader, and what the view makes of it,
/// once.
#[derive(Clone, Debug)]
pub struct ElfImage<'data> {
    file: ImageFile<'data>,
    sections: OnceLock<Vec<Section<'data>>>,
    segments: OnceLock<Vec<Segment<'data>>>,
    unwind: OnceLock<Vec<UnwindTable<'data>>>,
    thumb: OnceLock<crate::ThumbCode>,
}

impl<'data> ElfImage<'data> {
    pub(crate) fn new(file: ImageFile<'data>) -> Self {
        Self {
            file,
            sections: OnceLock::new(),
            segments: OnceLock::new(),
            unwind: OnceLock::new(),
            thumb: OnceLock::new(),
        }
    }

    /// The image's reader.
    pub fn file(&self) -> &ImageFile<'data> {
        &self.file
    }

    /// See [`crate::AnyImage::settle_thumb`].
    pub(crate) fn settled_thumb(&self) -> &OnceLock<crate::ThumbCode> {
        &self.thumb
    }
}

/// A relocatable ELF object's view (see [`ImageView`]), with its sections
/// laid out (see [`ObjectFile::section_addresses`]) once.
#[derive(Clone, Debug)]
pub struct ElfObject<'data> {
    file: ObjectFile<'data>,
    addresses: Vec<u64>,
    sections: OnceLock<Vec<Section<'data>>>,
    unwind: OnceLock<Vec<UnwindTable<'data>>>,
    placement: OnceLock<turbonop_object_placed::Placement<'data>>,
}

impl<'data> ElfObject<'data> {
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

impl<'data> ImageView<'data> for ElfImage<'data> {
    fn data(&self) -> &'data [u8] {
        self.file.data()
    }

    fn format(&self) -> Format {
        Format::Elf
    }

    fn kind(&self) -> FileType {
        kind(self.file.elf())
    }

    fn arch(&self) -> Arch {
        self.file.machine().arch(self.file.class())
    }

    fn hybrid(&self) -> Option<Hybrid> {
        None
    }

    fn endian(&self) -> Endian {
        self.file.endian()
    }

    fn symbol_prefix(&self) -> &'static str {
        ""
    }

    fn sections(&self) -> &[Section<'data>] {
        self.sections
            .get_or_init(|| sections(self.file.elf(), None))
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
        bytes_at(self.file.elf(), None, addr, len)
    }

    fn address_to_offset(&self, addr: u64) -> Option<u64> {
        self.file.address_to_offset(addr)
    }

    fn entry(&self) -> Option<u64> {
        if self.kind() != FileType::Linked {
            return None;
        }
        crate::common::entry_point(self.file.header().entry, self.arch())
    }

    fn segments(&self) -> &[Segment<'data>] {
        self.segments.get_or_init(|| {
            self.file
                .segments()
                .iter()
                .filter(|s| s.kind == SegmentType::LOAD)
                .map(|s| {
                    let mut flags = 0;
                    for (bit, flag) in [
                        (segment_flags::R, SectionFlags::READ),
                        (segment_flags::W, SectionFlags::WRITE),
                        (segment_flags::X, SectionFlags::EXECUTE),
                    ] {
                        if s.flags & bit != 0 {
                            flags |= flag;
                        }
                    }
                    Segment {
                        name: b"",
                        address: s.vaddr,
                        vm_size: s.memsz,
                        file_offset: s.offset,
                        file_size: s.filesz,
                        flags: SectionFlags(flags),
                    }
                })
                .collect()
        })
    }

    fn mapping(&self) -> Option<Mapping> {
        let loads = self.segments();
        // The address the file's first byte is linked at: its first loaded
        // segment's, less that segment's offset.
        let first = loads.iter().min_by_key(|s| s.address)?;
        let link = first.address.wrapping_sub(first.file_offset);
        let end = loads
            .iter()
            .fold(link, |end, s| end.max(s.address.saturating_add(s.vm_size)));
        Some(Mapping {
            file_address: link,
            size: end - link,
        })
    }

    fn extent(&self) -> Option<(u64, u64)> {
        let mut range: Option<(u64, u64)> = None;
        for s in self
            .file
            .segments()
            .iter()
            .filter(|s| s.kind == SegmentType::LOAD && s.memsz > 0)
        {
            // (The first page holds the headers: a load segment starts at
            // its alignment.)
            let align = if s.align.is_power_of_two() {
                s.align
            } else {
                1
            };
            let start = s.vaddr & !(align - 1);
            let end = s.vaddr.checked_add(s.memsz)?;
            range = Some(match range {
                Some((a, b)) => (a.min(start), b.max(end)),
                None => (start, end),
            });
        }
        range
    }

    fn code_id(&self) -> Option<CodeId<'data>> {
        self.file.build_id().map(CodeId::BuildId)
    }

    fn debug_ids(&self) -> Vec<DebugId<'data>> {
        debug_ids(self.file.elf(), self.file.build_id())
    }

    fn symbols(&self) -> Vec<ImageSymbol<'data>> {
        crate::symbols::finish(self, crate::symbols::elf_symbols(self.file.elf(), None))
    }

    fn libraries(&self) -> Vec<Library<'data>> {
        self.file
            .needed()
            .into_iter()
            .map(|name| Library {
                name,
                kind: LibraryKind::Needed,
            })
            .collect()
    }

    fn exports(&self) -> Vec<Export<'data>> {
        exports(self.file.elf())
    }

    fn import_slots(&self) -> Vec<ImportSlot<'data>> {
        crate::imports::finish(crate::imports::elf_slots(&self.file))
    }

    fn pointer_slots(&self) -> Vec<PointerSlot> {
        crate::common::finish_slots(pointer_slots(&self.file))
    }

    fn initializers(&self) -> Vec<InitializerList> {
        crate::initializers::elf(self, self.file.elf(), Some(&self.file))
    }

    fn tls_callbacks(&self) -> Vec<u64> {
        Vec::new()
    }

    fn unwind_tables(&self) -> &[UnwindTable<'data>] {
        self.unwind.get_or_init(|| unwind_tables(self))
    }
}

impl<'data> ImageView<'data> for ElfObject<'data> {
    fn data(&self) -> &'data [u8] {
        self.file.data()
    }

    fn format(&self) -> Format {
        Format::Elf
    }

    fn kind(&self) -> FileType {
        FileType::Object
    }

    fn arch(&self) -> Arch {
        self.file.machine().arch(self.file.class())
    }

    fn hybrid(&self) -> Option<Hybrid> {
        None
    }

    fn endian(&self) -> Endian {
        self.file.endian()
    }

    fn symbol_prefix(&self) -> &'static str {
        ""
    }

    fn sections(&self) -> &[Section<'data>] {
        self.sections
            .get_or_init(|| sections(self.file.elf(), Some(&self.addresses)))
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
        bytes_at(self.file.elf(), Some(&self.addresses), addr, len)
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
        self.file.elf().build_id().map(CodeId::BuildId)
    }

    fn debug_ids(&self) -> Vec<DebugId<'data>> {
        debug_ids(self.file.elf(), self.file.elf().build_id())
    }

    fn symbols(&self) -> Vec<ImageSymbol<'data>> {
        crate::symbols::finish(
            self,
            crate::symbols::elf_symbols(self.file.elf(), Some(&self.addresses)),
        )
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
        crate::initializers::elf(self, self.file.elf(), None)
    }

    fn tls_callbacks(&self) -> Vec<u64> {
        Vec::new()
    }

    fn unwind_tables(&self) -> &[UnwindTable<'data>] {
        self.unwind.get_or_init(|| unwind_tables(self))
    }
}

/// An ELF file's unwind tables: a 32-bit ARM file's `.ARM.exidx`, then its
/// call frame information.
fn unwind_tables<'data, V: ImageView<'data>>(view: &V) -> Vec<UnwindTable<'data>> {
    let mut out = Vec::new();
    if view.arch() == Arch::Arm
        && let Some(t) = crate::common::section_table(view, UnwindKind::ArmExidx, b".ARM.exidx")
    {
        out.push(t);
    }
    crate::common::cfi_tables(view, &mut out);
    out
}

/// What an ELF file exports: its defined dynamic symbols that other
/// modules see (global or weak; default or protected).
fn exports<'data>(elf: &Elf<'data>) -> Vec<Export<'data>> {
    let Some(table) = elf
        .sections()
        .iter()
        .find(|s| s.kind == SectionType::DYNSYM)
    else {
        return Vec::new();
    };
    elf.symbols_in(table)
        .into_iter()
        .filter(|s| {
            !s.name.is_empty()
                && s.bind != SymbolBinding::LOCAL
                && s.shndx != section_index::UNDEF
                && matches!(
                    s.visibility,
                    SymbolVisibility::DEFAULT | SymbolVisibility::PROTECTED
                )
        })
        .map(|s| Export {
            name: Some(Cow::Borrowed(s.name)),
            ordinal: None,
            target: ExportTarget::Address(s.value),
        })
        .collect()
}

pub(crate) fn kind(elf: &Elf<'_>) -> FileType {
    match elf.header().kind {
        turbonop_elf::FileType::Relocatable => FileType::Object,
        turbonop_elf::FileType::Core => FileType::Dump,
        turbonop_elf::FileType::Executable
        | turbonop_elf::FileType::SharedObject
        | turbonop_elf::FileType::Other(_)
            if debug_only(elf) =>
        {
            FileType::Debug
        }
        turbonop_elf::FileType::Executable
        | turbonop_elf::FileType::SharedObject
        | turbonop_elf::FileType::Other(_) => FileType::Linked,
    }
}

/// Whether it is a separate debug file (`objcopy --only-keep-debug`'s, or
/// `eu-strip -f`'s): its loaded sections described but empty (`SHT_NOBITS`;
/// its notes kept, its build ID among them), its DWARF all its contents.
fn debug_only(elf: &Elf<'_>) -> bool {
    let mut loaded = false;
    let mut dwarf = false;
    for s in elf.sections() {
        if s.flags & section_flags::ALLOC != 0 && s.size > 0 && s.kind != SectionType::NOTE {
            if s.kind != SectionType::NOBITS {
                return false;
            }
            loaded = true;
        }
        dwarf |= s.name == b".debug_info" || s.name == b".zdebug_info";
    }
    loaded && dwarf
}

/// Translates a section's type and flags to [`SectionFlags`].
pub(crate) fn flags(kind: SectionType, flags: u64, comdat: bool) -> SectionFlags {
    let alloc = flags & section_flags::ALLOC != 0;
    let exec = flags & section_flags::EXECINSTR != 0;
    let mut f = 0;
    if alloc {
        f |= SectionFlags::READ;
    } else {
        f |= SectionFlags::NOT_LOADED;
    }
    if flags & section_flags::WRITE != 0 {
        f |= SectionFlags::WRITE;
    }
    if exec {
        f |= SectionFlags::EXECUTE | SectionFlags::CODE;
    }
    if kind == SectionType::NOBITS {
        f |= SectionFlags::ZERO_FILL;
    } else if alloc && !exec {
        f |= SectionFlags::DATA;
    }
    if comdat {
        f |= SectionFlags::COMDAT;
    }
    if flags & section_flags::EXCLUDE != 0 {
        f |= SectionFlags::LINKER_INFO | SectionFlags::NOT_LOADED;
    }
    SectionFlags(f)
}

/// The sections of `elf`, laid out at `addresses` if it is an object (see
/// [`ObjectFile::section_addresses`]), else at their headers' addresses.
pub(crate) fn sections<'data>(elf: &Elf<'data>, addresses: Option<&[u64]>) -> Vec<Section<'data>> {
    let object = addresses.is_some();
    // The members of COMDAT groups.
    let mut comdat: Vec<u32> = elf
        .groups()
        .into_iter()
        .filter(|g| g.flags & group_flags::COMDAT != 0)
        .flat_map(|g| g.members)
        .collect();
    comdat.sort_unstable();
    elf.sections()
        .iter()
        .filter(|s| s.kind != SectionType::NULL)
        .enumerate()
        .map(|(index, s)| {
            let in_comdat = u32::try_from(s.index).is_ok_and(|i| comdat.binary_search(&i).is_ok());
            // Sections that aren't loaded have no extent in memory (their
            // address is 0); objects' sections have their size.
            let vm_size = if object || s.is_alloc() { s.size } else { 0 };
            Section {
                index,
                name: s.name,
                segment: b"",
                // (An object's, laid out as a linker would.)
                address: addresses
                    .and_then(|a| a.get(s.index).copied())
                    .unwrap_or(s.addr),
                vm_size,
                file_offset: s.offset,
                file_size: s.file_size(),
                flags: flags(s.kind, s.flags, in_comdat),
                // (ELF's flags are 64 bits wide; every one defined is in the
                // low 32.)
                raw_flags: u32::try_from(s.flags & 0xFFFF_FFFF).unwrap_or_default(),
            }
        })
        .collect()
}

/// Its debug identities: its build ID (`build_id`: an image's may be in a
/// note segment), and its links to separate debug files.
pub(crate) fn debug_ids<'data>(
    elf: &Elf<'data>,
    build_id: Option<&'data [u8]>,
) -> Vec<DebugId<'data>> {
    let mut out = Vec::new();
    if let Some(id) = build_id {
        out.push(DebugId::BuildId(id));
    }
    if let Some(l) = elf.debug_link() {
        out.push(DebugId::DebugLink {
            path: l.path,
            crc: Some(l.crc),
        });
    }
    if let Some(l) = elf.alt_link() {
        out.push(DebugId::AltLink {
            path: l.path,
            build_id: l.build_id,
        });
    }
    out
}

pub(crate) fn pointer_slots(image: &ImageFile<'_>) -> Vec<crate::PointerSlot> {
    let mut out = Vec::new();
    let elf = image.elf();
    let width: u8 = match elf.class() {
        Class::Elf32 => 4,
        Class::Elf64 => 8,
    };
    let machine = elf.header().machine;
    let sections = elf.sections();
    // The word the file holds at `addr` (a REL relocation's addend).
    let word = |addr: u64| {
        let b = bytes_at(elf, None, addr, u64::from(width))?;
        Some(match elf.endian() {
            turbonop_core::Endian::Little => {
                b.iter().rev().fold(0u64, |v, &x| (v << 8) | u64::from(x))
            }
            turbonop_core::Endian::Big => b.iter().fold(0u64, |v, &x| (v << 8) | u64::from(x)),
        })
    };
    for s in sections {
        // (Relocations the loader applies are in loaded sections.)
        if !s.is_alloc() {
            continue;
        }
        if s.kind == SectionType::RELR || s.kind == SectionType::ANDROID_RELR {
            for addr in image.relr(s) {
                out.push(crate::PointerSlot {
                    address: addr,
                    width,
                    target: word(addr),
                });
            }
            continue;
        }
        if !matches!(
            s.kind,
            SectionType::REL
                | SectionType::RELA
                | SectionType::ANDROID_REL
                | SectionType::ANDROID_RELA
        ) {
            continue;
        }
        let symbols = sections
            .get(s.link as usize)
            .map(|t| elf.symbols_in(t))
            .unwrap_or_default();
        for r in elf.relocations_in(s) {
            // MIPS's: the word it patches plus its symbol's value, or the
            // load address (without one).
            if machine == Machine::MIPS && r.kind & 0xFF == relocation::mips::R_MIPS_REL32 {
                let addend = word(r.offset);
                let target = if r.symbol == 0 {
                    addend
                } else {
                    symbols
                        .get(r.symbol as usize)
                        .filter(|sym| sym.shndx != section_index::UNDEF)
                        .and_then(|sym| Some(sym.value.wrapping_add(addend?)))
                };
                out.push(crate::PointerSlot {
                    address: r.offset,
                    width,
                    target,
                });
                continue;
            }
            let Some(how) = turbonop_elf::address_relocation(machine, r.kind) else {
                continue;
            };
            let addend = r.addend.map(|a| a as u64).or_else(|| word(r.offset));
            let target = match how {
                AddressRelocation::Relative | AddressRelocation::IndirectFunction => addend,
                AddressRelocation::Symbol => symbols
                    .get(r.symbol as usize)
                    .filter(|sym| sym.shndx != section_index::UNDEF)
                    .map(|sym| sym.value.wrapping_add(r.addend.map_or(0, |a| a as u64))),
            };
            out.push(crate::PointerSlot {
                address: r.offset,
                width,
                target,
            });
        }
    }
    if machine == Machine::MIPS {
        mips_got_slots(image, width, &word, &mut out);
        out.sort_by_key(|s| s.address);
    }
    out
}

/// MIPS's GOT entries the loader writes (no relocation says so): the
/// local ones, which it relocates by the load address (each the address
/// the file holds), and the global ones, which it sets to their symbols'
/// addresses (those defined here: an undefined symbol's is another
/// module's). The reserved entries (the lazy resolver's, and GNU's module
/// pointer, its top bit set) are none.
fn mips_got_slots(
    image: &ImageFile<'_>,
    width: u8,
    word: &dyn Fn(u64) -> Option<u64>,
    out: &mut Vec<crate::PointerSlot>,
) {
    let elf = image.elf();
    let dynamic = image.dynamic();
    let tag = |t: DynamicTag| dynamic.iter().find(|d| d.tag == t).map(|d| d.value);
    let (Some(got), Some(local)) = (tag(DynamicTag::PLTGOT), tag(DynamicTag::MIPS_LOCAL_GOTNO))
    else {
        return;
    };
    let w = u64::from(width);
    // (Bounded by what the file holds: a hostile count is not a loop of
    // billions.)
    let fits = |n: u64| bytes_at(elf, None, got, n.saturating_mul(w)).is_some();
    let local = if fits(local) { local } else { 0 };
    let top = 1u64 << (w * 8 - 1);
    for i in 0..local {
        let addr = got + i * w;
        let value = word(addr);
        if i == 0 || (i == 1 && value.is_some_and(|v| v & top != 0)) {
            continue;
        }
        out.push(crate::PointerSlot {
            address: addr,
            width,
            target: value,
        });
    }
    for (address, sym) in mips_global_got(image) {
        out.push(crate::PointerSlot {
            address,
            width,
            target: (sym.shndx != section_index::UNDEF).then_some(sym.value),
        });
    }
}

/// MIPS's global GOT entries: where each is, and the symbol whose address
/// the loader puts there. (None, of a file whose counts don't fit it.)
pub(crate) fn mips_global_got<'data>(
    image: &ImageFile<'data>,
) -> Vec<(u64, turbonop_elf::Symbol<'data>)> {
    let elf = image.elf();
    let dynamic = image.dynamic();
    let tag = |t: DynamicTag| dynamic.iter().find(|d| d.tag == t).map(|d| d.value);
    let (Some(got), Some(local), Some(first), Some(count)) = (
        tag(DynamicTag::PLTGOT),
        tag(DynamicTag::MIPS_LOCAL_GOTNO),
        tag(DynamicTag::MIPS_GOTSYM),
        tag(DynamicTag::MIPS_SYMTABNO),
    ) else {
        return Vec::new();
    };
    let width: u64 = match elf.class() {
        turbonop_elf::Class::Elf32 => 4,
        turbonop_elf::Class::Elf64 => 8,
    };
    let globals = count.saturating_sub(first);
    let size = local.saturating_add(globals).saturating_mul(width);
    if bytes_at(elf, None, got, size).is_none() {
        return Vec::new();
    }
    let symbols = elf
        .sections()
        .iter()
        .find(|s| s.kind == SectionType::DYNSYM)
        .map(|t| elf.symbols_in(t))
        .unwrap_or_default();
    symbols
        .into_iter()
        .skip(usize::try_from(first).unwrap_or(usize::MAX))
        .take(usize::try_from(globals).unwrap_or(0))
        .zip(local..)
        .map(|(sym, index)| (got + index * width, sym))
        .collect()
}

/// `len` bytes at `addr` in `elf`, its sections laid out at `addresses`
/// if it is an object (see [`ObjectFile::section_addresses`]), else at
/// their headers' addresses.
pub(crate) fn bytes_at<'data>(
    elf: &Elf<'data>,
    addresses: Option<&[u64]>,
    addr: u64,
    len: u64,
) -> Option<&'data [u8]> {
    let start = |s: &turbonop_elf::Section<'_>| {
        addresses
            .and_then(|a| a.get(s.index).copied())
            .unwrap_or(s.addr)
    };
    let s = elf.sections().iter().find(|s| {
        let base = start(s);
        s.is_alloc()
            && s.has_file_data()
            && addr >= base
            && addr - base < s.size
            && len <= s.size - (addr - base)
    })?;
    let data = elf.section_data(s);
    let at = usize::try_from(addr - start(s)).ok()?;
    data.get(at..at.checked_add(usize::try_from(len).ok()?)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_flags() {
        let f = flags(
            SectionType::PROGBITS,
            section_flags::ALLOC | section_flags::EXECINSTR,
            false,
        );
        assert!(f.contains(SectionFlags::CODE | SectionFlags::EXECUTE | SectionFlags::READ));
        assert!(!f.contains(SectionFlags::WRITE));
        assert!(!f.contains(SectionFlags::DATA));
        assert!(!f.contains(SectionFlags::NOT_LOADED));
    }

    #[test]
    fn data_and_bss_flags() {
        let data = flags(
            SectionType::PROGBITS,
            section_flags::ALLOC | section_flags::WRITE,
            false,
        );
        assert!(data.contains(SectionFlags::DATA | SectionFlags::WRITE | SectionFlags::READ));
        let bss = flags(
            SectionType::NOBITS,
            section_flags::ALLOC | section_flags::WRITE,
            false,
        );
        assert!(bss.contains(SectionFlags::ZERO_FILL | SectionFlags::WRITE));
        assert!(!bss.contains(SectionFlags::DATA));
    }

    #[test]
    fn unloaded_comdat_and_excluded() {
        assert!(flags(SectionType::PROGBITS, 0, false).contains(SectionFlags::NOT_LOADED));
        assert!(!flags(SectionType::PROGBITS, 0, false).contains(SectionFlags::READ));
        assert!(
            flags(SectionType::PROGBITS, section_flags::ALLOC, true).contains(SectionFlags::COMDAT)
        );
        let ex = flags(SectionType::PROGBITS, section_flags::EXCLUDE, false);
        assert!(ex.contains(SectionFlags::LINKER_INFO | SectionFlags::NOT_LOADED));
    }
}

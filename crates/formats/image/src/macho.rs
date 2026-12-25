//! The Mach-O backend: [`MachOImage`] and [`MachOObject`].

use alloc::borrow::Cow;
use alloc::vec::Vec;
use std::sync::OnceLock;

use turbonop_core::Endian;
use turbonop_macho::{LoadCommandType, MachO, SectionType, section_flags, vm_protection};
use turbonop_macho_image::ImageFile;
use turbonop_macho_object::ObjectFile;

use crate::view::{CodeId, Export, ExportTarget, InitializerList, Library, LibraryKind};
use crate::view::{Mapping, Segment, UnwindKind, UnwindTable};
use crate::{
    Arch, DebugId, FileType, Format, Hybrid, ImageSymbol, ImageView, ImportSlot, PointerSlot,
    Section, SectionFlags,
};

/// A (thin) Mach-O image's view (an executable's, a dylib's, a bundle's, a
/// dSYM's, a core file's: see [`ImageView`]): its reader, and what the view
/// makes of it, once.
#[derive(Clone, Debug)]
pub struct MachOImage<'data> {
    file: ImageFile<'data>,
    sections: OnceLock<Vec<Section<'data>>>,
    segments: OnceLock<Vec<Segment<'data>>>,
    unwind: OnceLock<Vec<UnwindTable<'data>>>,
}

impl<'data> MachOImage<'data> {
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

/// A (thin) relocatable Mach-O object's view (see [`ImageView`]). Its
/// sections are laid out in its one segment already.
#[derive(Clone, Debug)]
pub struct MachOObject<'data> {
    file: ObjectFile<'data>,
    sections: OnceLock<Vec<Section<'data>>>,
    unwind: OnceLock<Vec<UnwindTable<'data>>>,
    placement: OnceLock<turbonop_object_placed::Placement<'data>>,
}

impl<'data> MachOObject<'data> {
    pub(crate) fn new(file: ObjectFile<'data>) -> Self {
        Self {
            file,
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
}

impl<'data> ImageView<'data> for MachOImage<'data> {
    fn data(&self) -> &'data [u8] {
        self.file.data()
    }

    fn format(&self) -> Format {
        Format::MachO
    }

    fn kind(&self) -> FileType {
        kind(self.file.macho())
    }

    fn arch(&self) -> Arch {
        self.file.header().cputype.arch()
    }

    fn hybrid(&self) -> Option<Hybrid> {
        None
    }

    fn endian(&self) -> Endian {
        self.file.endian()
    }

    fn symbol_prefix(&self) -> &'static str {
        "_"
    }

    fn sections(&self) -> &[Section<'data>] {
        self.sections.get_or_init(|| sections(self.file.macho()))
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
        bytes_at(self.file.macho(), addr, len)
    }

    fn address_to_offset(&self, addr: u64) -> Option<u64> {
        self.file.address_to_offset(addr)
    }

    fn entry(&self) -> Option<u64> {
        if self.kind() != FileType::Linked {
            return None;
        }
        crate::common::entry_point(self.file.entry()?, self.arch())
    }

    fn segments(&self) -> &[Segment<'data>] {
        self.segments.get_or_init(|| {
            self.file
                .macho()
                .segments()
                .iter()
                .map(|s| {
                    let mut flags = 0;
                    for (bit, flag) in [
                        (vm_protection::VM_PROT_READ, SectionFlags::READ),
                        (vm_protection::VM_PROT_WRITE, SectionFlags::WRITE),
                        (vm_protection::VM_PROT_EXECUTE, SectionFlags::EXECUTE),
                    ] {
                        if s.initprot & bit != 0 {
                            flags |= flag;
                        }
                    }
                    Segment {
                        name: s.name,
                        address: s.vmaddr,
                        vm_size: s.vmsize,
                        file_offset: s.fileoff,
                        file_size: s.filesize.min(s.vmsize),
                        flags: SectionFlags(flags),
                    }
                })
                .collect()
        })
    }

    fn mapping(&self) -> Option<Mapping> {
        let segments = self.file.macho().segments();
        let text = segments.iter().find(|s| s.fileoff == 0 && s.filesize > 0)?;
        let link = text.vmaddr;
        let end = segments
            .iter()
            // (Not __PAGEZERO, below the image.)
            .filter(|s| s.vmaddr >= link)
            .fold(link, |end, s| end.max(s.vmaddr.saturating_add(s.vmsize)));
        Some(Mapping {
            file_address: link,
            size: end - link,
        })
    }

    fn extent(&self) -> Option<(u64, u64)> {
        let mut range: Option<(u64, u64)> = None;
        for s in self.file.macho().segments() {
            // (`__PAGEZERO` maps no file and guards address 0.)
            if s.vmsize == 0 || (s.filesize == 0 && s.initprot == 0) {
                continue;
            }
            let end = s.vmaddr.checked_add(s.vmsize)?;
            range = Some(match range {
                Some((a, b)) => (a.min(s.vmaddr), b.max(end)),
                None => (s.vmaddr, end),
            });
        }
        range
    }

    fn code_id(&self) -> Option<CodeId<'data>> {
        self.file.macho().uuid().map(CodeId::Uuid)
    }

    fn debug_ids(&self) -> Vec<DebugId<'data>> {
        debug_ids(self.file.macho())
    }

    fn symbols(&self) -> Vec<ImageSymbol<'data>> {
        crate::symbols::finish(self, crate::symbols::macho_symbols(self.file.macho()))
    }

    fn libraries(&self) -> Vec<Library<'data>> {
        self.file
            .dylibs()
            .into_iter()
            .map(|d| Library {
                name: d.name,
                kind: match d.cmd {
                    LoadCommandType::LOAD_WEAK_DYLIB => LibraryKind::Weak,
                    LoadCommandType::REEXPORT_DYLIB => LibraryKind::Reexport,
                    LoadCommandType::LAZY_LOAD_DYLIB => LibraryKind::Lazy,
                    LoadCommandType::LOAD_UPWARD_DYLIB => LibraryKind::Upward,
                    _ => LibraryKind::Needed,
                },
            })
            .collect()
    }

    fn exports(&self) -> Vec<Export<'data>> {
        self.file
            .exports()
            .into_iter()
            .map(|e| {
                let target = match e.reexport {
                    Some((library, name)) => ExportTarget::Reexport {
                        library,
                        name: if name.is_empty() {
                            Cow::Owned(e.name.clone())
                        } else {
                            Cow::Owned(name)
                        },
                    },
                    None => ExportTarget::Address(e.address.unwrap_or(0)),
                };
                Export {
                    name: Some(Cow::Owned(e.name)),
                    ordinal: None,
                    target,
                }
            })
            .collect()
    }

    fn import_slots(&self) -> Vec<ImportSlot<'data>> {
        crate::imports::finish(crate::imports::macho_slots(&self.file))
    }

    fn pointer_slots(&self) -> Vec<PointerSlot> {
        crate::common::finish_slots(pointer_slots(&self.file))
    }

    fn initializers(&self) -> Vec<InitializerList> {
        crate::initializers::macho(self, self.file.macho())
    }

    fn tls_callbacks(&self) -> Vec<u64> {
        Vec::new()
    }

    fn unwind_tables(&self) -> &[UnwindTable<'data>] {
        self.unwind.get_or_init(|| unwind_tables(self))
    }
}

impl<'data> ImageView<'data> for MachOObject<'data> {
    fn data(&self) -> &'data [u8] {
        self.file.data()
    }

    fn format(&self) -> Format {
        Format::MachO
    }

    fn kind(&self) -> FileType {
        FileType::Object
    }

    fn arch(&self) -> Arch {
        self.file.header().cputype.arch()
    }

    fn hybrid(&self) -> Option<Hybrid> {
        None
    }

    fn endian(&self) -> Endian {
        self.file.endian()
    }

    fn symbol_prefix(&self) -> &'static str {
        "_"
    }

    fn sections(&self) -> &[Section<'data>] {
        self.sections.get_or_init(|| sections(self.file.macho()))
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
        bytes_at(self.file.macho(), addr, len)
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
        self.file.macho().uuid().map(CodeId::Uuid)
    }

    fn debug_ids(&self) -> Vec<DebugId<'data>> {
        debug_ids(self.file.macho())
    }

    fn symbols(&self) -> Vec<ImageSymbol<'data>> {
        crate::symbols::finish(self, crate::symbols::macho_symbols(self.file.macho()))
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
        crate::initializers::macho(self, self.file.macho())
    }

    fn tls_callbacks(&self) -> Vec<u64> {
        Vec::new()
    }

    fn unwind_tables(&self) -> &[UnwindTable<'data>] {
        self.unwind.get_or_init(|| unwind_tables(self))
    }
}

/// A Mach-O file's unwind tables: its compact unwind information, then its
/// call frame information.
fn unwind_tables<'data, V: ImageView<'data>>(view: &V) -> Vec<UnwindTable<'data>> {
    let mut out = Vec::new();
    if let Some(t) = crate::common::section_table(view, UnwindKind::CompactUnwind, b"__unwind_info")
    {
        out.push(t);
    }
    crate::common::cfi_tables(view, &mut out);
    out
}

pub(crate) fn kind(m: &MachO<'_>) -> FileType {
    match m.header().filetype {
        turbonop_macho::FileType::OBJECT => FileType::Object,
        turbonop_macho::FileType::CORE => FileType::Dump,
        turbonop_macho::FileType::DSYM => FileType::Debug,
        _ => FileType::Linked,
    }
}

/// Translates a section's flags (and its segment's name and protection)
/// to [`SectionFlags`].
pub(crate) fn flags(segname: &[u8], prot: u32, flags: u32, object: bool) -> SectionFlags {
    let kind = SectionType::from_flags(flags);
    let code = flags
        & (section_flags::S_ATTR_PURE_INSTRUCTIONS | section_flags::S_ATTR_SOME_INSTRUCTIONS)
        != 0;
    let zero = kind.is_zerofill();
    let mut f = 0;
    if code {
        f |= SectionFlags::CODE;
    }
    if zero {
        f |= SectionFlags::ZERO_FILL;
    } else if !code {
        f |= SectionFlags::DATA;
    }
    // An object's one segment is mapped every way: what its sections will
    // be is in their segment names.
    let prot = if object {
        let mut p = vm_protection::VM_PROT_READ;
        if code {
            p |= vm_protection::VM_PROT_EXECUTE;
        }
        if segname != b"__TEXT" {
            p |= vm_protection::VM_PROT_WRITE;
        }
        p
    } else {
        prot
    };
    for (bit, flag) in [
        (vm_protection::VM_PROT_READ, SectionFlags::READ),
        (vm_protection::VM_PROT_WRITE, SectionFlags::WRITE),
        (vm_protection::VM_PROT_EXECUTE, SectionFlags::EXECUTE),
    ] {
        if prot & bit != 0 {
            f |= flag;
        }
    }
    if flags & section_flags::S_ATTR_DEBUG != 0 || segname == b"__DWARF" {
        f |= SectionFlags::NOT_LOADED;
    }
    // The linker's own sections (`__LD,__compact_unwind`): consumed by it.
    if segname == b"__LD" {
        f |= SectionFlags::LINKER_INFO | SectionFlags::NOT_LOADED;
    }
    if kind == SectionType::COALESCED {
        f |= SectionFlags::COMDAT;
    }
    SectionFlags(f)
}

pub(crate) fn sections<'data>(m: &MachO<'data>) -> Vec<Section<'data>> {
    let object = m.is_object();
    m.segments()
        .iter()
        .flat_map(|seg| {
            seg.sections
                .iter()
                .map(move |&s| (seg.name, seg.initprot, s))
        })
        .map(|(segname, prot, s)| {
            // A section's data can't be at offset 0 (the header is): a dSYM's
            // copies of the image's sections, say, have none.
            let file_size = if s.offset == 0 { 0 } else { s.file_size() };
            Section {
                index: s.index,
                name: s.sectname,
                // (The section's own: an object's one segment has no name.)
                segment: s.segname,
                address: s.addr,
                vm_size: s.size,
                file_offset: u64::from(s.offset),
                file_size,
                flags: flags(segname, prot, s.flags, object),
                raw_flags: s.flags,
            }
        })
        .collect()
}

pub(crate) fn debug_ids<'data>(m: &MachO<'data>) -> Vec<DebugId<'data>> {
    m.uuid().map(DebugId::Uuid).into_iter().collect()
}

fn pointer_slots(m: &ImageFile<'_>) -> Vec<PointerSlot> {
    m.fixups()
        .into_iter()
        .map(|f| PointerSlot {
            address: f.address,
            width: f.width,
            target: match f.kind {
                turbonop_macho_image::FixupKind::Rebase { target } => Some(target),
                turbonop_macho_image::FixupKind::Bind { .. } => None,
            },
        })
        .collect()
}

pub(crate) fn bytes_at<'data>(m: &MachO<'data>, addr: u64, len: u64) -> Option<&'data [u8]> {
    let s = m.sections().iter().find(|s| {
        s.offset != 0
            && !s.is_zerofill()
            && addr >= s.addr
            && addr - s.addr < s.size
            && len <= s.size - (addr - s.addr)
    })?;
    let at = u64::from(s.offset).checked_add(addr - s.addr)?;
    let start = usize::try_from(at).ok()?;
    m.data()
        .get(start..start.checked_add(usize::try_from(len).ok()?)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RX: u32 = vm_protection::VM_PROT_READ | vm_protection::VM_PROT_EXECUTE;
    const RW: u32 = vm_protection::VM_PROT_READ | vm_protection::VM_PROT_WRITE;

    #[test]
    fn text_and_data() {
        let text = flags(
            b"__TEXT",
            RX,
            section_flags::S_ATTR_PURE_INSTRUCTIONS,
            false,
        );
        assert!(text.contains(SectionFlags::CODE | SectionFlags::EXECUTE | SectionFlags::READ));
        assert!(!text.contains(SectionFlags::WRITE | SectionFlags::DATA));
        let data = flags(b"__DATA", RW, u32::from(SectionType::REGULAR.0), false);
        assert!(data.contains(SectionFlags::DATA | SectionFlags::WRITE));
        let bss = flags(b"__DATA", RW, u32::from(SectionType::ZEROFILL.0), false);
        assert!(bss.contains(SectionFlags::ZERO_FILL));
        assert!(!bss.contains(SectionFlags::DATA));
    }

    #[test]
    fn objects_take_protection_from_segment_names() {
        let all = vm_protection::VM_PROT_READ
            | vm_protection::VM_PROT_WRITE
            | vm_protection::VM_PROT_EXECUTE;
        let text = flags(
            b"__TEXT",
            all,
            section_flags::S_ATTR_SOME_INSTRUCTIONS,
            true,
        );
        assert!(text.contains(SectionFlags::EXECUTE));
        assert!(!text.contains(SectionFlags::WRITE));
        let cstr = flags(
            b"__TEXT",
            all,
            u32::from(SectionType::CSTRING_LITERALS.0),
            true,
        );
        assert!(!cstr.contains(SectionFlags::EXECUTE));
        let data = flags(b"__DATA", all, u32::from(SectionType::REGULAR.0), true);
        assert!(data.contains(SectionFlags::WRITE));
        assert!(!data.contains(SectionFlags::EXECUTE));
    }

    #[test]
    fn debug_linker_and_coalesced() {
        assert!(
            flags(b"__DWARF", RW, section_flags::S_ATTR_DEBUG, false)
                .contains(SectionFlags::NOT_LOADED)
        );
        let ld = flags(b"__LD", RW, u32::from(SectionType::REGULAR.0), true);
        assert!(ld.contains(SectionFlags::LINKER_INFO | SectionFlags::NOT_LOADED));
        assert!(
            flags(b"__TEXT", RX, u32::from(SectionType::COALESCED.0), true)
                .contains(SectionFlags::COMDAT)
        );
    }
}

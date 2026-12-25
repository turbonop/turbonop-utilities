//! What the kinds' views share.

use alloc::vec::Vec;

use crate::view::{UnwindKind, UnwindTable};
use crate::{Arch, Format, ImageView, PointerSlot, Section, SectionFlags};

/// An entry point's address as a header holds it: none if 0 (a
/// resource-only DLL's, a library's), and a 32-bit ARM one's without its
/// Thumb bit.
pub(crate) fn entry_point(at: u64, arch: Arch) -> Option<u64> {
    let at = (at != 0).then_some(at)?;
    Some(if arch == Arch::Arm { at & !1 } else { at })
}

/// Pointer slots by address, each once.
pub(crate) fn finish_slots(mut slots: Vec<PointerSlot>) -> Vec<PointerSlot> {
    slots.sort_unstable_by_key(|s| s.address);
    slots.dedup_by_key(|s| s.address);
    slots
}

/// Where in the file the byte at `addr` is, by the sections that hold it.
pub(crate) fn section_offset(sections: &[Section<'_>], addr: u64) -> Option<u64> {
    let s = sections.iter().find(|s| {
        s.file_size > 0 && addr >= s.address && addr - s.address < s.vm_size.min(s.file_size)
    })?;
    s.file_offset.checked_add(addr - s.address)
}

/// Whether `section`, of the object `view`, has an address of its own: a
/// Mach-O object says where each is, the first at 0; another's sections are
/// laid out, but those at 0, which would not be loaded. (A WebAssembly
/// object's code is at its offsets, from 0, as a module's is; and all of a
/// bitcode file is at its.)
pub(crate) fn is_laid_out(format: Format, section: &Section<'_>) -> bool {
    section.address != 0
        || matches!(format, Format::MachO | Format::Bitcode)
        || format == Format::Wasm && section.flags.contains(SectionFlags::CODE)
}

/// An object's extent: from 0 to past its last section laid out.
pub(crate) fn object_extent(format: Format, sections: &[Section<'_>]) -> Option<(u64, u64)> {
    let end = sections
        .iter()
        .filter(|s| is_laid_out(format, s))
        .filter_map(|s| s.address.checked_add(s.vm_size))
        .max()?;
    Some((0, end))
}

/// Its DWARF call frame information, as unwind tables: the first section
/// named for each kind (ELF's and PE's `.eh_frame`, Mach-O's `__eh_frame`;
/// `.debug_frame`, `__debug_frame`), if its contents are in the file.
pub(crate) fn cfi_tables<'data, V: ImageView<'data> + ?Sized>(
    view: &V,
    out: &mut Vec<UnwindTable<'data>>,
) {
    let kinds: [(UnwindKind, [&[u8]; 2]); 2] = [
        (UnwindKind::EhFrame, [b".eh_frame", b"__eh_frame"]),
        (UnwindKind::DebugFrame, [b".debug_frame", b"__debug_frame"]),
    ];
    for (kind, names) in kinds {
        let Some(s) = names.iter().find_map(|n| view.section_by_name(n)) else {
            continue;
        };
        if let Some(data) = view.section_data(s) {
            out.push(UnwindTable {
                kind,
                address: s.address,
                data,
            });
        }
    }
}

/// The unwind table of `kind` in the section named `name`, if its contents
/// are in the file.
pub(crate) fn section_table<'data, V: ImageView<'data> + ?Sized>(
    view: &V,
    kind: UnwindKind,
    name: &[u8],
) -> Option<UnwindTable<'data>> {
    let s = view.section_by_name(name)?;
    Some(UnwindTable {
        kind,
        address: s.address,
        data: view.section_data(s)?,
    })
}

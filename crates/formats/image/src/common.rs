//! What the kinds' views share.

use alloc::vec::Vec;

use crate::view::{UnwindKind, UnwindTable};
use crate::{Arch, ImageView, PointerSlot, Section};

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

/// An object's extent: from 0 to past its last section laid out.
pub(crate) fn object_extent(sections: &[Section<'_>]) -> Option<(u64, u64)> {
    let end = sections
        .iter()
        .filter(|s| s.address != 0)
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

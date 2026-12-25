//! An object, with its relocations applied where its sections are laid out
//! (`turbonop-object-placed`): what refers to what in it, as in a linked
//! image.

use alloc::vec::Vec;

use turbonop_core::Result;
use turbonop_object::{ObjectView, SectionNumber};
use turbonop_object_placed::{Part, Placement, ReferenceKind};

use crate::static_library::Member;
use crate::{AnyImage, ImageView, ImportSlot, Imported, PointerSlot, SectionFlags, StaticLibrary};

/// `object`, `view`'s reader, placed. (Every format numbers its sections from
/// 1: ELF's 0 is no section.)
pub(crate) fn place<'data, V: ImageView<'data>, O: ObjectView<'data>>(
    view: &V,
    object: &O,
) -> Placement<'data> {
    let sections = view.sections();
    let address = |n: SectionNumber| {
        let i = usize::try_from(n.0.checked_sub(1)?).ok()?;
        let s = sections.get(i)?;
        (!s.flags.contains(SectionFlags::NOT_LOADED)).then_some(s.address)
    };
    turbonop_object_placed::place(object, &address)
}

/// A static library's objects, placed together at their addresses in it.
/// `None`: they aren't of machine code.
pub(crate) fn place_library<'data>(library: &StaticLibrary<'data>) -> Option<Placement<'data>> {
    let members = library.members();
    let modules = members
        .iter()
        .filter_map(|m| Some((m.base, m.image.wasm()?)));
    // (All are of the first's format.)
    Some(match &members.first()?.image {
        AnyImage::CoffObject(_) => together(members, |image| match image {
            AnyImage::CoffObject(o) => Some(o.file()),
            _ => None,
        }),
        AnyImage::ElfObject(_) => together(members, |image| match image {
            AnyImage::ElfObject(o) => Some(o.file()),
            _ => None,
        }),
        AnyImage::MachOObject(_) => together(members, |image| match image {
            AnyImage::MachOObject(o) => Some(o.file()),
            _ => None,
        }),
        AnyImage::Wasm(_) => crate::wasm::object::place(modules),
        _ => return None,
    })
}

/// `members`, each of which `object` reads, placed together.
fn together<'data, O: ObjectView<'data>>(
    members: &[Member<'data>],
    object: impl for<'a> Fn(&'a AnyImage<'data>) -> Option<&'a O>,
) -> Placement<'data> {
    let mut before = 0usize;
    let mut addresses = Vec::with_capacity(members.len());
    for m in members {
        let sections = m.image.sections();
        let address = move |n: SectionNumber| {
            let i = usize::try_from(n.0.checked_sub(1)?).ok()?;
            let s = sections.get(i)?;
            m.image.is_laid_out(s).then(|| m.in_library(s.address))
        };
        addresses.push((before, address));
        before += sections.len();
    }
    let parts: Vec<Part<'_, O>> = members
        .iter()
        .zip(&addresses)
        .filter_map(|(m, (before, address))| {
            Some(Part {
                object: object(&m.image)?,
                address,
                moved: m.base,
                sections_before: u32::try_from(*before).ok()?,
            })
        })
        .collect();
    turbonop_object_placed::place_together(&parts)
}

/// Where an object as placed holds whole addresses, and which: the words of
/// its data that relocations fill in, and the entries of the global offset
/// table laid out for it.
fn addresses(placement: &Placement<'_>, width: u8) -> impl Iterator<Item = (u64, Option<u64>)> {
    placement
        .references
        .iter()
        .filter(move |r| r.kind == ReferenceKind::Address(width))
        .map(|r| (r.address, r.target))
        .chain(placement.table.iter().map(|&(slot, to)| (slot, Some(to))))
}

/// The words of an object that a linker writes whole addresses in.
pub(crate) fn pointer_slots(placement: &Placement<'_>, width: u8) -> Vec<PointerSlot> {
    let slots = addresses(placement, width).map(|(address, to)| PointerSlot {
        address,
        width,
        target: to.filter(|&to| placement.symbol_at(to).is_none()),
    });
    crate::common::finish_slots(slots.collect())
}

/// Those of them whose symbol the object doesn't define (or is common).
pub(crate) fn import_slots<'data>(
    placement: &Placement<'data>,
    width: u8,
) -> Vec<ImportSlot<'data>> {
    let slots = addresses(placement, width).filter_map(|(address, to)| {
        Some(ImportSlot {
            address,
            width,
            library: None,
            imported: Imported::Name(placement.symbol_at(to?)?.name),
            delayed: false,
        })
    });
    crate::imports::finish(slots.collect())
}

impl<'data> AnyImage<'data> {
    /// An object's relocations, applied where its sections are laid out, and
    /// what each refers to (`None`: it isn't an object of machine code, or of
    /// WebAssembly).
    pub fn placement(&self) -> Option<&Placement<'data>> {
        match self {
            AnyImage::CoffObject(o) => Some(o.placement()),
            AnyImage::ElfObject(o) => Some(o.placement()),
            AnyImage::MachOObject(o) => Some(o.placement()),
            AnyImage::Wasm(m) => m.placement(),
            AnyImage::Pe(_)
            | AnyImage::Elf(_)
            | AnyImage::MachO(_)
            | AnyImage::Bitcode(_)
            | AnyImage::Bytecode(_) => None,
            AnyImage::StaticLibrary(l) => l.placement(),
        }
    }

    /// An object's file with its relocations applied (see
    /// [`AnyImage::placement`]), for [`AnyImage::placed_in`]. Not to be shown
    /// as what the file holds.
    pub fn placed_file(&self) -> Option<Vec<u8>> {
        let placement = self.placement()?;
        let mut out = self.data().to_vec();
        for (number, contents) in &placement.sections {
            let section = number
                .0
                .checked_sub(1)
                .and_then(|i| self.sections().get(usize::try_from(i).ok()?));
            let place = section
                .and_then(|s| usize::try_from(s.file_offset).ok())
                .and_then(|at| out.get_mut(at..at.checked_add(contents.len())?));
            if let Some(place) = place {
                place.copy_from_slice(contents);
            }
        }
        Some(out)
    }

    /// The object in `file`, this one's [`AnyImage::placed_file`]: the same,
    /// but its code and data hold the addresses they would once linked, so
    /// that what reads a linked image's reads it too. (Its placement is this
    /// one's: applied once.)
    ///
    /// # Errors
    ///
    /// If `file` isn't an object.
    pub fn placed_in<'placed>(&self, file: &'placed [u8]) -> Result<AnyImage<'placed>>
    where
        'data: 'placed,
    {
        let out = AnyImage::parse(file)?;
        if let Some(placement) = self.placement() {
            let placement = Placement {
                sections: Vec::new(),
                ..placement.clone()
            };
            match &out {
                AnyImage::CoffObject(o) => o.set_placement(placement),
                AnyImage::ElfObject(o) => o.set_placement(placement),
                AnyImage::MachOObject(o) => o.set_placement(placement),
                AnyImage::Pe(_)
                | AnyImage::Elf(_)
                | AnyImage::MachO(_)
                | AnyImage::Wasm(_)
                | AnyImage::Bitcode(_)
                | AnyImage::Bytecode(_) => {}
                AnyImage::StaticLibrary(l) => l.set_placement(placement),
            }
        }
        Ok(out)
    }
}

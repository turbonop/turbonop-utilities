//! The fixups of delay-loaded imports, and of what the linker makes for
//! their DLLs.

use super::{Lister, fixup, to_function};
use crate::address::Rva;
use crate::image_headers::DELAY_LOAD_DESCRIPTOR;
use crate::index::{DelayDllId, FileId};
use crate::layout::{ChunkKind, Target};
use crate::own_code::{Code, Referent, Unwind};
use std::mem::offset_of;
use turbonop_pdb::fixup::Fixup;
use turbonop_pe_image::imports::DelayLoadDescriptor;

impl<'i, 'a> Lister<'i, 'a> {
    /// Those of delay-loaded import `f`, in link.exe's order for the
    /// image's machine; with its DLL's first import, the DLL's own too.
    pub(super) fn delayed_import(&self, f: FileId, list: &mut Vec<Fixup>) {
        let image = self.image;
        let Some(&(d, k)) = image.l.delay_slots.get(&f) else {
            return;
        };
        let leads = self.first_delayed.get(d) == Some(&Some(f));
        let import = Delayed {
            lister: self,
            f,
            d,
            k,
            slot: image.import_slot(f),
            load: image.delay_rva(ChunkKind::DelayThunk(f)),
            tail_merge: image.delay_rva(ChunkKind::TailMerge(d)),
            descriptor: (image.delay_rva(ChunkKind::DelayDirectory))
                .map(|directory| directory + DELAY_LOAD_DESCRIPTOR * d.raw()),
        };
        if image.x86() {
            if leads {
                import.descriptor(list);
            }
            import.address(list);
            import.name(list);
            import.load(list);
            self.thunk(f, import.slot, list);
            if leads {
                import.tail_merge(list);
            }
        } else {
            import.address(list);
            self.thunk(f, import.slot, list);
            if leads {
                import.tail_merge(list);
            }
            import.name(list);
            if leads {
                import.descriptor(list);
                import.tail_merge_function(list);
            }
            import.load(list);
        }
    }
}

/// A delay-loaded import, and where what's made for it is.
struct Delayed<'l, 'i, 'a> {
    lister: &'l Lister<'i, 'a>,
    /// Its file.
    f: FileId,
    /// Its DLL, among the delay-loaded ones.
    d: DelayDllId,
    /// Its place among its DLL's imports.
    k: u32,
    /// Its address table entry.
    slot: Option<Rva>,
    /// Its `__imp_load_` thunk.
    load: Option<Rva>,
    /// Its DLL's tail merge.
    tail_merge: Option<Rva>,
    /// Its DLL's descriptor.
    descriptor: Option<Rva>,
}

impl Delayed<'_, '_, '_> {
    fn rva(&self, kind: ChunkKind) -> Option<Rva> {
        self.lister.image.delay_rva(kind)
    }

    /// The address table entry's: the `__imp_load_` thunk, until it's
    /// loaded.
    fn address(&self, list: &mut Vec<Fixup>) {
        if let (Some(slot), Some(load)) = (self.slot, self.load) {
            list.push(to_function(self.lister.types.pointer(), slot, load));
        }
    }

    /// The name table entry's.
    fn name(&self, list: &mut Vec<Fixup>) {
        let l = self.lister.image.l;
        if let Some(table) = self.rva(ChunkKind::DelayNames(self.d))
            && let Some(names) = self.rva(ChunkKind::DelayHintNames)
            && let Some(&offset) = l.delay_name_offsets.get(&self.f)
        {
            let entry = table + l.pointer * self.k;
            list.push(fixup(self.lister.types.addr32nb(), entry, names + offset));
        }
    }

    /// The `__imp_load_` thunk's.
    fn load(&self, list: &mut Vec<Fixup>) {
        if let Some(load) = self.load {
            self.code(&self.lister.own.delay_thunk, load, list);
        }
    }

    /// The tail merge's.
    fn tail_merge(&self, list: &mut Vec<Fixup>) {
        if let Some(tail_merge) = self.tail_merge {
            self.code(&self.lister.own.tail_merge, tail_merge, list);
        }
    }

    /// Those of `code`, at `rva`.
    fn code(&self, code: &Code, rva: Rva, list: &mut Vec<Fixup>) {
        for r in code.references {
            let site = rva + r.at;
            list.extend(match r.to {
                Referent::Slot => self.slot.map(|to| fixup(r.kind, site, to)),
                Referent::TailMerge => self.tail_merge.map(|to| fixup(r.kind, site, to)),
                Referent::Descriptor => self.descriptor.map(|to| fixup(r.kind, site, to)),
                Referent::Helper => match self.lister.image.delay_load_helper() {
                    Target::Rva(to) => Some(to_function(r.kind, site, to)),
                    _ => None,
                },
            });
        }
    }

    /// The tail merge's function table entry's: its start, and on x64 its
    /// end (the symbol's address, as the others) and its unwind data;
    /// ARM64's packed unwind data has no address.
    fn tail_merge_function(&self, list: &mut Vec<Fixup>) {
        let rva = self.lister.types.addr32nb();
        let entry = self.rva(ChunkKind::TailMergeFunction(self.d));
        let (Some(entry), Some(tail_merge)) = (entry, self.tail_merge) else {
            return;
        };
        list.push(fixup(rva, entry, tail_merge));
        if let Unwind::Data { .. } = self.lister.own.unwind {
            list.push(fixup(rva, entry + 4, tail_merge));
            let unwind = self.rva(ChunkKind::TailMergeUnwind(self.d));
            list.extend(unwind.map(|unwind| fixup(rva, entry + 8, unwind)));
        }
    }

    /// The DLL's descriptor's.
    fn descriptor(&self, list: &mut Vec<Fixup>) {
        let Some(descriptor) = self.descriptor else {
            return;
        };
        let (config, d) = (&self.lister.image.r.config, self.d);
        let bound = self.rva(ChunkKind::DelayBound(d));
        let unload = self.rva(ChunkKind::DelayUnload(d));
        let fields = [
            (
                offset_of!(DelayLoadDescriptor, dll_name),
                self.rva(ChunkKind::DelayDllName(d)),
            ),
            (
                offset_of!(DelayLoadDescriptor, module_handle),
                self.rva(ChunkKind::DelayHandle(d)),
            ),
            (
                offset_of!(DelayLoadDescriptor, import_address_table),
                self.rva(ChunkKind::DelayAddresses(d)),
            ),
            (
                offset_of!(DelayLoadDescriptor, import_name_table),
                self.rva(ChunkKind::DelayNames(d)),
            ),
            (
                offset_of!(DelayLoadDescriptor, bound_import_address_table),
                bound.filter(|_| !config.delay_nobind),
            ),
            (
                offset_of!(DelayLoadDescriptor, unload_information_table),
                unload.filter(|_| config.delay_unload),
            ),
        ];
        for (offset, target) in fields {
            if let Some(target) = target {
                let field = descriptor + crate::n32(offset);
                list.push(fixup(self.lister.types.addr32nb(), field, target));
            }
        }
    }
}

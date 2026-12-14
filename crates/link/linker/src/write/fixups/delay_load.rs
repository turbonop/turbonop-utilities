//! The fixups of delay-loaded imports, and of what the linker makes for
//! their DLLs.

use super::{Lister, fixup, to_function};
use crate::image_headers::DELAY_LOAD_DESCRIPTOR;
use crate::layout::{
    ARM64_TAIL_MERGE_DESCRIPTOR, ChunkKind, TAIL_MERGE_DESCRIPTOR, TAIL_MERGE_HELPER, Target,
    X86_TAIL_MERGE_DESCRIPTOR, X86_TAIL_MERGE_HELPER,
};
use std::mem::offset_of;
use turbonop_coff::relocation::{amd64, arm64, i386};
use turbonop_pdb::fixup::Fixup;
use turbonop_pe_image::imports::DelayLoadDescriptor;

impl<'i, 'a> Lister<'i, 'a> {
    /// Those of delay-loaded import `f`, in link.exe's order for the
    /// image's machine; with its DLL's first import, the DLL's own too.
    pub(super) fn delayed_import(&self, f: u32, list: &mut Vec<Fixup>) {
        let image = self.image;
        let Some(&(d, k)) = image.l.delay_slots.get(&f) else {
            return;
        };
        let leads = self.first_delayed.get(d as usize) == Some(&f);
        let import = Delayed {
            lister: self,
            f,
            d,
            k,
            slot: image.import_slot(f),
            load: image.delay_rva(ChunkKind::DelayThunk(f)),
            tail_merge: image.delay_rva(ChunkKind::TailMerge(d)),
            descriptor: (image.delay_rva(ChunkKind::DelayDirectory))
                .map(|directory| directory + DELAY_LOAD_DESCRIPTOR * d),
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
    f: u32,
    /// Its DLL, among the delay-loaded ones.
    d: u32,
    /// Its place among its DLL's imports.
    k: u32,
    /// Its address table entry.
    slot: Option<u32>,
    /// Its `__imp_load_` thunk.
    load: Option<u32>,
    /// Its DLL's tail merge.
    tail_merge: Option<u32>,
    /// Its DLL's descriptor.
    descriptor: Option<u32>,
}

impl Delayed<'_, '_, '_> {
    fn rva(&self, kind: ChunkKind) -> Option<u32> {
        self.lister.image.delay_rva(kind)
    }

    /// The address table entry's: the `__imp_load_` thunk, until it's
    /// loaded.
    fn address(&self, list: &mut Vec<Fixup>) {
        if let (Some(slot), Some(load)) = (self.slot, self.load) {
            list.push(to_function(self.lister.types.pointer, slot, load));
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
            list.push(fixup(self.lister.types.rva, entry, names + offset));
        }
    }

    /// The `__imp_load_` thunk's: it takes the address table entry's address
    /// (x64's `lea rax, slot`, x86's `mov eax, slot`, ARM64's `adrp x17,
    /// slot` and `add x17, x17, its offset`) and jumps to the tail merge.
    fn load(&self, list: &mut Vec<Fixup>) {
        let image = self.lister.image;
        let (Some(load), Some(slot)) = (self.load, self.slot) else {
            return;
        };
        let jump = if image.x86() {
            list.push(fixup(i386::DIR32, load + 1, slot));
            (i386::REL32, load + 6)
        } else if image.arm64() {
            list.push(fixup(arm64::PAGEBASE_REL21, load, slot));
            list.push(fixup(arm64::PAGEOFFSET_12A, load + 4, slot));
            (arm64::BRANCH26, load + 8)
        } else {
            list.push(fixup(amd64::REL32, load + 3, slot));
            (amd64::REL32, load + 8)
        };
        if let Some(tail_merge) = self.tail_merge {
            list.push(fixup(jump.0, jump.1, tail_merge));
        }
    }

    /// The tail merge's: it gives the DLL's descriptor (ARM64's `adrp x0,
    /// descriptor` and `add x0, x0, its offset`) to the helper, which it
    /// calls.
    fn tail_merge(&self, list: &mut Vec<Fixup>) {
        let image = self.lister.image;
        let Some(tail_merge) = self.tail_merge else {
            return;
        };
        let at = |offset: usize| tail_merge + crate::n32(offset);
        let call = if image.x86() {
            let pushed = at(X86_TAIL_MERGE_DESCRIPTOR);
            list.extend(self.descriptor.map(|to| fixup(i386::DIR32, pushed, to)));
            (i386::REL32, at(X86_TAIL_MERGE_HELPER))
        } else if image.arm64() {
            let taken = at(ARM64_TAIL_MERGE_DESCRIPTOR);
            if let Some(to) = self.descriptor {
                list.push(fixup(arm64::PAGEBASE_REL21, taken, to));
                list.push(fixup(arm64::PAGEOFFSET_12A, taken + 4, to));
            }
            (arm64::BRANCH26, taken + 8)
        } else {
            let taken = at(TAIL_MERGE_DESCRIPTOR);
            list.extend(self.descriptor.map(|to| fixup(amd64::REL32, taken, to)));
            (amd64::REL32, at(TAIL_MERGE_HELPER))
        };
        let helper = image.r.config.target_machine().delay_load_helper();
        let helper = image.r.names.get(helper).map(|g| image.global(g));
        if let Some(Target::Rva(helper)) = helper {
            list.push(to_function(call.0, call.1, helper));
        }
    }

    /// The tail merge's function table entry's: its start, and on x64 its
    /// end (the symbol's address, as the others) and its unwind data;
    /// ARM64's packed unwind data has no address.
    fn tail_merge_function(&self, list: &mut Vec<Fixup>) {
        let rva = self.lister.types.rva;
        let entry = self.rva(ChunkKind::TailMergeFunction(self.d));
        let (Some(entry), Some(tail_merge)) = (entry, self.tail_merge) else {
            return;
        };
        list.push(fixup(rva, entry, tail_merge));
        if !self.lister.image.arm64() {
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
                list.push(fixup(self.lister.types.rva, field, target));
            }
        }
    }
}

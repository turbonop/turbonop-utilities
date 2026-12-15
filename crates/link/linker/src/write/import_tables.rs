//! The import and delay-load tables' bytes.

use super::Image;
use super::chunks::put_entry;
use crate::address::Rva;
use crate::index::{DelayDllId, DllId, FileId, Place};
use crate::layout::{ChunkKind, Dll};
use crate::resolve::FileKind;
use turbonop_coff_object::import_object::ImportObject;
use turbonop_hash::Map;
use turbonop_pe_image::imports::{DelayLoadDescriptor, ImportDescriptor};

impl<'a> Image<'a> {
    pub(super) fn put_pointer(&self, out: &mut [u8], k: usize, v: u64) {
        let size = self.l.pointer as usize;
        out[k * size..k * size + size].copy_from_slice(&v.to_le_bytes()[..size]);
    }

    /// An import lookup entry's flag for an import by ordinal (its top
    /// bit: bit 63, x86's 31).
    fn by_ordinal(&self) -> u64 {
        if self.l.pointer == 4 {
            turbonop_pe_image::imports::ORDINAL_FLAG32
        } else {
            turbonop_pe_image::imports::ORDINAL_FLAG64
        }
    }

    /// Import file `f`'s import.
    fn import(&self, f: FileId) -> Option<&'a ImportObject<'static>> {
        match &self.r.files[f].kind {
            FileKind::Import { import, .. } => Some(import),
            FileKind::Object { .. } => None,
        }
    }

    /// Writes the import directory: each DLL's descriptor, as the DLLs
    /// loaded.
    pub(super) fn write_import_directory(&self, out: &mut [u8]) {
        let names = self.names_rva();
        for (slot, &d) in self.l.directory_order.iter().enumerate() {
            let lookup = self.own_chunk(ChunkKind::ImportLookup(d));
            let addresses = self.iat[d].map(|c| &self.l.chunks[c]);
            let descriptor = ImportDescriptor {
                import_name_table: lookup.map_or(Rva::ZERO, |c| c.rva).into(),
                time_date_stamp: 0.into(),
                forwarder_chain: 0.into(),
                name: (names + self.l.dll_name_offsets[d]).into(),
                import_address_table: addresses.map_or(Rva::ZERO, |c| c.rva).into(),
            };
            put_entry(out, slot, &descriptor);
        }
    }

    /// Writes a lookup table of `imports` (their files): each one's
    /// hint/name entry's RVA (`names`, and its offset there in `offsets`),
    /// or its ordinal.
    fn write_lookup(
        &self,
        imports: &[FileId],
        names: Rva,
        offsets: &Map<FileId, u32>,
        out: &mut [u8],
    ) {
        for (k, &f) in imports.iter().enumerate() {
            if let Some(import) = self.import(f) {
                let v = match offsets.get(&f) {
                    Some(&offset) => u64::from(names + offset),
                    None => self.by_ordinal() | u64::from(import.ordinal_or_hint),
                };
                self.put_pointer(out, k, v);
            }
        }
    }

    /// Writes the hint/name entries of the imports of `dlls`, each at its
    /// offset in `offsets`.
    fn write_hint_names<'d>(
        &self,
        dlls: impl IntoIterator<Item = &'d Dll>,
        offsets: &Map<FileId, u32>,
        out: &mut [u8],
    ) {
        for f in dlls.into_iter().flat_map(|dll| &dll.imports) {
            if let Some(import) = self.import(*f)
                && let Some(&at) = offsets.get(f)
                && let Some(name) = import.import_name()
            {
                let at = at as usize;
                out[at..at + 2].copy_from_slice(&import.ordinal_or_hint.to_le_bytes());
                out[at + 2..at + 2 + name.len()].copy_from_slice(name);
            }
        }
    }

    /// Writes DLL `d`'s lookup table, or its address table, which is the
    /// same until the loader fills it in.
    pub(super) fn write_import_lookup(&self, d: DllId, out: &mut [u8]) {
        let l = self.l;
        let imports = &l.dlls[d].imports;
        self.write_lookup(imports, self.names_rva(), &l.name_offsets, out);
    }

    /// Writes the imports' hint/name entries and the DLLs' names.
    pub(super) fn write_import_names(&self, out: &mut [u8]) {
        let l = self.l;
        self.write_hint_names(&l.dlls, &l.name_offsets, out);
        for (dll, &at) in l.dlls.iter().zip(&l.dll_name_offsets) {
            out[at as usize..at as usize + dll.name.len()].copy_from_slice(dll.name);
        }
    }

    /// Writes the delay-load directory: each DLL's descriptor.
    pub(super) fn write_delay_directory(&self, out: &mut [u8]) {
        let config = &self.r.config;
        let rva = |kind| self.delay_rva(kind).unwrap_or_default();
        for d in self.l.delay_dlls.places() {
            let bound = if config.delay_nobind {
                Rva::ZERO
            } else {
                rva(ChunkKind::DelayBound(d))
            };
            let unload = if config.delay_unload {
                rva(ChunkKind::DelayUnload(d))
            } else {
                Rva::ZERO
            };
            let descriptor = DelayLoadDescriptor {
                attributes: 1.into(), // its addresses are RVAs
                dll_name: rva(ChunkKind::DelayDllName(d)).into(),
                module_handle: rva(ChunkKind::DelayHandle(d)).into(),
                import_address_table: rva(ChunkKind::DelayAddresses(d)).into(),
                import_name_table: rva(ChunkKind::DelayNames(d)).into(),
                bound_import_address_table: bound.into(),
                unload_information_table: unload.into(),
                time_date_stamp: 0.into(), // not bound
            };
            put_entry(out, d.index(), &descriptor);
        }
    }

    /// Writes delay-loaded DLL `d`'s name table.
    pub(super) fn write_delay_names(&self, d: DelayDllId, out: &mut [u8]) {
        let l = self.l;
        let names = self
            .delay_rva(ChunkKind::DelayHintNames)
            .unwrap_or_default();
        let imports = &l.delay_tables[d];
        self.write_lookup(imports, names, &l.delay_name_offsets, out);
    }

    /// Writes the delay-loaded imports' hint/name entries.
    pub(super) fn write_delay_hint_names(&self, out: &mut [u8]) {
        let l = self.l;
        self.write_hint_names(&l.delay_dlls, &l.delay_name_offsets, out);
    }

    /// Writes delay-loaded DLL `d`'s address table, or its copy for
    /// unloading: each slot starts at its import's `__imp_load_` thunk.
    pub(super) fn write_delay_addresses(&self, d: DelayDllId, out: &mut [u8]) {
        for (k, &f) in self.l.delay_tables[d].iter().enumerate() {
            let thunk = self.delay_rva(ChunkKind::DelayThunk(f)).unwrap_or_default();
            self.put_pointer(out, k, self.base + u64::from(thunk));
        }
    }
}

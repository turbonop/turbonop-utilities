//! The bytes of the data the linker itself puts in the image.

use super::Image;
use super::chunks::put_entry;
use crate::address::Rva;
use crate::guard::Place;
use crate::index::GlobalId;
use crate::layout::{ChunkKind, Target, debug_data, debug_entries};
use crate::resolve::Def;
use turbonop_pe_image::debug_type;
use turbonop_pe_image::raw::DebugDirectory;

/// A COFF group's size in their list (its RVA, its size, its name with its
/// NUL, to 4 bytes).
fn coff_group_size(name: &[u8]) -> usize {
    8 + ((name.len() + 1 + 3) & !3)
}

impl Image<'_> {
    /// Writes the export directory (at `rva`).
    pub(super) fn write_exports(&self, rva: Rva, out: &mut [u8]) {
        /// link.exe's export directory's time stamp.
        const STAMP: u32 = u32::MAX;
        if let Some(t) = &self.l.exports {
            let target = |i: usize| {
                t.targets[i]
                    .and_then(|g| self.rva_of(g))
                    .unwrap_or_default()
            };
            t.directory.write(out, rva, &t.dll_name, STAMP, target);
        }
    }

    /// Writes `/GUARD`'s table `i`: the targets' RVAs, ascending, each once
    /// (each with a metadata byte, if a function has one; the long-jump
    /// table's room after them zeros).
    pub(super) fn write_guard_table(&self, i: u8, out: &mut [u8]) {
        let guard = &self.l.guard;
        let mut targets: Vec<(Rva, u8)> = guard
            .table(i)
            .iter()
            .filter_map(|p| {
                let rva = match *p {
                    Place::Chunk(c, offset) => self.l.chunks[c].rva + offset,
                    Place::Slot(f) => self.import_slot(f)?,
                };
                Some((rva, guard.function_flags.get(p).copied().unwrap_or(0)))
            })
            .collect();
        targets.sort_unstable();
        let size = crate::guard::entry_size(guard) as usize;
        for (entry, (rva, flags)) in out.chunks_exact_mut(size).zip(targets) {
            entry[..4].copy_from_slice(&rva.to_le_bytes());
            entry[4..].fill(flags);
        }
    }

    /// Writes x86's SafeSEH table: the handlers' RVAs, ascending.
    pub(super) fn write_safe_seh(&self, out: &mut [u8]) {
        let handlers = self.l.safe_seh.iter().flatten();
        let mut rvas: Vec<Rva> = handlers
            .map(|&(c, offset)| self.l.chunks[c].rva + offset)
            .collect();
        rvas.sort_unstable();
        rvas.dedup();
        for (entry, rva) in out.as_chunks_mut::<4>().0.iter_mut().zip(rvas) {
            *entry = rva.to_le_bytes();
        }
    }

    /// Writes the pointer of the locally imported symbol `g` (a global).
    pub(super) fn write_local_import(&self, g: GlobalId, out: &mut [u8]) {
        if let Def::LocalImport(t) = self.r.globals[g].def {
            let address = match self.global(t) {
                Target::Rva(r) => self.base + u64::from(r),
                Target::Absolute(v) => v,
                Target::None => 0,
            };
            self.put_pointer(out, 0, address);
        }
    }

    /// Writes the debug directory.
    pub(super) fn write_debug_directory(&self, out: &mut [u8]) {
        for (i, ty) in debug_entries(&self.r.config).into_iter().enumerate() {
            let Some(data) = self.own_chunk(debug_data(ty)) else {
                continue;
            };
            // (The COFF groups' list is shorter than its room.)
            let size = if ty == debug_type::POGO {
                let groups = self.coff_groups();
                crate::n32(4 + groups.iter().map(|g| coff_group_size(g.2)).sum::<usize>())
            } else {
                data.size
            };
            let entry = DebugDirectory {
                characteristics: 0.into(),
                time_date_stamp: self.stamp.into(),
                major_version: 0.into(),
                minor_version: 0.into(),
                kind: ty.into(),
                size_of_data: size.into(),
                address_of_raw_data: data.rva.into(),
                pointer_to_raw_data: self.file_offset(data.rva).into(),
            };
            put_entry(out, i, &entry);
        }
    }

    /// Writes the COFF groups' list. Its signature: `LTCG` in an LTCG link
    /// (with `/LTCG`, or `/GL` objects without it), as link.exe signs it; 0
    /// otherwise.
    pub(super) fn write_coff_groups(&self, out: &mut [u8]) {
        if self.r.config.ltcg || self.r.ltcg {
            out[..4].copy_from_slice(b"GCTL");
        }
        let mut at = 4;
        for (start, size, name) in self.coff_groups() {
            out[at..at + 4].copy_from_slice(&start.to_le_bytes());
            out[at + 4..at + 8].copy_from_slice(&size.to_le_bytes());
            out[at + 8..at + 8 + name.len()].copy_from_slice(name);
            at += coff_group_size(name);
        }
    }

    /// Writes the CodeView record: `RSDS`, the GUID (filled in once the PDB,
    /// or `/Brepro`'s hash, gives it), the age, the PDB's name.
    pub(super) fn write_codeview(&self, out: &mut [u8]) {
        out[..4].copy_from_slice(b"RSDS");
        out[20..24].copy_from_slice(&1u32.to_le_bytes());
        let name = &self.l.codeview_name;
        out[24..24 + name.len()].copy_from_slice(name);
    }

    /// Writes the VC feature counts.
    pub(super) fn write_vc_features(&self, out: &mut [u8]) {
        for (entry, count) in out
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(self.vc_features())
        {
            *entry = count.to_le_bytes();
        }
    }

    /// Writes the resources' directory or, if `kind` is it, their data, at
    /// `rva`: of the section's bytes, the directory first and the data right
    /// after.
    pub(super) fn write_resources(&self, kind: ChunkKind, rva: Rva, out: &mut [u8]) {
        if let Some(r) = &self.l.resources {
            let is_data = kind == ChunkKind::ResourceData;
            let start = if is_data { rva - r.directory_size } else { rva };
            let mut all = vec![0u8; r.size as usize];
            r.write(&mut all, start);
            let (directory, data) = all.split_at(r.directory_size as usize);
            let part = if is_data { data } else { directory };
            out[..part.len()].copy_from_slice(part);
        }
    }
}

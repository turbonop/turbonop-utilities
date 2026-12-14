//! Each chunk's bytes.

use super::Image;
use super::relocator::Problem;
use crate::address::Rva;
use crate::bad_fixup::{BadFixup, Fixup};
use crate::index::ChunkId;
use crate::layout::{ChunkKind, Target};
use std::mem::size_of;
use turbonop_core::{Pod, as_bytes};

/// Writes `entry` as entry `index` of the table `table`.
pub(super) fn put_entry<T: Pod>(table: &mut [u8], index: usize, entry: &T) {
    let at = index * size_of::<T>();
    table[at..at + size_of::<T>()].copy_from_slice(as_bytes(entry));
}

impl Image<'_> {
    /// The bytes of the image's section `sec` from `from` to `to` (RVAs),
    /// as its chunks fill them (made apart from the image, on every core);
    /// the gaps between them zeros.
    pub fn section_bytes(&self, sec: &crate::layout::OutputSection, from: Rva, to: Rva) -> Vec<u8> {
        let mut out = vec![0u8; (to - from) as usize];
        let mut parts: Vec<(ChunkId, &mut [u8])> = Vec::new();
        let mut rest = &mut out[..];
        let mut at = from;
        for &c in &sec.chunks {
            let chunk = &self.l.chunks[c];
            if chunk.uninitialized
                || chunk.size == 0
                || chunk.rva < at
                || chunk.rva + chunk.size > to
            {
                continue;
            }
            let (_, tail) = rest.split_at_mut((chunk.rva - at) as usize);
            let (part, tail) = tail.split_at_mut(chunk.size as usize);
            parts.push((c, part));
            rest = tail;
            at = chunk.rva + chunk.size;
        }
        turbonop_par::for_each_chunk_mut(&mut parts, 64, |part| {
            for (c, bytes) in part.iter_mut() {
                let _ = self.chunk(*c, bytes);
            }
        });
        drop(parts);
        out
    }

    /// A copy of the image's bytes `bytes` at `rva`, with the header
    /// `/DEBUGTYPE:PDATA`'s streams give it: its version (1), the header's
    /// size (32), the bytes' size and address, the image's base.
    pub fn debug_copy(&self, rva: Rva, bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + bytes.len());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&32u32.to_le_bytes());
        out.extend_from_slice(&crate::n32(bytes.len()).to_le_bytes());
        out.extend_from_slice(&rva.to_le_bytes());
        out.extend_from_slice(&self.base.to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes());
        out.extend_from_slice(bytes);
        out
    }

    /// Writes chunk `c` into `out` (its bytes in the output); returns
    /// what went wrong, if anything.
    pub(super) fn chunk(&self, c: ChunkId, out: &mut [u8]) -> Vec<Problem> {
        let chunk = &self.l.chunks[c];
        let rva = chunk.rva;
        let mut problems: Vec<Problem> = Vec::new();
        match chunk.kind {
            ChunkKind::Input(f, s) => self.write_input(c, (f, s), out, &mut problems),
            // (Zeros.)
            ChunkKind::Common(_)
            | ChunkKind::NullImportDescriptor
            | ChunkKind::Empty
            | ChunkKind::DelayNullDescriptor
            | ChunkKind::DelayBound(_)
            | ChunkKind::DelayBoundRoom
            | ChunkKind::DelayHandle(_) => {}
            ChunkKind::Stubs => self.write_stubs(rva, out),
            ChunkKind::Thunk(f) => self.write_thunk(f, rva, out, &mut problems),
            ChunkKind::ImportDirectory => self.write_import_directory(out),
            ChunkKind::ImportLookup(d) | ChunkKind::ImportAddresses(d) => {
                self.write_import_lookup(d, out);
            }
            ChunkKind::ImportNames => self.write_import_names(out),
            ChunkKind::Exports => self.write_exports(rva, out),
            ChunkKind::GuardTable(i) => self.write_guard_table(i, out),
            ChunkKind::DelayDirectory => self.write_delay_directory(out),
            ChunkKind::DelayNames(d) => self.write_delay_names(d, out),
            ChunkKind::DelayHintNames => self.write_delay_hint_names(out),
            ChunkKind::DelayAddresses(d) | ChunkKind::DelayUnload(d) => {
                self.write_delay_addresses(d, out);
            }
            ChunkKind::DelayDllName(d) => {
                let name = self.l.delay_dlls[d].name;
                out[..name.len()].copy_from_slice(name);
            }
            ChunkKind::TailMerge(d) => self.write_tail_merge(d, rva, out, &mut problems),
            ChunkKind::TailMergeUnwind(_) => self.write_tail_merge_unwind(out),
            ChunkKind::TailMergeFunction(d) => self.write_tail_merge_function(d, out),
            ChunkKind::DelayThunk(f) => self.write_delay_thunk(f, rva, out, &mut problems),
            ChunkKind::LocalImport(g) => self.write_local_import(g, out),
            ChunkKind::SafeSehTable => self.write_safe_seh(out),
            ChunkKind::VolatileMetadata => {
                // Size 0x18, version 0x80008000, no tables.
                out[..8].copy_from_slice(&[0x18, 0, 0, 0, 0, 0x80, 0, 0x80]);
            }
            ChunkKind::DebugDirectory => self.write_debug_directory(out),
            ChunkKind::ExDllCharacteristics => {
                out[..4].copy_from_slice(&self.r.config.ex_dll_characteristics().to_le_bytes());
            }
            ChunkKind::CoffGroups => self.write_coff_groups(out),
            ChunkKind::Repro => {
                // The hash's length; the hash is filled in once the image is.
                out[..4].copy_from_slice(&32u32.to_le_bytes());
            }
            ChunkKind::CodeView => self.write_codeview(out),
            ChunkKind::VcFeature => self.write_vc_features(out),
            ChunkKind::Resources | ChunkKind::ResourceData => {
                self.write_resources(chunk.kind, rva, out);
            }
            ChunkKind::BaseRelocations => {
                out[..self.l.base_relocations.len()].copy_from_slice(&self.l.base_relocations);
            }
        }
        problems
    }

    pub fn names_rva(&self) -> Rva {
        self.own_chunk(ChunkKind::ImportNames)
            .map_or(Rva::ZERO, |c| c.rva)
    }

    pub fn relocate(
        &self,
        out: &mut [u8],
        at: usize,
        kind: u16,
        target: Target,
        rva: Rva,
    ) -> Result<(), BadFixup> {
        self.relocator.relocate(out, at, kind, target, rva)
    }

    /// A relocation of the linker's own code that can't be applied.
    pub(super) fn own_problem(
        &self,
        bad: BadFixup,
        at: usize,
        kind: u16,
        target: Target,
        rva: Rva,
    ) -> Problem {
        let (_, message) = bad.message(&Fixup {
            types: self.relocator.types,
            kind,
            symbol: "",
            target,
            section: 0,
            offset: crate::n32(at),
            rva: rva + crate::n32(at),
        });
        Problem::of_link(message)
    }
}

//! Base relocations: the addresses the loader changes when the image moves.

use super::Image;
use crate::layout::{ChunkKind, Target};
use crate::resolve::{Def, FileKind};
use turbonop_coff::relocation::{Types, amd64, arm64, i386};

/// The `.reloc` section's contents for `sites` (sorted): a block per page.
pub fn base_relocation_blocks(sites: &[(u32, u16)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < sites.len() {
        let page = sites[i].0 & !0xFFF;
        let start = out.len();
        out.extend_from_slice(&page.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        let mut n = 0;
        while i < sites.len() && sites[i].0 & !0xFFF == page {
            let (rva, ty) = sites[i];
            out.extend_from_slice(&((ty << 12) | (rva & 0xFFF) as u16).to_le_bytes());
            n += 1;
            i += 1;
        }
        if n % 2 == 1 {
            out.extend_from_slice(&0u16.to_le_bytes());
        }
        let size = crate::n32(out.len() - start);
        out[start + 4..start + 8].copy_from_slice(&size.to_le_bytes());
    }
    out
}

impl<'a> Image<'a> {
    /// The `.reloc` section's contents (none: no section). With addresses
    /// of absolute symbols alone, which need no base relocation, one block
    /// without any, as link.exe's.
    pub fn base_relocations(&self) -> Vec<u8> {
        if self.r.config.fixed() {
            return Vec::new();
        }
        let sites = self.base_relocation_sites();
        if sites.is_empty() && self.has_absolute_address() {
            return [0u32.to_le_bytes(), 8u32.to_le_bytes()].concat();
        }
        base_relocation_blocks(&sites)
    }

    /// The machine's relocations that are addresses: 64 bits, 32 bits.
    fn address_relocations(&self) -> (u16, u16) {
        match self.relocator.types {
            Types::Arm64 => (arm64::ADDR64, arm64::ADDR32),
            // (x86 has no 64-bit address.)
            Types::I386 => (u16::MAX, i386::DIR32),
            _ => (amd64::ADDR64, amd64::ADDR32),
        }
    }

    /// Whether a section in the image has an absolute symbol's address.
    fn has_absolute_address(&self) -> bool {
        let (addr64, addr32) = self.address_relocations();
        self.l
            .sections
            .iter()
            .flat_map(|sec| &sec.chunks)
            .any(|&c| {
                let ChunkKind::Input(f, s) = self.l.chunks[c as usize].kind else {
                    return false;
                };
                let FileKind::Object { object, .. } = &self.r.files[f as usize].kind else {
                    return false;
                };
                object.sections[s as usize]
                    .relocations(object)
                    .iter()
                    .any(|rel| {
                        [addr64, addr32].contains(&rel.kind.get())
                            && matches!(
                                self.symbol(f, rel.symbol_table_index.get()),
                                Target::Absolute(_)
                            )
                    })
            })
    }

    /// Each address in the image that moves with it, and its base
    /// relocation's type, in order.
    fn base_relocation_sites(&self) -> Vec<(u32, u16)> {
        // (The input chunks' sites found on every core, a run of chunks
        // each, the runs in the image's order.)
        let chunks: Vec<u32> = self
            .l
            .sections
            .iter()
            .flat_map(|sec| sec.chunks.iter().copied())
            .collect();
        let (addr64, addr32) = self.address_relocations();
        let sites = turbonop_par::map_chunks(&chunks, 4096, |run| {
            let mut sites = Vec::new();
            for &c in run {
                let chunk = &self.l.chunks[c as usize];
                let ChunkKind::Input(f, s) = chunk.kind else {
                    continue;
                };
                let FileKind::Object { object, .. } = &self.r.files[f as usize].kind else {
                    continue;
                };
                for rel in object.sections[s as usize].relocations(object) {
                    let kind = rel.kind.get();
                    let ty = match kind {
                        k if k == addr64 => 10, // DIR64
                        k if k == addr32 => 3,  // HIGHLOW
                        _ => continue,
                    };
                    if let Target::Rva(_) = self.symbol(f, rel.symbol_table_index.get()) {
                        sites.push((chunk.rva + rel.virtual_address.get(), ty));
                    }
                }
            }
            sites.sort_unstable();
            sites
        });
        // (Each run sorted, and the runs in the image's order: all sorted,
        // unless the sections aren't in address order.)
        let mut sites = sites;
        if !sites.is_sorted() {
            sites.sort_unstable();
        }
        let mut extra = Vec::new();
        // The locally imported symbols' pointers.
        for (&g, &c) in &self.l.local_imports {
            if let Def::LocalImport(t) = self.r.globals[g as usize].def
                && let Target::Rva(_) = self.global(t)
            {
                extra.push((self.l.chunks[c as usize].rva, self.pointer_fixup()));
            }
        }
        // The delay-load address tables (and unload tables): each slot holds
        // its thunk's address.
        for (d, dll) in self.l.delay_dlls.iter().enumerate() {
            let d = crate::n32(d);
            for kind in [ChunkKind::DelayAddresses(d), ChunkKind::DelayUnload(d)] {
                if let Some(rva) = self.delay_rva(kind) {
                    for k in 0..dll.imports.len() {
                        extra.push((rva + self.l.pointer * crate::n32(k), self.pointer_fixup()));
                    }
                }
            }
        }
        // x86's thunks hold addresses: an import's thunk its slot's (`jmp
        // [slot]`), a delay-load thunk its slot's (`mov eax, slot`), a tail
        // merge its descriptor's (`push descriptor`).
        if self.x86() {
            for c in &self.l.chunks {
                let at = match c.kind {
                    ChunkKind::Thunk(_) => 2,
                    ChunkKind::DelayThunk(_) => 1,
                    ChunkKind::TailMerge(_) => crate::n32(crate::layout::X86_TAIL_MERGE_DESCRIPTOR),
                    _ => continue,
                };
                extra.push((c.rva + at, 3));
            }
        }
        // The incremental layout's initializer tables' room: a base
        // relocation of type 0 (skipped) at each pointer, for a patch to
        // make the pointer's when it adds a piece there.
        for (rva, size) in self.l.initializer_rooms() {
            extra.extend((0..size / 8).map(|k| (rva + 8 * k, 0)));
        }
        extra.sort_unstable();
        if extra.is_empty() {
            return sites;
        }
        // (The few others merged in.)
        let mut merged = Vec::with_capacity(sites.len() + extra.len());
        let (mut a, mut b) = (sites.into_iter().peekable(), extra.into_iter().peekable());
        loop {
            let next = match (a.peek(), b.peek()) {
                (Some(x), Some(y)) if x <= y => a.next(),
                (Some(_) | None, Some(_)) => b.next(),
                (Some(_), None) => a.next(),
                (None, None) => break,
            };
            merged.extend(next);
        }
        merged
    }
}

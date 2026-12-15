//! Base relocations: the addresses the loader changes when the image moves.

use super::Image;
use crate::address::Rva;
use crate::index::{ChunkId, SymbolId};
use crate::layout::{ChunkKind, Target};
use crate::resolve::{Def, FileKind};
use turbonop_pe_image::relocation::base_relocation_type::{DIR64, HIGHLOW};

/// Addresses the loader changes, each with its base relocation's type.
type Sites = Vec<(Rva, u16)>;

/// A block of base relocations without any: page RVA 0, and the size of
/// its header alone (8).
const EMPTY_BLOCK: [u8; 8] = [0, 0, 0, 0, 8, 0, 0, 0];

/// The `.reloc` section's contents for `sites` (sorted): a block per page.
pub fn base_relocation_blocks(sites: &[(Rva, u16)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < sites.len() {
        let page = sites[i].0.page();
        let start = out.len();
        out.extend_from_slice(&page.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        let mut n = 0;
        while i < sites.len() && sites[i].0.page() == page {
            let (rva, ty) = sites[i];
            out.extend_from_slice(&((ty << 12) | crate::n16((rva - page) as usize)).to_le_bytes());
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

/// The `.reloc` section's contents, and the room link.exe keeps for them
/// while it lays out the image.
pub struct BaseRelocations {
    /// The blocks (none: no section).
    pub blocks: Vec<u8>,
    /// The blocks' size had the addresses of absolute symbols base
    /// relocations too (link.exe 14.52 counts them so, measured on x64 and
    /// ARM64): where `/DEBUG`'s sections would go after it, which the map
    /// shows. At least the blocks' size.
    pub room: u32,
}

impl<'a> Image<'a> {
    /// The `.reloc` section's contents. Without any base relocation, but
    /// with addresses of absolute symbols (which need none) or an EH
    /// continuation table (`/GUARD:EHCONT`'s, not empty), one block without
    /// any, as link.exe's (14.52, x64 and ARM64).
    pub fn base_relocations(&self) -> BaseRelocations {
        if self.r.config.fixed() {
            return BaseRelocations {
                blocks: Vec::new(),
                room: 0,
            };
        }
        let (sites, mut absolute) = self.base_relocation_sites();
        let blocks = if sites.is_empty()
            && (!self.l.guard.eh_continuations.is_empty() || !absolute.is_empty())
        {
            EMPTY_BLOCK.to_vec()
        } else {
            base_relocation_blocks(&sites)
        };
        let mut room = crate::n32(blocks.len());
        if !absolute.is_empty() {
            absolute.extend_from_slice(&sites);
            absolute.sort_unstable();
            room = room.max(crate::n32(base_relocation_blocks(&absolute).len()));
        }
        BaseRelocations { blocks, room }
    }

    /// Each address in the image that moves with it, and its base
    /// relocation's type, in order; and each address of an absolute symbol
    /// (which doesn't move), with the type it would have.
    fn base_relocation_sites(&self) -> (Sites, Sites) {
        // (The input chunks' sites found on every core, a run of chunks
        // each, the runs in the image's order. Absolute symbols' addresses
        // are few: those of the load configuration's counts.)
        let chunks: Vec<ChunkId> = self
            .l
            .sections
            .iter()
            .flat_map(|sec| sec.chunks.iter().copied())
            .collect();
        let types = self.relocator.types;
        let (addr64, addr32) = (types.addr64(), types.addr32());
        let absolute = std::sync::Mutex::new(Vec::new());
        let sites = turbonop_par::map_chunks(&chunks, 4096, |run| {
            let mut sites = Vec::new();
            for &c in run {
                let chunk = &self.l.chunks[c];
                let ChunkKind::Input(f, s) = chunk.kind else {
                    continue;
                };
                let FileKind::Object { object, .. } = &self.r.files[f].kind else {
                    continue;
                };
                for rel in object.sections[s].relocations(object) {
                    let kind = rel.kind.get();
                    let ty = match kind {
                        k if Some(k) == addr64 => u16::from(DIR64),
                        k if k == addr32 => u16::from(HIGHLOW),
                        _ => continue,
                    };
                    let at = chunk.rva + rel.virtual_address.get();
                    match self.symbol(f, SymbolId::of(rel)) {
                        Target::Rva(_) => sites.push((at, ty)),
                        Target::Absolute(_) => {
                            if let Ok(mut absolute) = absolute.lock() {
                                absolute.push((at, ty));
                            }
                        }
                        _ => {}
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
        let absolute = absolute.into_inner().unwrap_or_default();
        let mut extra = Vec::new();
        // The locally imported symbols' pointers.
        for (&g, &c) in &self.l.local_imports {
            if let Def::LocalImport(t) = self.r.globals[g].def
                && let Target::Rva(_) = self.global(t)
            {
                extra.push((self.l.chunks[c].rva, self.pointer_fixup()));
            }
        }
        // The delay-load address tables (and unload tables): each slot holds
        // its thunk's address.
        for (d, dll) in self.l.delay_dlls.enumerate() {
            for kind in [ChunkKind::DelayAddresses(d), ChunkKind::DelayUnload(d)] {
                if let Some(rva) = self.delay_rva(kind) {
                    for k in 0..dll.imports.len() {
                        extra.push((rva + self.l.pointer * crate::n32(k), self.pointer_fixup()));
                    }
                }
            }
        }
        // x86's own code holds addresses.
        let machine = self.r.config.target_machine();
        if machine.is_x86() {
            for c in &self.l.chunks {
                let code = c.kind.own_code(machine).into_iter();
                let at = code.flat_map(|code| code.addresses(machine));
                extra.extend(at.map(|at| (c.rva + at, u16::from(HIGHLOW))));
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
            return (sites, absolute);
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
        (merged, absolute)
    }
}

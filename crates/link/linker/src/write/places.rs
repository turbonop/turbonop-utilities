//! Where sections, symbols and imports are in the image.

use super::Image;
use crate::address::Rva;
use crate::index::{ChunkId, FileId, GlobalId, SectionId, SymbolId};
use crate::layout::{ChunkKind, Target};
use crate::object::SymbolKind;
use crate::resolve::{Def, FileKind, Synthetic};

impl<'a> Image<'a> {
    /// The first of the linker's own chunks of `kind` (not an input's,
    /// a common's, a thunk's: none of those is found).
    pub fn own_chunk(&self, kind: ChunkKind) -> Option<&crate::layout::Chunk> {
        self.own.get(&kind).map(|&c| &self.l.chunks[c])
    }

    /// The address of the (delay-load) chunk of kind `k`.
    pub fn delay_rva(&self, k: ChunkKind) -> Option<Rva> {
        self.delay.get(&k).copied()
    }

    pub fn import_slot(&self, f: FileId) -> Option<Rva> {
        if let Some(&(d, k)) = self.l.delay_slots.get(&f) {
            return Some(self.delay_rva(ChunkKind::DelayAddresses(d))? + self.l.pointer * k);
        }
        let &(d, k) = self.l.import_slots.get(&f)?;
        let chunk = &self.l.chunks[(*self.iat.get(d)?)?];
        Some(chunk.rva + self.l.pointer * k)
    }

    fn section_rva(&self, file: FileId, section: SectionId) -> Option<Rva> {
        let c = (*self.l.section_chunks.get(file)?.get(section)?)?;
        Some(self.l.chunks[c].rva)
    }

    /// Where global `g` is.
    pub fn global(&self, g: GlobalId) -> Target {
        let g = self.r.definition(g);
        match self.r.globals[g].def {
            Def::Section {
                file,
                section,
                value,
            } => match self.section_rva(file, section) {
                Some(s) => Target::Rva(s.wrapping_add(value)),
                // (In a copy of a COMDAT that isn't the one kept.)
                None if !self.r.keeps(file, section) => Target::Rva(Rva::ZERO),
                None => Target::None,
            },
            Def::Common { .. } => self
                .l
                .common_chunks
                .get(&g)
                .map_or(Target::None, |&c| Target::Rva(self.l.chunks[c].rva)),
            Def::Absolute(v) => Target::Absolute(v),
            Def::Synthetic(Synthetic::ImageBase) => Target::Rva(Rva::ZERO),
            Def::Synthetic(Synthetic::Zero) => Target::Absolute(0),
            Def::Synthetic(Synthetic::Instrumented) => Target::Absolute(0x100),
            Def::Synthetic(Synthetic::SafeSehTable) => self
                .own_chunk(ChunkKind::SafeSehTable)
                .map_or(Target::Absolute(0), |c| Target::Rva(c.rva)),
            Def::Synthetic(Synthetic::SafeSehCount) => Target::Absolute(
                self.l
                    .safe_seh
                    .as_ref()
                    .map_or(0, |h| u64::try_from(h.len()).unwrap_or(0)),
            ),
            Def::Synthetic(Synthetic::Guard(s)) => match s {
                crate::resolve::GuardSymbol::Table(i) => self
                    .own_chunk(ChunkKind::GuardTable(i))
                    .filter(|c| c.size > 0)
                    .map_or(Target::Absolute(0), |c| Target::Rva(c.rva)),
                crate::resolve::GuardSymbol::Count(i) => {
                    Target::Absolute(u64::from(self.l.guard.count(i)))
                }
                crate::resolve::GuardSymbol::Flags => {
                    Target::Absolute(u64::from(crate::guard::flags(self.r, &self.l.guard)))
                }
            },
            Def::Synthetic(Synthetic::VolatileMetadata) => self
                .own_chunk(ChunkKind::VolatileMetadata)
                .map_or(Target::Absolute(0), |c| Target::Rva(c.rva)),
            Def::ImportAddress(f) => self.import_slot(f).map_or(Target::None, Target::Rva),
            Def::LocalImport(_) => self
                .l
                .local_imports
                .get(&g)
                .map_or(Target::None, |&c| Target::Rva(self.l.chunks[c].rva)),
            Def::ImportThunk(f) => self
                .l
                .thunk_chunks
                .get(&f)
                .map_or(Target::None, |&c| Target::Rva(self.l.chunks[c].rva)),
            // (With /FORCE, as link.exe resolves it: the image base.)
            Def::Undefined if self.r.config.force_unresolved => Target::Rva(Rva::ZERO),
            // (No alias is left: one of a cycle is undefined.)
            Def::Undefined | Def::Dropped | Def::Alias(_) => Target::None,
        }
    }

    /// Where global `g` is, and where code and data reach it: its stub's
    /// address, if it has one (for a patch's state).
    pub fn global_place(&self, g: GlobalId) -> (Target, Option<Rva>) {
        let stub = self
            .l
            .stubs
            .get(&self.r.definition(g))
            .and_then(|&n| self.stubs.map(|s| s + 5 * n));
        (self.global(g), stub)
    }

    /// Where symbol `i` of file `f` is referred to from code and data: its
    /// stub, if it has one (see [`Layout::stubs`](crate::layout::Layout::stubs)); else where it is.
    pub fn symbol_through_stub(&self, f: FileId, i: SymbolId) -> Target {
        if let FileKind::Object { globals, .. } = &self.r.files[f].kind
            && let Some(&Some(g)) = globals.get(i)
        {
            // (Through aliases, to the global defined.)
            let g = self.r.definition(g);
            if let Some(&n) = self.l.stubs.get(&g)
                && let Some(stubs) = self.stubs
            {
                return Target::Rva(stubs + 5 * n);
            }
        }
        self.symbol(f, i)
    }

    /// Where symbol `i` of file `f` is.
    pub fn symbol(&self, f: FileId, i: SymbolId) -> Target {
        let FileKind::Object {
            object, globals, ..
        } = &self.r.files[f].kind
        else {
            return Target::None;
        };
        match globals.get(i) {
            Some(&Some(g)) => self.global(g),
            _ => match object.symbols.get(i).map(|s| s.kind) {
                Some(SymbolKind::Local { section, value }) => self
                    .section_rva(f, section)
                    .map_or(Target::None, |s| Target::Rva(s.wrapping_add(value))),
                Some(SymbolKind::Absolute(v)) => Target::Absolute(u64::from(v)),
                _ => Target::None,
            },
        }
    }

    /// Where `rva` is in the file.
    pub fn file_offset(&self, rva: Rva) -> u32 {
        self.l
            .sections
            .iter()
            .find(|s| rva >= s.rva && rva < s.rva + s.virtual_size.max(1))
            .map_or(0, |s| s.file_offset + (rva - s.rva))
    }

    fn section_number(&self, rva: Rva) -> u16 {
        self.relocator.section_number(rva)
    }

    /// The section (1-based) and offset of `rva`.
    pub fn section_offset(&self, rva: Rva) -> (u16, u32) {
        match self.section_number(rva) {
            0 => (0, rva.raw()),
            n => (n, rva - self.l.sections[usize::from(n) - 1].rva),
        }
    }

    /// Where global `g` is, relative to the image base (`None` if
    /// nowhere or absolute).
    pub fn rva_of(&self, g: GlobalId) -> Option<Rva> {
        match self.global(g) {
            Target::Rva(r) => Some(r),
            _ => None,
        }
    }

    /// Chunk `i`'s size with the padding after it: up to what follows it in
    /// its section (its own if nothing does).
    pub fn size_with_padding(&self, i: ChunkId) -> u32 {
        let chunk = &self.l.chunks[i];
        let rva = |&c: &ChunkId| self.l.chunks[c].rva;
        let section = self.l.sections.iter().rfind(|s| s.rva <= chunk.rva);
        let next = section.and_then(|s| {
            let after = s.chunks.partition_point(|c| rva(c) <= chunk.rva);
            s.chunks.get(after)
        });
        next.map_or(chunk.size, |n| rva(n) - chunk.rva)
    }

    /// The `u32` at `rva` in the contents of the input sections (for
    /// `_load_config_used`'s `Size`).
    pub fn read_u32(&self, rva: Rva) -> Option<u32> {
        for (f, chunks) in self.l.section_chunks.enumerate() {
            for (s, &c) in chunks.enumerate() {
                let Some(c) = c else {
                    continue;
                };
                let chunk = &self.l.chunks[c];
                if rva >= chunk.rva && rva + 4 <= chunk.rva + chunk.size {
                    let FileKind::Object { object, .. } = &self.r.files[f].kind else {
                        return None;
                    };
                    let o = (rva - chunk.rva) as usize;
                    let d = object.sections[s].data(object).get(o..o + 4)?;
                    return Some(u32::from_le_bytes([d[0], d[1], d[2], d[3]]));
                }
            }
        }
        None
    }
}

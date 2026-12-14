//! What a patch writes against: where the last link put everything, and what
//! this patch moves, adds, and removes.

use crate::address::Rva;
use crate::identity::{ContributionId, NameHash};
use crate::incremental::{Place, SectionState, State, SymbolTable};
use crate::index::{List, SectionId, SymbolId};
use crate::layout::Target;
use crate::object::{Object, SymbolKind, scn};
use crate::write::Relocator;
use turbonop_coff::relocation::amd64;

/// A section that grew: its RVA and its virtual size now.
pub(super) type Grown = (Rva, u32);

/// What a patch writes against: the last link's state and symbol table.
pub struct Patcher<'a> {
    pub last: &'a State,
    pub syms: &'a SymbolTable,
    relocator: Relocator,
    /// Each of the last image's sections' last contribution's address:
    /// after it, the image writer's gap is zeros, not `int3`.
    last_starts: Vec<Rva>,
    /// What this patch moved: each moved contribution's new place, by its
    /// identity; each external symbol it defines' new address, by name.
    pub moved: turbonop_hash::Map<ContributionId, Place>,
    pub moved_symbols: turbonop_hash::Map<Vec<u8>, Rva>,
    /// The sections that grew into their tails.
    pub grown: Vec<Grown>,
    /// The external symbols added (by an added section), each one's
    /// publics' flags: in `moved_symbols` too, but new to the image.
    pub added_symbols: turbonop_hash::Map<Vec<u8>, u32>,
    /// The sections removed (each one's identity and place), and the names
    /// they defined (each one's identity).
    pub removed: Vec<(ContributionId, Place)>,
    pub removed_names: turbonop_hash::Set<NameHash>,
    /// The DLLs' import lookup and address tables a patch adds entries to:
    /// each one's RVA, and how many entries it had and has now.
    pub import_tables: Vec<GrownTable>,
    /// The imports a patch adds.
    pub added_imports: Vec<AddedImport>,
}

/// A DLL's import lookup or address table that a patch adds entries to.
pub struct GrownTable {
    pub rva: Rva,
    /// The DLL's address table's RVA (its own, or its lookup table's
    /// pair's).
    pub addresses: Rva,
    /// Its entries before, and now (its terminator not among them).
    pub was: u32,
    pub now: u32,
}

/// An import a patch added, where it put it.
pub struct AddedImport {
    /// Its DLL's name, as its import descriptor has it.
    pub dll: Vec<u8>,
    /// The path of the library it's from.
    pub library: String,
    /// Its DLL's import address table's RVA, and its entry's index there
    /// (and in the lookup table).
    pub table: Rva,
    pub entry: u32,
    /// Its hint/name entry: RVA and size.
    pub name: (Rva, u32),
    /// Its thunk's name and RVA, if it has one.
    pub thunk: Option<(Vec<u8>, Rva)>,
}

impl<'a> Patcher<'a> {
    /// Notes a name new to the image, of a symbol of type `ty`.
    pub(super) fn add_symbol(&mut self, name: &[u8], ty: u16) {
        self.added_symbols
            .insert(name.to_vec(), crate::pdb::publics::public_flags(ty));
    }

    pub fn new(last: &'a State, syms: &'a SymbolTable) -> Patcher<'a> {
        let relocator = Relocator {
            base: syms.base,
            sections: last
                .sections
                .iter()
                .map(|s| (s.rva, s.virtual_size))
                .collect(),
            tls: syms.tls,
            // (Patches are x64's.)
            types: turbonop_coff::relocation::Types::Amd64,
            // (The strictest: what may be refused is a full link's to say.)
            fixed: false,
            large_addresses: true,
        };
        // (Each section's last contribution's start: the places' chunks'
        // on every core, then the greatest.)
        let n = last.sections.len();
        let all: Vec<usize> = (0..last.places.len()).collect();
        let parts = turbonop_par::map_chunks(&all, 1 << 16, |chunk| {
            let mut starts = vec![Rva::ZERO; n];
            for p in chunk.iter().map(|&i| last.places.entry(i).1) {
                if p.size == 0 {
                    continue;
                }
                if let Some(i) = section_at(&last.sections, p.rva) {
                    starts[i] = starts[i].max(p.rva);
                }
            }
            vec![starts]
        });
        let mut last_starts = vec![Rva::ZERO; n];
        for part in parts {
            for (a, b) in last_starts.iter_mut().zip(part) {
                *a = (*a).max(b);
            }
        }
        Patcher {
            last,
            syms,
            relocator,
            last_starts,
            moved: turbonop_hash::Map::default(),
            moved_symbols: turbonop_hash::Map::default(),
            grown: Vec::new(),
            added_symbols: turbonop_hash::Map::default(),
            removed: Vec::new(),
            removed_names: turbonop_hash::Set::default(),
            import_tables: Vec::new(),
            added_imports: Vec::new(),
        }
    }

    /// Grows the section at `rva` to `size` (what moved into its tail): its
    /// symbols' sections and offsets are reckoned by it.
    pub fn grow(&mut self, rva: Rva, size: u32) {
        for s in &mut self.relocator.sections {
            if s.0 == rva {
                s.1 = s.1.max(size);
            }
        }
        self.grown.push((rva, size));
    }

    /// Where each of `object`'s sections was in the last image (the object
    /// named `name`), if it was there.
    pub fn places(&self, name: &str, object: &Object) -> List<SectionId, Option<Place>> {
        crate::incremental::section_identities(name, object)
            .into_iter()
            .map(|id| {
                self.moved
                    .get(&id)
                    .copied()
                    .or_else(|| self.last.places.get(&id))
            })
            .collect()
    }

    /// Where symbol `i` of `object` is (its sections at `places`), and
    /// whether a reference to it goes through its stub (`through_stub`).
    pub(crate) fn target(
        &self,
        object: &Object,
        places: &List<SectionId, Option<Place>>,
        i: SymbolId,
        through_stub: bool,
    ) -> Target {
        let Some(sym) = object.symbols.get(i) else {
            return Target::None;
        };
        if sym.is_external() {
            return match self.syms.place(sym.name(object)) {
                Some(p) if through_stub && p.stub.is_some() => {
                    Target::Rva(p.stub.unwrap_or_default())
                }
                Some(p) => match self.moved_symbols.get(sym.name(object)) {
                    Some(&rva) => Target::Rva(rva),
                    None => p.target,
                },
                // (Added by this patch: reached directly.)
                None => match self.moved_symbols.get(sym.name(object)) {
                    Some(&rva) => Target::Rva(rva),
                    // (A weak external nothing defines, its default: as a
                    // full link resolves it, unless it would search the
                    // libraries for it.)
                    None => match sym.kind {
                        SymbolKind::Weak { default, search } if search != 2 && default != i => {
                            self.target(object, places, default, through_stub)
                        }
                        _ => Target::None,
                    },
                },
            };
        }
        match sym.kind {
            SymbolKind::Local { section, value } => places
                .get(section)
                .copied()
                .flatten()
                .map_or(Target::None, |p| Target::Rva(p.rva + value)),
            SymbolKind::Absolute(v) => Target::Absolute(u64::from(v)),
            _ => Target::None,
        }
    }

    /// Section `s` of `object` (its sections at `places`), relocated, into
    /// `out` (its place's bytes, as many as the section has); what went
    /// wrong, if anything (a target the last image hadn't).
    pub fn section(
        &self,
        object: &Object,
        places: &List<SectionId, Option<Place>>,
        s: SectionId,
        out: &mut [u8],
    ) -> Result<(), String> {
        let sec = &object.sections[s];
        let place = places[s].ok_or("not in the last image")?;
        out.get_mut(..sec.data(object).len())
            .ok_or("larger than its place")?
            .copy_from_slice(sec.data(object));
        let discardable = sec.characteristics & scn::MEM_DISCARDABLE != 0;
        let through_stubs =
            self.syms.stubs.is_some() && crate::layout::refers_through_stubs(sec.name(object));
        for rel in sec.relocations(object) {
            let kind = rel.kind.get();
            let stub = through_stubs && !matches!(kind, amd64::SECREL | amd64::SECTION);
            let target = self.target(object, places, SymbolId::of(rel), stub);
            if discardable && target == Target::None {
                continue;
            }
            if self.relocator.refused(kind, target).is_some() {
                return Err("a relocation link.exe may refuse".to_owned());
            }
            self.relocator
                .relocate(
                    out,
                    rel.virtual_address.get() as usize,
                    kind,
                    target,
                    place.rva,
                )
                .map_err(|bad| format!("a relocation that can't be applied ({bad:?})"))?;
        }
        Ok(())
    }
}

impl Patcher<'_> {
    /// Where the last image's byte at `rva` is in its file.
    pub fn file_offset(&self, rva: Rva) -> Option<usize> {
        file_offset(&self.last.sections, rva)
    }

    /// Which of the last image's `size` bytes at `rva`, all in one section,
    /// are in its file, and where: from the first, up to the end of the
    /// section's bytes there. `None` if not even the first is.
    pub fn bytes_in_file(&self, rva: Rva, size: u32) -> Option<std::ops::Range<usize>> {
        bytes_in_file(&self.last.sections, rva, size)
    }

    /// What the image writer fills the rest of a contribution's place at
    /// `rva` with: `int3` in code, but after its section's last
    /// contribution, zeros.
    pub fn gap_fill(&self, rva: Rva) -> u8 {
        let last_in_section =
            section_at(&self.last.sections, rva).is_some_and(|i| self.last_starts[i] == rva);
        if self.is_code(rva) && !last_in_section {
            0xCC
        } else {
            0
        }
    }

    /// Whether the last image's section at `rva` is discardable (its base
    /// relocations aren't made).
    pub fn is_discardable(&self, rva: Rva) -> bool {
        section_at(&self.last.sections, rva)
            .is_some_and(|i| self.last.sections[i].characteristics & scn::MEM_DISCARDABLE != 0)
    }

    /// Whether the last image's section at `rva` is code (its gaps are
    /// `int3`, as the image writer fills them).
    pub fn is_code(&self, rva: Rva) -> bool {
        section_at(&self.last.sections, rva)
            .is_some_and(|i| self.last.sections[i].characteristics & scn::CNT_CODE != 0)
    }
}

impl Patcher<'_> {
    /// Section `s` of `object` (its sections at `places`) with its
    /// relocations applied, as the image writer's `relocated` does for debug
    /// information: a SECREL in a thread-local's record, its offset in the
    /// TLS template; in any other, its offset in its section; a relocation
    /// to what the last image hadn't, its field as it was.
    pub fn relocated(
        &self,
        object: &Object,
        places: &List<SectionId, Option<Place>>,
        s: SectionId,
    ) -> Vec<u8> {
        let sec = &object.sections[s];
        let mut out = sec.data(object).to_vec();
        let thread = if sec.name(object).starts_with(b".debug$S") {
            crate::write::Image::thread_records(sec.data(object))
        } else {
            Vec::new()
        };
        for rel in sec.relocations(object) {
            let at = rel.virtual_address.get() as usize;
            let target = self.target(object, places, SymbolId::of(rel), false);
            if rel.kind.get() == amd64::SECREL
                && !thread.iter().any(|r| r.contains(&at))
                && let Target::Rva(rva) = target
                && let Some(field) = out.get_mut(at..at + 4)
            {
                let n = self.relocator.section_number(rva);
                let start = n
                    .checked_sub(1)
                    .and_then(|i| self.relocator.sections.get(usize::from(i)))
                    .map_or(Rva::ZERO, |&(start, _)| start);
                let old = u32::from_le_bytes([field[0], field[1], field[2], field[3]]);
                field.copy_from_slice(&old.wrapping_add(rva - start).to_le_bytes());
                continue;
            }
            let _ = self
                .relocator
                .relocate(&mut out, at, rel.kind.get(), target, Rva::ZERO);
        }
        out
    }
}

/// How far the section at `rva` reaches before the next one starts (0 for
/// the last): what its header's virtual size is at least, in the
/// incremental layout.
pub(crate) fn span_to_next(sections: &[SectionState], rva: Rva) -> u32 {
    sections
        .iter()
        .map(|s| s.rva)
        .filter(|&r| r > rva)
        .min()
        .map_or(0, |next| next - rva)
}

/// Which of `sections` has `rva`.
pub(super) fn section_at(sections: &[SectionState], rva: Rva) -> Option<usize> {
    let has = |s: &SectionState| rva >= s.rva && rva - s.rva < s.virtual_size.max(1);
    sections.iter().position(has)
}

/// Where in the image's file the byte at `rva` is, if it has one: `sections`
/// are the image's.
pub(super) fn file_offset(sections: &[SectionState], rva: Rva) -> Option<usize> {
    bytes_in_file(sections, rva, 1).map(|range| range.start)
}

/// See [`Patcher::bytes_in_file`].
fn bytes_in_file(sections: &[SectionState], rva: Rva, size: u32) -> Option<std::ops::Range<usize>> {
    let has = |s: &&SectionState| rva >= s.rva && rva - s.rva < s.raw_size.max(s.virtual_size);
    let s = sections.iter().find(has)?;
    let offset = rva - s.rva;
    let left = s.raw_size.checked_sub(offset).filter(|&left| left > 0)?;
    let at = s.file_offset as usize + offset as usize;
    Some(at..at + size.min(left) as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_in_the_file_end_with_their_sections() {
        let section = |rva, virtual_size, file_offset, raw_size| SectionState {
            name: Vec::new(),
            characteristics: 0,
            rva: Rva::new(rva),
            virtual_size,
            file_offset,
            raw_size,
        };
        let sections = [
            section(0x1000, 0x1800, 0x400, 0x200),
            section(0x3000, 0x10, 0x600, 0x200),
        ];
        let there = |rva, size| bytes_in_file(&sections, Rva::new(rva), size);
        assert_eq!(there(0x1010, 0x10), Some(0x410..0x420));
        // (Not the next section's bytes.)
        assert_eq!(there(0x11F0, 0x1000), Some(0x5F0..0x600));
        assert_eq!(there(0x1200, 4), None);
        assert_eq!(there(0x2800, 4), None);
        assert_eq!(there(0x3010, 4), Some(0x610..0x614));
        assert_eq!(file_offset(&sections, Rva::new(0x11FF)), Some(0x5FF));
        assert_eq!(file_offset(&sections, Rva::new(0x1200)), None);
    }
}

//! An input section's bytes: its contents, its relocations applied.

use super::Image;
use super::relocator::{Problem, refusal};
use crate::address::Rva;
use crate::bad_fixup::{BadFixup, Fixup};
use crate::diagnostic::{Code, Diagnostic};
use crate::index::{ChunkId, FileId, SectionId, SymbolId};
use crate::layout::Target;
use crate::object::{Object, scn};
use crate::resolve::FileKind;
use turbonop_coff::raw::Relocation;
use turbonop_coff::relocation::amd64;

/// Where a relocation is.
#[derive(Clone, Copy)]
struct Place<'a> {
    /// Its file, and its section there.
    file: FileId,
    section: SectionId,
    object: &'a Object,
    /// Its section's address in the image.
    rva: Rva,
}

impl Image<'_> {
    /// Writes chunk `c`, section `s` of file `f`, into `out`, and what went
    /// wrong into `problems`.
    pub(super) fn write_input(
        &self,
        c: ChunkId,
        (f, s): (FileId, SectionId),
        out: &mut [u8],
        problems: &mut Vec<Problem>,
    ) {
        let FileKind::Object { object, .. } = &self.r.files[f].kind else {
            return;
        };
        let rva = self.l.chunks[c].rva;
        let place = Place {
            file: f,
            section: s,
            object,
            rva,
        };
        let sec = &object.sections[s];
        let data = sec.data(object);
        out[..data.len()].copy_from_slice(data);
        // (A discardable section's reference to what isn't in the
        // image, DWARF's to a discarded COMDAT's: left as it is,
        // as link.exe leaves it.)
        let discardable = sec.characteristics & scn::MEM_DISCARDABLE != 0;
        let through_stubs =
            !self.l.stubs.is_empty() && crate::layout::refers_through_stubs(sec.name(object));
        for rel in sec.relocations(object) {
            let at = rel.virtual_address.get() as usize;
            let kind = rel.kind.get();
            let target = if through_stubs && !matches!(kind, amd64::SECREL | amd64::SECTION) {
                self.symbol_through_stub(f, SymbolId::of(rel))
            } else {
                self.symbol(f, SymbolId::of(rel))
            };
            if discardable && target == Target::None {
                continue;
            }
            // (ARM64: a branch out of reach, to its thunk.)
            let target = match target {
                Target::Rva(t) if !self.l.thunks_of.is_empty() => {
                    Target::Rva(self.through_thunk(c, kind, rva + crate::n32(at), t))
                }
                t => t,
            };
            let refused = self.relocator.refused(kind, target);
            if let Some(why) = refused {
                let symbol = symbol_name(object, rel);
                let (code, message) =
                    refusal(why, self.relocator.types, kind, &symbol, s.raw() + 1);
                problems.push(self.input_problem(place, Some(code), message));
            }
            // (A branch refused is out of reach too: said once.)
            if let Err(bad) = self.relocate(out, at, kind, target, rva)
                && !(refused.is_some() && self.arm64())
            {
                problems.push(self.bad_input(place, rel, target, bad));
            }
        }
    }

    /// The relocation `rel` at `place`, to `target`, couldn't be applied.
    #[cold]
    fn bad_input(
        &self,
        place: Place<'_>,
        rel: &Relocation,
        target: Target,
        bad: BadFixup,
    ) -> Problem {
        // (Its symbol isn't one of the object's.)
        if place.object.symbols.get(SymbolId::of(rel)).is_none() {
            let message = "the object's symbol table is damaged".to_owned();
            return self.input_problem(place, Some(Code::BAD_SYMBOL_TABLE), message);
        }
        let offset = rel.virtual_address.get();
        let (code, message) = bad.message(&Fixup {
            types: self.relocator.types,
            kind: rel.kind.get(),
            symbol: &symbol_name(place.object, rel),
            target,
            section: place.section.raw() + 1,
            offset,
            rva: place.rva + offset,
        });
        self.input_problem(place, code, message)
    }

    /// Something wrong at `place`. (`/FORCE` lets through what link.exe has
    /// numbers for.)
    #[cold]
    fn input_problem(&self, place: Place<'_>, code: Option<Code>, message: String) -> Problem {
        let forced = code.is_some() && self.r.config.force_unresolved;
        Problem {
            place: Some((std::cmp::Reverse(place.file), place.section)),
            error: Diagnostic::error(code, message)
                .forced_if(forced)
                .about_as_given(&self.r.files[place.file].name),
        }
    }
}

/// The symbol that `rel` refers to, for a message.
fn symbol_name(object: &Object, rel: &Relocation) -> String {
    let symbol = object.symbols.get(SymbolId::of(rel));
    symbol.map_or_else(String::new, |s| {
        String::from_utf8_lossy(s.name(object)).into_owned()
    })
}

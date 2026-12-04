//! The patch relink's writing: a changed object's sections relocated from
//! the last link's state alone — its sections' places, and the symbol table
//! of where every global was (`<output>.syms`) — without this link's
//! resolution or layout. (See the design, "What is left is the front
//! half".)

use crate::incremental::{Place, State, SymbolTable};
use crate::object::{Object, SymbolKind, scn};
use crate::write::{Relocator, Target};
use turbonop_coff::relocation::amd64;

/// What a patch writes against: the last link's state and symbol table.
pub struct Patcher<'a> {
    pub last: &'a State,
    pub syms: &'a SymbolTable,
    relocator: Relocator,
}

impl<'a> Patcher<'a> {
    pub fn new(last: &'a State, syms: &'a SymbolTable) -> Patcher<'a> {
        let relocator = Relocator {
            base: syms.base,
            sections: last
                .sections
                .iter()
                .map(|s| (s.rva, s.virtual_size))
                .collect(),
            tls: syms.tls,
        };
        Patcher {
            last,
            syms,
            relocator,
        }
    }

    /// Where each of `object`'s sections was in the last image (the object
    /// named `name`), if it was there.
    pub fn places(&self, name: &str, object: &Object) -> Vec<Option<Place>> {
        crate::incremental::section_identities(name, object)
            .into_iter()
            .map(|id| self.last.places.get(&id).copied())
            .collect()
    }

    /// Where symbol `i` of `object` is (its sections at `places`), and
    /// whether a reference to it goes through its stub (`through_stub`).
    fn target(
        &self,
        object: &Object,
        places: &[Option<Place>],
        i: u32,
        through_stub: bool,
    ) -> Target {
        let Some(sym) = object.symbols.get(i as usize) else {
            return Target::None;
        };
        if sym.is_external() {
            return match self.syms.place(sym.name) {
                Some(p) if through_stub && p.stub.is_some() => {
                    Target::Rva(p.stub.unwrap_or_default())
                }
                Some(p) => p.target,
                None => Target::None,
            };
        }
        match sym.kind {
            SymbolKind::Local { section, value } => places
                .get(section as usize)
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
        places: &[Option<Place>],
        s: usize,
        out: &mut [u8],
    ) -> Result<(), String> {
        let sec = &object.sections[s];
        let place = places[s].ok_or("not in the last image")?;
        out.get_mut(..sec.data.len())
            .ok_or("larger than its place")?
            .copy_from_slice(sec.data);
        // (As the image writer does: code and data refer to each function
        // through its stub; unwind and exception data, to the function.)
        let discardable = sec.characteristics & scn::MEM_DISCARDABLE != 0;
        let through_stubs = self.syms.stubs.is_some()
            && !discardable
            && !sec.name.starts_with(b".pdata")
            && !sec.name.starts_with(b".xdata");
        for rel in sec.relocations {
            let kind = rel.kind.get();
            let stub = through_stubs && !matches!(kind, amd64::SECREL | amd64::SECTION);
            let target = self.target(object, places, rel.symbol_table_index.get(), stub);
            if discardable && target == Target::None {
                continue;
            }
            self.relocator.relocate(
                out,
                rel.virtual_address.get() as usize,
                kind,
                target,
                place.rva,
            )?;
        }
        Ok(())
    }
}

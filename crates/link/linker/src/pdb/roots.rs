//! The types the merge keeps: what the image's symbols refer to (as link.exe
//! prunes). The indices each object's symbols and inlinee lines hold, found on
//! every core once the sources' maps exist.

use super::modules::{ObjectDebug, REFS, index_refs, kept_debug};
use super::types::Types;
use crate::index::{List, Place, SectionId, UnitId};
use crate::layout::Layout;
use crate::object::Selection;
use crate::pdb_units::Unit;
use crate::resolve::FileKind;
use crate::subsections::Subsections;
use turbonop_codeview::type_refs::Ref;
use turbonop_pdb_write::merge::{Claim, IndexMap, MergedIndex, WinnerId};

/// What refers to the types.
pub struct Roots<'a> {
    pub l: &'a Layout,
    pub units: &'a List<UnitId, Unit<'a>>,
    /// Each unit's types, and its debug information.
    pub types: &'a List<UnitId, Types>,
    pub debug: &'a List<UnitId, Option<ObjectDebug>>,
}

impl Roots<'_> {
    /// The indices referred to, the sources' maps `maps`: each claimed as it's
    /// found, only its first finding kept.
    pub fn claimed(&self, maps: &[IndexMap], claim: &Claim) -> Vec<Vec<(bool, WinnerId)>> {
        /// (A list for each few units, not each; threads take them as they
        /// finish.)
        const UNITS: usize = 8;
        let none = IndexMap::default();
        let count = self.units.len();
        let batches: Vec<_> = (0..count)
            .step_by(UNITS)
            .map(|first| first..(first + UNITS).min(count))
            .collect();
        turbonop_par::map_balanced(&batches, 1, |batch| {
            let mut claimed = Vec::new();
            for u in batch.clone().map(UnitId::new) {
                let Some(d) = self.debug[u].as_ref() else {
                    continue;
                };
                let mut found = |ti: MergedIndex, id: bool| claimed.extend(claim.claim(ti, id));
                let map = self.types[u].map(maps, &none);
                // (A record's index fields: room kept on each thread, file to
                // file.)
                let mut refs = REFS.take();
                for (kind, data) in d.subs() {
                    index_refs(kind, data, map, &mut refs, &mut found);
                }
                self.left_out(&self.units[u], map, &mut refs, &mut found);
                REFS.set(refs);
            }
            claimed
        })
    }

    /// The indices in `unit`'s debug information that `/OPT:REF` or
    /// `/OPT:ICF` left out: the symbols of a COMDAT that won but isn't in the
    /// image name types the PDB keeps, as link.exe's, though its symbols
    /// aren't in its module.
    fn left_out(
        &self,
        unit: &Unit<'_>,
        map: &IndexMap,
        refs: &mut Vec<Ref>,
        found: &mut dyn FnMut(MergedIndex, bool),
    ) {
        let FileKind::Object { object, kept, .. } = &unit.file.kind else {
            return;
        };
        let chunks = &self.l.section_chunks[unit.place];
        let placed = |s: SectionId| chunks.get(s).copied().flatten().is_some();
        for s in unit.sections(object) {
            let sec = &object.sections[s];
            if sec.name(object) != b".debug$S" || kept_debug(object, &placed, s) {
                continue;
            }
            let Some(Selection::Associative(parent)) = sec.comdat else {
                continue;
            };
            if !kept.get(parent).copied().unwrap_or(false) {
                continue;
            }
            // (Not relocated: only their index fields are read.)
            let data = sec.data(object);
            for (kind, range) in Subsections::of(data) {
                index_refs(kind, &data[range], map, refs, found);
            }
        }
    }
}

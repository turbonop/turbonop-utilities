//! Which module each object's debug information is in, by number: one per
//! object (from 0), but one for the objects of one name and object name
//! (link.exe's: an import library's descriptor, null descriptor and null
//! thunk objects, its module where the first was loaded, their symbols one
//! after another); then those that no object gives.

use super::modules::{ObjectDebug, too_many_modules};
use super::types::Types;
use crate::diagnostic::Diagnostic;
use crate::index::{FileId, List, Place, SectionId, UnitId};
use crate::layout::{ChunkKind, Layout};
use crate::pdb_units::Units;
use crate::resolve::Resolved;
use turbonop_codeview::lines::subsection;
use turbonop_hash::Map;
use turbonop_pdb_write::dbi::ModuleId;

/// A module's name and its object's.
pub type ModuleKey = (Vec<u8>, Vec<u8>);

/// The objects' modules.
pub struct ObjectModules {
    /// Each unit's module's first object's unit: its own, but for those
    /// merged.
    pub lead: List<UnitId, UnitId>,
    /// Each unit's module; none for an import.
    pub of_unit: List<UnitId, Option<ModuleId>>,
    /// Each file's: the generated object's, what no one `/GL` object gave's.
    pub of_file: List<FileId, Option<ModuleId>>,
    /// For the generated object, if there is one: each of its sections'
    /// unit.
    of_generated: List<SectionId, UnitId>,
    /// The export object's module, where link.exe loads the object: if the
    /// image exports anything.
    pub export: Option<ModuleId>,
}

impl ObjectModules {
    /// Numbers the modules of `units`, each one's `keys` and `lead`. An
    /// error if a PDB can't have as many.
    pub fn number(
        r: &Resolved,
        l: &Layout,
        units: &Units<'_>,
        keys: &List<UnitId, Option<ModuleKey>>,
        lead: List<UnitId, UnitId>,
    ) -> Result<Self, Diagnostic> {
        let n = units.list.len();
        // (The objects', the export object's, and the DLLs' and the
        // linker's: two for each DLL at most, and one.)
        let objects = (lead.enumerate()).filter(|&(u, &lead)| keys[u].is_some() && lead == u);
        if let Some(e) = too_many_modules(objects.count() + 1 + 2 * l.dlls.len() + 1) {
            return Err(e);
        }
        let exports = l.exports.is_some()
            && l.chunks
                .iter()
                .any(|c| c.kind == ChunkKind::Exports && c.size != 0);
        let mut export = None;
        let mut next = ModuleId::new(0);
        let mut of_unit: List<UnitId, Option<ModuleId>> = vec![None; n].into();
        for u in 0..=n {
            if u == units.before_exports && exports {
                export = Some(next);
                next = next.next();
            }
            let u = UnitId::new(u);
            if keys.get(u).is_none_or(Option::is_none) {
                continue;
            }
            of_unit[u] = if lead[u] == u {
                let m = next;
                next = next.next();
                Some(m)
            } else {
                of_unit[lead[u]]
            };
        }
        let mut of_file = r.files.filled(None);
        for (unit, &module) in units.list.iter().zip(&of_unit) {
            of_file[unit.place] = module;
        }
        Ok(Self {
            lead,
            of_unit,
            of_file,
            of_generated: units.of_generated.clone(),
            export,
        })
    }

    /// File `f`'s section `s`'s module.
    pub fn of_section(&self, r: &Resolved, f: FileId, s: SectionId) -> Option<ModuleId> {
        if !self.of_generated.is_empty() && r.files[f].name == crate::resolve::LTCG_FILE {
            return self.of_unit[*self.of_generated.get(s)?];
        }
        self.of_file[f]
    }

    /// Each of `sources` type sources' module: its first object's (`types`,
    /// by unit); `ModuleId::NONE` for one that none has.
    pub fn of_sources(&self, types: &List<UnitId, Types>, sources: usize) -> Vec<ModuleId> {
        let mut modules = vec![ModuleId::NONE; sources];
        for (t, module) in types.iter().zip(&self.of_unit) {
            if let (Types::Source(s) | Types::Server(s), Some(m)) = (t, module)
                && modules[*s] == ModuleId::NONE
            {
                modules[*s] = *m;
            }
        }
        modules
    }
}

/// Each unit's module's first object's unit. (Merged only where the later
/// objects bring symbols alone, and the same types: else each is a module of
/// its own.)
pub fn leads(
    keys: &List<UnitId, Option<ModuleKey>>,
    types: &List<UnitId, Types>,
    debug: &List<UnitId, Option<ObjectDebug>>,
) -> List<UnitId, UnitId> {
    let same_types = |a: UnitId, b: UnitId| match (&types[a], &types[b]) {
        (Types::None | Types::Lost, Types::None | Types::Lost) => true,
        (Types::Source(x), Types::Source(y)) | (Types::Server(x), Types::Server(y)) => x == y,
        _ => false,
    };
    let symbols_alone = |u: UnitId| {
        debug[u].as_ref().is_none_or(|d| {
            d.subsections
                .iter()
                .all(|s| s.0 == subsection::DEBUG_S_SYMBOLS)
        })
    };
    let mut first: Map<&ModuleKey, UnitId> = Map::default();
    keys.enumerate()
        .map(|(u, key)| {
            let Some(k) = key else {
                return u;
            };
            match first.get(k) {
                Some(&a) if same_types(a, u) && symbols_alone(u) => a,
                Some(_) => u,
                None => {
                    first.insert(k, u);
                    u
                }
            }
        })
        .collect()
}

/// Puts each merged module's objects' debug information together, its lead's:
/// its own, then its other objects', in order.
pub fn merge_debug(debug: &mut List<UnitId, Option<ObjectDebug>>, lead: &List<UnitId, UnitId>) {
    for (u, &a) in lead.enumerate() {
        if a == u {
            continue;
        }
        let Some(more) = debug[u].take() else {
            continue;
        };
        if let Some(d) = debug[a].as_mut() {
            let base = d.sections.len();
            d.subsections.extend(
                more.subsections
                    .into_iter()
                    .map(|(k, s, r)| (k, s + base, r)),
            );
            d.cut_off.extend(more.cut_off.iter().map(|s| s + base));
            // (Their patches' runs, after the lead's.)
            let at = crate::n32(d.patches.len());
            d.sections.extend(
                more.sections
                    .into_iter()
                    .map(|(data, run, origin)| (data, run.start + at..run.end + at, origin)),
            );
            d.patches.extend(more.patches);
        }
    }
}

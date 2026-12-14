//! Which module each object's debug information is in, by number: one per
//! object (from 0), but one for the objects of one name and object name
//! (link.exe's: an import library's descriptor, null descriptor and null
//! thunk objects, its module where the first was loaded, their symbols one
//! after another); then those that no object gives.

use super::modules::{ObjectDebug, too_many_modules};
use super::types::Types;
use crate::diagnostic::Diagnostic;
use crate::layout::{ChunkKind, Layout};
use crate::pdb_units::Units;
use crate::resolve::Resolved;
use turbonop_codeview::lines::subsection;
use turbonop_hash::Map;

/// A module's name and its object's.
pub type ModuleKey = (Vec<u8>, Vec<u8>);

/// The objects' modules.
pub struct ObjectModules {
    /// Each unit's module's first object's unit: its own, but for those
    /// merged.
    pub lead: Vec<usize>,
    /// Each unit's module; none for an import.
    pub of_unit: Vec<Option<u16>>,
    /// Each file's: the generated object's, what no one `/GL` object gave's.
    pub of_file: Vec<Option<u16>>,
    /// For the generated object, if there is one: each of its sections'
    /// unit.
    of_generated: Vec<u32>,
    /// The export object's module, where link.exe loads the object: if the
    /// image exports anything.
    pub export: Option<u16>,
}

impl ObjectModules {
    /// Numbers the modules of `units`, each one's `keys` and `lead`. An
    /// error if a PDB can't have as many.
    pub fn number(
        r: &Resolved,
        l: &Layout,
        units: &Units<'_>,
        keys: &[Option<ModuleKey>],
        lead: Vec<usize>,
    ) -> Result<Self, Diagnostic> {
        let n = units.list.len();
        // (The objects', the export object's, and the DLLs' and the
        // linker's: two for each DLL at most, and one.)
        let objects = (0..n).filter(|&f| keys[f].is_some() && lead[f] == f);
        if let Some(e) = too_many_modules(objects.count() + 1 + 2 * l.dlls.len() + 1) {
            return Err(e);
        }
        let exports = l.exports.is_some()
            && l.chunks
                .iter()
                .any(|c| c.kind == ChunkKind::Exports && c.size != 0);
        let mut export = None;
        let mut next = 0u16;
        let mut of_unit: Vec<Option<u16>> = vec![None; n];
        for f in 0..=n {
            if f == units.before_exports && exports {
                export = Some(next);
                next = next.saturating_add(1);
            }
            if f == n {
                break;
            }
            if keys[f].is_none() {
                continue;
            }
            of_unit[f] = if lead[f] == f {
                let m = next;
                next = next.saturating_add(1);
                Some(m)
            } else {
                of_unit[lead[f]]
            };
        }
        let mut of_file = vec![None; r.files.len()];
        for (unit, &module) in units.list.iter().zip(&of_unit) {
            of_file[unit.index] = module;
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
    pub fn of_section(&self, r: &Resolved, f: u32, s: u32) -> Option<u16> {
        if !self.of_generated.is_empty() && r.files[f as usize].name == crate::resolve::LTCG_FILE {
            return self.of_unit[*self.of_generated.get(s as usize)? as usize];
        }
        self.of_file[f as usize]
    }

    /// Each of `sources` type sources' module: its first object's (`types`,
    /// by unit); `u16::MAX` for one that none has.
    pub fn of_sources(&self, types: &[Types], sources: usize) -> Vec<u16> {
        let mut modules = vec![u16::MAX; sources];
        for (t, module) in types.iter().zip(&self.of_unit) {
            if let (Types::Source(s) | Types::Server(s), Some(m)) = (t, module)
                && modules[*s] == u16::MAX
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
    keys: &[Option<ModuleKey>],
    types: &[Types],
    debug: &[Option<ObjectDebug>],
) -> Vec<usize> {
    let same_types = |a: usize, b: usize| match (&types[a], &types[b]) {
        (Types::None | Types::Lost, Types::None | Types::Lost) => true,
        (Types::Source(x), Types::Source(y)) | (Types::Server(x), Types::Server(y)) => x == y,
        _ => false,
    };
    let symbols_alone = |f: usize| {
        debug[f].as_ref().is_none_or(|d| {
            d.subsections
                .iter()
                .all(|s| s.0 == subsection::DEBUG_S_SYMBOLS)
        })
    };
    let mut first: Map<&(Vec<u8>, Vec<u8>), usize> = Map::default();
    (0..keys.len())
        .map(|f| {
            let Some(k) = keys[f].as_ref() else {
                return f;
            };
            match first.get(k) {
                Some(&a) if same_types(a, f) && symbols_alone(f) => a,
                Some(_) => f,
                None => {
                    first.insert(k, f);
                    f
                }
            }
        })
        .collect()
}

/// Puts each merged module's objects' debug information together, its lead's:
/// its own, then its other objects', in order.
pub fn merge_debug(debug: &mut [Option<ObjectDebug>], lead: &[usize]) {
    for (f, &a) in lead.iter().enumerate() {
        if a == f {
            continue;
        }
        let Some(more) = debug[f].take() else {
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

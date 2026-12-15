//! A patch's globals and publics: the last PDB's changed, or, past as many dead
//! bytes as live ones, or with a module removed, made afresh.

use super::modules::ModuleList;
use super::{LastPdb, Making};
use crate::identity::ContentHash;
use crate::ilk::kind;
use crate::incremental::{GsiState, KeptGlobals, ModuleGlobals, load_globals};
use crate::patch::Declined;
use crate::pdb::gsi_changes::{PublicsChange, publics_delta, publics_moved, update_gsi};
use crate::pdb::modules::set_module;
use crate::pdb::publics::{GsiModule, Public};
use turbonop_pdb_write::GsiUpdate;
use turbonop_pdb_write::dbi::ModuleId;

/// What a patch's PDB has of them, and what the next patch needs.
pub(super) struct Globals {
    /// Made afresh: the publics, and the modules' globals.
    pub publics: Vec<Public>,
    pub buffers: Vec<Vec<u8>>,
    /// Or the changes to the last PDB's.
    pub update: Option<GsiUpdate>,
    pub state: State,
    /// Each module's, for the `.ilk`, and the last link's there.
    pub of_modules: Vec<ModuleGlobals>,
    pub kept: Option<KeptGlobals>,
}

/// Where they are in the PDB, for the next patch.
pub(super) enum State {
    /// The last state changed, and what of it did: the modules, and the records
    /// kept once.
    Updated(Box<GsiState>, (Vec<Vec<u8>>, Vec<ContentHash>)),
    /// To be known once they're written: the modules, and the publics' hash.
    Afresh {
        modules: Vec<GsiModule>,
        publics: ContentHash,
    },
}

impl Globals {
    /// Those of `modules`, by the last PDB's `state`. `headers` are the image's
    /// section headers, and `bytes` the last PDB's.
    pub fn now(
        making: &Making<'_>,
        last: &LastPdb<'_>,
        modules: &ModuleList,
        state: GsiState,
        headers: &[u8],
        bytes: &[u8],
    ) -> Result<Globals, Declined> {
        let patcher = making.patcher;
        let mut keys = last.keys.clone();
        let mut next_key = |i: usize| {
            let info = &modules.modules[i].0;
            keys.next(&info.name, &info.obj)
        };
        let module_keys: Vec<Vec<u8>> = (0..modules.modules.len()).map(&mut next_key).collect();
        let of_modules = of_modules(modules, &module_keys, &state);
        let kept = load_globals(&making.last.ilk.side(kind::GLOBALS), last.key);
        // (All of them, those moved at their new addresses.)
        let publics = || {
            publics_moved(
                last.pdb,
                headers,
                &patcher.moved_symbols,
                &patcher.added_symbols,
                &patcher.removed_names,
            )
        };

        if !state.worth_updating() || modules.renumbered {
            let kept = kept.ok_or("the last PDB's globals aren't at hand")?;
            let publics = publics()?;
            let (numbers, buffers) = every_module(modules, module_keys, &kept);
            return Ok(Globals {
                buffers,
                update: None,
                state: State::Afresh {
                    modules: numbers,
                    publics: crate::incremental::publics_hash(&publics),
                },
                publics,
                of_modules,
                kept: Some(kept),
            });
        }

        let mut numbers: Vec<GsiModule> = (state.modules.indices().into_iter())
            .map(|(key, module)| (key, module, None))
            .collect();
        let mut fresh = Vec::new();
        for (i, key) in module_keys.iter().enumerate() {
            if let Some(&buffer) = modules.globals_of.get(&ModuleId::new(i)) {
                numbers.retain(|module| module.0 != *key);
                numbers.push((key.clone(), ModuleId::new(i), Some(Some(buffer))));
                fresh.push(key.clone());
            }
        }
        // (What of the state changes: the changed modules, and the records
        // kept once that they had or have.)
        let shared = |state: &GsiState| -> Vec<ContentHash> {
            let modules = fresh.iter().filter_map(|key| state.modules.get(key));
            modules.flat_map(|module| module.shared).collect()
        };
        let mut changed = shared(&state);
        let moved = if !patcher.removed_names.is_empty() {
            Some(PublicsChange::Whole(publics()?))
        } else if !patcher.moved_symbols.is_empty() {
            let (moved, added) = (&patcher.moved_symbols, &patcher.added_symbols);
            Some(publics_delta(headers, moved, added)?)
        } else {
            None
        };
        let (update, state) = update_gsi(
            state,
            moved,
            &publics,
            &modules.globals,
            &numbers,
            bytes,
            making.last.config.time_detail,
        )?;
        changed.extend(shared(&state));
        changed.sort_unstable();
        changed.dedup();
        Ok(Globals {
            publics: Vec::new(),
            buffers: Vec::new(),
            update: Some(update),
            state: State::Updated(Box::new(state), (fresh, changed)),
            of_modules,
            kept,
        })
    }
}

/// Each module's globals for the `.ilk`: the changed ones', and whose are as
/// they were.
fn of_modules(modules: &ModuleList, keys: &[Vec<u8>], state: &GsiState) -> Vec<ModuleGlobals> {
    let of = |(i, key): (usize, &Vec<u8>)| {
        let fresh = modules.globals_of.get(&ModuleId::new(i));
        (fresh.is_some() || state.modules.contains_key(key)).then(|| ModuleGlobals {
            key: key.clone(),
            records: fresh.map_or_else(Vec::new, |&buffer| modules.globals[buffer].clone()),
            unchanged: fresh.is_none(),
        })
    };
    keys.iter().enumerate().filter_map(of).collect()
}

/// Every module's globals that has some, each one's references to its number
/// now: the changed modules', and the others' as the last link `kept` them.
fn every_module(
    modules: &ModuleList,
    keys: Vec<Vec<u8>>,
    kept: &KeptGlobals,
) -> (Vec<GsiModule>, Vec<Vec<u8>>) {
    let mut numbers: Vec<GsiModule> = Vec::new();
    let mut buffers: Vec<Vec<u8>> = Vec::new();
    for (i, key) in keys.into_iter().enumerate() {
        let records = match modules.globals_of.get(&ModuleId::new(i)) {
            Some(&buffer) => &modules.globals[buffer][..],
            None => kept.get(&key).unwrap_or_default(),
        };
        if records.is_empty() {
            continue;
        }
        let mut records = records.to_vec();
        set_module(&mut records, ModuleId::new(i));
        numbers.push((key, ModuleId::new(i), Some(Some(buffers.len()))));
        buffers.push(records);
    }
    (numbers, buffers)
}

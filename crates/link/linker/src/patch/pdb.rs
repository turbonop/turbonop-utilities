//! A patch's PDB: the last one updated, for the changed objects alone, without
//! this link's resolution or layout. Everything else is the last PDB's: its
//! modules (their streams kept), contributions, section headers, `/names`
//! (appended to), and publics.

mod contributions;
mod globals;
mod modules;

use super::last_link::LastLink;
use super::patcher::{Patcher, span_to_next};
use super::{Declined, Laps};
use crate::address::Rva;
use crate::diagnostic::{Code, Diagnostic};
use crate::identity::{ContentHash, ObjectKey};
use crate::ilk::kind;
use crate::incremental::{GsiState, PdbKey, ServerHashes};
use crate::index::{FileId, List, Place, UnitId};
use crate::paths::{full_path, module_key};
use crate::pdb::modules::{ModuleKeys, sort_frames};
use crate::pdb::publics::gsi_state_of;
use crate::pdb::types::{TypeLookups, TypeRequest, TypeWork, Types, types_of};
use crate::pdb::{BuiltPdb, PdbOut};
use crate::pdb_units::Unit;
use crate::resolve::File;
use globals::{Globals, State};
use modules::{FreshModules, ModuleList};
use std::mem::offset_of;
use std::path::Path;
use turbonop_coff::raw::SectionHeader;
use turbonop_hash::Map;
use turbonop_pdb::Pdb;
use turbonop_pdb::dbi::DbiStream;
use turbonop_pdb_write::dbi::{KeptFiles, ModuleId, debug_stream};
use turbonop_pdb_write::merge::{Merged, MergedIndex, SourceIndex};
use turbonop_pdb_write::{Input, StreamBytes, StringTable};

/// What a patch's PDB is made from.
pub(super) struct Making<'a> {
    pub last: &'a LastLink<'a>,
    pub patcher: &'a Patcher<'a>,
    /// The objects changed, `changed` of them, then those that have their
    /// precompiled headers' types.
    pub files: &'a [File],
    pub changed: usize,
    /// The PDB: the last link's, so far.
    pub path: &'a Path,
    pub time_stamp: u32,
    /// The library's member that the link no longer takes, if there's one.
    pub removed_member: Option<ObjectKey>,
}

/// Makes it (`gsi`: the GSI's state, read ahead, of the PDB it names).
pub(super) fn make(
    making: &Making<'_>,
    gsi: Option<(PdbKey, GsiState)>,
    laps: &mut Laps,
) -> Result<BuiltPdb, Declined> {
    let (patcher, config, ilk) = (making.patcher, making.last.config, &making.last.ilk);
    let ObjectTypes {
        last: bytes,
        mut merged,
        of_files,
        servers,
        header_indices,
        mut warnings,
    } = ObjectTypes::merged(making)?;
    let hashes = merged.hashes.clone();
    let known = merged.known;
    laps.lap("PDB: types merged");

    let pdb = Pdb::parse(&bytes).map_err(|e| e.to_string())?;
    let last = LastPdb::read(&pdb)?;
    // (The `/NATVIS` and `/SOURCELINK` files' streams: the last PDB's, if the
    // files are as they were.)
    let named_streams = crate::pdb_sources::kept(&pdb, &config.pdb_sources)?;
    if let Some(indices) = header_indices {
        let indices: Vec<(ContentHash, &[MergedIndex])> =
            indices.iter().map(|(k, v)| (*k, &v[..])).collect();
        let side = ilk.side(kind::PCH_INDICES);
        let saved = crate::incremental::save_pch_indices(&side, last.key.guid, &indices);
        warnings.extend(saved.err().map(|e| {
            let what = format!("the precompiled headers' indices: {e}");
            Diagnostic::warning(Code::PDB_NOT_FOUND, what)
        }));
    }
    let removed = removed_module(making, &last)?;

    let lookups = TypeLookups::new(&mut merged, Some(pdb.msf()));
    let mut fresh = FreshModules::new(&last);
    fresh.build(making, &last, of_files.as_slice(), &merged.maps, &lookups)?;
    drop(lookups);
    fresh.add_imports(patcher, &last)?;
    warnings.extend(fresh.unknown_kinds.iter().map(|k| {
        let what = format!(
            "symbol records of kind {k:#06x} kept as they were \
             (their index fields, if any, aren't renumbered)"
        );
        Diagnostic::warning(Code::PDB_NOT_FOUND, what)
    }));
    let file_info = last.file_info(&fresh, removed);
    laps.lap("PDB: modules built");

    let mut contribs = contributions::now(patcher, &last, &fresh)?;
    let mut modules = ModuleList::new(&last, &mut fresh, &contribs, removed, file_info.is_some());
    if let Some(removed) = removed {
        modules.leave_out(removed, &mut contribs);
    }
    let section_headers = section_headers(patcher, &last);
    laps.lap("PDB: contributions and modules");

    let gsi = match gsi {
        Some((key, state)) if key == last.key => Some(state),
        _ => crate::incremental::load_gsi(&ilk.side(kind::GSI), last.key),
    };
    let gsi = gsi.ok_or("the last PDB's GSI state isn't at hand")?;
    laps.lap("PDB: the GSI's state read");
    let Globals {
        publics,
        buffers,
        update,
        state,
        of_modules: module_globals,
        kept: kept_globals,
    } = Globals::now(making, &last, &modules, gsi, &section_headers, &bytes)?;
    laps.lap("PDB: globals and publics");

    let mut new_fpo = fresh.frames;
    sort_frames(&mut new_fpo);
    let streams = modules.modules.into_iter();
    let input = Input {
        // (The last link's: `config` has none if only the objects told it.)
        machine: last.dbi.machine(),
        age: 1,
        signature: making.time_stamp,
        stripped: false,
        merged,
        modules: streams
            .map(|(info, stream)| (info, stream.map(StreamBytes::from)))
            .collect(),
        contribs,
        sections: characteristics_and_sizes(&section_headers),
        section_headers,
        publics,
        globals: buffers,
        names: fresh.names,
        ec_names: last.dbi.ec_names().map(carried_over).unwrap_or_default(),
        new_fpo,
        debug_streams: Vec::new(),
        gsi_update: update,
        gsi_built: None,
        file_info,
        ahead: None,
        named_streams,
    };
    // (One too large is a whole link's to report.)
    let updated =
        turbonop_pdb_write::update(&bytes, input, &modules.kept).map_err(|e| e.to_string())?;
    let (gsi, gsi_changes) = match state {
        State::Updated(state, changes) => (Some(*state), Some(changes)),
        State::Afresh { modules, publics } => {
            let made = updated.gsi.as_ref();
            let state = made
                .map(|g| gsi_state_of(&g.offsets, g.publics_bytes, &g.globals, &modules, publics));
            (state, None)
        }
    };
    laps.lap("PDB: the update made");
    Ok(BuiltPdb {
        written: PdbOut::Updated(updated),
        file: None,
        warnings,
        hashes,
        module_globals,
        last: Some((last.key, known)),
        kept_globals,
        gsi,
        gsi_changes,
        servers,
    })
}

/// The changed objects' types, merged into the last PDB's.
struct ObjectTypes {
    /// The last PDB's file.
    last: turbonop_mmap::Mmap,
    merged: Merged,
    /// Each file's.
    of_files: List<UnitId, Types>,
    /// Their type servers, with their records' indices now: the next patch's,
    /// fixed.
    servers: Vec<(String, ServerHashes)>,
    /// The precompiled headers' records' indices now, if they're more than the
    /// last ones: the next patch's.
    header_indices: Option<Map<ContentHash, Vec<MergedIndex>>>,
    warnings: Vec<Diagnostic>,
}

impl ObjectTypes {
    fn merged(making: &Making<'_>) -> Result<ObjectTypes, Declined> {
        let (files, config) = (making.files, making.last.config);
        // (Each file a unit, at its place among the patch's.)
        let units = files.iter().enumerate();
        let units = units.map(|(f, file)| Unit::whole(FileId::new(f), file));
        let units: List<UnitId, Unit<'_>> = units.collect();
        let TypeWork {
            types: of_files,
            prepared,
            warnings,
            last,
            servers,
            pch_users,
            pch_fixed,
            ..
        } = types_of(&TypeRequest {
            objects: &units,
            timing: config.time_detail,
            last_pdb: Some(making.path),
            copied: &|_| (0..files.len()).map(|f| f >= making.changed).collect(),
            keeps_servers: true,
            keeps_hashes: true,
            ilk: Some(&making.last.ilk),
            header_hashes: &crate::warm::HeaderHashes::default(),
            lookup: &crate::reads::ServerLookup {
                maps: &config.pdb_maps,
                reads: None,
                pdb: Some(making.path),
            },
        });
        let last = last.ok_or("the last PDB's types aren't known")?;
        // (Too large, a whole link's to report.)
        let merged = prepared.finish_all().map_err(|e| e.0)?;
        // (A full link says whose, and links it without its types.)
        if let Some(e) = merged.maps.iter().find_map(|m| m.error.as_ref()) {
            return Err(format!("a changed object's types: {e}").into());
        }
        let mut indices = pch_fixed;
        let mut more = false;
        for &(source, key, count) in &pch_users {
            let Some(map) = merged.maps.get(source) else {
                continue;
            };
            // (Through `map`: a user of a header merged once has the header's
            // indices in its prefix.)
            let now: Vec<MergedIndex> = (0..crate::n32(count))
                .map(|i| map.map(SourceIndex::of_record(i), false))
                .collect();
            let was = indices.entry(key).or_default();
            if now.len() > was.len() || now.iter().zip(was.iter()).any(|(a, b)| a != b) {
                *was = now;
                more = true;
            }
        }
        let servers = servers.into_iter().map(|(source, path, mut hashes)| {
            if let Some(map) = merged.maps.get(source) {
                hashes.indices = [map.types.clone(), map.ids.clone()];
            }
            (path, hashes)
        });
        Ok(ObjectTypes {
            servers: servers.collect(),
            last,
            merged,
            of_files,
            header_indices: more.then_some(indices),
            warnings,
        })
    }
}

/// The last link's PDB, read.
struct LastPdb<'p> {
    pdb: &'p Pdb<'p>,
    dbi: DbiStream<'p>,
    key: PdbKey,
    /// Its modules, by name and object.
    by_name: Map<(Vec<u8>, Vec<u8>), ModuleId>,
    /// Their keys in the state.
    keys: ModuleKeys,
}

impl<'p> LastPdb<'p> {
    fn read(pdb: &'p Pdb<'p>) -> Result<LastPdb<'p>, Declined> {
        let dbi = pdb.dbi().map_err(|e| e.to_string())?;
        // (Every object's frames, which a patch, with the changed objects' alone,
        // can't make again.)
        let frames = [debug_stream::FPO, debug_stream::NEW_FPO];
        if frames.iter().any(|&slot| dbi.debug_stream(slot).is_some()) {
            return Err("the PDB has x86's frames".into());
        }
        let key = PdbKey {
            guid: pdb.info().guid(),
            age: pdb.info().age(),
        };
        let modules = dbi.modules().iter().enumerate();
        let by_name = modules
            .map(|(i, m)| ((m.name.to_vec(), m.object_name.to_vec()), ModuleId::new(i)))
            .collect();
        let keys = ModuleKeys::of(dbi.modules().iter().map(|m| (m.name, m.object_name)));
        Ok(LastPdb {
            pdb,
            dbi,
            key,
            by_name,
            keys,
        })
    }

    /// Its file info kept whole, if the fresh modules name the files that they
    /// did: the others' lists needn't be read.
    fn file_info(&self, fresh: &FreshModules, removed: Option<ModuleId>) -> Option<KeptFiles> {
        let counts = self.dbi.module_file_counts().ok()?;
        let same = |i: ModuleId, now: &turbonop_pdb_write::dbi::ModuleFiles| {
            let was = self.dbi.module_files(i.place());
            was.is_ok_and(|was| was.len() == now.len() && was.iter().zip(now).all(|(a, b)| *a == b))
        };
        let whole = counts.len() == self.dbi.modules().len() && removed.is_none();
        let modules = &fresh.modules;
        (whole && modules.iter().all(|(&i, m)| same(i, &m.info.files))).then(|| KeptFiles {
            substream: self.dbi.file_info().to_vec(),
            counts,
        })
    }
}

/// `table`'s strings in a table to add to, each at its offset.
fn carried_over(table: turbonop_pdb::names::StringTable<'_>) -> StringTable {
    let mut strings: Vec<(u32, &[u8])> = table.iter().collect();
    strings.sort_unstable_by_key(|s| s.0);
    let mut carried = StringTable::default();
    for (_, string) in strings {
        carried.insert(string);
    }
    carried
}

/// The last PDB's module of the object that this link no longer has, if there's
/// one: of the command line, or a library's member.
fn removed_module(making: &Making<'_>, last: &LastPdb<'_>) -> Result<Option<ModuleId>, Declined> {
    let found = if let Some(path) = making.last.inputs.removed() {
        last.by_name.get(&module_key(path)).copied()
    } else if let Some(member) = making.removed_member {
        let module = member_module(making.last, last, member);
        Some(module.ok_or("a library member removed, but its module not found")?)
    } else {
        None
    };
    let module = found.and_then(|i| last.dbi.modules().get(i.place()));
    if module.is_some_and(|m| last.keys.is_repeated(m.name, m.object_name)) {
        return Err("the removed object's name is another's too".into());
    }
    Ok(found)
}

/// The module of the library's member `member`: the one whose name, library,
/// and place among that library's members of its name give its key.
fn member_module(link: &LastLink<'_>, last: &LastPdb<'_>, member: ObjectKey) -> Option<ModuleId> {
    let mut seen: Map<(&[u8], &[u8]), u32> = Map::default();
    let place = last.dbi.modules().iter().position(|m| {
        let count = seen.entry((m.name, m.object_name)).or_insert(0);
        let ordinal = *count;
        *count += 1;
        let mut libraries = link.state.libraries.iter().enumerate();
        libraries.any(|(l, (library, _))| {
            if full_path(library).as_bytes() != m.object_name {
                return false;
            }
            let name = format!("{library}({})", String::from_utf8_lossy(m.name));
            crate::incremental::key_of(&name, Some(crate::n32(l)), Some(ordinal)) == member
        })
    });
    place.map(ModuleId::new)
}

/// The last PDB's section headers, the sections that grew as large as they are
/// now.
fn section_headers(patcher: &Patcher<'_>, last: &LastPdb<'_>) -> Vec<u8> {
    let stream = last.dbi.debug_stream(debug_stream::SECTION_HEADERS);
    let headers = stream.and_then(|s| last.pdb.msf().stream(s).ok());
    let mut headers = headers.map(|h| h.to_vec()).unwrap_or_default();
    for h in headers.as_chunks_mut::<{ size_of::<SectionHeader>() }>().0 {
        let rva = Rva::new(word(h, offset_of!(SectionHeader, virtual_address)));
        if let Some(&(_, size)) = patcher.grown.iter().find(|g| g.0 == rva) {
            let size = size.max(span_to_next(&patcher.last.sections, rva));
            let at = offset_of!(SectionHeader, virtual_size);
            h[at..at + 4].copy_from_slice(&size.to_le_bytes());
        }
    }
    headers
}

/// Each section's characteristics and virtual size, by its header.
fn characteristics_and_sizes(headers: &[u8]) -> Vec<(u32, u32)> {
    let headers = headers.as_chunks::<{ size_of::<SectionHeader>() }>().0;
    let of = |h: &[u8; size_of::<SectionHeader>()]| {
        (
            word(h, offset_of!(SectionHeader, characteristics)),
            word(h, offset_of!(SectionHeader, virtual_size)),
        )
    };
    headers.iter().map(of).collect()
}

/// The field at `at` of a section header.
fn word(header: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(header[at..at + 4].try_into().expect("4"))
}

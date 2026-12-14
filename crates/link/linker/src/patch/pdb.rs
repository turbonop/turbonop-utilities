//! A patch's PDB: the last one updated.

use crate::diagnostic::{Code, Diagnostic};
use crate::ilk::{Ilk, kind};
use crate::link_exe;
use crate::paths::{full_path, module_key};
use crate::pdb::gsi_changes::{PublicsChange, publics_delta, publics_moved, update_gsi};
use crate::pdb::linker_modules::{
    IMPORT_NAME_CHARACTERISTICS, THUNK_CHARACTERISTICS, aligned, import_symbols, thunk_symbols,
};
use crate::pdb::modules::{
    MOST_MODULES, ModuleKeys, NO_MODULE, ObjectDebug, data_crc, finish_module, first_contribution,
    module_built, object_debug, set_module, sort_frames,
};
use crate::pdb::publics::{GsiModule, gsi_state_of};
use crate::pdb::types::{TypeLookups, TypeWork, Types, types_of};
use crate::pdb::{BuiltPdb, PdbOut};
use crate::pdb_units::Unit;
use crate::resolve::FileKind;
use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use turbonop_codeview::types::TypeIndex;
use turbonop_pdb_write::dbi::{ModuleFiles, ModuleInfo, debug_stream};
use turbonop_pdb_write::merge::IndexMap;
use turbonop_pdb_write::module::ModuleStream;
use turbonop_pdb_write::{Input, StreamBytes, StringTable};

/// A patch relink's PDB: the last one updated for the changed objects
/// alone, from the last link's state (`patcher`) and PDB, without this
/// link's resolution or layout. `files`: the changed objects (the first
/// `changed` of them), then the objects that hold their precompiled
/// headers' types. Everything else is the last PDB's: its modules (their
/// streams kept), contributions (the changed modules' sizes now), section
/// headers, `/names` (appended to), publics.
#[allow(clippy::too_many_arguments)]
pub fn build_patch(
    files: &[&crate::resolve::File],
    changed: usize,
    patcher: &crate::patch::Patcher<'_>,
    pdb_path: &Path,
    machine: u16,
    time_stamp: u32,
    timing: bool,
    read_ahead: Option<(crate::incremental::PdbKey, crate::incremental::GsiState)>,
    ilk: &Arc<Ilk>,
    removed: Option<&str>,
    removed_member: Option<crate::identity::Id>,
    pdb_maps: &[(String, PathBuf)],
    sources: &[crate::config::PdbSource],
) -> Result<BuiltPdb, String> {
    let mut lap_at = std::time::Instant::now();
    let mut lap = |what: &str| {
        if timing {
            eprintln!(
                "pdb (patch): {what}: {:.1} ms",
                lap_at.elapsed().as_secs_f64() * 1000.0
            );
        }
        lap_at = std::time::Instant::now();
    };
    use turbonop_pdb_write::dbi::Contrib;
    let TypeWork {
        types,
        prepared,
        mut warnings,
        last: last_pdb,
        servers,
        pch_users,
        pch_fixed,
        ..
    } = types_of(
        &files
            .iter()
            .enumerate()
            .map(|(f, file)| Unit::whole(f, file))
            .collect::<Vec<_>>(),
        timing,
        Some(pdb_path),
        &|_| (0..files.len()).map(|f| f >= changed).collect(),
        true,
        true,
        Some(ilk),
        &crate::warm::HeaderHashes::default(),
        &crate::reads::ServerLookup {
            maps: pdb_maps,
            reads: None,
            pdb: Some(pdb_path),
        },
    );
    let old = last_pdb.ok_or("the last PDB's types aren't known")?;
    let mut merged = prepared.finish_all();
    // (A full link says whose, and links it without its types.)
    if let Some(e) = merged.maps.iter().find_map(|m| m.error.as_ref()) {
        return Err(format!("a changed object's types: {e}"));
    }
    // (The precompiled headers' records' indices now, for the next patch:
    // kept if they're more than the last ones.)
    let mut pch_now: turbonop_hash::Map<crate::identity::Id, Vec<u32>> = pch_fixed.clone();
    let mut pch_new = false;
    for &(s, key, count) in &pch_users {
        let Some(map) = merged.maps.get(s) else {
            continue;
        };
        // (Through `map`: a user of a header merged once has the header's
        // indices in its prefix.)
        let now: Vec<u32> = (0..crate::n32(count))
            .map(|i| map.map(TypeIndex::FIRST_NON_SIMPLE + i, false))
            .collect();
        let now = &now[..];
        let was = pch_now.entry(key).or_default();
        if now.len() > was.len() || now.iter().zip(was.iter()).any(|(a, b)| a != b) {
            *was = now.to_vec();
            pch_new = true;
        }
    }
    // (Each server's records' indices now: the next patch's, fixed.)
    let servers: Vec<(String, crate::incremental::ServerHashes)> = servers
        .into_iter()
        .map(|(s, path, mut sh)| {
            if let Some(m) = merged.maps.get(s) {
                sh.indices = [m.types.clone(), m.ids.clone()];
            }
            (path, sh)
        })
        .collect();
    lap("types merged");
    let record_hashes = merged.hashes.clone();
    let last_known = merged.known;
    let last = turbonop_pdb::Pdb::parse(&old).map_err(|e| e.to_string())?;
    // The `/NATVIS` and `/SOURCELINK` files' streams: the last PDB's, if the
    // files are as they were.
    let named_streams = crate::pdb_sources::kept(&last, sources)?;
    let last_key = crate::incremental::PdbKey {
        guid: last.info().guid(),
        age: last.info().age(),
    };
    // (Of the PDB updated in place: its GUID the same.)
    if pch_new {
        let entries: Vec<(crate::identity::Id, &[u32])> =
            pch_now.iter().map(|(k, v)| (*k, v.as_slice())).collect();
        if let Err(e) = crate::incremental::save_pch_indices(
            &ilk.side(kind::PCH_INDICES),
            last_key.guid,
            &entries,
        ) {
            warnings.push(Diagnostic::warning(
                Code::PDB_NOT_FOUND,
                format!("the precompiled headers' indices: {e}"),
            ));
        }
    }
    let dbi = last.dbi().map_err(|e| e.to_string())?;
    // (Every object's frames, which a patch, with the changed objects' alone,
    // can't make again.)
    if [debug_stream::FPO, debug_stream::NEW_FPO]
        .into_iter()
        .any(|slot| dbi.debug_stream(slot).is_some())
    {
        return Err("the PDB has x86's frames".to_owned());
    }
    let msf = last.msf();
    let lookups = TypeLookups::new(&mut merged, Some(msf));
    let func_type = |id: u32| lookups.func_type(id);
    let none = IndexMap::default();
    // The last PDB's modules, by key.
    let by_key: turbonop_hash::Map<(Vec<u8>, Vec<u8>), usize> = dbi
        .modules()
        .iter()
        .enumerate()
        .map(|(i, m)| ((m.name.to_vec(), m.object_name.to_vec()), i))
        .collect();
    let module_keys = ModuleKeys::of(dbi.modules().iter().map(|m| (m.name, m.object_name)));
    // (The object the patch removed: its module left out, those after it
    // one lower.)
    // (A library member's: the module whose name, library and place among
    // that library's members of its name give its key.)
    let member_module = || -> Option<usize> {
        let key = removed_member?;
        let mut seen: turbonop_hash::Map<(Vec<u8>, Vec<u8>), u32> = turbonop_hash::Map::default();
        for (i, m) in dbi.modules().iter().enumerate() {
            let count = seen
                .entry((m.name.to_vec(), m.object_name.to_vec()))
                .or_insert(0);
            let ordinal = *count;
            *count += 1;
            for (li, (lib, _)) in patcher.last.libraries.iter().enumerate() {
                if full_path(lib).as_bytes() != m.object_name {
                    continue;
                }
                let name = format!("{lib}({})", String::from_utf8_lossy(m.name));
                if crate::incremental::key_of(&name, Some(crate::n32(li)), Some(ordinal)) == key {
                    return Some(i);
                }
            }
        }
        None
    };
    let removed_module: Option<usize> = match removed {
        Some(path) => {
            let (name, obj) = module_key(path);
            by_key.get(&(name, obj)).copied()
        }
        None => member_module(),
    };
    if removed_member.is_some() && removed_module.is_none() {
        return Err("a library member removed, but its module not found".to_owned());
    }
    if removed_module
        .and_then(|i| dbi.modules().get(i))
        .is_some_and(|m| module_keys.is_repeated(m.name, m.object_name))
    {
        return Err("the removed object's name is another's too".to_owned());
    }
    // `/names`: the last PDB's strings first, at their offsets.
    let mut names = StringTable::default();
    if let Ok(old_names) = last.names() {
        let mut strings: Vec<(u32, &[u8])> = old_names.iter().collect();
        strings.sort_unstable_by_key(|s| s.0);
        for (_, s) in strings {
            names.insert(s);
        }
    }
    // Each changed module, built afresh: (its place among the last PDB's
    // modules, its info, its stream, its globals).
    let mut new_fpo = Vec::new();
    let mut unknown = Vec::new();
    type Fresh = (ModuleInfo, Option<Vec<u8>>, Vec<u8>);
    let mut fresh: turbonop_hash::Map<usize, Fresh> = turbonop_hash::Map::default();
    // (Each changed section's, by where it was: where it is, its size and
    // characteristics now.)
    // (And each one's contents' CRC: see `data_crcs`; an incremental link
    // folds nothing.)
    let mut sizes: turbonop_hash::Map<u32, (u32, u32, u32, u32)> = turbonop_hash::Map::default();
    // (Added sections' contributions: RVA, size, characteristics, module,
    // CRC.)
    let mut added_contribs: Vec<(u32, u32, u32, u16, u32)> = Vec::new();
    let mut added_modules = 0usize;
    // (A changed object that shares its module with another, as a full
    // link merges them: the module isn't made of it alone; a full link.)
    // (By name: an import library's member's, `x.lib(X.dll)`.)
    let mut changed_names: turbonop_hash::Map<&str, u32> = files[..changed]
        .iter()
        .filter(|f| matches!(f.kind, FileKind::Object { .. }))
        .map(|f| (f.name.as_str(), 0))
        .collect();
    for file in files {
        if let Some(c) = changed_names.get_mut(file.name.as_str())
            && matches!(file.kind, FileKind::Object { .. })
        {
            *c += 1;
        }
    }
    if changed_names.values().any(|&c| c > 1) {
        return Err("a changed object shares its module with another".to_owned());
    }
    for (f, file) in files.iter().enumerate().take(changed) {
        let FileKind::Object { object, .. } = &file.kind else {
            continue;
        };
        let (name, obj) = module_key(&file.name);
        // (Which of them is this object's isn't known.)
        if module_keys.is_repeated(&name, &obj) {
            return Err("a changed object's name is another's too".to_owned());
        }
        // (An object the patch added: a module after the last PDB's.)
        let i = match by_key.get(&(name.clone(), obj.clone())) {
            Some(&i) => i,
            None => {
                let i = dbi.modules().len() + added_modules;
                if i >= MOST_MODULES {
                    return Err("more modules than a PDB can have".to_owned());
                }
                added_modules += 1;
                i
            }
        };
        let m = crate::n16(i);
        let places = patcher.places(&file.name, object);
        let ids = crate::incremental::section_identities(&file.name, object);
        for (s, sec) in object.sections.iter().enumerate() {
            if let Some(p) = places[s] {
                // (Added: a contribution of its own, after.)
                let crc = data_crc(&object.sections[s]);
                let characteristics = aligned(sec.characteristics, sec.alignment());
                if patcher.last.places.get(&ids[s]).is_none() {
                    if sec.size != 0 {
                        added_contribs.push((p.rva, sec.size, characteristics, m, crc));
                    }
                    continue;
                }
                // (By where it was: a moved one's contribution moves.)
                let was = patcher.last.places.get(&ids[s]).unwrap_or(p);
                sizes.insert(was.rva, (p.rva, sec.size, characteristics, crc));
            }
        }
        let d = if matches!(types[f], Types::Lost) {
            ObjectDebug::default()
        } else {
            object_debug(
                object,
                0..object.sections.len(),
                &|s| places.get(s).is_some_and(Option::is_some),
                &|s, _| Cow::Owned(patcher.relocated(object, &places, s)),
                None,
            )
        };
        let map = match types[f] {
            Types::Source(s) | Types::Server(s) => &merged.maps[s],
            Types::None | Types::Lost => &none,
        };
        let (mut list, mut runs) = (Vec::new(), Vec::new());
        let d = d.patched(&|_, _, _| {}, &mut list, &mut runs);
        let mut b = module_built(&d, map, &func_type, m, &|g| lookups.wanted(g));
        if b.cut_off != 0 || b.stream.is_malformed() {
            return Err("a changed object's debug information is damaged".to_owned());
        }
        let mut info = ModuleInfo {
            name,
            obj,
            ..ModuleInfo::default()
        };
        finish_module(
            &mut b,
            &mut names,
            &mut info.files,
            &mut new_fpo,
            &mut unknown,
        );
        let globals = std::mem::take(&mut b.stream.globals);
        // (Nothing for a stream: none, as in a full link.)
        let stream = if b.stream.is_empty() {
            None
        } else {
            info.sym_bytes = b.stream.sym_bytes();
            info.c13_bytes = b.stream.c13_bytes();
            Some(b.stream.finish())
        };
        fresh.insert(i, (info, stream, globals));
    }
    // (The imports added: each one's records after the others of its
    // `Import:` module, its DLL's and library's, and its contributions that
    // module's.)
    let import_modules: Vec<usize> = patcher
        .added_imports
        .iter()
        .map(|import| {
            let name = [&b"Import:"[..], &import.dll].concat();
            let library = full_path(&import.library).into_bytes();
            dbi.modules()
                .iter()
                .position(|m| m.name == &name[..] && m.object_name == &library[..])
                .ok_or("an import added to a DLL and library the PDB has no module of")
        })
        .collect::<Result<_, _>>()?;
    let mut grown: Vec<usize> = import_modules.clone();
    grown.sort_unstable();
    grown.dedup();
    let cpu = link_exe::codeview_cpu(turbonop_coff::Machine(machine));
    for i in grown {
        let om = &dbi.modules()[i];
        let m = crate::n16(i);
        let mut s = ModuleStream::default();
        if let Some(old) = om.stream().and_then(|x| msf.stream(x).ok()) {
            let end = (om.header.sym_byte_size.get() as usize).min(old.len());
            s.add_symbols(old.get(4..end).unwrap_or(&[]), &|t, _| t, &|t| t, m);
        }
        let of_module = patcher.added_imports.iter().zip(&import_modules);
        for (import, _) in of_module.filter(|x| *x.1 == i) {
            let (rva, size) = import.name;
            added_contribs.push((rva, size, IMPORT_NAME_CHARACTERISTICS, m, 0));
            let Some((thunk, rva)) = &import.thunk else {
                import_symbols(&mut s, cpu, &import.dll);
                continue;
            };
            let (k, sec) = patcher
                .last
                .sections
                .iter()
                .enumerate()
                .find(|(_, x)| *rva >= x.rva && *rva < x.rva + x.raw_size)
                .ok_or("an added thunk outside every section")?;
            let at = (crate::n16(k + 1), rva - sec.rva);
            import_symbols(&mut s, cpu, &import.dll);
            thunk_symbols(&mut s, at, 6, thunk, m);
            added_contribs.push((*rva, 6, THUNK_CHARACTERISTICS, m, 0));
        }
        let info = ModuleInfo {
            name: om.name.to_vec(),
            obj: om.object_name.to_vec(),
            sym_bytes: s.sym_bytes(),
            ..ModuleInfo::default()
        };
        fresh.insert(i, (info, Some(s.finish()), Vec::new()));
    }
    for k in unknown {
        warnings.push(Diagnostic::warning(Code::PDB_NOT_FOUND, format!("symbol records of kind {k:#06x} kept as they were (their index fields, if any, aren't renumbered)")));
    }
    // (The last PDB's file info kept whole, if the changed modules name
    // the files they did: the others' lists aren't read.)
    let kept_files = dbi
        .module_file_counts()
        .ok()
        .filter(|c| c.len() == dbi.modules().len() && removed_module.is_none())
        .filter(|_| {
            fresh.iter().all(|(&i, (info, _, _))| {
                dbi.module_files(i).is_ok_and(|old| {
                    old.len() == info.files.len()
                        && old.iter().zip(&info.files).all(|(a, b)| *a == b)
                })
            })
        })
        .map(|counts| turbonop_pdb_write::dbi::KeptFiles {
            substream: dbi.file_info().to_vec(),
            counts,
        });
    lap("modules built");
    // The contributions: the last PDB's, the changed sections' sizes now.
    let section_rva = |section: u16| {
        patcher
            .last
            .sections
            .get(usize::from(section).wrapping_sub(1))
            .map_or(0, |s| s.rva)
    };
    // (A section and offset by RVA, the grown sections' tails theirs.)
    let section_of = |rva: u32| -> Option<(u16, u32)> {
        patcher
            .last
            .sections
            .iter()
            .enumerate()
            .find(|(_, x)| {
                let size = patcher
                    .grown
                    .iter()
                    .find(|g| g.0 == x.rva)
                    .map_or(x.virtual_size, |g| g.1);
                rva >= x.rva && rva < x.rva + size.max(1)
            })
            .map(|(i, x)| (crate::n16(i + 1), rva - x.rva))
    };
    let mut contribs: Vec<Contrib> = dbi
        .section_contribs()
        .map_err(|e| e.to_string())?
        .iter()
        .map(|c| {
            let mut section = c.section.get();
            let mut offset = u32::try_from(c.offset.get()).unwrap_or(0);
            let size = u32::try_from(c.size.get()).unwrap_or(0);
            let module = c.module_index.get();
            let (now, characteristics, data_crc) = match sizes.get(&(section_rva(section) + offset))
            {
                Some(&(rva, now, chars, crc)) if fresh.contains_key(&usize::from(module)) => {
                    if let Some((s, o)) = section_of(rva) {
                        (section, offset) = (s, o);
                    }
                    (now, chars, crc)
                }
                _ => (size, c.characteristics.get(), c.data_crc.get()),
            };
            Contrib {
                section,
                offset,
                size: now,
                characteristics,
                module,
                data_crc,
                reloc_crc: c.reloc_crc.get(),
            }
        })
        .collect();
    // (The import tables a patch adds entries to: each entry's, as its
    // DLL's first one's but its own module's, the terminators' after them.)
    if !patcher.import_tables.is_empty() {
        // (Pointers: a patch adds imports to 64-bit images alone.)
        let entry = 8;
        let at = |rva: u32| {
            contribs
                .iter()
                .position(|c| section_rva(c.section) + c.offset == rva)
        };
        let mut added = Vec::new();
        let mut ends = Vec::new();
        for t in &patcher.import_tables {
            let first = at(t.rva).ok_or("an import table without a contribution")?;
            let end = at(t.rva + entry * t.was).ok_or("an import table without an end")?;
            ends.push((end, entry * (t.now - t.was)));
            let first = contribs[first];
            let of_module = patcher.added_imports.iter().zip(&import_modules);
            added.extend(
                of_module
                    .filter(|(import, _)| import.table == t.addresses)
                    .map(|(import, &m)| Contrib {
                        offset: first.offset + entry * import.entry,
                        module: crate::n16(m),
                        ..first
                    }),
            );
        }
        for (end, by) in ends {
            contribs[end].offset += by;
        }
        contribs.extend(added);
    }
    // (Removed sections' contributions left out.)
    if !patcher.removed.is_empty() {
        let removed: turbonop_hash::Set<u32> =
            patcher.removed.iter().map(|(_, place)| place.rva).collect();
        contribs.retain(|c| {
            !(fresh.contains_key(&usize::from(c.module))
                && removed.contains(&(section_rva(c.section) + c.offset)))
        });
    }
    for &(rva, size, characteristics, module, data_crc) in &added_contribs {
        let (section, offset) = section_of(rva).ok_or("an added section outside every section")?;
        contribs.push(Contrib {
            section,
            offset,
            size,
            characteristics,
            module,
            data_crc,
            reloc_crc: 0,
        });
    }
    // (By section and offset again: moved and added ones, with them.)
    contribs.sort_by_key(|c| (c.section, c.offset));
    // The modules: the last PDB's (their streams kept), the changed ones
    // afresh.
    let mut modules: Vec<(ModuleInfo, Option<Vec<u8>>)> = Vec::new();
    let mut kept: Vec<Option<u32>> = Vec::new();
    let mut globals: Vec<Vec<u8>> = Vec::new();
    let mut fresh_globals: turbonop_hash::Map<usize, usize> = turbonop_hash::Map::default();
    for (i, om) in dbi.modules().iter().enumerate() {
        if Some(i) == removed_module {
            continue;
        }
        if let Some((mut info, stream, g)) = fresh.remove(&i) {
            // (An `Import:` module's is its first thunk's, which a patch, which
            // adds thunks after the others, leaves.)
            info.first = if om.name.starts_with(b"Import:") {
                Contrib::from(&om.header.section_contrib)
            } else {
                first_contribution(&contribs, i)
            };
            info.pdb_path_ni = om.header.pdb_file_path_name_index.get();
            if !g.is_empty() {
                fresh_globals.insert(i, globals.len());
                globals.push(g);
            }
            if stream.is_some() {
                kept.push(None);
            }
            modules.push((info, stream));
            continue;
        }
        let h = om.header;
        let info = ModuleInfo {
            name: om.name.to_vec(),
            obj: om.object_name.to_vec(),
            stream: None,
            sym_bytes: h.sym_byte_size.get(),
            c13_bytes: h.c13_byte_size.get(),
            files: if kept_files.is_some() {
                ModuleFiles::default()
            } else {
                dbi.module_files(i)
                    .map(|v| v.into_iter().collect())
                    .unwrap_or_default()
            },
            // (As the last PDB has it: the link writes no first
            // contribution for some modules, the DLLs' and its own.)
            first: Contrib::from(&h.section_contrib),
            pdb_path_ni: h.pdb_file_path_name_index.get(),
        };
        match om.stream() {
            Some(s) => {
                kept.push(Some(s));
                modules.push((info, Some(Vec::new())));
            }
            None => modules.push((info, None)),
        }
    }
    // (The added objects' modules, after the last PDB's, in order.)
    for i in dbi.modules().len()..dbi.modules().len() + added_modules {
        let Some((mut info, stream, g)) = fresh.remove(&i) else {
            continue;
        };
        info.first = first_contribution(&contribs, i);
        if !g.is_empty() {
            fresh_globals.insert(i, globals.len());
            globals.push(g);
        }
        if stream.is_some() {
            kept.push(None);
        }
        modules.push((info, stream));
    }
    if let Some(gone) = removed_module {
        let lower = |m: u16| {
            if usize::from(m) > gone { m - 1 } else { m }
        };
        contribs.retain(|c| usize::from(c.module) != gone);
        for c in &mut contribs {
            c.module = lower(c.module);
        }
        for (info, _) in &mut modules {
            if info.first.module != NO_MODULE {
                info.first.module = lower(info.first.module);
            }
        }
        fresh_globals = fresh_globals
            .into_iter()
            .map(|(i, b)| (if i > gone { i - 1 } else { i }, b))
            .collect();
    }
    lap("contributions and modules");
    // The section headers, as they were (but the virtual sizes of those
    // that grew into their tails); the EC names too.
    let mut headers = dbi
        .debug_stream(turbonop_pdb_write::dbi::debug_stream::SECTION_HEADERS)
        .and_then(|s| msf.stream(s).ok())
        .map(|d| d.to_vec())
        .unwrap_or_default();
    for h in headers.as_chunks_mut::<40>().0 {
        let rva = u32::from_le_bytes(h[12..16].try_into().expect("4"));
        if let Some(&(_, size)) = patcher.grown.iter().find(|g| g.0 == rva) {
            let size = size.max(crate::patch::span_to_next(&patcher.last.sections, rva));
            h[8..12].copy_from_slice(&size.to_le_bytes());
        }
    }
    let sections: Vec<(u32, u32)> = headers
        .as_chunks::<40>()
        .0
        .iter()
        .map(|h| {
            (
                u32::from_le_bytes(h[36..40].try_into().expect("4")),
                u32::from_le_bytes(h[8..12].try_into().expect("4")),
            )
        })
        .collect();
    let mut ec_names = StringTable::default();
    if let Ok(old_ec) = dbi.ec_names() {
        let mut strings: Vec<(u32, &[u8])> = old_ec.iter().collect();
        strings.sort_unstable_by_key(|s| s.0);
        for (_, s) in strings {
            ec_names.insert(s);
        }
    }
    // The GSI: the changed modules' globals, the publics kept. (Past as
    // many dead bytes as live, made afresh: from every module's globals, the
    // unchanged ones' as the side file keeps them.)
    let st = match read_ahead {
        Some((k, st)) if k == last_key => Some(st),
        _ => crate::incremental::load_gsi(&ilk.side(kind::GSI), last_key),
    }
    .ok_or("the last PDB's GSI state isn't at hand")?;
    // (A module removed: the GSI made afresh, every module's references
    // numbered as they are now.)
    let afresh = !st.worth_updating() || removed_module.is_some();
    lap("the GSI's state read");
    let mut gsi_modules: Vec<GsiModule> = st
        .modules
        .indices()
        .into_iter()
        .map(|(k, index)| (k, index, None))
        .collect();
    let mut module_globals: Vec<crate::incremental::ModuleGlobals> = Vec::new();
    let mut keys = module_keys.clone();
    for (i, (info, _)) in modules.iter().enumerate() {
        let key = keys.next(&info.name, &info.obj);
        if let Some(&b) = fresh_globals.get(&i) {
            gsi_modules.retain(|g| g.0 != key);
            gsi_modules.push((key.clone(), crate::n16(i), Some(Some(b))));
            module_globals.push(crate::incremental::ModuleGlobals {
                key,
                records: globals[b].clone(),
                unchanged: false,
            });
        } else if st.modules.contains_key(&key) {
            module_globals.push(crate::incremental::ModuleGlobals {
                key,
                records: Vec::new(),
                unchanged: true,
            });
        }
    }
    if afresh {
        let kept_now = crate::incremental::load_globals(&ilk.side(kind::GLOBALS), last_key)
            .ok_or("the last PDB's globals aren't at hand")?;
        let mut all: Vec<Vec<u8>> = Vec::new();
        let mut every: Vec<GsiModule> = Vec::new();
        let mut keys = module_keys;
        for (i, (info, _)) in modules.iter().enumerate() {
            let key = keys.next(&info.name, &info.obj);
            // (A kept module's references set to its number now, as when a
            // relink copies it.)
            // (A changed module's too: built with its number before a
            // module was removed.)
            let records = match fresh_globals.get(&i) {
                Some(&b) => {
                    let mut v = globals[b].clone();
                    set_module(&mut v, crate::n16(i));
                    v
                }
                None => {
                    let mut v = kept_now.get(&key).map(<[u8]>::to_vec).unwrap_or_default();
                    set_module(&mut v, crate::n16(i));
                    v
                }
            };
            if !records.is_empty() {
                every.push((key, crate::n16(i), Some(Some(all.len()))));
                all.push(records);
            }
        }
        let publics = publics_moved(
            &last,
            &headers,
            &patcher.moved_symbols,
            &patcher.added_symbols,
            &patcher.removed_names,
        )?;
        let hash = crate::incremental::publics_hash(&publics);
        drop(lookups);
        sort_frames(&mut new_fpo);
        let input = Input {
            machine,
            age: 1,
            signature: time_stamp,
            stripped: false,
            merged,
            modules: modules
                .into_iter()
                .map(|(info, s)| (info, s.map(StreamBytes::from)))
                .collect(),
            contribs,
            sections,
            section_headers: headers,
            publics,
            globals: all,
            names,
            ec_names,
            new_fpo,
            debug_streams: Vec::new(),
            gsi_update: None,
            gsi_built: None,
            file_info: kept_files,
            ahead: None,
            named_streams,
        };
        let updated = turbonop_pdb_write::update(&old, input, &kept)?;
        lap("the update made, the GSI afresh");
        let gsi = updated
            .gsi
            .as_ref()
            .map(|g| gsi_state_of(&g.offsets, g.publics_bytes, &g.globals, &every, hash));
        drop(dbi);
        drop(last);
        drop(old);
        return Ok(BuiltPdb {
            written: PdbOut::Updated(updated),
            file: None,
            warnings,
            hashes: record_hashes,
            module_globals,
            last: Some((last_key, last_known)),
            kept_globals: Some(kept_now),
            gsi,
            gsi_changes: None,
            servers,
        });
    }
    lap("the GSI's modules");
    // (What of the GSI's state changes: the changed modules, and the records
    // kept once they had or have.)
    let touched: Vec<Vec<u8>> = gsi_modules
        .iter()
        .filter(|g| g.2.is_some())
        .map(|g| g.0.clone())
        .collect();
    let mut shared: Vec<crate::identity::Id> = touched
        .iter()
        .filter_map(|k| st.modules.get(k))
        .flat_map(|m| m.shared)
        .collect();
    // (The publics kept, but the moved symbols': all made again, those at
    // their new addresses.)
    let whole = || {
        publics_moved(
            &last,
            &headers,
            &patcher.moved_symbols,
            &patcher.added_symbols,
            &patcher.removed_names,
        )
    };
    let moved_publics = if patcher.moved_symbols.is_empty() && patcher.removed_names.is_empty() {
        None
    } else if patcher.removed_names.is_empty() {
        Some(publics_delta(
            &headers,
            &patcher.moved_symbols,
            &patcher.added_symbols,
        )?)
    } else {
        Some(PublicsChange::Whole(whole()?))
    };
    lap(&format!(
        "the publics moved ({} moved, {} added, {} removed)",
        patcher.moved_symbols.len(),
        patcher.added_symbols.len(),
        patcher.removed_names.len()
    ));
    let (gsi_update, gsi_state) = update_gsi(
        st,
        moved_publics,
        &whole,
        &globals,
        &gsi_modules,
        &old,
        timing,
    )?;
    shared.extend(
        touched
            .iter()
            .filter_map(|k| gsi_state.modules.get(k))
            .flat_map(|m| m.shared),
    );
    shared.sort_unstable();
    shared.dedup();
    drop(lookups);
    lap("the GSI updated");
    sort_frames(&mut new_fpo);
    let input = Input {
        machine,
        age: 1,
        signature: time_stamp,
        stripped: false,
        merged,
        modules: modules
            .into_iter()
            .map(|(info, s)| (info, s.map(StreamBytes::from)))
            .collect(),
        contribs,
        sections,
        section_headers: headers,
        publics: Vec::new(),
        globals: Vec::new(),
        names,
        ec_names,
        new_fpo,
        debug_streams: Vec::new(),
        gsi_update: Some(gsi_update),
        gsi_built: None,
        file_info: kept_files,
        ahead: None,
        named_streams,
    };
    let updated = turbonop_pdb_write::update(&old, input, &kept)?;
    lap("the update made");
    let kept_globals = crate::incremental::load_globals(&ilk.side(kind::GLOBALS), last_key);
    lap("the kept globals read");
    drop(dbi);
    drop(last);
    drop(old);
    lap("the last PDB given up");
    Ok(BuiltPdb {
        written: PdbOut::Updated(updated),
        file: None,
        warnings,
        hashes: record_hashes,
        module_globals,
        last: Some((last_key, last_known)),
        kept_globals,
        gsi: Some(gsi_state),
        gsi_changes: Some((touched, shared)),
        servers,
    })
}

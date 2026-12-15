//! `/DEBUG`: the PDB, from the objects' debug information (`.debug$S`
//! symbols and lines, `.debug$T` types, type servers' PDBs for `/Zi`,
//! precompiled headers' `.debug$P` for `/Yu`), the image's layout, and its
//! public symbols. Each object's debug sections are relocated and its
//! module built on its own core; the types are merged on every core
//! (`turbonop_pdb_write::merge`).

mod contributions;
pub mod gsi_changes;
mod import_modules;
pub mod linker_modules;
pub mod modules;
mod numbering;
mod object_modules;
pub mod publics;
mod roots;
mod source_lines;
mod type_servers;
pub mod types;

use crate::diagnostic::{Code, Diagnostic};
use crate::ilk::{Ilk, kind};
use crate::index::{FileId, List, SectionId, UnitId};
use crate::layout::Layout;
use crate::pdb_units::{Unit, Units};
use crate::resolve::{FileKind, Resolved};
use crate::write::{Image, Patch, PatchList};
use contributions::Contributors;
use gsi_changes::{PublicsChange, update_gsi};
use import_modules::ImportModules;
use linker_modules::{compressed_map, linker_symbols, section_headers};
use modules::{ObjectDebug, first_contribution, object_debug, patches_given_back, sort_frames};
use numbering::{ModuleKey, ObjectModules};
use object_modules::{Builder, Gathered, Gatherer};
use publics::{gsi_state_of, image_publics};
use roots::Roots;
use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use turbonop_pdb_write::dbi::{ModuleInfo, debug_stream};
use turbonop_pdb_write::merge::IndexMap;
use turbonop_pdb_write::{Input, StringTable, merge};
use types::{TypeLookups, TypeWork, Types};

/// The PDB's path: `/PDB`, or the output's with `.pdb`.
pub fn pdb_path(r: &Resolved, out: &Path) -> PathBuf {
    r.config
        .pdb
        .clone()
        .unwrap_or_else(|| out.with_extension("pdb"))
}

/// The path the image names: `/PDBALTPATH` (with `%_PDB%` and `%_EXT%`
/// expanded), or the PDB's absolute path.
pub fn image_pdb_name(r: &Resolved, pdb: &Path) -> Vec<u8> {
    let abs = std::path::absolute(pdb).unwrap_or_else(|_| pdb.to_path_buf());
    match &r.config.pdb_alt_path {
        Some(alt) => {
            let file = pdb
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let ext = pdb
                .extension()
                .map(|n| format!(".{}", n.to_string_lossy()))
                .unwrap_or_default();
            alt.replace("%_PDB%", &file)
                .replace("%_EXT%", &ext)
                .into_bytes()
        }
        None => abs.to_string_lossy().into_owned().into_bytes(),
    }
}

/// A PDB built: the file, warnings, and its type and id records' hashes
/// (for the next incremental link's merge; empty but in the incremental
/// layout).
pub struct BuiltPdb {
    pub written: PdbOut,
    /// The file its streams were written into as they were made, if they
    /// were (see [`turbonop_pdb_write::Ahead`]): the rest to be written
    /// into it ([`turbonop_pdb_write::Written::write_rest`]), then it
    /// finished.
    pub file: Option<Arc<crate::output::GrowingWriter>>,
    pub warnings: Vec<Diagnostic>,
    /// The type and id records' hashes (the incremental layout's).
    pub hashes: [Vec<u128>; 2],
    /// Each module's globals, by its key (name, NUL, object name): the
    /// incremental layout's, for a relink that copies the module.
    pub module_globals: Vec<crate::incremental::ModuleGlobals>,
    /// The last PDB, if this one is it updated, and how many type and id
    /// records it had (for the side files: appended to).
    pub last: Option<(crate::incremental::PdbKey, [u32; 2])>,
    /// The last link's modules' globals (see [`BuiltPdb::module_globals`]).
    pub kept_globals: Option<crate::incremental::KeptGlobals>,
    /// Where the globals and publics are in the PDB (the incremental
    /// layout's, for the next link's update).
    pub gsi: Option<crate::incremental::GsiState>,
    /// A patch's: the modules and the records kept once whose GSI state it
    /// changed (written as changes to the last).
    pub gsi_changes: Option<(Vec<Vec<u8>>, Vec<crate::identity::ContentHash>)>,
    /// A patch's type servers' hashes and indices, by path, to keep beside
    /// the PDB once it is written (`<pdb>.tsh`).
    pub servers: Vec<(String, crate::incremental::ServerHashes)>,
}

/// A PDB's bytes: a whole file, or an in-place update of the last one.
pub enum PdbOut {
    /// A whole file.
    Whole(Box<turbonop_pdb_write::Written>),
    /// The last link's PDB's update (an incremental relink's).
    Updated(turbonop_pdb_write::Updated),
}

/// The GUID and age of the PDB at `path`, if there is one there to read.
fn previous_identity(path: &Path) -> Option<([u8; 16], u32)> {
    let map = turbonop_mmap::Mmap::open(path).ok()?;
    let pdb = turbonop_pdb::Pdb::parse(&map).ok()?;
    let info = pdb.info();
    Some((info.guid(), info.age()))
}

/// Builds the PDB for the image `image` (laid out as `l`), its types begun
/// (`work`, [`types`]). Returns the file, its GUID and age, and warnings;
/// or what is wrong, the warnings before it and the error that ends the link.
pub fn build(
    r: &Resolved,
    l: &Layout,
    image: &Image<'_>,
    pdb_path: &Path,
    work: TypeWork,
    read_ahead: Option<(crate::incremental::PdbKey, crate::incremental::GsiState)>,
    ilk: Option<&Arc<Ilk>>,
) -> Result<BuiltPdb, Vec<Diagnostic>> {
    let not_made = |e: String| {
        let message = format!("program database '{}': {e}", pdb_path.display());
        vec![Diagnostic::error(Code::CANNOT_WRITE_PDB, message)]
    };
    // (Larger than a PDB of its block size may be: link.exe's LNK1140.)
    let too_large = |e: turbonop_pdb_write::msf::TooLarge| {
        let message = format!(
            "program database '{}' too large: {}",
            pdb_path.display(),
            e.0
        );
        vec![Diagnostic::error(Code::PDB_TOO_LARGE, message)]
    };
    let TypeWork {
        types,
        prepared,
        mut warnings,
        last: last_pdb,
        copied,
        servers: _,
        pch_users: _,
        pch_fixed: _,
        sources: pdb_sources,
    } = work;
    // (The last PDB's modules, by key, for those copied.)
    let last_parsed = last_pdb
        .as_deref()
        .and_then(|d| turbonop_pdb::Pdb::parse(d).ok());
    let last_dbi = last_parsed.as_ref().and_then(|p| p.dbi().ok());
    let last_names = last_parsed.as_ref().and_then(|p| p.names().ok());
    let last_modules: turbonop_hash::Map<(&[u8], &[u8]), &turbonop_pdb::dbi::Module<'_>> = last_dbi
        .iter()
        .flat_map(turbonop_pdb::DbiStream::modules)
        .map(|m| ((m.name, m.object_name), m))
        .collect();
    // (A whole PDB's streams written into its file as they're made: not
    // held until all are. Where the file can't be made so, held.)
    let file = last_pdb
        .is_none()
        .then(|| {
            crate::output::GrowingWriter::create(pdb_path)
                .ok()
                .map(Arc::new)
        })
        .flatten();
    let mut ahead = file.as_ref().and_then(|f| {
        let sink: Arc<dyn turbonop_pdb_write::Sink> = f.clone();
        turbonop_pdb_write::Ahead::new(sink, r.config.pdb_page_size)
    });
    let file = file.filter(|_| ahead.is_some());
    let source_count = prepared.source_count();
    // What each object's module is made of, in their order: a file each, but
    // for the object generated for /GL objects. (By index, for work split by
    // size as threads finish theirs. What follows is each unit's.)
    let units = Units::of(r);
    let each: Vec<UnitId> = units.list.places().collect();
    // The publics, and (but for an update of the last PDB's GSI) their
    // part of the GSI, made on a thread of their own while the rest is.
    let incremental = r.config.incremental_layout();
    let Some(publics) = image_publics(r, l, image, &mut warnings) else {
        return Err(warnings);
    };
    let publics_hash = incremental.then(|| crate::incremental::publics_hash(&publics));
    let (publics, publics_made) = if ilk.is_none() || last_pdb.is_none() {
        let made = turbonop_par::aside(move || turbonop_pdb_write::gsi::publics_made(publics));
        (Vec::new(), Some(made))
    } else {
        (publics, None)
    };
    // (Each module copied from the last PDB: its module there, and its
    // stream, as [`copyable`] decided before the merge. Decided once: a
    // copied module's debug sections aren't relocated.)
    // (Each object's module's key: its name and object name. Objects of
    // one key are one module, as link.exe makes them: an import library's
    // descriptor objects, say.)
    let keys: List<UnitId, Option<ModuleKey>> =
        turbonop_par::map_balanced(units.list.as_slice(), 64, Unit::module_key).into();
    let copy_from = turbonop_par::map_balanced(&each, 16, |&u| {
        if !copied.get(units.list[u].place).copied().unwrap_or(false) {
            return None;
        }
        let (name, obj) = keys[u].as_ref()?;
        let &module = last_modules.get(&(&name[..], &obj[..]))?;
        let stream = last_parsed.as_ref()?.module_stream(module).ok()??;
        Some((module, stream))
    });
    let copy_from = List::from(copy_from);
    let timing = r.config.time_detail;
    let mut last = std::time::Instant::now();
    let mut lap = |what: &str| {
        if timing {
            crate::tell(&format!(
                "pdb: {what}: {:.1} ms",
                last.elapsed().as_secs_f64() * 1000.0
            ));
        }
        last = std::time::Instant::now();
    };
    // (The patches that relocate object `f`'s section `s`.)
    let patches_into = |f: FileId, s: SectionId, patches: &mut Vec<Patch>| {
        let first = patches.len();
        image.relocation_patches_into(f, s, patches);
        // (Checked, in a debug build: the patches relocate it as
        // `relocated` does.)
        if cfg!(debug_assertions)
            && let FileKind::Object { object, .. } = &r.files[f].kind
        {
            let mut patched = object.sections[s].data(object).to_vec();
            PatchList(&patches[first..]).apply(0, &mut patched);
            assert_eq!(patched, image.relocated(f, s));
        }
    };
    // 1. Each object's debug sections (their patches made as each module
    // is built), in parallel.
    let debug = turbonop_par::map_balanced(&each, 1, |&u| {
        let unit = &units.list[u];
        let FileKind::Object { object, .. } = &unit.file.kind else {
            return None;
        };
        let file = unit.place;
        let chunks = &l.section_chunks[file];
        if copy_from[u].is_some() {
            return None;
        }
        if matches!(types[u], Types::Lost) {
            return Some(ObjectDebug::default());
        }
        Some(object_debug(
            object,
            unit.sections(object),
            &|s| chunks.get(s).copied().flatten().is_some(),
            &|s, patches| {
                patches_into(file, s, patches);
                Cow::Borrowed(object.sections[s].data(object))
            },
            Some(file),
        ))
    });
    let mut debug: List<UnitId, Option<ObjectDebug>> = debug.into();

    lap("relocate debug sections");
    let fpo = fpo_records(&debug);
    // 2. The modules' numbers.
    let lead = numbering::leads(&keys, &types, &debug);
    numbering::merge_debug(&mut debug, &lead);
    let objects = match ObjectModules::number(r, l, &units, &keys, lead) {
        Ok(objects) => objects,
        Err(e) => {
            warnings.push(e);
            return Err(warnings);
        }
    };
    // 3. The types, merged: only what the image's symbols refer to kept.
    let roots = |maps: &[IndexMap], claim: &merge::Claim| {
        let roots = Roots {
            l,
            units: &units.list,
            types: &types,
            debug: &debug,
        };
        roots.claimed(maps, claim)
    };
    // (In the incremental layout, nothing is pruned: every record is kept,
    // so that each keeps its index from one link to the next.)
    // (What the steps before left free (the merge's numbering's tables)
    // given back to the system: the link's peak, its records made next,
    // not on top of it.)
    if let Some(&give_back) = crate::GIVE_BACK_FREED.get() {
        turbonop_par::on_every_thread_soon(give_back);
    }
    lap("freed memory given back");
    // (The types' records, in a whole PDB written into its file as they
    // are made, not held: 2.2 GB on chrome.dll.)
    let merged = if incremental {
        prepared.finish_all()
    } else if let Some(a) = ahead.as_mut() {
        prepared.finish_claiming_into(roots, &a.records_out())
    } else {
        prepared.finish_claiming(roots)
    };
    let mut merged = match merged {
        Ok(merged) => merged,
        Err(e) => {
            warnings.extend(too_large(e));
            return Err(warnings);
        }
    };
    lap("merge");
    // (Each record's hash, for the next incremental link's merge; else
    // given back now, not held to the end: 0.33 GB on chrome.dll.)
    let record_hashes = if incremental {
        std::mem::take(&mut merged.hashes)
    } else {
        merged.hashes = Default::default();
        Default::default()
    };
    warn_of_missing_types(&merged.maps, &types, &units.list, &mut warnings);
    let mut names = names_after(last_names.as_ref());
    // (Not in the incremental layout: appended after the ids each link, they
    // would take the next link's new ids' places. Its source lines are left
    // out for now, as link.exe defers an incremental link's.)
    if !incremental {
        let source_module = objects.of_sources(&types, source_count);
        source_lines::add(&mut merged, &mut names, &source_module);
    }
    // (Appended to the last PDB's: the records it has aren't in `merged`,
    // but read from it, one by one, when wanted.)
    let merged_known = merged.known;
    let last_msf = last_pdb
        .as_deref()
        .filter(|_| merged_known != [0, 0])
        .and_then(|d| turbonop_pdb::Msf::parse(d).ok());
    let lookups = TypeLookups::new(&mut merged, last_msf.as_ref());
    // (The type and id records read no more (what the modules look up in
    // them taken above): written into the file now, first, on a thread of
    // their own, and given back, while the modules and the rest are made.)
    if let Some(a) = ahead.as_mut() {
        a.write_types(&mut merged);
    }

    // (The last link's PDB, and its modules' globals, if they are its.)
    let last_key = last_parsed.as_ref().map(|p| crate::incremental::PdbKey {
        guid: p.info().guid(),
        age: p.info().age(),
    });
    let last_globals = last_key
        .zip(ilk)
        .and_then(|(k, i)| crate::incremental::load_globals(&i.side(kind::GLOBALS), k));
    // (The last PDB's globals and publics, where they are in it: if worth
    // it, updated rather than made afresh.)
    // (Read ahead while the image was laid out, if it was.)
    let last_gsi = last_key
        .filter(|_| last_globals.is_some())
        .and_then(|k| match read_ahead {
            Some((key, g)) if key == k => Some(g),
            _ => crate::incremental::load_gsi(&ilk?.side(kind::GSI), k),
        })
        .filter(crate::incremental::GsiState::worth_updating);
    lap("the last GSI's state read");
    // 4. Each object's module.
    let builder = Builder {
        units: &units.list,
        modules: &objects,
        types: &types,
        maps: &merged.maps,
        debug: &debug,
        lookups: &lookups,
        patches_into: &patches_into,
        copy_from: &copy_from,
        last_globals: last_globals.as_ref(),
        last_gsi: last_gsi.as_ref(),
        last_names: last_names.as_ref(),
    };
    let gatherer = Gatherer {
        r,
        l,
        keys,
        names: &mut names,
        ahead: ahead.as_mut(),
        warnings: &mut warnings,
    };
    let Some(gathered) = gatherer.gather(&builder) else {
        return Err(warnings);
    };
    let Gathered {
        modules,
        module_globals,
        mut new_fpo,
        kept,
        mut globals,
        gsi_modules,
        unknown,
    } = gathered;
    patches_given_back();
    lap("modules");
    // (The GSI made on a thread of its own from here, while the rest is:
    // its publics' part made already, or being made. The globals given
    // back with it.)
    let gsi_thread = publics_made.map(|made| {
        let globals = std::mem::take(&mut globals);
        turbonop_par::aside(move || {
            let made = made.join().unwrap_or_else(|e| std::panic::resume_unwind(e));
            let built = turbonop_pdb_write::gsi::build_with(made, &globals);
            (built, globals)
        })
    });
    // (The modules' buffers, written, given back to the system: the
    // streams' last parts are made next, not on top of them.)
    if let Some(&give_back) = crate::GIVE_BACK_FREED.get() {
        turbonop_par::on_every_thread_soon(give_back);
    }
    lap("freed memory given back again");
    let mut modules = object_modules::finished(modules);
    for k in unknown {
        warnings.push(Diagnostic::warning(
            Code::PDB_NOT_FOUND,
            format!(
                "symbol records of kind {k:#06x} kept as they were \
                 (their index fields, if any, aren't renumbered)"
            ),
        ));
    }

    lap("  names: modules' files");
    // 5. Each imported DLL's modules.
    let imports = ImportModules::number(r, l, &objects.of_file, modules.len());
    let (import_modules, first_thunks) = imports.make(image);
    modules.extend(import_modules);

    lap("  names: DLL modules");
    // 6. Section contributions, by section and offset; each module's first.
    let contributors = Contributors {
        r,
        l,
        objects: &objects,
        imports: &imports,
    };
    let contribs = contributors.list();
    contributions::set_first(&mut modules, &contribs, &first_thunks);

    lap("  names: contributions");
    // 7. `* Linker *`.
    let mut linker = linker_symbols(r, l, image, pdb_path, &contribs);
    // The `/NATVIS` and `/SOURCELINK` files: `* Linker *`'s source files,
    // and the PDB's named streams.
    let crate::pdb_sources::Added {
        files: linker_files,
        streams: named_streams,
    } = crate::pdb_sources::add(&pdb_sources, &mut linker, &mut names, image.time_stamp());
    let mut ec_names = StringTable::default();
    let pdb_abs = std::path::absolute(pdb_path).unwrap_or_else(|_| pdb_path.to_path_buf());
    let linker_info = ModuleInfo {
        name: b"* Linker *".to_vec(),
        obj: Vec::new(),
        sym_bytes: linker.sym_bytes(),
        c13_bytes: linker.c13_bytes(),
        files: linker_files.into(),
        first: first_contribution(&contribs, imports.linker()),
        pdb_path_ni: ec_names.insert(pdb_abs.to_string_lossy().as_bytes()),
        ..ModuleInfo::default()
    };
    modules.push((linker_info, Some(linker.finish().into())));

    lap("names, DLL modules, contributions, linker module");

    // 8. The section headers, as the image's.
    let (headers, sections) = section_headers(l);

    // The globals and publics: as changes to the last PDB's, if its GSI
    // state is at hand; else made afresh (and their state worked out from
    // where they land, below).
    let (gsi_update, gsi_state, publics, globals) = match (last_gsi, &last_pdb) {
        (Some(st), Some(old)) => {
            lap("publics");
            let (u, st) = update_gsi(
                st,
                Some(PublicsChange::Whole(publics)),
                &|| unreachable!("all the publics are given"),
                &globals,
                &gsi_modules,
                old,
                false,
            )
            .map_err(not_made)?;
            lap("the GSI updated");
            (Some(u), Some(st), Vec::new(), Vec::new())
        }
        _ => (None, None, publics, globals),
    };
    let debug_streams = debug_streams(r, image, &fpo);
    // (`/PDBINJECT:MAPFILE`: the map, as `/MAP` writes it, compressed.)
    // (After those of `/NATVIS` and `/SOURCELINK`.)
    let mut named_streams = named_streams;
    if r.config.pdb_inject_map {
        let path = crate::output_paths::output_path(&r.config).unwrap_or_default();
        let text = image.map_stamped(image.time_stamp(), &path);
        named_streams.push(("/CompressedMapFile".to_owned(), compressed_map(&text)));
    }
    lap("the debug streams");
    let (gsi_built, globals) = match gsi_thread {
        Some(t) => {
            let (built, globals) = t.join().unwrap_or_else(|e| std::panic::resume_unwind(e));
            (Some(built), globals)
        }
        None => (None, globals),
    };
    lap("waited for the GSI");
    // A PDB written whole over one already there is that one's next age,
    // as link.exe writes it: its age and one, and its GUID (but with
    // /Brepro, whose hash gives the GUID).
    let previous = if last_pdb.is_none() {
        previous_identity(pdb_path)
    } else {
        None
    };
    sort_frames(&mut new_fpo);
    let input = Input {
        machine: r
            .config
            .machine
            .unwrap_or(crate::config::Machine::DEFAULT)
            .coff()
            .0,
        age: previous.map_or(1, |(_, age)| age.saturating_add(1)),
        signature: image.time_stamp(),
        stripped: false,
        merged,
        modules,
        contribs,
        sections,
        section_headers: headers,
        publics,
        gsi_built,
        globals,
        names,
        ec_names,
        new_fpo,
        debug_streams,
        named_streams,
        gsi_update,
        file_info: None,
        ahead,
    };
    lap("publics, headers");
    let written = match &last_pdb {
        Some(old) => {
            PdbOut::Updated(turbonop_pdb_write::update(old, input, &kept).map_err(|e| {
                // (It may not fit: the next link writes one afresh,
                // not this one's update again.)
                if let Some(i) = ilk {
                    let _ = i.begin();
                }
                match e {
                    turbonop_pdb_write::UpdateFailed::TooLarge(e) => too_large(e),
                    turbonop_pdb_write::UpdateFailed::Other(e) => not_made(e),
                }
            })?)
        }
        None => {
            let mut whole =
                turbonop_pdb_write::write(input, r.config.pdb_page_size).map_err(too_large)?;
            if !r.config.repro
                && let Some((guid, _)) = previous
            {
                whole.set_guid(guid);
            }
            PdbOut::Whole(Box::new(whole))
        }
    };
    let last = match &written {
        PdbOut::Updated(_) => last_key.map(|k| (k, merged_known)),
        PdbOut::Whole(_) => None,
    };
    // (The GSI's state for the next link: the update's, or where a whole
    // write put the records.)
    let gsi_state = match (&written, gsi_state, publics_hash) {
        (_, Some(st), _) => Some(st),
        (PdbOut::Whole(w), None, Some(h)) => {
            let (offsets, publics_bytes) = w.global_offsets();
            Some(gsi_state_of(
                offsets,
                publics_bytes,
                w.globals(),
                &gsi_modules,
                h,
            ))
        }
        (PdbOut::Updated(u), None, Some(h)) => u
            .gsi
            .as_ref()
            .map(|g| gsi_state_of(&g.offsets, g.publics_bytes, &g.globals, &gsi_modules, h)),
        _ => None,
    };
    // (The kept globals given up here, at once with the image's writing,
    // unless the side file is to be written whole, with them.)
    let kept_globals = last_globals.filter(|k| {
        !ilk.is_some_and(|i| {
            crate::incremental::globals_append_fits(
                &i.side(kind::GLOBALS),
                &module_globals,
                Some(k),
            )
        })
    });
    drop(last_parsed);
    drop(last_pdb);
    lap("streams and MSF");

    Ok(BuiltPdb {
        written,
        file,
        warnings,
        hashes: record_hashes,
        module_globals,
        last,
        kept_globals,
        gsi: gsi_state,
        gsi_changes: None,
        servers: Vec::new(),
    })
}

/// Warns of each type source whose types couldn't be had (its map's error). (A
/// type server's: by the first object that uses it.)
fn warn_of_missing_types(
    maps: &[IndexMap],
    types: &List<UnitId, Types>,
    units: &List<UnitId, Unit<'_>>,
    warnings: &mut Vec<Diagnostic>,
) {
    for (i, m) in maps.iter().enumerate() {
        if let Some(e) = &m.error {
            let warning = Diagnostic::warning(
                Code::PDB_NOT_FOUND,
                format!("{e}; its types are not in the PDB"),
            );
            let object = types
                .enumerate()
                .find(|(_, t)| matches!(t, Types::Source(s) | Types::Server(s) if *s == i));
            warnings.push(match object {
                Some((u, _)) => warning.about(units[u].name()),
                None => warning,
            });
        }
    }
}

/// The DBI's optional debug streams: the FPO records `fpo`, if any; and
/// `/DEBUGTYPE`'s copies of the image's tables: its relocations, its function
/// table and unwind information.
fn debug_streams(r: &Resolved, image: &Image<'_>, fpo: &[[u8; 16]]) -> Vec<(usize, Vec<u8>)> {
    let mut streams = Vec::new();
    if !fpo.is_empty() {
        streams.push((debug_stream::FPO, fpo.concat()));
    }
    if r.config.debug_fixup {
        streams.push((debug_stream::FIXUP, image.fixups()));
    }
    if r.config.debug_pdata {
        let (pdata, xdata) = image.debug_pdata();
        streams.push((debug_stream::XDATA, xdata));
        streams.push((debug_stream::PDATA, pdata));
    }
    streams
}

/// The objects' FPO records (x86's `.debug$F`), in order of their RVA, as
/// link.exe writes the DBI's FPO stream.
fn fpo_records(debug: &List<UnitId, Option<ObjectDebug>>) -> Vec<[u8; 16]> {
    let mut fpo: Vec<[u8; 16]> = debug
        .iter()
        .flatten()
        .flat_map(|d| d.fpo.as_chunks::<16>().0.iter().copied())
        .collect();
    fpo.sort_by_key(|r| u32::from_le_bytes(r[0..4].try_into().expect("4")));
    fpo
}

/// A `/names` table with the strings of the last PDB's first, if there is one
/// (in the incremental layout), at their offsets: it only grows, so that what
/// holds an offset into it keeps it.
fn names_after(last: Option<&turbonop_pdb::names::StringTable<'_>>) -> StringTable {
    let mut names = StringTable::default();
    if let Some(old) = last {
        let mut strings: Vec<(u32, &[u8])> = old.iter().collect();
        strings.sort_unstable_by_key(|s| s.0);
        for (_, s) in strings {
            names.insert(s);
        }
    }
    names
}

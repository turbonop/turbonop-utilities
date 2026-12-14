//! `/DEBUG`: the PDB, from the objects' debug information (`.debug$S`
//! symbols and lines, `.debug$T` types, type servers' PDBs for `/Zi`,
//! precompiled headers' `.debug$P` for `/Yu`), the image's layout, and its
//! public symbols. Each object's debug sections are relocated and its
//! module built on its own core; the types are merged on every core
//! (`turbonop_pdb_write::merge`).

pub mod gsi_changes;
pub mod linker_modules;
pub mod modules;
pub mod publics;
mod type_servers;
pub mod types;

use crate::diagnostic::{Code, Diagnostic};
use crate::ilk::{Ilk, kind};
use crate::layout::{ChunkKind, Layout};
use crate::link_exe;
use crate::object::{Selection, scn};
use crate::paths::full_path;
use crate::pdb_units::{Unit, Units};
use crate::resolve::{FileKind, IdataPiece, Resolved};
use crate::subsections::Subsections;
use crate::write::{Image, Patch, PatchList};
use gsi_changes::{PublicsChange, update_gsi};
use linker_modules::{
    DELAY_NAME_CHARACTERISTICS, IMPORT_NAME_CHARACTERISTICS, THUNK_CHARACTERISTICS, aligned,
    compile3, compressed_map, environment_block, export_object_module, import_symbols, objname,
    options_given, section_record, thunk_name, thunk_symbols,
};
use modules::{
    Built, MODULE_BATCH, ModuleKeys, ModuleStreamDone, ModuleWriter, NO_MODULE, ObjectDebug,
    PATCHES, REFS, damaged_debug_info, data_crcs, finish_module, first_contribution, globals_key,
    index_refs, kept_debug, module_built, object_debug, patches_given_back, set_module,
    sort_frames, too_many_modules,
};
use publics::{GsiModule, gsi_state_of, image_publics};
use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use turbonop_codeview::lines::subsection;
use turbonop_codeview::symbols::{cpu, kind as symbol_kind};
use turbonop_pdb_write::dbi::{Contrib, ModuleInfo, debug_stream};
use turbonop_pdb_write::merge::IndexMap;
use turbonop_pdb_write::module::ModuleStream;
use turbonop_pdb_write::{Input, StreamBytes, StringTable, merge};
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
    pub gsi_changes: Option<(Vec<Vec<u8>>, Vec<crate::identity::Id>)>,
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
    let last_modules: turbonop_hash::Map<(Vec<u8>, Vec<u8>), usize> = last_dbi
        .as_ref()
        .map(|d| {
            d.modules()
                .iter()
                .enumerate()
                .map(|(i, m)| ((m.name.to_vec(), m.object_name.to_vec()), i))
                .collect()
        })
        .unwrap_or_default();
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
    // size as threads finish theirs. What follows is each unit's, but for
    // `module_of`, each file's.)
    let Units {
        list: units,
        before_exports,
        of_generated,
    } = Units::of(r);
    let n = units.len();
    let files: Vec<usize> = (0..n).collect();
    // The publics, and (but for an update of the last PDB's GSI) their
    // part of the GSI, made on a thread of their own while the rest is.
    let incremental = r.config.incremental_layout();
    let Some(publics) = image_publics(r, l, image, &mut warnings) else {
        return Err(warnings);
    };
    let publics_hash = incremental.then(|| crate::incremental::publics_hash(&publics));
    let (publics, publics_made) = if ilk.is_none() || last_pdb.is_none() {
        let made = std::thread::spawn(move || turbonop_pdb_write::gsi::publics_made(publics));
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
    let mut keys: Vec<Option<(Vec<u8>, Vec<u8>)>> =
        turbonop_par::map_balanced(&units, 64, Unit::module_key);
    let mut module_keys = ModuleKeys::of(
        keys.iter()
            .flatten()
            .map(|(name, obj)| (name.as_slice(), obj.as_slice())),
    );
    let copy_from = turbonop_par::map_balanced(&files, 16, |&f| {
        if !copied.get(units[f].index).copied().unwrap_or(false) {
            return None;
        }
        let p = last_parsed.as_ref()?;
        let &old = last_modules.get(keys[f].as_ref()?)?;
        let om = last_dbi.as_ref()?.modules().get(old)?;
        Some((om, p.module_stream(om).ok()??))
    });
    let timing = r.config.time_detail;
    let mut last = std::time::Instant::now();
    let mut lap = |what: &str| {
        if timing {
            eprintln!(
                "pdb: {what}: {:.1} ms",
                last.elapsed().as_secs_f64() * 1000.0
            );
        }
        last = std::time::Instant::now();
    };
    // (The patches that relocate object `f`'s section `s`.)
    let patches_into = |f: u32, s: u32, patches: &mut Vec<Patch>| {
        let first = patches.len();
        image.relocation_patches_into(f, s, patches);
        // (Checked, in a debug build: the patches relocate it as
        // `relocated` does.)
        if cfg!(debug_assertions)
            && let FileKind::Object { object, .. } = &r.files[f as usize].kind
        {
            let mut patched = object.sections[s as usize].data(object).to_vec();
            PatchList(&patches[first..]).apply(0, &mut patched);
            assert_eq!(patched, image.relocated(f, s));
        }
    };
    // 1. Each object's debug sections (their patches made as each module
    // is built), in parallel.
    let debug: Vec<Option<ObjectDebug>> = turbonop_par::map_balanced(&files, 1, |&f| {
        let unit = &units[f];
        let FileKind::Object { object, .. } = &unit.file.kind else {
            return None;
        };
        let file = crate::n32(unit.index);
        let chunks = &l.section_chunks[unit.index];
        if copy_from[f].is_some() {
            return None;
        }
        if matches!(types[f], Types::Lost) {
            return Some(ObjectDebug::default());
        }
        Some(object_debug(
            object,
            unit.sections(object),
            &|s| chunks.get(s).is_some_and(|&c| c != u32::MAX),
            &|s, patches| {
                patches_into(file, crate::n32(s), patches);
                Cow::Borrowed(object.sections[s].data(object))
            },
            Some(file),
        ))
    });

    lap("relocate debug sections");
    // (The objects' FPO records (x86's `.debug$F`), in order of their RVA,
    // as link.exe writes the DBI's FPO stream.)
    let mut fpo: Vec<[u8; 16]> = debug
        .iter()
        .flatten()
        .flat_map(|d| d.fpo.as_chunks::<16>().0.iter().copied())
        .collect();
    fpo.sort_by_key(|r| u32::from_le_bytes(r[0..4].try_into().expect("4")));
    // Modules: one per object (ids from 0), but one for the objects of one
    // name and object name (link.exe's: an import library's descriptor,
    // null descriptor and null thunk objects, its module where the first
    // was loaded, their symbols one after another); then each DLL's (its
    // import descriptor's, if no object made it) and its imports', then
    // `* Linker *`. (Merged only where the later objects bring symbols
    // alone, and the same types: else each is a module of its own.)
    let lead: Vec<usize> = {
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
        let mut first: turbonop_hash::Map<&(Vec<u8>, Vec<u8>), usize> =
            turbonop_hash::Map::default();
        (0..n)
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
    };
    // (The export object's module too, where link.exe loads the object: if
    // the image exports anything.)
    let mut export_module = None;
    let module_of_unit: Vec<Option<u16>> = {
        // (The objects', the export object's, and the DLLs' and the
        // linker's: two for each DLL at most, and one.)
        let objects = (0..n).filter(|&f| keys[f].is_some() && lead[f] == f);
        if let Some(e) = too_many_modules(objects.count() + 1 + 2 * l.dlls.len() + 1) {
            warnings.push(e);
            return Err(warnings);
        }
        let mut next = 0u16;
        let mut ids: Vec<Option<u16>> = vec![None; n];
        let exports = l.exports.is_some()
            && l.chunks
                .iter()
                .any(|c| c.kind == ChunkKind::Exports && c.size != 0);
        for f in 0..=n {
            if f == before_exports && exports {
                export_module = Some(next);
                next = next.saturating_add(1);
            }
            if f == n {
                break;
            }
            if keys[f].is_none() {
                continue;
            }
            ids[f] = if lead[f] == f {
                let m = next;
                next = next.saturating_add(1);
                Some(m)
            } else {
                ids[lead[f]]
            };
        }
        ids
    };
    // (Each file's: the generated object's, what no one /GL object gave's;
    // each of its sections' own, below.)
    let mut module_of: Vec<Option<u16>> = vec![None; r.files.len()];
    for (unit, &module) in units.iter().zip(&module_of_unit) {
        module_of[unit.index] = module;
    }
    let module_of_section = |f: u32, s: u32| -> Option<u16> {
        if !of_generated.is_empty() && r.files[f as usize].name == crate::resolve::LTCG_FILE {
            return module_of_unit[*of_generated.get(s as usize)? as usize];
        }
        module_of[f as usize]
    };
    // (Each merged module's lead's debug information: its own, then its
    // other objects', in order.)
    let mut debug = debug;
    for f in 0..n {
        let a = lead[f];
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
    // The merge keeps only what the image's symbols refer to (as link.exe
    // prunes): the indices each object's symbols and inlinee lines hold,
    // found on every core once the sources' maps exist.
    // (And, as link.exe keeps them, the types of what /OPT:REF or /OPT:ICF
    // left out: the symbols of a COMDAT that won but isn't in the image
    // name types the PDB keeps, though its symbols aren't in its module.)
    // (Each index claimed as it's found: only its first finding kept.)
    let roots = |maps: &[IndexMap], claim: &merge::Claim| -> Vec<Vec<(bool, u32)>> {
        let none = IndexMap::default();
        // (A list for each few files, not each file; threads take them as
        // they finish.)
        let batches: Vec<&[usize]> = files.chunks(8).collect();
        turbonop_par::map_balanced(&batches, 1, |batch| {
            let mut claimed = Vec::new();
            for &f in *batch {
                let Some(d) = debug[f].as_ref() else {
                    continue;
                };
                let mut found = |ti: u32, id: bool| claimed.extend(claim.claim(ti, id));
                let map = match types[f] {
                    Types::Source(s) | Types::Server(s) => &maps[s],
                    Types::None | Types::Lost => &none,
                };
                // (A record's index fields: room kept on each thread, file to
                // file.)
                let mut refs = REFS.take();
                for (kind, data) in d.subs() {
                    index_refs(kind, data, map, &mut refs, &mut found);
                }
                let unit = &units[f];
                if let FileKind::Object { object, kept, .. } = &unit.file.kind {
                    let chunks = &l.section_chunks[unit.index];
                    let placed = |s: usize| chunks.get(s).is_some_and(|&c| c != u32::MAX);
                    for s in unit.sections(object) {
                        let sec = &object.sections[s];
                        if sec.name(object) != b".debug$S" || kept_debug(object, &placed, s) {
                            continue;
                        }
                        let Some(Selection::Associative(parent)) = sec.comdat else {
                            continue;
                        };
                        if !kept.get(parent as usize).copied().unwrap_or(false) {
                            continue;
                        }
                        // (Not relocated: only their index fields are read.)
                        let data = sec.data(object);
                        for (kind, range) in Subsections::of(data) {
                            index_refs(kind, &data[range], map, &mut refs, &mut found);
                        }
                    }
                }
                REFS.set(refs);
            }
            claimed
        })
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
    let mut merged = if incremental {
        prepared.finish_all()
    } else if let Some(a) = ahead.as_mut() {
        prepared.finish_claiming_into(roots, &a.records_out())
    } else {
        prepared.finish_claiming(roots)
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
    for (i, m) in merged.maps.iter().enumerate() {
        if let Some(e) = &m.error {
            let warning = Diagnostic::warning(
                Code::PDB_NOT_FOUND,
                format!("{e}; its types are not in the PDB"),
            );
            // (A type server's: by the first object that uses it.)
            let object = types
                .iter()
                .position(|t| matches!(t, Types::Source(s) | Types::Server(s) if *s == i));
            warnings.push(match object {
                Some(f) => warning.about(units[f].name()),
                None => warning,
            });
        }
    }
    // The kept UDTs' source lines, as link.exe writes them:
    // LF_UDT_MOD_SRC_LINE, the file's name in /names, and the module (the
    // first object of the record's source).
    let mut names = StringTable::default();
    // (In the incremental layout, the last PDB's strings first, at their
    // offsets: `/names` append-only, so that what holds an offset into it
    // keeps it.)
    if let Some(pdb) = &last_parsed
        && let Ok(old) = pdb.names()
    {
        let mut strings: Vec<(u32, &[u8])> = old.iter().collect();
        strings.sort_unstable_by_key(|s| s.0);
        for (_, s) in strings {
            names.insert(s);
        }
    }
    {
        let mut source_module = vec![u16::MAX; source_count];
        for (f, t) in types.iter().enumerate() {
            if let (Types::Source(s) | Types::Server(s), Some(m)) = (t, module_of_unit[f])
                && source_module[*s] == u16::MAX
            {
                source_module[*s] = m;
            }
        }
        let mut lines = std::mem::take(&mut merged.src_lines);
        let line_names = std::mem::take(&mut merged.src_names);
        // (Not in the incremental layout: appended after the ids each link,
        // they would take the next link's new ids' places. Its source lines
        // are left out for now, as link.exe defers an incremental link's.)
        if incremental {
            lines.clear();
        }
        let ids = &mut merged.ids;
        ids.offsets.reserve(lines.len());
        ids.hashes.reserve(lines.len());
        ids.sources.reserve(lines.len());
        ids.records.reserve(lines.len() * 20);
        // (The last name's offset kept: a run of lines names one file.)
        let mut last: Option<(std::ops::Range<u32>, u32)> = None;
        for (udt, file, line, source) in lines {
            let module = source_module.get(source as usize).copied().unwrap_or(0);
            let name = match &last {
                Some((r, name)) if *r == file => *name,
                _ => {
                    let name = names.insert(&line_names[file.start as usize..file.end as usize]);
                    last = Some((file, name));
                    name
                }
            };
            // (Made in place, at the records' end: no record of its own.)
            let mut n = [0u8; 20];
            n[0..2].copy_from_slice(&18u16.to_le_bytes());
            n[2..4].copy_from_slice(&0x1607u16.to_le_bytes());
            n[4..8].copy_from_slice(&udt.to_le_bytes());
            n[8..12].copy_from_slice(&name.to_le_bytes());
            n[12..16].copy_from_slice(&line.to_le_bytes());
            n[16..18].copy_from_slice(&module.wrapping_add(1).to_le_bytes());
            n[18..20].copy_from_slice(&[0xF2, 0xF1]);
            ids.offsets.push(crate::n32(ids.records.len()));
            ids.hashes.push(turbonop_pdb_write::streams::type_hash(&n));
            ids.sources.push(source);
            ids.records.extend_from_slice(&n);
        }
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
    let func_type = |id: u32| lookups.func_type(id);
    let filtered = |buffer: &[u8]| lookups.filtered(buffer);
    let none = IndexMap::default();
    let map_of = |f: usize| -> &IndexMap {
        match types[f] {
            Types::Source(s) | Types::Server(s) => &merged.maps[s],
            Types::None | Types::Lost => &none,
        }
    };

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
    let build = |&f: &usize| -> Option<Built> {
        let m = module_of_unit[f]?;
        // (A module the same as the last link's: its stream kept, its
        // globals the last link's, its module's number now; if they aren't
        // kept, its symbols run through again for them.)
        if let Some((om, ms)) = &copy_from[f] {
            let h = om.header;
            let old = om
                .stream()
                .map(|s| (s, h.sym_byte_size.get(), h.c13_byte_size.get()));
            let (name, obj) = units[f].module_key()?;
            let key = globals_key(&name, &obj);
            // (Its globals where they are in the last PDB, with its number
            // as it was: not needed here.)
            let in_gsi = last_gsi
                .as_ref()
                .and_then(|g| g.modules.get(&key))
                .is_some_and(|g| g.index == m);
            let kept_globals = old
                .and(last_globals.as_ref())
                .and_then(|l| l.get(&key))
                .map(|g| {
                    if in_gsi {
                        return Vec::new();
                    }
                    let mut g = g.to_vec();
                    set_module(&mut g, m);
                    g
                });
            let in_gsi = in_gsi && kept_globals.is_some();
            let mut stream = ModuleStream::default();
            let mut checksums = Vec::new();
            for (kind, data) in ms.subsections() {
                match kind {
                    subsection::DEBUG_S_FILECHKSMS if checksums.is_empty() => {
                        checksums = data.to_vec();
                    }
                    subsection::DEBUG_S_FILECHKSMS => {}
                    _ if kept_globals.is_some() => {}
                    _ => stream.add_subsection(kind, data),
                }
            }
            if kept_globals.is_none() {
                stream.add_symbols(ms.symbol_bytes(), &|ti, _| ti, &|t| t, m);
                stream.globals = filtered(&stream.globals);
            }
            return Some(Built {
                stream,
                strings: Vec::new(),
                checksums,
                frames: Vec::new(),
                cut_off: 0,
                copied: true,
                old: old.filter(|_| kept_globals.is_some()),
                kept_globals,
                in_gsi,
            });
        }
        let d = debug[f].as_ref()?;
        Some(PATCHES.with_borrow_mut(|(list, runs)| {
            let d = d.patched(&patches_into, list, runs);
            module_built(&d, map_of(f), &func_type, m, &|g| lookups.wanted(g))
        }))
    };

    // 4. File checksums' names into /names (in order), and each module's
    // source files.
    // (By batches of objects, in order: each batch's modules built on every
    // core, then finished here in order (their file names into `/names`),
    // placed in the PDB's file, and written on a thread of its own while
    // the next batch is built; their records then given back, for the
    // next batch's. Only a few batches' streams are held at once, not all
    // of a link's: chrome.dll's 3.4 GB.)
    let mut modules: Vec<(ModuleInfo, Option<ModuleStreamDone>)> = Vec::new();
    let mut module_globals: Vec<crate::incremental::ModuleGlobals> = Vec::new();
    let mut new_fpo = Vec::new();
    // (By module with a stream: the last PDB's stream, if kept.)
    let mut kept: Vec<Option<u32>> = Vec::new();
    let mut globals: Vec<Vec<u8>> = Vec::new();
    let mut gsi_modules: Vec<GsiModule> = Vec::new();
    let mut unknown = Vec::new();
    let module_writer = ahead.as_ref().map(|a| ModuleWriter::start(a.handle()));
    for batch in files.chunks(MODULE_BATCH) {
        let built = turbonop_par::map_balanced(batch, 1, build);
        let first_new = modules.len();
        for (b, &f) in built.into_iter().zip(batch) {
            let Some(m) = module_of_unit[f] else {
                continue;
            };
            // (A merged module's other objects: in its lead's.)
            if lead[f] != f {
                continue;
            }
            if export_module.is_some_and(|e| usize::from(e) == modules.len()) {
                modules.push(export_object_module(r, l, &mut names));
                kept.push(None);
            }
            // (Its names: made at the start, but for an import's; taken, as
            // they're wanted no more.)
            let (module_name, obj_name) = keys[f].take().unwrap_or_default();
            let mut info = ModuleInfo {
                name: module_name,
                obj: obj_name,
                first: Contrib::NONE,
                ..ModuleInfo::default()
            };
            let Some(mut b) = b else {
                modules.push((info, None));
                continue;
            };
            // (A copied module's checksums and file statics name `/names`'
            // offsets already, the last PDB's, kept: its files, by them.)
            if b.copied {
                let old_names = last_parsed.as_ref().and_then(|p| p.names().ok());
                let c = &b.checksums;
                let mut at = 0usize;
                while at + 6 <= c.len() {
                    let off = u32::from_le_bytes(c[at..at + 4].try_into().expect("4"));
                    let len = usize::from(c[at + 4]);
                    let name = old_names
                        .as_ref()
                        .and_then(|n| n.get(off))
                        .unwrap_or_default();
                    info.files.push(name);
                    at = (at + 6 + len).next_multiple_of(4);
                }
                if !c.is_empty() {
                    b.stream.add_subsection(subsection::DEBUG_S_FILECHKSMS, c);
                }
            }
            for _ in 0..b.cut_off {
                warnings.push(damaged_debug_info(units[f].name()));
            }
            if !b.copied && b.stream.is_malformed() {
                let message = "debug information makes no sense: a function's or block's symbols don't begin and end in turn, or one is too long";
                warnings.push(
                    Diagnostic::error(Code::BAD_DEBUG_INFORMATION, message.to_owned())
                        .about(units[f].name()),
                );
                return Err(warnings);
            }
            finish_module(
                &mut b,
                &mut names,
                &mut info.files,
                &mut new_fpo,
                &mut unknown,
            );
            // (A copied module's globals, as the last link kept them, its
            // module's number now; and each module's kept, for the next.)
            let mut unchanged = false;
            if let Some(g) = b.kept_globals.take() {
                b.stream.globals = g;
                unchanged = true;
            }
            let key = module_keys.next(&info.name, &info.obj);
            if incremental {
                module_globals.push(crate::incremental::ModuleGlobals {
                    key: key.clone(),
                    records: if unchanged {
                        Vec::new()
                    } else {
                        b.stream.globals.clone()
                    },
                    unchanged,
                });
            }
            // (Each module's globals for the GSI: where they are in the last
            // PDB, or the buffer of them, if any.)
            let buffer = (!b.stream.globals.is_empty()).then_some(globals.len());
            gsi_modules.push((key, m, (!b.in_gsi).then_some(buffer)));
            if !b.stream.globals.is_empty() {
                globals.push(std::mem::take(&mut b.stream.globals));
            }
            // (A copied module's stream kept as the last PDB has it: its
            // sizes, its stream's number among those kept.)
            if let Some((old, sym, c13)) = b.old {
                info.sym_bytes = sym;
                info.c13_bytes = c13;
                kept.push(Some(old));
                modules.push((info, Some(ModuleStreamDone::Bytes(Vec::new()))));
                continue;
            }
            if b.stream.is_empty() {
                modules.push((info, None));
                continue;
            }
            info.sym_bytes = b.stream.sym_bytes();
            info.c13_bytes = b.stream.c13_bytes();
            kept.push(None);
            // (Placed in the file in order, so that it's the same each time.)
            let done = match ahead.as_mut() {
                Some(a) => {
                    let p = a.place(b.stream.stream_len());
                    ModuleStreamDone::Ahead(b.stream, p)
                }
                None => ModuleStreamDone::Stream(b.stream),
            };
            modules.push((info, Some(done)));
        }
        if let Some(w) = &module_writer {
            w.send(&mut modules[first_new..]);
        }
    }
    if let Some(w) = module_writer {
        w.finish();
    }
    if export_module.is_some_and(|e| usize::from(e) == modules.len()) {
        modules.push(export_object_module(r, l, &mut names));
        kept.push(None);
    }
    patches_given_back();
    lap("modules");
    // (The GSI made on a thread of its own from here, while the rest is:
    // its publics' part made already, or being made. The globals given
    // back with it.)
    let gsi_thread = publics_made.map(|made| {
        let globals = std::mem::take(&mut globals);
        std::thread::spawn(move || {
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
    let mut modules: Vec<(ModuleInfo, Option<StreamBytes>)> = {
        let mut list = modules;
        turbonop_par::for_each_chunk_mut(&mut list, 16, |chunk| {
            for (_, s) in chunk.iter_mut() {
                *s = match s.take() {
                    Some(ModuleStreamDone::Stream(st)) => {
                        Some(ModuleStreamDone::Bytes(st.finish()))
                    }
                    Some(ModuleStreamDone::Ahead(_, p)) => Some(ModuleStreamDone::Placed(p)),
                    other => other,
                };
            }
        });
        list.into_iter()
            .map(|(info, s)| {
                let bytes = s.map(|s| match s {
                    ModuleStreamDone::Bytes(b) => StreamBytes::Bytes(b),
                    ModuleStreamDone::Stream(st) => StreamBytes::Bytes(st.finish()),
                    ModuleStreamDone::Ahead(st, _) => StreamBytes::Bytes(st.finish()),
                    ModuleStreamDone::Placed(p) => StreamBytes::Placed(p),
                });
                (info, bytes)
            })
            .collect()
    };
    for k in unknown {
        warnings.push(Diagnostic::warning(Code::PDB_NOT_FOUND, format!("symbol records of kind {k:#06x} kept as they were (their index fields, if any, aren't renumbered)")));
    }

    lap("  names: modules' files");
    // 5. Each imported DLL's modules, as link.exe makes them: one named
    // for the DLL (the module of its import library's descriptor objects,
    // above, if they were loaded; else one made here), and an `Import:` for
    // each library its imports are from, with their records.
    let objects = modules.len();
    let dlls = l.dlls.len();
    // (Each DLL's descriptor and null thunk objects, by its name's stem,
    // the first loaded; and the null import descriptor's.)
    let mut pieces_of: turbonop_hash::Map<Vec<u8>, [Option<usize>; 2]> =
        turbonop_hash::Map::default();
    let mut null_descriptor = None;
    for f in 0..r.files.len() {
        if module_of[f].is_none() {
            continue;
        }
        match &r.files[f].idata {
            Some(IdataPiece::Descriptor(x)) => {
                pieces_of.entry(x.to_ascii_lowercase()).or_default()[0].get_or_insert(f);
            }
            Some(IdataPiece::NullThunk(x)) => {
                pieces_of.entry(x.to_ascii_lowercase()).or_default()[1].get_or_insert(f);
            }
            Some(IdataPiece::NullDescriptor) => {
                null_descriptor.get_or_insert(f);
            }
            None => {}
        }
    }
    // (Each DLL's, found once.)
    let dll_pieces: Vec<[Option<usize>; 2]> = l
        .dlls
        .iter()
        .map(|dll| {
            let stem = crate::resolve::dll_stem(dll.name).to_ascii_lowercase();
            pieces_of.get(&stem).copied().unwrap_or_default()
        })
        .collect();
    let piece = |d: usize, k: usize| dll_pieces.get(d).and_then(|p| p[k]);
    // (Each DLL's module: its descriptor's, or one made after the objects';
    // then the `Import:` modules, then `* Linker *`.)
    // (The DLLs in the import directory's order: each one's first
    // import's; any it doesn't list after.)
    let mut order: Vec<usize> = Vec::with_capacity(dlls);
    let mut listed = vec![false; dlls];
    for &d in &l.directory_order {
        if let Some(x) = listed.get_mut(d as usize)
            && !*x
        {
            *x = true;
            order.push(d as usize);
        }
    }
    order.extend((0..dlls).filter(|&d| !listed[d]));
    // (Those made here in that order too.)
    let mut dll_module = vec![NO_MODULE; dlls];
    let mut made = 0usize;
    for &d in &order {
        dll_module[d] = match piece(d, 0).and_then(|f| module_of[f]) {
            Some(m) => m,
            None => {
                made += 1;
                crate::n16(objects + made - 1)
            }
        };
    }
    // (The `Import:` modules: each library's, in the libraries' order, its
    // imports from its last member to its first, a DLL's (its name in any
    // case) together where its first is. Each one's imports, delay-loaded
    // or not, in the image or not.)
    let library_places: turbonop_hash::Map<u32, usize> = r
        .library_order
        .iter()
        .enumerate()
        .map(|(place, &library)| (library, place))
        .collect();
    let place_of = |f: &u32| {
        let file = &r.files[*f as usize];
        let place = file.library.and_then(|x| library_places.get(&x).copied());
        (
            place.unwrap_or(usize::MAX),
            file.library,
            std::cmp::Reverse(file.member),
            *f,
        )
    };
    let dll_of = |f: u32| match &r.files[f as usize].kind {
        FileKind::Import { import, .. } => import.dll,
        FileKind::Object { .. } => b"",
    };
    let mut imports: Vec<u32> = (0..crate::n32(r.files.len()))
        .filter(|&f| matches!(r.files[f as usize].kind, FileKind::Import { .. }))
        .collect();
    imports.sort_unstable_by_key(place_of);
    let mut import_groups: Vec<Vec<u32>> = Vec::with_capacity(dlls);
    let mut import_group: turbonop_hash::Map<u32, usize> = turbonop_hash::Map::default();
    let mut group_of: turbonop_hash::Map<(Option<u32>, Vec<u8>), usize> =
        turbonop_hash::Map::default();
    for f in imports {
        let library = r.files[f as usize].library;
        let g = *group_of
            .entry((library, dll_of(f).to_ascii_lowercase()))
            .or_insert_with(|| {
                import_groups.push(Vec::new());
                import_groups.len() - 1
            });
        import_groups[g].push(f);
        import_group.insert(f, g);
    }
    let linker_module = objects + made + import_groups.len();
    // (A thunk that is no DLL's: `* Linker *`'s.)
    let import_module = |f: u32| {
        crate::n16(
            import_group
                .get(&f)
                .map_or(linker_module, |&g| objects + made + g),
        )
    };
    // The CodeView CPU (CV_CFL_*), not the image's machine.
    let cpu = link_exe::codeview_cpu(r.config.target_machine().coff());
    let compile3 = |link: &mut ModuleStream| compile3(link, cpu);
    let library_path = |f: &u32| {
        let n = &r.files[*f as usize].name;
        let library = crate::diagnostic::library_and_member(n).map_or(n.as_str(), |(l, _)| l);
        full_path(library).into_bytes()
    };
    let mut import_modules = Vec::with_capacity(made + import_groups.len());
    for &d in &order {
        let dll = &l.dlls[d];
        if piece(d, 0).and_then(|f| module_of[f]).is_some() {
            continue;
        }
        let lib = dll.imports.first().map(library_path).unwrap_or_default();
        let mut s = ModuleStream::default();
        objname(&mut s, dll.name);
        compile3(&mut s);
        let info = ModuleInfo {
            name: dll.name.to_vec(),
            obj: lib,
            sym_bytes: s.sym_bytes(),
            first: Contrib::NONE,
            ..ModuleInfo::default()
        };
        import_modules.push((info, Some(s.finish())));
    }
    let import_module_of = |g: usize| {
        let imports = &import_groups[g];
        let lib = imports.first().map(library_path).unwrap_or_default();
        let module = crate::n16(objects + made + g);
        let mut s = ModuleStream::default();
        let mut first_thunk = None;
        for f in imports {
            let FileKind::Import { import, .. } = &r.files[*f as usize].kind else {
                continue;
            };
            import_symbols(&mut s, cpu, import.dll);
            let mut thunk = |c: Option<&u32>, name: &[u8]| {
                let Some(&c) = c else { return };
                let chunk = &l.chunks[c as usize];
                let place = image.section_offset(chunk.rva);
                first_thunk.get_or_insert((usize::from(module), place));
                let size = u16::try_from(chunk.size).unwrap_or(0);
                thunk_symbols(&mut s, place, size, name, module);
            };
            let name = thunk_name(import.symbol, cpu == cpu::I80386);
            let own = l.thunk_chunks.get(f);
            // (A delay-loaded one's: its way to its DLL's tail merge too,
            // and that, if it's the DLL's first. x86's in another order.)
            let mut firsts = l.delay_first_loaded.iter();
            let tail_of = firsts.position(|first| first == f);
            let tail = tail_of.and_then(|d| l.delay_code.get(&ChunkKind::TailMerge(crate::n32(d))));
            let load = l.delay_code.get(&ChunkKind::DelayThunk(*f));
            if load.is_none() && tail.is_none() {
                thunk(own, &name);
                continue;
            }
            let load_name = [b"__imp_load_", &name[..]].concat();
            let tail_name = crate::layout::tail_merge_name(import.dll);
            if cpu == cpu::I80386 {
                thunk(load, &load_name);
                thunk(own, &name);
                thunk(tail, &tail_name);
            } else {
                thunk(own, &name);
                thunk(tail, &tail_name);
                thunk(load, &load_name);
            }
        }
        let mut name = b"Import:".to_vec();
        name.extend_from_slice(imports.first().map_or(b"", |&f| dll_of(f)));
        let info = ModuleInfo {
            name,
            obj: lib,
            sym_bytes: s.sym_bytes(),
            first: Contrib::NONE,
            ..ModuleInfo::default()
        };
        let stream = (!s.is_empty()).then(|| s.finish());
        let mut info = info;
        if stream.is_none() {
            info.sym_bytes = 0;
        }
        ((info, stream), first_thunk)
    };
    // (Each `Import:` module's first thunk's section and offset, by the
    // module: where its first contribution is.)
    let mut first_thunks: Vec<(usize, (u16, u32))> = Vec::new();
    for (module, first_thunk) in turbonop_par::map_range(import_groups.len(), 1, import_module_of) {
        import_modules.push(module);
        first_thunks.extend(first_thunk);
    }
    modules.extend(
        import_modules
            .into_iter()
            .map(|(info, s)| (info, s.map(StreamBytes::from))),
    );

    lap("  names: DLL modules");
    // 6. Section contributions, by section and offset; each module's
    // first. The import tables' pieces as link.exe lists them, each its
    // module's: an import's lookup and address entries, hint/name and
    // thunk (`Import:`'s); a DLL's directory entry, name, and tables'
    // terminators (its descriptor and null thunk objects'); the null
    // directory entry (the null import descriptor's).
    // (A piece of an import library object's: that section's
    // characteristics, or as it has them.)
    let object_section = |f: Option<usize>, name: &[u8]| {
        f.and_then(|f| match &r.files[f].kind {
            FileKind::Object { object, .. } => {
                object.sections.iter().find(|s| s.name(object) == name)
            }
            FileKind::Import { .. } => None,
        })
    };
    let object_chars = |f: Option<usize>, name: &[u8], or: u32| {
        object_section(f, name).map_or(or, |s| s.characteristics)
    };
    // (A table of pointers': initialized data, read and written, aligned to
    // one.)
    let pointers = if l.pointer == 8 {
        scn::DATA | scn::aligned(8)
    } else {
        scn::DATA | scn::aligned(4)
    };
    let module_or = |f: Option<usize>, or: u16| f.and_then(|f| module_of[f]).unwrap_or(or);
    // (A delay-loaded DLL's pieces: its first import loaded's module's.)
    let delay_module = |d: u32| {
        l.delay_first_loaded
            .get(d as usize)
            .map_or(crate::n16(linker_module), |&f| import_module(f))
    };
    // (Not the base relocations, nor the function table's, which the linker
    // sorts, nor the room after the delay-loaded DLLs' bound tables:
    // link.exe lists none of them.)
    let is_contribution = |chunk: &crate::layout::Chunk| match chunk.kind {
        ChunkKind::BaseRelocations | ChunkKind::DelayBoundRoom => false,
        ChunkKind::TailMergeFunction(_) => incremental,
        ChunkKind::Input(f, s) => match &r.files[f as usize].kind {
            FileKind::Object { object, .. } => {
                l.pointer == 4
                    || incremental
                    || !object.sections[s as usize]
                        .name(object)
                        .starts_with(b".pdata")
            }
            FileKind::Import { .. } => false,
        },
        _ => true,
    };
    // (Each chunk's pieces: offset in the chunk, size, module,
    // characteristics. Made on every core, by stretches of the chunks in
    // order, each chunk's section with it.)
    let order: Vec<(u16, u32)> = l
        .sections
        .iter()
        .enumerate()
        .flat_map(|(i, sec)| {
            let section = u16::try_from(i + 1).unwrap_or(u16::MAX);
            sec.chunks.iter().map(move |&c| (section, c))
        })
        .collect();
    const STRETCH: usize = 1 << 15;
    // (Each stretch's contributions, and their input sections.)
    type Made = (Vec<Contrib>, Vec<(u32, u32)>);
    let made: Vec<Made> = turbonop_par::map_range(order.len().div_ceil(STRETCH), 1, |k| {
        let mut contribs = Vec::new();
        // (Each input section's, for its contents' CRC: worked out
        // below, on every core.)
        let mut inputs: Vec<(u32, u32)> = Vec::new();
        let mut pieces: Vec<(u32, u32, u16, u32)> = Vec::new();
        for &(section, c) in &order[k * STRETCH..((k + 1) * STRETCH).min(order.len())] {
            let sec = &l.sections[usize::from(section) - 1];
            let chunk = &l.chunks[c as usize];
            if chunk.size == 0 || !is_contribution(chunk) {
                continue;
            }
            pieces.clear();
            let mut made_pieces = || match chunk.kind {
                ChunkKind::Input(f, s) => {
                    let FileKind::Object { object, .. } = &r.files[f as usize].kind else {
                        return;
                    };
                    pieces.push((
                        0,
                        chunk.size,
                        module_of_section(f, s).unwrap_or(NO_MODULE),
                        aligned(object.sections[s as usize].characteristics, chunk.align),
                    ));
                }
                // (The export directory, as link.exe has it: no alignment.)
                ChunkKind::Exports => pieces.push((
                    0,
                    chunk.size,
                    export_module.unwrap_or(crate::n16(linker_module)),
                    sec.characteristics,
                )),
                // (A common: a COMDAT of uninitialized data.)
                ChunkKind::Common(_) => pieces.push((
                    0,
                    chunk.size,
                    crate::n16(linker_module),
                    aligned(
                        scn::CNT_UNINITIALIZED_DATA
                            | scn::LNK_COMDAT
                            | scn::MEM_READ
                            | scn::MEM_WRITE,
                        chunk.align,
                    ),
                )),
                ChunkKind::Thunk(f) => {
                    pieces.push((
                        0,
                        chunk.size,
                        import_module(f),
                        aligned(THUNK_CHARACTERISTICS, chunk.align),
                    ));
                }
                // (Its entries and their terminator, not the null slots the
                // incremental layout leaves after them for the imports a
                // patch adds.)
                ChunkKind::ImportLookup(d) | ChunkKind::ImportAddresses(d) => {
                    let d = d as usize;
                    let imports = l.dlls.get(d).map_or(&[][..], |dll| &dll.imports);
                    let count = imports.len();
                    for (k, &f) in imports.iter().enumerate() {
                        pieces.push((
                            l.pointer * crate::n32(k),
                            l.pointer,
                            import_module(f),
                            pointers | scn::LNK_COMDAT,
                        ));
                    }
                    let thunk = piece(d, 1);
                    let name: &[u8] = if matches!(chunk.kind, ChunkKind::ImportLookup(_)) {
                        b".idata$4"
                    } else {
                        b".idata$5"
                    };
                    pieces.push((
                        l.pointer * crate::n32(count),
                        l.pointer,
                        module_or(thunk, dll_module.get(d).copied().unwrap_or(NO_MODULE)),
                        object_chars(thunk, name, pointers),
                    ));
                }
                ChunkKind::ImportDirectory => {
                    for (slot, &d) in l.directory_order.iter().enumerate() {
                        let d = d as usize;
                        pieces.push((
                            crate::n32(20 * slot),
                            20,
                            dll_module[d],
                            object_chars(piece(d, 0), b".idata$2", scn::DATA | scn::aligned(4)),
                        ));
                    }
                }
                ChunkKind::NullImportDescriptor => pieces.push((
                    0,
                    20,
                    module_or(null_descriptor, crate::n16(linker_module)),
                    object_chars(null_descriptor, b".idata$3", scn::DATA | scn::aligned(4)),
                )),
                ChunkKind::ImportNames => {
                    for (d, dll) in l.dlls.iter().enumerate() {
                        for &f in &dll.imports {
                            let FileKind::Import { import, .. } = &r.files[f as usize].kind else {
                                continue;
                            };
                            if let (Some(&at), Some(n)) =
                                (l.name_offsets.get(&f), import.import_name())
                            {
                                let size = crate::n32((2 + n.len() + 1 + 1) & !1);
                                pieces.push((
                                    at,
                                    size,
                                    import_module(f),
                                    IMPORT_NAME_CHARACTERISTICS,
                                ));
                            }
                        }
                        if let Some(&at) = l.dll_name_offsets.get(d) {
                            // (As its object has it: lib.exe's is padded to an
                            // even size, rustc's isn't.)
                            let padded = crate::n32((dll.name.len() + 1 + 1) & !1);
                            let name = object_section(piece(d, 0), b".idata$6");
                            pieces.push((
                                at,
                                name.map_or(padded, |s| s.size.min(padded)),
                                dll_module[d],
                                object_chars(piece(d, 0), b".idata$6", scn::DATA | scn::aligned(2)),
                            ));
                        }
                    }
                    pieces.sort_unstable_by_key(|p| p.0);
                }
                ChunkKind::DelayThunk(f) => {
                    let characteristics = aligned(THUNK_CHARACTERISTICS, chunk.align);
                    pieces.push((0, chunk.size, import_module(f), characteristics));
                }
                ChunkKind::TailMerge(d) => {
                    let characteristics = aligned(THUNK_CHARACTERISTICS, chunk.align);
                    pieces.push((0, chunk.size, delay_module(d), characteristics));
                }
                ChunkKind::DelayDllName(d) => {
                    pieces.push((0, chunk.size, delay_module(d), DELAY_NAME_CHARACTERISTICS));
                }
                ChunkKind::TailMergeUnwind(d) => {
                    let characteristics = aligned(DELAY_NAME_CHARACTERISTICS, 4);
                    pieces.push((0, chunk.size, delay_module(d), characteristics));
                }
                ChunkKind::DelayHandle(d) => pieces.push((
                    0,
                    chunk.size,
                    delay_module(d),
                    aligned(
                        scn::CNT_UNINITIALIZED_DATA
                            | scn::LNK_COMDAT
                            | scn::MEM_READ
                            | scn::MEM_WRITE,
                        chunk.align,
                    ),
                )),
                ChunkKind::DelayDirectory => {
                    for d in 0..crate::n32(l.delay_dlls.len()) {
                        let characteristics = aligned(pointers, 4) | scn::LNK_COMDAT;
                        pieces.push((32 * d, 32, delay_module(d), characteristics));
                    }
                }
                ChunkKind::DelayNullDescriptor => {
                    pieces.push((0, chunk.size, delay_module(0), aligned(pointers, 4)));
                }
                // (Its entries, then their terminator.)
                ChunkKind::DelayNames(d)
                | ChunkKind::DelayUnload(d)
                | ChunkKind::DelayAddresses(d) => {
                    let imports = l.delay_tables.get(d as usize).map_or(&[][..], |t| t);
                    let entries = imports.iter().map(|&f| (import_module(f), scn::LNK_COMDAT));
                    let entries = entries.chain([(delay_module(d), 0)]);
                    for (k, (module, comdat)) in entries.enumerate() {
                        let at = l.pointer * crate::n32(k);
                        pieces.push((at, l.pointer, module, pointers | comdat));
                    }
                }
                // (The bound table's entries stay as they loaded, its null
                // entry right after the first of them.)
                ChunkKind::DelayBound(d) => {
                    let dll = l.delay_dlls.get(d as usize);
                    let imports = dll.map_or(&[][..], |dll| &dll.imports);
                    let mark = l.delay_bound_mark.get(d as usize).copied().unwrap_or(1);
                    let (before, after) = imports.split_at(imports.len().min(mark as usize));
                    let entry = |&f: &u32| (import_module(f), scn::LNK_COMDAT);
                    let entries = before.iter().map(entry);
                    let entries = entries.chain([(delay_module(d), 0)]);
                    let entries = entries.chain(after.iter().map(entry));
                    for (k, (module, comdat)) in entries.enumerate() {
                        let at = l.pointer * crate::n32(k);
                        pieces.push((at, l.pointer, module, pointers | comdat));
                    }
                }
                ChunkKind::DelayHintNames => {
                    for &f in l.delay_dlls.iter().flat_map(|dll| &dll.imports) {
                        let FileKind::Import { import, .. } = &r.files[f as usize].kind else {
                            continue;
                        };
                        if let (Some(&at), Some(n)) =
                            (l.delay_name_offsets.get(&f), import.import_name())
                        {
                            let size = crate::n32((2 + n.len() + 1 + 1) & !1);
                            pieces.push((at, size, import_module(f), IMPORT_NAME_CHARACTERISTICS));
                        }
                    }
                    pieces.sort_unstable_by_key(|p| p.0);
                }
                _ => pieces.push((
                    0,
                    chunk.size,
                    crate::n16(linker_module),
                    aligned(sec.characteristics, chunk.align),
                )),
            };
            made_pieces();
            for &(at, size, module, characteristics) in &pieces {
                inputs.push(match chunk.kind {
                    ChunkKind::Input(f, s) => (f, s),
                    _ => (u32::MAX, 0),
                });
                contribs.push(Contrib {
                    section,
                    offset: chunk.rva - sec.rva + at,
                    size,
                    characteristics,
                    module,
                    data_crc: 0,
                    reloc_crc: 0,
                });
            }
        }
        (contribs, inputs)
    });
    let mut contribs = Vec::with_capacity(made.iter().map(|m| m.0.len()).sum());
    let mut inputs: Vec<(u32, u32)> = Vec::with_capacity(contribs.capacity());
    for (c, i) in made {
        contribs.extend(c);
        inputs.extend(i);
    }
    for (c, crc) in contribs.iter_mut().zip(data_crcs(r, &inputs)) {
        c.data_crc = crc;
    }
    for (module, place) in first_thunks {
        let at = contribs.partition_point(|c| (c.section, c.offset) < place);
        if let Some((info, _)) = modules.get_mut(module)
            && let Some(c) = contribs.get(at)
            && usize::from(c.module) == module
        {
            info.first = *c;
        }
    }
    // (Of the others, the first of their code's: see
    // [`first_contribution`].)
    for c in &contribs {
        if c.characteristics & scn::CNT_CODE != 0
            && let Some((info, _)) = modules.get_mut(usize::from(c.module))
            && info.first.section == Contrib::NONE.section
        {
            info.first = *c;
        }
    }

    lap("  names: contributions");
    // 7. `* Linker *`: the sections, and their COFF groups, as the image's
    // own list has them.
    let mut linker = ModuleStream::default();
    {
        objname(&mut linker, b"* Linker *");
        compile3(&mut linker);
        let cwd = std::env::current_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let exe = std::env::current_exe()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        linker.add_record(
            symbol_kind::S_ENVBLOCK,
            &environment_block(
                &[
                    ("cwd", &cwd),
                    ("exe", &exe),
                    ("pdb", &pdb_path.to_string_lossy()),
                ],
                &options_given(&r.config.words),
            ),
        );
        let groups = image.coff_groups_and_empty();
        for (i, sec) in l.sections.iter().enumerate() {
            let seg = u16::try_from(i + 1).unwrap_or(u16::MAX);
            linker.add_record(symbol_kind::S_SECTION, &section_record(seg, sec));
            for &(start, size, name) in &groups {
                if start < sec.rva || start >= sec.rva + sec.virtual_size {
                    continue;
                }
                let offset = start - sec.rva;
                // (Its characteristics: its first contribution's.)
                let first = contribs
                    .get(contribs.partition_point(|c| (c.section, c.offset) < (seg, offset)))
                    .filter(|c| c.section == seg && c.offset < offset + size);
                let characteristics =
                    first.map_or(sec.characteristics, |c| c.characteristics) & scn::OUTPUT_MASK;
                let mut b = Vec::new();
                b.extend_from_slice(&size.to_le_bytes());
                b.extend_from_slice(&characteristics.to_le_bytes());
                b.extend_from_slice(&offset.to_le_bytes());
                b.extend_from_slice(&seg.to_le_bytes());
                b.extend_from_slice(name);
                b.push(0);
                linker.add_record(symbol_kind::S_COFFGROUP, &b);
            }
        }
    }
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
        first: first_contribution(&contribs, linker_module),
        pdb_path_ni: ec_names.insert(pdb_abs.to_string_lossy().as_bytes()),
        ..ModuleInfo::default()
    };
    modules.push((linker_info, Some(linker.finish().into())));

    lap("names, DLL modules, contributions, linker module");

    // 8. The section headers, as the image's.
    let mut headers = Vec::with_capacity(40 * l.sections.len());
    let mut sections = Vec::with_capacity(l.sections.len());
    for (i, s) in l.sections.iter().enumerate() {
        let mut name = [0u8; 8];
        let k = s.name.len().min(8);
        name[..k].copy_from_slice(&s.name[..k]);
        headers.extend_from_slice(&name);
        let header_size = l.header_virtual_size(i);
        for v in [header_size, s.rva, s.raw_size, s.file_offset, 0, 0] {
            headers.extend_from_slice(&v.to_le_bytes());
        }
        headers.extend_from_slice(&[0; 4]);
        headers.extend_from_slice(&s.characteristics.to_le_bytes());
        // (The section map's: as the header gives it.)
        sections.push((s.characteristics, header_size));
    }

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
    // (`/DEBUGTYPE`'s copies of the image's tables: its relocations, its
    // function table and unwind information.)
    let mut debug_streams = Vec::new();
    if !fpo.is_empty() {
        debug_streams.push((debug_stream::FPO, fpo.concat()));
    }
    if r.config.debug_fixup {
        debug_streams.push((debug_stream::FIXUP, image.fixups()));
    }
    if r.config.debug_pdata {
        let (pdata, xdata) = image.debug_pdata();
        debug_streams.push((debug_stream::XDATA, xdata));
        debug_streams.push((debug_stream::PDATA, pdata));
    }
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
            .unwrap_or(crate::config::Machine::X64)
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
                not_made(e)
            })?)
        }
        None => {
            let mut whole = turbonop_pdb_write::write(input, r.config.pdb_page_size)
                .map_err(|e| not_made(e.0))?;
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

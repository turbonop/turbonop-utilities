//! The objects' types: each one's records, its precompiled header's or type
//! server's, merged into the PDB's.

mod headers;
mod lookups;
mod servers;

use super::modules::{copyable, damaged_debug_info};
use super::pdb_path;
use crate::diagnostic::Diagnostic;
use crate::ilk::{Ilk, kind};
use crate::incremental::{KnownTable, PdbKey};
use crate::index::{FileId, List, UnitId};
use crate::pdb_units::{Unit, Units};
use crate::resolve::{FileKind, Resolved};
use crate::type_records::kind_of;
use headers::{Header, HeaderUse, Headers};
pub use lookups::TypeLookups;
use servers::Servers;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;
use turbonop_codeview::types::leaf;
use turbonop_mmap::Mmap;
use turbonop_pdb_write::merge::{self, ObjectRecords, Source, SourceOrPrehashed};

/// Each object's types: where they come from.
pub enum Types {
    /// No types.
    None,
    /// Its own records (and a precompiled header's), as source `n`.
    Source(usize),
    /// A type server's, source `n`.
    Server(usize),
    /// It has some, but they can't be had (a type server or a precompiled
    /// header's object not found, or not the one it was compiled with): its
    /// module is empty, as link.exe's, its symbols naming types the PDB
    /// doesn't have.
    Lost,
}

impl Types {
    /// Their map, of the sources' `maps`; `none`, if they have none.
    pub fn map<'m>(
        &self,
        maps: &'m [merge::IndexMap],
        none: &'m merge::IndexMap,
    ) -> &'m merge::IndexMap {
        match self {
            Types::Source(s) | Types::Server(s) => &maps[*s],
            Types::None | Types::Lost => none,
        }
    }
}

/// Records read where they lie, as slices: those the file holds whole are
/// its own bytes; the few copied (across a block boundary) are kept in one
/// arena.
pub fn in_place(records: Vec<std::borrow::Cow<'static, [u8]>>) -> Vec<&'static [u8]> {
    use std::borrow::Cow;
    let mut arena: Vec<u8> = Vec::new();
    let spans: Vec<Result<&'static [u8], (usize, usize)>> = records
        .into_iter()
        .map(|r| match r {
            Cow::Borrowed(b) => Ok(b),
            Cow::Owned(v) => {
                arena.extend_from_slice(&v);
                Err((arena.len() - v.len(), v.len()))
            }
        })
        .collect();
    let arena: &'static [u8] = Box::leak(arena.into_boxed_slice());
    spans
        .into_iter()
        .map(|s| s.unwrap_or_else(|(at, len)| &arena[at..at + len]))
        .collect()
}

/// The PDB's types, as far as they can go before the image is laid out:
/// the type sources found and read, and their records numbered (see
/// [`merge::prepare`]). A link does this while it lays out the image.
pub struct TypeWork {
    pub types: List<UnitId, Types>,
    pub prepared: merge::Prepared<'static, 'static>,
    pub warnings: Vec<Diagnostic>,
    /// The last link's PDB (the incremental layout's), if this link updates
    /// it in place (its types a known source).
    pub last: Option<turbonop_mmap::Mmap>,
    /// By file: whether its module stream is copied from the last PDB.
    pub copied: List<FileId, bool>,
    /// The type servers to keep (a patch's: see
    /// [`crate::incremental::ServerHashes`]): each one's place among the
    /// sources (for its map), path, and hashes.
    pub servers: Vec<(usize, String, crate::incremental::ServerHashes)>,
    /// The objects that use a precompiled header; and the headers' records'
    /// indices they were given, fixed (see
    /// [`crate::incremental::save_pch_indices`]).
    pub pch_users: Vec<HeaderUse>,
    pub pch_fixed: turbonop_hash::Map<crate::identity::ContentHash, Vec<merge::MergedIndex>>,
    /// The `/NATVIS` and `/SOURCELINK` files, set by the caller (read
    /// first, so that one that can't be read stops the link).
    pub sources: Vec<crate::pdb_sources::SourceFile>,
}

/// The PDB's types for the link `r`, before its layout ([`TypeWork`]).
/// In the incremental layout, the last link's PDB (if there is
/// one: `last_pdb`) is the first source: each record it has keeps its
/// index, and what is new is numbered after it (the type and id streams
/// append-only).
///
/// The objects `unchanged` names (by file) have the same module as the last
/// link's: their records are its PDB's already, and their module streams
/// are copied from it ([`build`](super::build)), so they take no part in the merge (but
/// those [`copyable`] leaves out).
pub fn types(
    r: &Resolved,
    last_pdb: Option<&Path>,
    unchanged: &List<FileId, bool>,
    ilk: Option<&Arc<Ilk>>,
) -> TypeWork {
    let all = Units::of(r).list;
    let pdb = pdb_path(
        r,
        &crate::output_paths::output_path(&r.config).unwrap_or_default(),
    );
    let mut work = types_of(&TypeRequest {
        objects: &all,
        timing: r.config.time_detail,
        last_pdb,
        copied: &|last| copyable(r, unchanged, last),
        keeps_servers: false,
        keeps_hashes: r.config.incremental_layout(),
        ilk,
        header_hashes: &r.header_hashes,
        lookup: &crate::reads::ServerLookup {
            maps: &r.config.pdb_maps,
            reads: r.config.found.reads.as_ref(),
            pdb: Some(&pdb),
        },
    });
    // (What the merge's pruning needs of the records alone, found while
    // the image is laid out: an incremental link keeps every record.)
    if !r.config.incremental_layout() {
        let started = std::time::Instant::now();
        work.prepared.find_definitions();
        if r.config.time_detail {
            crate::tell(&format!(
                "pdb: definitions found: {:.1} ms",
                started.elapsed().as_secs_f64() * 1000.0
            ));
        }
    }
    work
}

/// What [`types_of`] is asked for.
pub struct TypeRequest<'a> {
    /// The objects: a link's, or a patch's changed objects and their
    /// precompiled headers' objects.
    pub objects: &'a List<UnitId, Unit<'a>>,
    /// `/TIME+`.
    pub timing: bool,
    /// The PDB this link updates, if it can.
    pub last_pdb: Option<&'a Path>,
    /// The files whose records are the last PDB's (given its bytes) already.
    pub copied: &'a (dyn Fn(&[u8]) -> List<FileId, bool> + Sync),
    /// Whether the type servers' hashes are wanted (a patch's, for the
    /// next).
    pub keeps_servers: bool,
    /// Whether the merge's records' hashes are wanted (an incremental
    /// link's, for the next).
    pub keeps_hashes: bool,
    /// The `.ilk`, with what the last link kept.
    pub ilk: Option<&'a Arc<Ilk>>,
    /// The precompiled headers' records' hashes made while symbols were
    /// resolved.
    pub header_hashes: &'a crate::warm::HeaderHashes,
    /// How to look for type servers.
    pub lookup: &'a crate::reads::ServerLookup<'a>,
}

/// An object's types.
#[derive(Default)]
struct ObjectTypes {
    /// Its records (its `.debug$T`'s), packed, where each starts.
    records: ObjectRecords<'static>,
    /// Those it has for others, if it is a precompiled header's (few such,
    /// as slices).
    header: Option<Header>,
}

/// The types of `request`'s objects ([`TypeWork`]).
pub fn types_of(request: &TypeRequest<'_>) -> TypeWork {
    let mut step = Instant::now();
    let mut lap = |what: &str| {
        if request.timing {
            let taken = step.elapsed().as_secs_f64() * 1000.0;
            crate::tell(&format!("pdb: {what}: {taken:.1} ms"));
        }
        step = Instant::now();
    };
    let mut warnings = Vec::new();
    let mut sources: Vec<SourceOrPrehashed<'static>> = Vec::new();
    let (last, last_key) = match last_types(request) {
        Some((pdb, key, source)) => {
            sources.push(source);
            (Some(pdb), Some(key))
        }
        None => (None, None),
    };
    lap("the last link's types");
    // (Without it, nothing to copy from: each object takes part, the PDB
    // written afresh.)
    let copied = last.as_deref().map(request.copied).unwrap_or_default();
    let is_copied = |unit: &Unit<'_>| copied.get(unit.place).copied().unwrap_or(false);
    let found = turbonop_par::map_balanced(request.objects.as_slice(), 1, |unit| {
        object_types(unit, is_copied(unit))
    });
    lap("type sources: records found");
    let hashing = hash_for(request, &found);
    let mut headers = Headers::new(request, &found, hashing, last_key, &mut warnings);
    lap("type sources: precompiled headers");
    let mut servers = Servers::read(request, &found, hashing, last_key);
    lap("type sources: servers read");
    let mut types: List<UnitId, Types> = List::default();
    types.reserve(request.objects.len());
    for (unit, of) in request.objects.iter().zip(found) {
        if !matches!(unit.file.kind, FileKind::Object { .. }) || is_copied(unit) {
            types.push(Types::None);
            continue;
        }
        let placed = match of.records.get(0).map(kind_of) {
            Some(leaf::LF_TYPESERVER2) => servers
                .place(unit, &of.records, &mut sources)
                .map(Types::Server),
            Some(leaf::LF_PRECOMP) => headers
                .add_user(unit, of.records, &mut sources)
                .map(Types::Source),
            _ if of.header.is_some() || !of.records.is_empty() => {
                // (Its own records as they are, packed, without a header's.)
                let records = match of.header {
                    None => of.records,
                    Some(header) => {
                        let mut all = header.records.to_vec();
                        all.extend(of.records.iter());
                        all.into()
                    }
                };
                sources.push(SourceOrPrehashed::Source(Source::Object(records)));
                Ok(Types::Source(sources.len() - 1))
            }
            _ if has_unknown_types(unit) => Err(damaged_debug_info(unit.name())),
            _ => Ok(Types::None),
        };
        types.push(placed.unwrap_or_else(|warning| {
            warnings.push(warning);
            Types::Lost
        }));
    }
    headers.hash_users(&mut sources);
    lap("type sources");
    let prepared = merge::prepare_inputs_keeping(sources, hashing, request.keeps_hashes);
    lap("types numbered");
    let (pch_users, pch_fixed) = headers.into_kept();
    TypeWork {
        types,
        prepared,
        warnings,
        copied,
        last,
        servers: servers.kept,
        pch_users,
        pch_fixed,
        sources: Vec::new(),
    }
}

/// The last link's PDB, its key and its types: mapped, and given up before
/// this link updates it in place. Its records' hashes are as the last link's
/// merge kept them, if they are this PDB's: a known source, its records
/// neither read nor written again. Else `None`: this link writes one afresh.
fn last_types(request: &TypeRequest<'_>) -> Option<(Mmap, PdbKey, SourceOrPrehashed<'static>)> {
    let map = Mmap::open(request.last_pdb?).ok()?;
    let ilk = request.ilk?;
    let pdb = turbonop_pdb::Pdb::parse(&map).ok()?;
    let key = PdbKey {
        guid: pdb.info().guid(),
        age: pdb.info().age(),
    };
    drop(pdb);
    // (Its modules' globals must be its too: copied modules take theirs.)
    if !crate::incremental::globals_are(&ilk.side(kind::GLOBALS), key) {
        return None;
    }
    let table = KnownTable::open(&ilk.side(kind::HASHES), key)?;
    let [types, ids] = table.counts();
    let known = merge::Prehashed::known(types, ids, Box::new(table));
    Some((map, key, SourceOrPrehashed::Prehashed(Arc::new(known))))
}

/// The types of `unit`'s object. (One `is_copied` takes no part: its types
/// aren't read, but its precompiled header's, which others may need.)
fn object_types(unit: &Unit<'_>, is_copied: bool) -> ObjectTypes {
    let FileKind::Object { object, .. } = &unit.file.kind else {
        return ObjectTypes::default();
    };
    let data = |name: &[u8]| Some(unit.section_named(object, name)?.data(object));
    let header = data(b".debug$P").and_then(Header::of_section);
    let records = data(b".debug$T").filter(|_| !is_copied).map(|section| {
        let records = ObjectRecords::of_section(section);
        // (With clang's hashes of them, if it has them: not hashed again.)
        match data(b".debug$H") {
            Some(hashes) => records.with_global_hashes(hashes),
            None => records,
        }
    });
    ObjectTypes {
        records: records.unwrap_or_default(),
        header,
    }
}

/// The merge's hash: clang's, for a link whose objects' records mostly came
/// with theirs (`.debug$H`), and that keeps nothing for a next link (whose
/// kept hashes are ours); else ours, faster to make.
fn hash_for(request: &TypeRequest<'_>, found: &[ObjectTypes]) -> merge::TypeHash {
    if request.ilk.is_some() || request.last_pdb.is_some() {
        return merge::TypeHash::Folded;
    }
    let (mut with, mut without) = (0, 0);
    for of in found {
        if of.records.has_global_hashes() {
            with += of.records.len();
        } else {
            without += of.records.len();
        }
    }
    merge::TypeHash::for_records(with, without)
}

/// Whether an object has type records in a form none of Visual C++'s
/// signatures names.
fn has_unknown_types(unit: &Unit<'_>) -> bool {
    let FileKind::Object { object, .. } = &unit.file.kind else {
        return false;
    };
    unit.section_named(object, b".debug$T").is_some_and(|s| {
        let data = s.data(object);
        !data.is_empty()
            && !matches!(
                data.first_chunk().map(|b| u32::from_le_bytes(*b)),
                Some(1 | 2 | 4)
            )
    })
}

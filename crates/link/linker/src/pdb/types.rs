//! The objects' types: each one's records, its precompiled header's or type
//! server's, merged into the PDB's.

use super::modules::{compiled_as, copyable, damaged_debug_info};
use super::pdb_path;
use super::type_servers::{Server, UnusableServers, no_debug_info, read_server, server_hashes_now};
use crate::diagnostic::{Code, Diagnostic};
use crate::ilk::{Ilk, kind};
use crate::paths::full_path;
use crate::pdb_units::{Unit, Units};
use crate::resolve::{FileKind, Resolved};
use crate::type_records::{header_signature, kind_of, type_records};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use turbonop_codeview::symbols::kind as symbol_kind;
use turbonop_codeview::types::{TypeIndex, leaf};
use turbonop_pdb_write::merge;
use turbonop_pdb_write::merge::{Source, SourceOrPrehashed};

/// Whether an object has type records in a form none of Visual C++'s
/// signatures names.
fn unknown_types(unit: &Unit<'_>) -> bool {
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

/// A precompiled header: its signature, the name its object was compiled to,
/// and its records.
type SignedHeader<'a> = (u32, &'a [u8], std::sync::Arc<[&'static [u8]]>);

/// The link's precompiled headers, by signature. Where several have one
/// signature, the name each one's object was compiled to tells them apart,
/// as the objects that use it give it (in any case), as link.exe does. (A
/// header alone of its signature is the one, whatever its name: link.exe
/// wants the name to match then, too.)
#[derive(Default)]
struct Headers {
    /// Each signature's: each one's key (its signature; or, for one after
    /// another of that signature, a number no signature has) and its
    /// object's name, in lower case.
    of_signature: turbonop_hash::Map<u32, Vec<(u32, Vec<u8>)>>,
    /// The signatures several have.
    shared: turbonop_hash::Set<u32>,
    /// Their records, by their keys.
    records: turbonop_hash::Map<u32, std::sync::Arc<[&'static [u8]]>>,
}

impl Headers {
    /// Those of `all`. (Two of one signature and name are one, made twice:
    /// the last.)
    pub fn of(all: Vec<SignedHeader<'_>>) -> Headers {
        let taken: turbonop_hash::Set<u32> = all.iter().map(|h| h.0).collect();
        let mut unused = (0..=u32::MAX).filter(|k| !taken.contains(k));
        let mut headers = Headers::default();
        for (signature, name, records) in all {
            let name = name.to_ascii_lowercase();
            let same = headers.of_signature.entry(signature).or_default();
            if !same.is_empty() {
                headers.shared.insert(signature);
            }
            let key = match same.iter().find(|(_, n)| *n == name) {
                Some(&(key, _)) => key,
                None => {
                    let key = if same.is_empty() {
                        signature
                    } else {
                        unused.next().expect("fewer headers than numbers")
                    };
                    same.push((key, name));
                    key
                }
            };
            headers.records.insert(key, records);
        }
        headers
    }

    /// The key of the one of `signature` whose object was compiled to
    /// `name`.
    fn find(&self, signature: u32, name: &[u8]) -> Option<u32> {
        self.of_signature
            .get(&signature)?
            .iter()
            .find(|(_, n)| !self.shared.contains(&signature) || n.eq_ignore_ascii_case(name))
            .map(|&(key, _)| key)
    }

    /// Whether `key` is the only one of its signature (which it is, then).
    fn is_alone(&self, key: u32) -> bool {
        self.of_signature.contains_key(&key) && !self.shared.contains(&key)
    }
}

/// A precompiled header's records (an object's `.debug$P`'s), as slices:
/// one list, shared by the header and its users' sources; and its
/// signature (its `LF_ENDPRECOMP`'s), if it has one.
type Header = Option<(std::sync::Arc<[&'static [u8]]>, Option<u32>)>;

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

/// What building a module looks up in the types: an id's function type
/// (LF_FUNC_ID's and LF_MFUNC_ID's: at 8), and whether a typedef names its
/// own tag; taken from the merged records when made (which then needn't
/// be kept: they're written and given back while the modules are built),
/// or, for those the merge knows by hash alone, the last PDB's (read one by
/// one, when wanted).
pub struct TypeLookups<'a> {
    /// How many types and ids the last PDB has ([`merge::Merged::known`]).
    known: [u32; 2],
    func_types: Vec<u32>,
    /// The merged types' tags' names' hashes.
    tags: merge::TypeTags,
    last_tpi: Option<turbonop_pdb::tpi::LazyTypeStream<'a, 'a>>,
    last_ipi: Option<turbonop_pdb::tpi::LazyTypeStream<'a, 'a>>,
}

impl<'a> TypeLookups<'a> {
    pub fn new(
        merged: &mut merge::Merged,
        last: Option<&'a turbonop_pdb::Msf<'a>>,
    ) -> TypeLookups<'a> {
        let func_types: Vec<u32> = turbonop_par::map(&merged.ids.offsets, 1 << 14, |&o| {
            let r = &merged.ids.records[o as usize..];
            let kind = u16::from_le_bytes([r[2], r[3]]);
            if matches!(kind, leaf::LF_FUNC_ID | leaf::LF_MFUNC_ID) && r.len() >= 12 {
                u32::from_le_bytes([r[8], r[9], r[10], r[11]])
            } else {
                0
            }
        });
        let stream = |n: u32| last.and_then(|m| turbonop_pdb::tpi::LazyTypeStream::new(m, n).ok());
        TypeLookups {
            known: merged.known,
            func_types,
            tags: std::mem::take(&mut merged.tags),
            last_tpi: stream(2),
            last_ipi: stream(4),
        }
    }

    /// Id `id`'s function type (0 if none).
    pub fn func_type(&self, id: u32) -> u32 {
        let Some(i) = id.checked_sub(TypeIndex::FIRST_NON_SIMPLE) else {
            return 0;
        };
        match i.checked_sub(self.known[1]) {
            Some(i) => self.func_types.get(i as usize).copied().unwrap_or(0),
            None => self
                .last_ipi
                .as_ref()
                .and_then(|s| {
                    s.with_record(turbonop_codeview::types::TypeIndex(id), |r| {
                        (matches!(r.kind, leaf::LF_FUNC_ID | leaf::LF_MFUNC_ID)
                            && r.data.len() >= 8)
                            .then(|| {
                                u32::from_le_bytes([r.data[4], r.data[5], r.data[6], r.data[7]])
                            })
                    })
                })
                .flatten()
                .unwrap_or(0),
        }
    }

    /// Whether global record `g` is kept: typedefs of a tag to its own name
    /// (`typedef enum X X`) aren't globals in link.exe's PDBs (the type has
    /// the name).
    pub fn wanted(&self, g: &[u8]) -> bool {
        if g.len() < 12 || u16::from_le_bytes([g[2], g[3]]) != symbol_kind::S_UDT {
            return true;
        }
        let ti = u32::from_le_bytes([g[4], g[5], g[6], g[7]]);
        let Some(i) = ti.checked_sub(TypeIndex::FIRST_NON_SIMPLE) else {
            return true;
        };
        // (A known type: the last PDB's record, whole.)
        let Some(i) = i.checked_sub(self.known[0]) else {
            let name = &g[8..];
            let name = &name[..name.iter().position(|&b| b == 0).unwrap_or(name.len())];
            let whole = self.last_tpi.as_ref().and_then(|s| {
                s.with_record(turbonop_codeview::types::TypeIndex(ti), |r| {
                    let mut w = Vec::with_capacity(4 + r.data.len());
                    w.extend_from_slice(&crate::n16(2 + r.data.len()).to_le_bytes());
                    w.extend_from_slice(&r.kind.to_le_bytes());
                    w.extend_from_slice(r.data);
                    w
                })
            });
            return whole.is_none_or(|w| {
                turbonop_pdb_write::streams::tag_name(&w).is_none_or(|n| n != name)
            });
        };
        // (Its name: up to its NUL, or all of it.)
        match self.tags.of(i as usize) {
            Some(hash) => {
                let name = &g[8..];
                let name = &name[..memchr::memchr(0, name).unwrap_or(name.len())];
                hash != merge::name_hash(name)
            }
            None => true,
        }
    }

    /// The records of `buffer` (a module's globals) kept (see
    /// [`TypeLookups::wanted`]).
    pub fn filtered(&self, buffer: &[u8]) -> Vec<u8> {
        let mut kept = Vec::with_capacity(buffer.len());
        for g in turbonop_pdb_write::gsi::records(buffer) {
            if self.wanted(g) {
                kept.extend_from_slice(g);
            }
        }
        kept
    }
}

/// The PDB's types, as far as they can go before the image is laid out:
/// the type sources found and read, and their records numbered (see
/// [`merge::prepare`]). A link does this while it lays out the image.
pub struct TypeWork {
    pub types: Vec<Types>,
    pub prepared: merge::Prepared<'static, 'static>,
    pub warnings: Vec<Diagnostic>,
    /// The last link's PDB (the incremental layout's), if this link updates
    /// it in place (its types a known source).
    pub last: Option<turbonop_mmap::Mmap>,
    /// By file: whether its module stream is copied from the last PDB.
    pub copied: Vec<bool>,
    /// The type servers to keep (a patch's: see
    /// [`crate::incremental::ServerHashes`]): each one's place among the
    /// sources (for its map), path, and hashes.
    pub servers: Vec<(usize, String, crate::incremental::ServerHashes)>,
    /// The objects that use a precompiled header: each one's place among
    /// the sources (for its map), the header's key, and how many of its
    /// first records are the header's; and the headers' records' indices
    /// they were given, fixed (see [`crate::incremental::save_pch_indices`]).
    pub pch_users: Vec<(usize, crate::identity::Id, usize)>,
    pub pch_fixed: turbonop_hash::Map<crate::identity::Id, Vec<u32>>,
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
    unchanged: &[bool],
    ilk: Option<&Arc<Ilk>>,
) -> TypeWork {
    let all = Units::of(r).list;
    let pdb = pdb_path(
        r,
        &crate::output_paths::output_path(&r.config).unwrap_or_default(),
    );
    let mut work = types_of(
        &all,
        r.config.time_detail,
        last_pdb,
        &|last| copyable(r, unchanged, last),
        false,
        r.config.incremental_layout(),
        ilk,
        &r.header_hashes,
        &crate::reads::ServerLookup {
            maps: &r.config.pdb_maps,
            reads: r.config.found.reads.as_ref(),
            pdb: Some(&pdb),
        },
    );
    // (What the merge's pruning needs of the records alone, found while
    // the image is laid out: an incremental link keeps every record.)
    if !r.config.incremental_layout() {
        let started = std::time::Instant::now();
        work.prepared.find_definitions();
        if r.config.time_detail {
            eprintln!(
                "pdb: definitions found: {:.1} ms",
                started.elapsed().as_secs_f64() * 1000.0
            );
        }
    }
    work
}

/// A precompiled header's records' hashes and flags, and whether they were
/// made in this link (else kept from the last).
type HeaderHashes = (Vec<(u128, u8)>, bool);

/// [`types`], of the objects `all` (a link's, or a patch's changed objects
/// and their precompiled headers' objects); `timing`: `/TIME+`; type
/// servers looked for as `lookup` says; `copied`: the files whose records are
/// the last PDB's (given its bytes) already; `hashes_kept`: whether the merge's
/// records' hashes are wanted (an incremental link's, for the next).
#[allow(clippy::too_many_arguments)]
pub fn types_of(
    all: &[Unit<'_>],
    timing: bool,
    last_pdb: Option<&Path>,
    copied: &dyn Fn(&[u8]) -> Vec<bool>,
    servers_kept: bool,
    hashes_kept: bool,
    ilk: Option<&Arc<Ilk>>,
    ahead: &crate::warm::HeaderHashes,
    lookup: &crate::reads::ServerLookup<'_>,
) -> TypeWork {
    let mut warnings = Vec::new();
    let n = all.len();
    let files: Vec<usize> = (0..n).collect();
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
    // 2. The type sources: objects' records (a /Yu object's after its
    // precompiled header's), and type servers, each read once.
    let mut sources: Vec<SourceOrPrehashed<'static>> = Vec::new();
    let mut last: Option<turbonop_mmap::Mmap> = None;
    // (Its key, if it's a known source.)
    let mut last_key: Option<crate::incremental::PdbKey> = None;
    // (Mapped, and given up before this link updates it in place. Its
    // records' hashes as the last link's merge kept them, if they are this
    // PDB's: a known source, its records neither read nor written again.
    // Else no last PDB: this link writes one afresh.)
    if let Some(path) = last_pdb
        && let Ok(map) = turbonop_mmap::Mmap::open(path)
    {
        let key = turbonop_pdb::Pdb::parse(&map)
            .map(|p| crate::incremental::PdbKey {
                guid: p.info().guid(),
                age: p.info().age(),
            })
            .ok();
        // (Its modules' globals must be its too: copied modules take theirs.)
        let table = key
            .filter(|&k| {
                ilk.is_some_and(|i| crate::incremental::globals_are(&i.side(kind::GLOBALS), k))
            })
            .and_then(|k| crate::incremental::KnownTable::open(&ilk?.side(kind::HASHES), k));
        if let Some(t) = table {
            last_key = key;
            let [types, ids] = t.counts();
            sources.push(SourceOrPrehashed::Prehashed(std::sync::Arc::new(
                merge::Prehashed::known(types, ids, Box::new(t)),
            )));
            last = Some(map);
        }
        lap("the last link's types");
    }
    // (Without it, nothing to copy from: each object takes part, the PDB
    // written afresh.)
    let copied = last.as_deref().map(copied).unwrap_or_default();
    let mut types: Vec<Types> = Vec::with_capacity(n);
    // Each object's .debug$T and .debug$P records, found on every core.
    // (An object's types packed, where each starts; a precompiled header's,
    // few, as slices.)
    let records: Vec<(merge::ObjectRecords<'static>, Header)> =
        turbonop_par::map_balanced(&files, 1, |&f| {
            let FileKind::Object { object, .. } = &all[f].file.kind else {
                return Default::default();
            };
            let find = |name: &[u8]| all[f].section_named(object, name);
            let header: Header = find(b".debug$P")
                .map(|s| type_records(s.data(object)))
                .filter(|h| !h.is_empty())
                .map(|h| {
                    let sig = header_signature(&h);
                    (h.into(), sig)
                });
            // (A copied module's object takes no part: its types aren't
            // read, but its precompiled header's, which others may need.)
            if copied.get(all[f].index).copied().unwrap_or(false) {
                return (merge::ObjectRecords::default(), header);
            }
            // (With clang's hashes of them, if it has them: not hashed
            // again.)
            let types = find(b".debug$T")
                .map(|s| {
                    let records = merge::ObjectRecords::of_section(s.data(object));
                    match find(b".debug$H") {
                        Some(h) => records.with_global_hashes(h.data(object)),
                        None => records,
                    }
                })
                .unwrap_or_default();
            (types, header)
        });
    lap("type sources: records found");
    // (The merge's hash: clang's, for a link whose objects' records mostly
    // came with theirs (`.debug$H`), and that keeps nothing for a next
    // link (whose kept hashes are ours); else ours, faster to make.)
    let hashing = if ilk.is_none() && last_pdb.is_none() {
        let (with, without) = records.iter().fold((0usize, 0usize), |(w, wo), (t, _)| {
            if t.has_global_hashes() {
                (w + t.len(), wo)
            } else {
                (w, wo + t.len())
            }
        });
        merge::TypeHash::for_records(with, without)
    } else {
        merge::TypeHash::Folded
    };
    // Precompiled headers: their .debug$P records. (From here on a header's
    // signature is its key: see [`Headers`].)
    let headers = Headers::of(
        files
            .iter()
            .zip(&records)
            .filter_map(|(&f, (_, p))| match (p, &all[f].file.kind) {
                (Some((recs, Some(sig))), FileKind::Object { object, .. }) => {
                    Some((*sig, compiled_as(object).unwrap_or_default(), recs.clone()))
                }
                _ => None,
            })
            .collect(),
    );
    let pch = &headers.records;
    // Each precompiled header's records hashed once, on every core: its
    // users' sources take their hashes rather than hash them again.
    // (In the incremental layout, kept beside the PDB from one link to the
    // next, by their records' hash.)
    let sigs: Vec<u32> = pch.keys().copied().collect();
    let cache_side = last_pdb.and(ilk).map(|i| i.side(kind::PCH));
    let cached = cache_side
        .as_ref()
        .map(crate::incremental::load_pch_hashes)
        .unwrap_or_default();
    // (Their records' hashes, by which the incremental layout keeps them:
    // tens of megabytes each, hashed on every core. Without an `.ilk`,
    // which nothing then reads, their signatures.)
    let keys: Vec<crate::identity::Id> = if ilk.is_some() {
        sigs.iter()
            .map(|sig| crate::incremental::stable_id_parallel(&pch[sig]))
            .collect()
    } else {
        sigs.iter()
            .map(|&sig| crate::identity::Id::from(sig))
            .collect()
    };
    let made: Vec<Option<HeaderHashes>> =
        turbonop_par::map_balanced(&(0..sigs.len()).collect::<Vec<_>>(), 1, |&i| {
            // (Kept from the last link; else hashed while symbols were
            // resolved; else now.)
            if let Some(h) = cached.get(&keys[i]) {
                return Some((h.clone(), false));
            }
            // (Those hashed early are ours: taken, not copied.)
            let early = ahead
                .lock()
                .ok()
                .filter(|_| hashing == merge::TypeHash::Folded && headers.is_alone(sigs[i]))
                .and_then(|mut m| m.remove(&sigs[i]));
            match early {
                Some(h) => Some((h, true)),
                None => merge::hash_records(&pch[&sigs[i]], hashing)
                    .ok()
                    .map(|h| (h, true)),
            }
        });
    if let Some(side) = &cache_side
        && made.iter().flatten().any(|m| m.1)
    {
        let entries: Vec<(crate::identity::Id, &[(u128, u8)])> = keys
            .iter()
            .zip(&made)
            .filter_map(|(&k, m)| m.as_ref().map(|m| (k, m.0.as_slice())))
            .collect();
        if let Err(e) = crate::incremental::save_pch_hashes(side, &entries) {
            warnings.push(Diagnostic::warning(
                Code::PDB_NOT_FOUND,
                format!("the precompiled headers' hashes: {e}"),
            ));
        }
    }
    let pch_hashes: turbonop_hash::Map<u32, Vec<(u128, u8)>> = made
        .into_iter()
        .zip(&sigs)
        .filter_map(|(h, &sig)| h.map(|h| (sig, h.0)))
        .collect();
    lap("type sources: precompiled headers");
    // (The sources to hash on from their headers': each one's place among
    // the sources, its header's signature, how many of its records.)
    let mut with_prefix: Vec<(usize, u32, usize)> = Vec::new();
    // (Each precompiled header's records' indices as the last link gave
    // them, in the PDB this link updates in place: not looked up again.)
    let key_of_sig: turbonop_hash::Map<u32, crate::identity::Id> =
        sigs.iter().copied().zip(keys.iter().copied()).collect();
    let pch_fixed = match (ilk, last_key) {
        (Some(i), Some(k)) => {
            crate::incremental::load_pch_indices(&i.side(kind::PCH_INDICES), k.guid)
        }
        _ => turbonop_hash::Map::default(),
    };
    let fixed_for = |sig: u32, count: usize| -> Option<Vec<u32>> {
        let v = pch_fixed.get(key_of_sig.get(&sig)?)?;
        (v.len() >= count).then(|| v[..count].to_vec())
    };
    // (Else each header's records once, a source of their own right before
    // their first user's: its users' first records theirs, not binned
    // again. By signature: the source, how many records.)
    let mut shared_of: turbonop_hash::Map<u32, (usize, usize)> = turbonop_hash::Map::default();
    // The type server an LF_TYPESERVER2 record names.
    let server_of =
        |t: &merge::ObjectRecords<'static>| -> Option<turbonop_codeview::types::TypeServer<'static>> {
            let rec = t.get(0)?;
            turbonop_codeview::TypeRecord {
                kind: kind_of(rec),
                data: rec.get(4..).unwrap_or_default(),
            }
            .type_server()
        };
    // Each type server, read once (the first object naming it says where
    // to look), all of them at once. (Known by its GUID and its name: the
    // Visual C++ libraries' have all the same GUID, all ones.)
    type ServerKey = ([u8; 16], Vec<u8>);
    let key_of = |server: &turbonop_codeview::types::TypeServer<'_>| -> ServerKey {
        (server.guid, server.name.to_ascii_lowercase())
    };
    let mut first_named: Vec<(turbonop_codeview::types::TypeServer<'static>, usize)> = Vec::new();
    {
        let mut named: turbonop_hash::Set<ServerKey> = turbonop_hash::Set::default();
        for (f, (t, _)) in records.iter().enumerate() {
            if let Some(server) = server_of(t)
                && named.insert(key_of(&server))
            {
                first_named.push((server, f));
            }
        }
    }
    // (A patch's type servers hashed on from what the last patch kept of
    // them, if they begin as they did then: `<pdb>.tsh`.)
    let kept_path = last_pdb
        .filter(|_| servers_kept)
        .and(ilk)
        .map(|i| i.side(kind::SERVERS));
    let kept_servers = kept_path
        .as_ref()
        .map(crate::incremental::load_server_hashes)
        .unwrap_or_default();
    // (Given up as read: written again, of the PDB written, once it is. Its
    // indices are the last PDB's only if it was written for it.)
    if let Some(p) = &kept_path {
        p.remove();
    }
    let indices_kept = last_key.is_some() && kept_servers.key == last_key;
    lap("type sources: servers' hashes read");
    let unusable = UnusableServers::default();
    #[allow(clippy::type_complexity)]
    let read_all: Vec<(
        Result<(PathBuf, u32, SourceOrPrehashed<'static>), Diagnostic>,
        Option<(String, crate::incremental::ServerHashes)>,
    )> = turbonop_par::map_balanced(&first_named, 1, |(server, f)| {
        let unit = &all[*f];
        let read_now = || read_server(server, unit.name(), unit.is_member(), lookup, &unusable);
        if kept_path.is_none() {
            let read = read_now().map(|s| (s.path, s.age, SourceOrPrehashed::Source(s.source)));
            return (read, None);
        }
        let t0 = std::time::Instant::now();
        let say = |what: &str, t: std::time::Instant| {
            if timing {
                eprintln!(
                    "  server: {what}: {:.1} ms",
                    t.elapsed().as_secs_f64() * 1000.0
                );
            }
        };
        match read_now() {
            Err(e) => (Err(e), None),
            Ok(Server {
                path,
                age,
                source: src,
            }) => {
                say("read", t0);
                let t0 = std::time::Instant::now();
                let key = path.to_string_lossy().into_owned();
                let (kept, now) = server_hashes_now(&src, kept_servers.servers.get(&key));
                say("chunks", t0);
                let empty = [Vec::new(), Vec::new()];
                let prefix = kept.map_or(&empty, |k| &k.hashes);
                let fixed = kept
                    .filter(|_| indices_kept)
                    .map_or([Vec::new(), Vec::new()], |k| k.indices.clone());
                match merge::Prehashed::pdb_with_prefix(src, &prefix[0], &prefix[1], fixed, hashing)
                {
                    Some((p, Ok(all_hashes))) => (
                        Ok((
                            path,
                            age,
                            SourceOrPrehashed::Prehashed(std::sync::Arc::new(p)),
                        )),
                        Some((key, now.with_hashes(all_hashes))),
                    ),
                    Some((p, Err(_))) => (
                        Ok((
                            path,
                            age,
                            SourceOrPrehashed::Prehashed(std::sync::Arc::new(p)),
                        )),
                        None,
                    ),
                    None => {
                        let why = format!("can't read the PDB '{key}'");
                        (
                            Err(no_debug_info(Code::CANNOT_READ_PDB, &why, unit.name())),
                            None,
                        )
                    }
                }
            }
        }
    });
    lap("type sources: servers read");
    let mut pending: turbonop_hash::Map<ServerKey, (String, crate::incremental::ServerHashes)> =
        turbonop_hash::Map::default();
    #[allow(clippy::type_complexity)]
    let mut read: turbonop_hash::Map<
        ServerKey,
        Result<(PathBuf, u32, SourceOrPrehashed<'static>), Diagnostic>,
    > = turbonop_hash::Map::default();
    for ((src, kept), (server, _)) in read_all.into_iter().zip(&first_named) {
        if let Some(k) = kept {
            pending.insert(key_of(server), k);
        }
        read.insert(key_of(server), src);
    }
    // Each type server read: its place among the sources, its path, its age.
    let mut servers: turbonop_hash::Map<ServerKey, (usize, PathBuf, u32)> =
        turbonop_hash::Map::default();
    // (Each server kept, with its place among the sources, for its map.)
    let mut servers_now: Vec<(usize, String, crate::incremental::ServerHashes)> = Vec::new();
    for (unit, (t, p)) in all.iter().zip(records) {
        let FileKind::Object { .. } = &unit.file.kind else {
            types.push(Types::None);
            continue;
        };
        if copied.get(unit.index).copied().unwrap_or(false) {
            types.push(Types::None);
            continue;
        }
        match t.get(0).map(kind_of) {
            Some(leaf::LF_TYPESERVER2) => {
                let server = server_of(&t).unwrap_or(turbonop_codeview::types::TypeServer {
                    guid: [0; 16],
                    age: 0,
                    name: b"",
                });
                let key = key_of(&server);
                let known = servers.entry(key.clone());
                if let std::collections::hash_map::Entry::Vacant(entry) = known {
                    // (Read again, from this object's directory, when the
                    // first object naming it couldn't find it.)
                    let found = read.remove(&key).unwrap_or_else(|| {
                        read_server(&server, unit.name(), unit.is_member(), lookup, &unusable)
                            .map(|s| (s.path, s.age, SourceOrPrehashed::Source(s.source)))
                    });
                    match found {
                        Ok((path, age, src)) => {
                            // (Noted for a repro case: in the order of the
                            // objects that name them.)
                            if let Some(reads) = lookup.reads {
                                reads.note(crate::reads::Read::TypeServer { path: path.clone() });
                            }
                            sources.push(src);
                            let place = sources.len() - 1;
                            if let Some((path, sh)) = pending.remove(&key) {
                                servers_now.push((place, path, sh));
                            }
                            entry.insert((place, path, age));
                        }
                        Err(e) => {
                            warnings.push(e);
                            types.push(Types::Lost);
                            continue;
                        }
                    }
                }
                let (place, path, age) = &servers[&key];
                // (The object's types added to it after it was saved.)
                if server.age > *age {
                    let why = format!(
                        "'{}' has other types than the object that uses it",
                        full_path(path)
                    );
                    warnings.push(no_debug_info(Code::PDB_WITH_OTHER_TYPES, &why, unit.name()));
                    types.push(Types::Lost);
                } else {
                    types.push(Types::Server(*place));
                }
            }
            // LF_PRECOMP: start, count, signature, name: the header's
            // records first.
            Some(leaf::LF_PRECOMP) => {
                let rec = t.get(0).expect("an LF_PRECOMP");
                let count = rec
                    .get(8..12)
                    .map_or(0, |b| u32::from_le_bytes(b.try_into().expect("4")));
                let sig = rec
                    .get(12..16)
                    .map_or(0, |b| u32::from_le_bytes(b.try_into().expect("4")));
                let name = rec.get(16..).unwrap_or_default();
                let name = &name[..name.iter().position(|&b| b == 0).unwrap_or(name.len())];
                // (One with fewer records than the object counts isn't the
                // one it was compiled with.)
                match headers
                    .find(sig, name)
                    .map(|key| (key, &pch[&key]))
                    .filter(|(_, h)| count as usize <= h.len())
                {
                    Some((sig, h)) => {
                        // (Its own records only, for one whose header is
                        // hashed, as they are (packed, not listed again):
                        // the header's put first on every core, below, not
                        // here one object at a time.)
                        let hashed = pch_hashes.contains_key(&sig);
                        let recs: merge::ObjectRecords<'static> = if hashed {
                            t.skip_first()
                        } else {
                            let mut recs: Vec<&'static [u8]> =
                                h.iter().take(count as usize).copied().collect();
                            recs.extend(t.iter().skip(1));
                            recs.into()
                        };
                        if hashed {
                            let count = count as usize;
                            if fixed_for(sig, count).is_none() && !shared_of.contains_key(&sig) {
                                // (Its records listed as it's hashed, on
                                // every core, below.)
                                shared_of.insert(sig, (sources.len(), count));
                                sources.push(SourceOrPrehashed::Source(Source::Object(
                                    merge::ObjectRecords::default(),
                                )));
                            }
                            with_prefix.push((sources.len(), sig, count));
                        }
                        sources.push(SourceOrPrehashed::Source(Source::Object(recs)));
                        types.push(Types::Source(sources.len() - 1));
                    }
                    None => {
                        let why = format!(
                            "its precompiled header's types can't be found: '{}' isn't in the link, or has changed",
                            String::from_utf8_lossy(name)
                        );
                        warnings.push(no_debug_info(
                            Code::PRECOMPILED_TYPES_NOT_FOUND,
                            &why,
                            unit.name(),
                        ));
                        types.push(Types::Lost);
                    }
                }
            }
            _ if p.is_some() || !t.is_empty() => {
                // (Its own records as they are, packed, without a header's.)
                let recs = match p {
                    None => t,
                    Some((h, _)) => {
                        let mut recs = Vec::with_capacity(h.len() + t.len());
                        recs.extend_from_slice(&h);
                        recs.extend(t.iter());
                        recs.into()
                    }
                };
                sources.push(SourceOrPrehashed::Source(Source::Object(recs)));
                types.push(Types::Source(sources.len() - 1));
            }
            _ if unknown_types(unit) => {
                warnings.push(damaged_debug_info(unit.name()));
                types.push(Types::Lost);
            }
            _ => types.push(Types::None),
        }
    }
    // (Hashed on from their headers', on every core.)
    let pch_users: Vec<(usize, crate::identity::Id, usize)> = with_prefix
        .iter()
        .filter_map(|&(i, sig, count)| Some((i, *key_of_sig.get(&sig)?, count)))
        .collect();
    // (The headers' own sources too: all their records hashed already.)
    let mut prehash: Vec<(usize, u32, usize)> = with_prefix.clone();
    prehash.extend(shared_of.iter().map(|(&sig, &(i, n))| (i, sig, n)));
    // (Each one's records moved out, to be hashed: not copied.)
    #[allow(clippy::type_complexity)]
    let work: Vec<(
        usize,
        u32,
        usize,
        std::sync::Mutex<merge::ObjectRecords<'static>>,
    )> = prehash
        .into_iter()
        .filter(|&(_, sig, _)| pch_hashes.contains_key(&sig))
        .filter_map(|(i, sig, count)| match &mut sources[i] {
            SourceOrPrehashed::Source(Source::Object(recs)) => {
                Some((i, sig, count, std::sync::Mutex::new(std::mem::take(recs))))
            }
            _ => None,
        })
        .collect();
    // (Each header's records, one list for all its users.)
    let pch_heads: turbonop_hash::Map<u32, std::sync::Arc<[&'static [u8]]>> = shared_of
        .iter()
        .filter_map(|(&sig, &(_, n))| {
            let h = pch.get(&sig)?;
            // (The header's own list, where all of it is wanted.)
            Some((
                sig,
                if n >= h.len() {
                    h.clone()
                } else {
                    std::sync::Arc::from(&h[..n])
                },
            ))
        })
        .collect();
    // (The objects with the most records first, each to the first thread
    // free: a few large ones, met last, left most threads idle.)
    let made = turbonop_par::map_costed(
        work.len(),
        // (A header's own source: its records listed as it's hashed.)
        |k| {
            let (i, sig, count, recs) = &work[k];
            let own = recs.lock().map_or(0, |r| r.len());
            let head = shared_of
                .get(sig)
                .filter(|&&(f, _)| f == *i)
                .map_or(0, |_| *count);
            (own + head) as u64
        },
        |k| -> Option<merge::Prehashed<'static>> {
            let (i, sig, count, recs) = &work[k];
            let (i, sig, count) = (*i, *sig, *count);
            let own = recs
                .lock()
                .map(|mut r| std::mem::take(&mut *r))
                .unwrap_or_default();
            let all = pch_hashes.get(&sig)?;
            let prefix = &all[..count.min(all.len())];
            // (The header's own source: its records alone.)
            if shared_of.get(&sig).is_some_and(|&(f, _)| f == i) {
                let head = pch_heads.get(&sig).map_or(&[][..], |h| &h[..]);
                return Some(merge::Prehashed::with_prefix(
                    head.to_vec(),
                    prefix,
                    Vec::new(),
                    hashing,
                ));
            }
            // (A user of a header merged once: the header's records not
            // copied, one list for all its users.)
            if fixed_for(sig, count).is_none()
                && let Some(&(from, n)) = shared_of.get(&sig)
                && n == count
                && let Some(head) = pch_heads.get(&sig)
            {
                return Some(merge::Prehashed::with_shared_prefix(
                    head.clone(),
                    own,
                    prefix,
                    from,
                    hashing,
                ));
            }
            // (Else its header's records, then its own.)
            let head = pch.get(&sig).map_or(&[][..], |h| &h[..count.min(h.len())]);
            let mut recs = Vec::with_capacity(head.len() + own.len());
            recs.extend_from_slice(head);
            recs.extend(own.iter());
            Some(merge::Prehashed::with_prefix(
                recs,
                prefix,
                fixed_for(sig, count).unwrap_or_default(),
                hashing,
            ))
        },
    );
    for ((i, _, _, _), p) in work.iter().zip(made) {
        let i = *i;
        if let Some(p) = p {
            sources[i] = SourceOrPrehashed::Prehashed(std::sync::Arc::new(p));
        }
    }
    lap("type sources");
    let prepared = merge::prepare_inputs_keeping(sources, hashing, hashes_kept);
    lap("types numbered");
    TypeWork {
        types,
        prepared,
        warnings,
        copied,
        last,
        servers: servers_now,
        pch_users,
        pch_fixed,
        sources: Vec::new(),
    }
}

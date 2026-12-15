//! The type servers (`/Zi`'s PDBs) the objects name: each read once.

use super::{ObjectTypes, TypeRequest};
use crate::diagnostic::{Code, Diagnostic};
use crate::ilk::kind;
use crate::incremental::{PdbKey, ServerHashes};
use crate::paths::full_path;
use crate::pdb::type_servers::{
    Server, UnusableServers, no_debug_info, read_server, server_hashes_now,
};
use crate::pdb_units::Unit;
use crate::type_records::kind_of;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use turbonop_codeview::TypeRecord;
use turbonop_codeview::types::TypeServer;
use turbonop_hash::{Map, Set};
use turbonop_pdb_write::merge::{self, ObjectRecords, Prehashed, SourceOrPrehashed};

/// The type server that an object's records (`types`) name, in their first
/// (an `LF_TYPESERVER2`).
fn server_of(types: &ObjectRecords<'static>) -> Option<TypeServer<'static>> {
    let record = types.get(0)?;
    TypeRecord {
        kind: kind_of(record),
        data: record.get(4..).unwrap_or_default(),
    }
    .type_server()
}

/// What a server is known by: its GUID and its name, in lower case (the
/// Visual C++ libraries' have all the same GUID, all ones).
type ServerKey = ([u8; 16], Vec<u8>);

fn key_of(server: &TypeServer<'_>) -> ServerKey {
    (server.guid, server.name.to_ascii_lowercase())
}

/// A type server read.
struct ReadServer {
    path: PathBuf,
    age: u32,
    source: SourceOrPrehashed<'static>,
    /// What to keep of it for the next patch, by its path.
    kept: Option<(String, ServerHashes)>,
}

impl From<Server> for ReadServer {
    fn from(server: Server) -> ReadServer {
        ReadServer {
            path: server.path,
            age: server.age,
            source: SourceOrPrehashed::Source(server.source),
            kept: None,
        }
    }
}

/// A type server among the sources.
struct Placed {
    source: usize,
    path: PathBuf,
    age: u32,
}

/// What the last patch kept of its type servers.
struct KeptServers {
    of_path: crate::incremental::TypeServers,
    /// Whether the indices kept are the PDB's that this link updates.
    are_indices_known: bool,
}

/// The link's type servers.
pub(super) struct Servers<'a> {
    request: &'a TypeRequest<'a>,
    unusable: UnusableServers,
    /// Those read and not yet used.
    read: Map<ServerKey, Result<ReadServer, Diagnostic>>,
    placed: Map<ServerKey, Placed>,
    /// Those to keep for the next patch: each one's place among the sources
    /// (for its map), path, and hashes.
    pub kept: Vec<(usize, String, ServerHashes)>,
}

impl<'a> Servers<'a> {
    /// The type servers that `found` (by object) name, each read once (the
    /// first object naming it says where to look), all of them at once.
    /// `last` is the last PDB's key, if this link updates it in place.
    pub fn read(
        request: &'a TypeRequest<'a>,
        found: &[ObjectTypes],
        hashing: merge::TypeHash,
        last: Option<PdbKey>,
    ) -> Servers<'a> {
        let mut first_named: Vec<(TypeServer<'static>, &Unit<'_>)> = Vec::new();
        let mut named: Set<ServerKey> = Set::default();
        for (unit, types) in request.objects.iter().zip(found) {
            if let Some(server) = server_of(&types.records)
                && named.insert(key_of(&server))
            {
                first_named.push((server, unit));
            }
        }
        // (A patch's type servers hashed on from what the last patch kept of
        // them, if they begin as they did then: `<pdb>.tsh`.)
        let kept = request
            .last_pdb
            .filter(|_| request.keeps_servers)
            .and(request.ilk)
            .map(|ilk| {
                let side = ilk.side(kind::SERVERS);
                let of_path = crate::incremental::load_server_hashes(&side);
                // (Given up as read: written again, of the PDB written, once
                // it is. Its indices are the last PDB's only if it was
                // written for it.)
                side.remove();
                KeptServers {
                    are_indices_known: last.is_some() && of_path.key == last,
                    of_path,
                }
            });
        let unusable = UnusableServers::default();
        let read = turbonop_par::map_balanced(&first_named, 1, |(server, unit)| {
            let server = read_server(
                server,
                unit.name(),
                unit.is_member(),
                request.lookup,
                &unusable,
            )?;
            match &kept {
                None => Ok(server.into()),
                Some(kept) => hashed(server, unit, kept, hashing, request.timing),
            }
        });
        Servers {
            request,
            unusable,
            read: first_named
                .iter()
                .map(|(server, _)| key_of(server))
                .zip(read)
                .collect(),
            placed: Map::default(),
            kept: Vec::new(),
        }
    }

    /// The type server that the object `unit` names in its records
    /// (`types`), among the sources: its place there.
    pub fn place(
        &mut self,
        unit: &Unit<'_>,
        types: &ObjectRecords<'static>,
        sources: &mut Vec<SourceOrPrehashed<'static>>,
    ) -> Result<usize, Diagnostic> {
        let server = server_of(types).unwrap_or(TypeServer {
            guid: [0; 16],
            age: 0,
            name: b"",
        });
        let key = key_of(&server);
        if !self.placed.contains_key(&key) {
            // (Read again, from this object's directory, when the first
            // object naming it couldn't find it.)
            let lookup = self.request.lookup;
            let read = self.read.remove(&key).unwrap_or_else(|| {
                read_server(
                    &server,
                    unit.name(),
                    unit.is_member(),
                    lookup,
                    &self.unusable,
                )
                .map(ReadServer::from)
            })?;
            // (Noted for a repro case: in the order of the objects that name
            // them.)
            if let Some(reads) = lookup.reads {
                let path = read.path.clone();
                reads.note(crate::reads::Read::TypeServer { path });
            }
            let source = sources.len();
            sources.push(read.source);
            if let Some((path, hashes)) = read.kept {
                self.kept.push((source, path, hashes));
            }
            let placed = Placed {
                source,
                path: read.path,
                age: read.age,
            };
            self.placed.insert(key.clone(), placed);
        }
        let placed = &self.placed[&key];
        // (The object's types added to it after it was saved.)
        if server.age > placed.age {
            let why = format!(
                "'{}' has other types than the object that uses it",
                full_path(&placed.path)
            );
            return Err(no_debug_info(Code::PDB_WITH_OTHER_TYPES, &why, unit.name()));
        }
        Ok(placed.source)
    }
}

/// `server`, which the object `unit` names, hashed on from what was `kept` of
/// it, and with what to keep for the next patch.
fn hashed(
    server: Server,
    unit: &Unit<'_>,
    kept: &KeptServers,
    hashing: merge::TypeHash,
    timing: bool,
) -> Result<ReadServer, Diagnostic> {
    let started = Instant::now();
    let key = server.path.to_string_lossy().into_owned();
    let (last, now) = server_hashes_now(&server.source, kept.of_path.servers.get(&key));
    if timing {
        let taken = started.elapsed().as_secs_f64() * 1000.0;
        crate::tell(&format!("  server: chunks: {taken:.1} ms"));
    }
    let empty = [Vec::new(), Vec::new()];
    let [types, ids] = last.map_or(&empty, |k| &k.hashes);
    let fixed = last
        .filter(|_| kept.are_indices_known)
        .map_or([Vec::new(), Vec::new()], |k| k.indices.clone());
    let Some((source, hashes)) =
        Prehashed::pdb_with_prefix(server.source, types, ids, fixed, hashing)
    else {
        let why = format!("can't read the PDB '{key}'");
        return Err(no_debug_info(Code::CANNOT_READ_PDB, &why, unit.name()));
    };
    Ok(ReadServer {
        path: server.path,
        age: server.age,
        source: SourceOrPrehashed::Prehashed(Arc::new(source)),
        kept: hashes.ok().map(|h| (key, now.with_hashes(h))),
    })
}

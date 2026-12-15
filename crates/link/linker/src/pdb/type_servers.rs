//! Type servers: the PDBs that `/Zi` objects' types are in, looked for, read,
//! and known again by their hashes.

use super::types::in_place;
use crate::diagnostic::{Code, Diagnostic};
use crate::paths::full_path;
use std::path::{Path, PathBuf};
use turbonop_pdb_write::merge;
use turbonop_pdb_write::merge::Source;

/// The library a member's file name (`x.lib(member.obj)`) names: the
/// longest prefix before a `(` that is a file (a library's path may hold
/// parentheses, `C:\Program Files (x86)\...`, and so may a member's name).
pub fn library_path(file_name: &str) -> Option<&str> {
    let member = file_name.strip_suffix(')')?;
    member
        .match_indices('(')
        .map(|(p, _)| &member[..p])
        .rfind(|lib| Path::new(lib).is_file())
}

/// Where a type server named `name` may be, for an object named
/// `object_path` (a library's member: `x.lib(member.obj)`), in the order
/// they are tried: the path it names; then the object's directory, or a
/// member's library's, where link.exe finds the Visual C++ libraries' type
/// servers (`LIBCMT.lib`'s members name
/// `F:\1\s\binaries\amd64ret\lib\amd64\libcmt.amd64.pdb`, which is beside
/// it); then the directory of the PDB the link writes (`pdb`).
fn server_candidates(
    name: &str,
    object_path: &str,
    member: bool,
    pdb: Option<&Path>,
) -> Vec<PathBuf> {
    let mut candidates = vec![PathBuf::from(name)];
    // (Its file name by either separator: the path is the compiler's
    // machine's, whatever this one's.)
    let file = file_name(name);
    if file.is_empty() {
        return candidates;
    }
    let object = if member {
        library_path(object_path)
    } else {
        Some(object_path)
    };
    for beside in [object.map(Path::new), pdb].into_iter().flatten() {
        if let Some(dir) = beside.parent() {
            candidates.push(dir.join(file));
        }
    }
    candidates
}

/// The file name of a Windows path, whatever this machine's are.
fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// A type server, read: where it was found, its age (an object it knows
/// less of than the object does names a later one), and its records.
pub struct Server {
    pub path: PathBuf,
    pub age: u32,
    pub source: Source<'static>,
}

/// The PDBs read that an object's types aren't in: each one's GUID, if it
/// could be read.
pub type UnusableServers = std::sync::Mutex<turbonop_hash::Map<PathBuf, Option<[u8; 16]>>>;

/// Reads the type server an object names (a `/Zi` object's
/// `LF_TYPESERVER2`): the first of its [`server_candidates`] with the GUID
/// the object gives (a PDB made again since has another, and its types
/// aren't the object's), each read from where a `/PDBMAP` sends it, if one
/// does. If there is none, link.exe's warning about the object, by the
/// last of them.
pub fn read_server(
    server: &turbonop_codeview::types::TypeServer<'_>,
    object_path: &str,
    member: bool,
    lookup: &crate::reads::ServerLookup<'_>,
    unusable: &UnusableServers,
) -> Result<Server, Diagnostic> {
    let known = || {
        unusable
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    let name = String::from_utf8_lossy(server.name).into_owned();
    let mut last = PathBuf::new();
    let mut problem = None;
    for candidate in server_candidates(&name, object_path, member, lookup.pdb) {
        last = lookup.mapped(candidate);
        if !last.is_file() {
            problem = None;
            continue;
        }
        let mismatched = Some((Code::PDB_WITHOUT_TYPES, "has no types for"));
        // (Not read again for each of the objects that name it.)
        match known().get(&last) {
            Some(Some(guid)) if *guid == server.guid => {}
            Some(Some(_)) => {
                problem = mismatched;
                continue;
            }
            Some(None) => {
                problem = Some((Code::CANNOT_READ_PDB, ""));
                continue;
            }
            None => {}
        }
        let read = crate::inputs::read(&last)
            .map_err(|e| e.to_string())
            .and_then(server_source);
        let guid = read.as_ref().ok().map(|s| s.0);
        if guid != Some(server.guid) {
            known().insert(last.clone(), guid);
        }
        match read {
            Ok((guid, age, source)) if guid == server.guid => {
                return Ok(Server {
                    path: last,
                    age,
                    source,
                });
            }
            Ok(_) => problem = mismatched,
            Err(_) => problem = Some((Code::CANNOT_READ_PDB, "")),
        }
    }
    let shown = full_path(last);
    Err(match problem {
        None => {
            let object = crate::diagnostic::shown_name(object_path);
            no_debug_info(
                Code::PDB_NOT_FOUND,
                &format!(
                    "PDB '{}' isn't next to '{object}', nor at '{shown}'",
                    file_name(&name)
                ),
                object_path,
            )
        }
        Some((Code::CANNOT_READ_PDB, _)) => no_debug_info(
            Code::CANNOT_READ_PDB,
            &format!("can't read the PDB '{shown}'"),
            object_path,
        ),
        Some((code, what)) => no_debug_info(
            code,
            &format!("'{shown}' {what} the object that uses it"),
            object_path,
        ),
    })
}

/// link.exe's warning about an object whose types can't be had (`why`): it
/// is linked as if it had no debug information ([`Types::Lost`](super::types::Types::Lost)).
pub fn no_debug_info(code: Code, why: &str, object_path: &str) -> Diagnostic {
    Diagnostic::warning(code, format!("{why}; its debug information is left out"))
        .about(object_path)
}

/// A type server's (`src`'s) kept hashes (`kept`), if it still begins with
/// the records they were of (their bytes' chunks' hashes the same); and
/// what it is now, for the next (its counts and chunks' hashes, the hashes
/// to come). Each chunk hashed once, on every core.
pub fn server_hashes_now<'k>(
    src: &Source<'_>,
    kept: Option<&'k crate::incremental::ServerHashes>,
) -> (
    Option<&'k crate::incremental::ServerHashes>,
    crate::incremental::ServerHashes,
) {
    use crate::incremental::SERVER_CHUNK;
    let Source::Pdb { types, ids, .. } = src else {
        return (None, crate::incremental::ServerHashes::default());
    };
    // (Records `range`'s bytes' hash.)
    let bytes = |r: &merge::Records<'_>, range: std::ops::Range<usize>| {
        let parts: Vec<&[u8]> = range.filter_map(|i| r.get(i)).collect();
        crate::identity::ContentHash::of(&parts)
    };
    let chunks = |r: &merge::Records<'_>| -> Vec<crate::identity::ContentHash> {
        let n = r.len();
        let starts: Vec<usize> = (0..n).step_by(SERVER_CHUNK).collect();
        turbonop_par::map_balanced(&starts, 1, |&s| bytes(r, s..n.min(s + SERVER_CHUNK)))
    };
    let now = crate::incremental::ServerHashes {
        counts: [crate::n32(types.len()), crate::n32(ids.len())],
        chunks: [chunks(types), chunks(ids)],
        hashes: [Vec::new(), Vec::new()],
        indices: [Vec::new(), Vec::new()],
    };
    // (Its whole chunks the same as now's; a last part chunk, hashed
    // again over just its records.)
    let begins_with =
        |r: &merge::Records<'_>, k: usize, kept: &crate::incremental::ServerHashes| {
            let count = kept.counts[k] as usize;
            let was = &kept.chunks[k];
            if count > r.len() || was.len() != count.div_ceil(SERVER_CHUNK) {
                return false;
            }
            let whole = count / SERVER_CHUNK;
            was[..whole] == now.chunks[k][..whole]
                && (whole == was.len() || bytes(r, whole * SERVER_CHUNK..count) == was[whole])
        };
    let valid = kept.filter(|k| begins_with(types, 0, k) && begins_with(ids, 1, k));
    (valid, now)
}

/// A type server (its bytes `data`): its GUID, its age, and as a merge's
/// source its TPI and IPI records, and its names.
fn server_source(data: &'static [u8]) -> Result<([u8; 16], u32, Source<'static>), String> {
    let pdb = turbonop_pdb::Pdb::parse(data).map_err(|e| e.to_string())?;
    let pdb: &'static turbonop_pdb::Pdb<'static> = Box::leak(Box::new(pdb));
    let (guid, age) = (pdb.info().guid(), pdb.info().age());
    // (Packed, 4 bytes a record; a PDB too large to pack, as slices.)
    let (types, ids) = match (pdb.packed_type_records(), pdb.packed_id_records()) {
        (Ok(types), Ok(ids)) => (
            merge::Records::Packed {
                file: data,
                records: types,
            },
            merge::Records::Packed {
                file: data,
                records: ids,
            },
        ),
        _ => (
            merge::Records::Slices(in_place(
                pdb.whole_type_records().map_err(|e| e.to_string())?,
            )),
            merge::Records::Slices(in_place(pdb.whole_id_records().map_err(|e| e.to_string())?)),
        ),
    };
    let source = Source::Pdb {
        types,
        ids,
        names: pdb.names().ok(),
    };
    Ok((guid, age, source))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A library's member's type server is looked for beside the library
    /// (as link.exe finds the Visual C++ libraries'), whatever parentheses
    /// the library's path and the member's name hold.
    #[test]
    fn a_members_type_server_is_looked_for_beside_its_library() {
        let dir =
            std::env::temp_dir().join(format!("turbonop-link-server (x86)-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let lib = dir.join("LIBCMT (1).lib");
        std::fs::write(&lib, b"!<arch>\n").unwrap();
        let lib = lib.display().to_string();
        let member = format!(r"{lib}(F:\1\s\objr\amd64\cpu_disp (2).obj)");
        assert_eq!(library_path(&member), Some(lib.as_str()));
        assert_eq!(library_path("a.obj"), None);
        let server = r"F:\1\s\binaries\amd64ret\lib\amd64\libcmt.amd64.pdb";
        assert_eq!(
            server_candidates(server, &member, true, None),
            [PathBuf::from(server), dir.join("libcmt.amd64.pdb")]
        );
        // An object of the command line: its own directory.
        let object = dir.join("a.obj").display().to_string();
        assert_eq!(
            server_candidates(server, &object, false, Some(Path::new("out/x.pdb"))),
            [
                PathBuf::from(server),
                dir.join("libcmt.amd64.pdb"),
                Path::new("out").join("libcmt.amd64.pdb")
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

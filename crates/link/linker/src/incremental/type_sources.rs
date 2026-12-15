//! The hashes and indices of the records of precompiled headers' objects and
//! of type servers' PDBs, so that a relink needn't read them again.

use super::region::{PdbKey, Reader};
use crate::identity::ContentHash;
use crate::ilk::Side;
use turbonop_hash::Map;
use turbonop_pdb_write::merge::MergedIndex;

/// The precompiled headers' hashes side file's first bytes.
const PCH_MAGIC: &[u8; 8] = b"TNPCH002";

/// Writes each precompiled header's records' hashes and flags (see
/// `merge::hash_records`), by its records' hash, to `path`.
pub fn save_pch_hashes(
    side: &Side,
    entries: &[(ContentHash, &[(u128, u8)])],
) -> std::io::Result<()> {
    let mut out = PCH_MAGIC.to_vec();
    out.extend_from_slice(&crate::n32(entries.len()).to_le_bytes());
    for (key, list) in entries {
        out.extend_from_slice(&key.to_le_bytes());
        out.extend_from_slice(&crate::n32(list.len()).to_le_bytes());
        for (h, f) in *list {
            out.extend_from_slice(&h.to_le_bytes());
            out.push(*f);
        }
    }
    side.write(&out)
}

/// The precompiled headers' hashes at `path` (see [`save_pch_hashes`]);
/// none if there are none (or they're damaged).
pub fn load_pch_hashes(side: &Side) -> Map<ContentHash, Vec<(u128, u8)>> {
    let read = || -> Option<Map<ContentHash, Vec<(u128, u8)>>> {
        let data = side.read()?;
        let mut r = Reader {
            data: data.strip_prefix(PCH_MAGIC)?,
        };
        let mut out = Map::default();
        for _ in 0..r.u32()? {
            let key = r.identity()?;
            let n = r.u32()? as usize;
            let (bytes, rest) = r.data.split_at_checked(17 * n)?;
            r.data = rest;
            let list = bytes
                .as_chunks::<17>()
                .0
                .iter()
                .map(|e| (u128::from_le_bytes(e[..16].try_into().expect("16")), e[16]))
                .collect();
            out.insert(key, list);
        }
        r.data.is_empty().then_some(out)
    };
    read().unwrap_or_default()
}

/// The type servers' hashes side file's first bytes.
const TSH_MAGIC: &[u8; 8] = b"TNTSH004";

/// How many of a type server's records one of [`ServerHashes`]' chunk
/// ids is of: each chunk's bytes hashed apart, on every core.
pub const SERVER_CHUNK: usize = 4096;

/// What a patch kept of a type server: its types' and ids' counts, their
/// records' bytes' hashes ([`SERVER_CHUNK`] records each, the last
/// perhaps fewer), their records' hashes (see
/// `merge::Prehashed::pdb_with_prefix`), and their indices in the PDB the
/// patch wrote (0 for none; see [`TypeServers`]' key).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServerHashes {
    pub counts: [u32; 2],
    pub chunks: [Vec<ContentHash>; 2],
    pub hashes: [Vec<u128>; 2],
    pub indices: [Vec<MergedIndex>; 2],
}

impl ServerHashes {
    /// The same, its records' hashes `hashes`.
    pub fn with_hashes(mut self, hashes: [Vec<u128>; 2]) -> ServerHashes {
        self.hashes = hashes;
        self
    }
}

/// The type servers' side file (`<pdb>.tsh`): the PDB whose indices they
/// hold (its key: the indices are only that PDB's), and each server's
/// hashes, by path.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TypeServers {
    pub key: Option<PdbKey>,
    pub servers: Map<String, ServerHashes>,
}

/// Writes the type servers' hashes (`servers`: by path), their indices
/// those of the PDB `key`, to `path`.
pub fn save_server_hashes(
    side: &Side,
    key: PdbKey,
    servers: &[(String, ServerHashes)],
) -> std::io::Result<()> {
    let mut out = TSH_MAGIC.to_vec();
    out.extend_from_slice(&key.guid);
    out.extend_from_slice(&key.age.to_le_bytes());
    out.extend_from_slice(&crate::n32(servers.len()).to_le_bytes());
    for (p, s) in servers {
        out.extend_from_slice(&crate::n32(p.len()).to_le_bytes());
        out.extend_from_slice(p.as_bytes());
        for k in 0..2 {
            out.extend_from_slice(&s.counts[k].to_le_bytes());
            out.extend_from_slice(&crate::n32(s.chunks[k].len()).to_le_bytes());
            for c in &s.chunks[k] {
                out.extend_from_slice(&c.to_le_bytes());
            }
            out.extend_from_slice(&crate::n32(s.hashes[k].len()).to_le_bytes());
            for h in &s.hashes[k] {
                out.extend_from_slice(&h.to_le_bytes());
            }
            out.extend_from_slice(&crate::n32(s.indices[k].len()).to_le_bytes());
            for v in &s.indices[k] {
                out.extend_from_slice(&v.to_le_bytes());
            }
        }
    }
    side.write(&out)
}

/// The precompiled headers' indices side's first bytes.
const PCH_INDICES_MAGIC: &[u8; 8] = b"TNPCI002";

/// Writes each precompiled header's records' indices in the PDB `guid`
/// (by its records' hash; 0 for a record not numbered): its users' records
/// map to them in the next link that updates that PDB, not looked up.
pub fn save_pch_indices(
    side: &Side,
    guid: [u8; 16],
    entries: &[(ContentHash, &[MergedIndex])],
) -> std::io::Result<()> {
    let mut out = PCH_INDICES_MAGIC.to_vec();
    out.extend_from_slice(&guid);
    out.extend_from_slice(&crate::n32(entries.len()).to_le_bytes());
    for (key, list) in entries {
        out.extend_from_slice(&key.to_le_bytes());
        out.extend_from_slice(&crate::n32(list.len()).to_le_bytes());
        for v in *list {
            out.extend_from_slice(&v.to_le_bytes());
        }
    }
    side.write(&out)
}

/// The precompiled headers' indices in the PDB `guid` (see
/// [`save_pch_indices`]); none if they're another PDB's (or none, or
/// damaged).
pub fn load_pch_indices(side: &Side, guid: [u8; 16]) -> Map<ContentHash, Vec<MergedIndex>> {
    let read = || -> Option<Map<ContentHash, Vec<MergedIndex>>> {
        let data = side.read()?;
        let rest = data.strip_prefix(PCH_INDICES_MAGIC)?;
        let (g, rest) = rest.split_first_chunk::<16>()?;
        if *g != guid {
            return None;
        }
        let mut r = Reader { data: rest };
        let mut out = Map::default();
        for _ in 0..r.u32()? {
            let key = r.identity()?;
            let n = r.u32()? as usize;
            let list = (0..n).map(|_| r.u32().map(MergedIndex::new));
            let list = list.collect::<Option<_>>()?;
            out.insert(key, list);
        }
        Some(out)
    };
    read().unwrap_or_default()
}

/// The type servers' hashes at `path` (see [`save_server_hashes`]); none
/// if there are none (or they're damaged).
pub fn load_server_hashes(side: &Side) -> TypeServers {
    let read = || -> Option<TypeServers> {
        let data = side.read()?;
        let mut r = Reader {
            data: data.strip_prefix(TSH_MAGIC)?,
        };
        let (guid, rest) = r.data.split_first_chunk::<16>()?;
        r.data = rest;
        let key = PdbKey {
            guid: *guid,
            age: r.u32()?,
        };
        let mut out = Map::default();
        for _ in 0..r.u32()? {
            let p = String::from_utf8(r.bytes()?.to_vec()).ok()?;
            let mut s = ServerHashes::default();
            for k in 0..2 {
                s.counts[k] = r.u32()?;
                for _ in 0..r.u32()? {
                    s.chunks[k].push(r.identity()?);
                }
                let n = r.u32()? as usize;
                let (b, rest) = r.data.split_at_checked(16 * n)?;
                r.data = rest;
                s.hashes[k] = b
                    .as_chunks::<16>()
                    .0
                    .iter()
                    .map(|c| u128::from_le_bytes(*c))
                    .collect();
                let n = r.u32()? as usize;
                let (b, rest) = r.data.split_at_checked(4 * n)?;
                r.data = rest;
                s.indices[k] = b
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|c| MergedIndex::new(u32::from_le_bytes(*c)))
                    .collect();
            }
            out.insert(p, s);
        }
        r.data.is_empty().then_some(TypeServers {
            key: Some(key),
            servers: out,
        })
    };
    read().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::super::tests::side_dir;
    use super::*;
    use crate::identity::numbered::hash;

    /// The type servers' hashes: written, read back the same, by path; a
    /// damaged file is none.
    #[test]
    fn type_servers_hashes_survive_a_round_trip() {
        let dir = side_dir("tsh");
        let path = dir.join("p.tsh");
        let a = ServerHashes {
            counts: [5000, 3],
            chunks: [vec![hash(1), hash(2)], vec![hash(3)]],
            hashes: [vec![7; 5000], vec![8, 9, 10]],
            indices: [
                vec![MergedIndex::of_record(0); 5000],
                [0, 0x1001, 0x1002].map(MergedIndex::new).to_vec(),
            ],
        };
        let b = ServerHashes::default();
        let key = PdbKey {
            guid: [3; 16],
            age: 9,
        };
        save_server_hashes(
            &crate::ilk::write_side(&path),
            key,
            &[("a.pdb".into(), a.clone()), ("b.pdb".into(), b.clone())],
        )
        .unwrap();
        let got = load_server_hashes(&crate::ilk::read_side(&path));
        assert_eq!(got.key, Some(key));
        assert_eq!(got.servers.len(), 2);
        assert_eq!(got.servers.get("a.pdb"), Some(&a));
        assert_eq!(got.servers.get("b.pdb"), Some(&b));
        crate::ilk::truncate_side(&path);
        assert_eq!(
            load_server_hashes(&crate::ilk::read_side(&path)),
            TypeServers::default()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

//! The type hashes' member (`turbonop_pdb_write::type_index`): each
//! member object's type records hashed as turbonop-link's merge hashes
//! them, so that its links needn't. No symbol names it: other linkers
//! never take it in.

use turbonop_pdb_write::type_index::{self, Entry, Kind};

/// A member's data and holes (see `turbonop_fold::coff::rewrite`).
pub type Piece<'a> = (&'a [u8], &'a [(usize, &'a [u8])]);

/// A member's bytes in full: `data`, its holes filled.
fn whole(data: &[u8], holes: &[(usize, &[u8])]) -> Vec<u8> {
    turbonop_coff_object::skeleton_parts(data, holes).concat()
}

/// `bytes`' `.debug$T` and `.debug$P` (empty if it hasn't one, or isn't an
/// object), and its machine.
fn type_sections(bytes: &[u8]) -> Option<(Vec<u8>, Vec<u8>, u16)> {
    let f = turbonop_coff_object::ObjectFile::parse(bytes).ok()?;
    let get = |name: &[u8]| {
        f.section_by_name(name)
            .map(|s| f.section_data(s).to_vec())
            .unwrap_or_default()
    };
    Some((get(b".debug$T"), get(b".debug$P"), f.machine().0))
}

/// The member for the library whose members are `members` (each its data
/// and holes), in order; `None` if no member has types to hash. The
/// precompiled headers' objects among them are hashed first, then the
/// rest (their users against them), each member on a core of its own.
pub fn member(members: &[Piece<'_>]) -> Option<Vec<u8>> {
    // (Only the members with holes are put together: most aren't.)
    let sections = |i: usize| -> Option<(Vec<u8>, Vec<u8>, u16)> {
        let (data, holes) = members[i];
        if holes.is_empty() {
            type_sections(data)
        } else {
            type_sections(&whole(data, holes))
        }
    };
    let n = members.len();
    // The headers: their entries, by signature.
    let headers: Vec<Option<(u32, Entry, u16)>> = turbonop_par::map_range(n, 1, |i| {
        let (_, p, machine) = sections(i)?;
        let recs = type_index::records(&p);
        let sig = type_index::header_signature(&recs)?;
        let hashes = turbonop_pdb_write::merge::hash_records(&recs).ok()?;
        Some((
            sig,
            Entry {
                kind: Kind::Header,
                key: type_index::key(&p),
                header: 0,
                hashes,
            },
            machine,
        ))
    });
    let by_sig: std::collections::HashMap<u32, &Entry> =
        headers.iter().flatten().map(|(s, e, _)| (*s, e)).collect();
    let rest: Vec<Option<(Entry, u16)>> = turbonop_par::map_range(n, 1, |i| {
        let (t, p, machine) = sections(i)?;
        if !p.is_empty() {
            return None;
        }
        let recs = type_index::records(&t);
        let first = recs.first()?;
        let entry = match u16::from_le_bytes([first[2], first[3]]) {
            // (A type server's user: its records are the server's.)
            0x1515 => return None,
            0x1509 => {
                let (count, sig) = type_index::precomp(first)?;
                let h = by_sig.get(&sig)?;
                let prefix = h.hashes.get(..count)?;
                Entry {
                    kind: Kind::User,
                    key: type_index::key(&t),
                    header: h.key,
                    hashes: turbonop_pdb_write::merge::hash_records_after(prefix, &recs[1..])
                        .ok()?,
                }
            }
            _ => Entry {
                kind: Kind::Plain,
                key: type_index::key(&t),
                header: 0,
                hashes: turbonop_pdb_write::merge::hash_records(&recs).ok()?,
            },
        };
        Some((entry, machine))
    });
    let machine = headers
        .iter()
        .flatten()
        .map(|x| x.2)
        .chain(rest.iter().flatten().map(|x| x.1))
        .next()?;
    let entries: Vec<Entry> = headers
        .into_iter()
        .flatten()
        .map(|x| x.1)
        .chain(rest.into_iter().flatten().map(|x| x.0))
        .collect();
    Some(type_index::object(machine, &entries))
}

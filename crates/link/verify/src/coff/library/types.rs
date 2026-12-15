//! Members' debug information read through their types (`verify=full`):
//! each member whose type records turbonop-lib rewrote (shared types,
//! `--precomp`) must read the same as it did.
//!
//! A member's `.debug$S` names type and id records by index: its own, in
//! its `.debug$T`, and for a PCH user (`/Yu`, or a member sharing turbonop-lib's
//! precompiled types) those of its PCH object below its `LF_PRECOMP`'s
//! count. Sharing renumbers every index, moves records into a
//! precompiled-types member, and (for a user of a PCH whose object isn't
//! in the library, `--pch`) brings the records it reached of that PCH
//! object into the library. So each `.debug$S` is read in a canonical form
//! that doesn't depend on numbering: its bytes with every index blanked,
//! and each index's record as a structural hash (its kind and bytes, each
//! index in it in turn the hash of the record it names, through the PCH
//! object where it names one). Every `.debug$S` the rewritten member has
//! must be one the original had, read so: the same section, naming the
//! same records. A section that moved to a synthesized member isn't
//! compared here (nor are synthesized members': `compare-images` compares
//! the PDBs).
//!
//! A user's PCH object is found as linkers find it: its `.debug$P` ends in
//! `LF_ENDPRECOMP` with the user's signature, after as many records as the
//! user's count; among the library's members, or the PCH objects outside
//! it that were given (`--pch`, objects or archives of them). A user whose
//! PCH object isn't found (or two different ones are) can't be read
//! through its types, and is reported unchecked.

use turbonop_codeview::TypeIndex;
use turbonop_codeview::c13::CV_SIGNATURE_C13;
use turbonop_codeview::remap;
use turbonop_codeview::type_refs::{self, Ref};
use turbonop_codeview::types::leaf;
use turbonop_coff::section_characteristics;
use turbonop_coff_object::ObjectFile;
use turbonop_core::{u16_le_at, u32_le_at};
use turbonop_hash::Map;

use super::{Library, Pairing};
use crate::hash::H128;
use crate::report::Report;

/// The first index of a type record (lower ones are built-in types).
const FIRST: u32 = TypeIndex::FIRST_NON_SIMPLE;

/// A type section's records, each hashed structurally.
struct Stream {
    /// The index of its first own record, and its `LF_PRECOMP`'s range.
    base: u32,
    precomp: Option<Precomp>,
    hashes: Vec<u128>,
}

/// An `LF_PRECOMP`: indices from `start`, `count` of them, are those of
/// the PCH object whose `LF_ENDPRECOMP` has `signature`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Precomp {
    start: u32,
    count: u32,
    signature: u32,
}

impl Precomp {
    /// The PCH object's key: its signature, and its records' end (which
    /// [`precomp_of`] saw fit in 32 bits).
    fn key(self) -> (u32, u32) {
        (self.signature, self.start.wrapping_add(self.count))
    }
}

/// The structural hash of index `v` of `s` (whose PCH is `pch`).
fn index_hash(s: &Stream, pch: Option<&Stream>, v: u32) -> Option<u128> {
    if v < FIRST {
        return Some(u128::from(v));
    }
    if let Some(p) = s.precomp
        && v >= p.start
        && v - p.start < p.count
    {
        return index_hash(pch?, None, v);
    }
    s.hashes.get(v.checked_sub(s.base)? as usize).copied()
}

/// The first non-COMDAT section of `object` named `name`.
fn section<'d>(object: &ObjectFile<'d>, name: &[u8]) -> Option<&'d [u8]> {
    let coff = object.coff();
    coff.sections()
        .iter()
        .find(|s| {
            coff.section_name(s) == name
                && s.characteristics.get() & section_characteristics::LNK_COMDAT == 0
        })
        .map(|s| coff.section_data(s))
}

/// The types of `data` (a COFF object): its `.debug$T`, or a PCH object's
/// `.debug$P`.
fn types_of(data: &[u8]) -> Option<&[u8]> {
    let o = ObjectFile::parse(data).ok()?;
    section(&o, b".debug$T").or_else(|| section(&o, b".debug$P"))
}

/// A type section's `LF_PRECOMP`, if it begins with one whose range ends
/// at an index there can be.
fn precomp_of(types: &[u8]) -> Option<Precomp> {
    if u32_le_at(types, 0)? != CV_SIGNATURE_C13 || u16_le_at(types, 6)? != leaf::LF_PRECOMP {
        return None;
    }
    let precomp = Precomp {
        start: u32_le_at(types, 8)?,
        count: u32_le_at(types, 12)?,
        signature: u32_le_at(types, 16)?,
    };
    precomp.start.checked_add(precomp.count)?;
    Some(precomp)
}

/// A PCH object's key (its `LF_ENDPRECOMP`'s signature, and the index after
/// its records), read no further than its records' lengths.
fn pch_key(data: &[u8]) -> Option<(u32, u32)> {
    let o = ObjectFile::parse(data).ok()?;
    let p = section(&o, b".debug$P")?;
    if u32_le_at(p, 0)? != CV_SIGNATURE_C13 {
        return None;
    }
    let (mut at, mut index) = (4usize, FIRST);
    while at + 4 <= p.len() {
        if u16_le_at(p, at + 2)? == leaf::LF_ENDPRECOMP {
            return Some((u32_le_at(p, at + 4)?, index));
        }
        index += 1;
        at += 2 + usize::from(u16_le_at(p, at)?);
    }
    None
}

/// Hashes a type section's records (signature first), through `pch` for a
/// PCH user's indices into its PCH.
fn stream(types: &[u8], pch: Option<&Stream>) -> Result<Stream, String> {
    if u32_le_at(types, 0) != Some(CV_SIGNATURE_C13) {
        return Err("its types have no C13 signature".into());
    }
    let mut s = Stream {
        base: FIRST,
        precomp: None,
        hashes: Vec::new(),
    };
    let mut refs: Vec<Ref> = Vec::new();
    for r in remap::type_records(&types[4..]) {
        let (_, r) = r.map_err(|at| format!("a type record at {at:#x} overruns"))?;
        if s.hashes.is_empty() && s.precomp.is_none() && r.kind == leaf::LF_PRECOMP {
            let precomp = precomp_of(types).ok_or("its LF_PRECOMP can't be read")?;
            s.precomp = Some(precomp);
            s.base = precomp.key().1;
            continue;
        }
        let index = u32::try_from(s.hashes.len())
            .ok()
            .and_then(|n| s.base.checked_add(n))
            .ok_or("its type records run past the last index")?;
        refs.clear();
        type_refs::refs(r.kind, r.data, &mut refs)
            .map_err(|e| format!("record {index:#x}: {e:?}"))?;
        let mut h = H128::new();
        h.u64(u64::from(r.kind));
        let mut from = 0;
        for x in &refs {
            let at = x.offset as usize;
            h.bytes(&r.data[from..at]);
            let v = u32_le_at(r.data, at).ok_or("an index overruns its record")?;
            let named = if v >= index && v >= FIRST {
                None
            } else {
                index_hash(&s, pch, v)
            };
            h.u128(named.ok_or_else(|| format!("record {index:#x} names {v:#x}"))?);
            from = at + 4;
        }
        h.bytes(&r.data[from..]);
        s.hashes.push(h.finish());
    }
    Ok(s)
}

/// A `.debug$S` section read canonically through `s` (and its PCH): one
/// hash of its bytes with every index blanked and each index's structural
/// hash, in order.
fn canonical(section: &[u8], s: &Stream, pch: Option<&Stream>) -> Result<u128, String> {
    let mut blank = section.to_vec();
    let mut h = H128::new();
    let mut bad = None;
    remap::debug_s(&mut blank, &mut |v: u32, id: bool| {
        match index_hash(s, pch, v) {
            Some(x) => {
                h.u64(u64::from(id));
                h.u128(x);
            }
            None => {
                bad.get_or_insert(v);
            }
        }
        Some(FIRST)
    })
    .map_err(|e| format!("its .debug$S: {e:?}"))?;
    if let Some(v) = bad {
        return Err(format!(
            "its .debug$S names {v:#x}, which it has no record for"
        ));
    }
    h.u64(blank.len() as u64);
    h.bytes(&blank);
    Ok(h.finish())
}

/// The canonical form of each `.debug$S` of `data` (all, COMDATs too).
fn sections(data: &[u8], s: &Stream, pch: Option<&Stream>) -> Result<Vec<u128>, String> {
    let o = ObjectFile::parse(data).map_err(|e| e.to_string())?;
    let coff = o.coff();
    coff.sections()
        .iter()
        .filter(|h| coff.section_name(h) == b".debug$S")
        .map(|h| canonical(coff.section_data(h), s, pch))
        .collect()
}

/// The PCH objects among `datas`, by key (the first of each; a key two
/// different ones have maps to `None`).
fn pch_objects<'d>(
    datas: impl Iterator<Item = &'d [u8]>,
    wanted: &[(u32, u32)],
) -> Map<(u32, u32), Option<&'d [u8]>> {
    let datas: Vec<&[u8]> = datas.collect();
    let keys = turbonop_par::map(&datas, 4, |d| pch_key(d).filter(|k| wanted.contains(k)));
    let mut out: Map<(u32, u32), Option<&[u8]>> = Map::default();
    for (d, k) in datas.into_iter().zip(keys) {
        let Some(k) = k else { continue };
        out.entry(k)
            .and_modify(|e| {
                if e.is_some_and(|x| types_of(x) != types_of(d)) {
                    *e = None;
                }
            })
            .or_insert(Some(d));
    }
    out
}

/// The objects in `files` (each an object, or an archive of them).
pub(super) fn objects_in<'d>(files: &[&'d [u8]]) -> Vec<&'d [u8]> {
    let mut out = Vec::new();
    for &f in files {
        if turbonop_archive::Archive::is_archive(f) {
            if let Ok(a) = turbonop_archive::Archive::parse(f) {
                out.extend(a.files().map(|m| m.data));
            }
        } else {
            out.push(f);
        }
    }
    out
}

/// One member to compare: original and rewritten bytes, and their types.
struct Pair<'d> {
    original: usize,
    old: &'d [u8],
    new: &'d [u8],
    old_types: &'d [u8],
    new_types: &'d [u8],
}

/// Checks that each member whose types changed reads the same through
/// them (see the module's documentation); `outside` are the PCH objects
/// outside the library.
pub(super) fn check(
    o: &Library<'_>,
    r: &Library<'_>,
    p: &Pairing,
    outside: &[&[u8]],
    rep: &mut Report,
) {
    // The members whose types changed.
    let pairs: Vec<Pair<'_>> = turbonop_par::map_range(o.members.len(), 16, |i| {
        let j = p.of_original[i]?;
        let (old, new) = (o.members[i].data, r.members[j].data);
        if old == new {
            return None;
        }
        let (old_types, new_types) = (types_of(old)?, types_of(new)?);
        (old_types != new_types).then_some(Pair {
            original: i,
            old,
            new,
            old_types,
            new_types,
        })
    })
    .into_iter()
    .flatten()
    .collect();
    if pairs.is_empty() {
        return;
    }
    // The PCH objects they name, each hashed once.
    let wanted_old: Vec<(u32, u32)> = pairs
        .iter()
        .filter_map(|x| precomp_of(x.old_types).map(Precomp::key))
        .collect();
    let wanted_new: Vec<(u32, u32)> = pairs
        .iter()
        .filter_map(|x| precomp_of(x.new_types).map(Precomp::key))
        .collect();
    let old_pchs = pch_objects(
        o.members
            .iter()
            .map(|m| m.data)
            .chain(outside.iter().copied()),
        &wanted_old,
    );
    let new_pchs = pch_objects(
        r.members
            .iter()
            .map(|m| m.data)
            .chain(outside.iter().copied()),
        &wanted_new,
    );
    let all: Vec<(bool, (u32, u32), &[u8])> = old_pchs
        .iter()
        .filter_map(|(k, d)| d.map(|d| (false, *k, d)))
        .chain(
            new_pchs
                .iter()
                .filter_map(|(k, d)| d.map(|d| (true, *k, d))),
        )
        .collect();
    let hashed = turbonop_par::map_balanced(&all, 1, |&(_, _, d)| {
        types_of(d).and_then(|t| stream(t, None).ok())
    });
    let mut streams: Map<(bool, (u32, u32)), Stream> = Map::default();
    for ((new, k, _), s) in all.into_iter().zip(hashed) {
        if let Some(s) = s {
            streams.insert((new, k), s);
        }
    }
    // Each member, on every core.
    let results = turbonop_par::map_balanced(&pairs, 1, |x| {
        let pch = |types: &[u8], new: bool| -> Result<Option<&Stream>, String> {
            match precomp_of(types) {
                None => Ok(None),
                Some(p) => streams.get(&(new, p.key())).map(Some).ok_or_else(|| {
                    format!(
                        "its PCH object (signature {:#010x}) wasn't found{}",
                        p.signature,
                        if new { " in the rewritten library" } else { "" }
                    )
                }),
            }
        };
        let read = |data: &[u8], types: &[u8], new: bool| -> Result<Vec<u128>, String> {
            let pch = pch(types, new)?;
            let s = stream(types, pch)?;
            sections(data, &s, pch)
        };
        match (
            read(x.old, x.old_types, false),
            read(x.new, x.new_types, true),
        ) {
            (Err(why), _) => Outcome::Unchecked(why),
            (_, Err(why)) => Outcome::Failed(why),
            (Ok(mut before), Ok(after)) => {
                before.sort_unstable();
                for a in after {
                    if before.binary_search(&a).is_err() {
                        return Outcome::Failed(
                            "a .debug$S that names other records than any it had".into(),
                        );
                    }
                }
                Outcome::Same
            }
        }
    });
    for (x, out) in pairs.iter().zip(results) {
        match out {
            Outcome::Same => rep.checked("members whose types changed, read through them", 1),
            Outcome::Unchecked(why) => rep.unchecked(
                "members whose types changed but whose original can't be read through them (a PCH object not given: pch=)",
                || format!("{}: {why}", o.name(x.original)),
            ),
            Outcome::Failed(why) => rep.fail(
                "members whose debug information reads differently through their types",
                || format!("{}: {why}", o.name(x.original)),
            ),
        }
    }
}

/// What reading one member through its types found.
enum Outcome {
    Same,
    Unchecked(String),
    Failed(String),
}

#[cfg(test)]
#[path = "types_tests.rs"]
mod tests;

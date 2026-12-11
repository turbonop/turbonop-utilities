//! Clang's global type hashes: each type record's 8 bytes, as clang
//! writes them in an object's `.debug$H` (LLVM's `GloballyHashedType`):
//! the BLAKE3 hash of the record (its length, kind and body), each index
//! field of it in its body replaced by the hash of the record it names (a
//! simple type's index, below 0x1000, kept as its 4 bytes), the first 8
//! bytes of it. An object's types and ids are one list: an index names
//! the record at its place in it.

use turbonop_codeview::type_refs::{self, Ref};

/// `.debug$H`'s first 4 bytes.
pub const MAGIC: u32 = 0x0133_C9C5;
/// Its version, the only one.
const VERSION: u16 = 0;
/// Its hash algorithm, BLAKE3 (clang's; SHA-1's are 0 and 1, older).
const BLAKE3: u16 = 2;

/// The hashes of a `.debug$H` section's `data`, 8 bytes each, if it is
/// one of BLAKE3's: `None` for another version or algorithm, or a size
/// that isn't a whole number of hashes.
pub fn of_section(data: &[u8]) -> Option<&[u8]> {
    let head = data.get(..8)?;
    let magic = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
    let version = u16::from_le_bytes([head[4], head[5]]);
    let algorithm = u16::from_le_bytes([head[6], head[7]]);
    let hashes = &data[8..];
    (magic == MAGIC && version == VERSION && algorithm == BLAKE3 && hashes.len().is_multiple_of(8))
        .then_some(hashes)
}

/// The `i`th hash of [`of_section`]'s `hashes`.
pub fn at(hashes: &[u8], i: usize) -> Option<u64> {
    let b = hashes.get(i * 8..i * 8 + 8)?;
    Some(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

/// One record's hash (`record` whole: its length, kind and body), its
/// index fields' targets' hashes from `hash_of` (an index's, 0x1000 and
/// up, with whether its field names an id); `None` where one refers to a
/// record without one (clang's: none, its hash all zeros). `refs` is
/// scratch.
pub fn record(
    record: &[u8],
    refs: &mut Vec<Ref>,
    hash_of: impl Fn(u32, bool) -> Option<u64>,
) -> Result<Option<u64>, String> {
    if record.len() < 4 {
        return Err("a truncated type record".into());
    }
    let kind = u16::from_le_bytes([record[2], record[3]]);
    let body = &record[4..];
    refs.clear();
    type_refs::refs(kind, body, refs).map_err(|e| e.to_string())?;
    let mut h = blake3::Hasher::new();
    h.update(&record[..4]);
    let mut at = 0usize;
    for r in refs.iter() {
        let o = r.offset as usize;
        h.update(&body[at..o]);
        let field = [body[o], body[o + 1], body[o + 2], body[o + 3]];
        let ti = u32::from_le_bytes(field);
        if ti < 0x1000 {
            h.update(&field);
        } else {
            let Some(t) = hash_of(ti, r.id) else {
                return Ok(None);
            };
            h.update(&t.to_le_bytes());
        }
        at = o + 4;
    }
    h.update(&body[at..]);
    let out = h.finalize();
    let b = out.as_bytes();
    Ok(Some(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ])))
}

/// An object's records' hashes, in order (one list: its types and ids
/// together): 0 for a record clang gives none (one naming a record after
/// it).
pub fn of_object<'r>(records: impl IntoIterator<Item = &'r [u8]>) -> Result<Vec<u64>, String> {
    let mut out: Vec<u64> = Vec::new();
    let mut refs = Vec::new();
    for r in records {
        let h = record(r, &mut refs, |ti, _| {
            out.get((ti - 0x1000) as usize).copied().filter(|&h| h != 0)
        })?;
        out.push(h.unwrap_or(0));
    }
    Ok(out)
}

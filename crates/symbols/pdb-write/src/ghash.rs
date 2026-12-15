//! Clang's global type hashes: each type record's 8 bytes, as clang
//! writes them in an object's `.debug$H` (LLVM's `GloballyHashedType`):
//! the BLAKE3 hash of the record (its length, kind and body), each index
//! field of it in its body replaced by the hash of the record it names (a
//! simple type's index, below 0x1000, kept as its 4 bytes), the first 8
//! bytes of it. An object's types and ids are one list: an index names
//! the record at its place in it.

use turbonop_codeview::type_refs::{self, Ref};
use turbonop_codeview::types::TypeIndex;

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
        if ti < TypeIndex::FIRST_NON_SIMPLE {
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
            let place = ti - TypeIndex::FIRST_NON_SIMPLE;
            out.get(place as usize).copied().filter(|&h| h != 0)
        })?;
        out.push(h.unwrap_or(0));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The first records of one of Chromium's objects (clang-cl's), and
    /// the hashes its `.debug$H` gives them: among them, records that name
    /// earlier ones (a field list, a pointer, an argument list, a UDT's
    /// source line naming a type and an id).
    #[test]
    fn records_hash_as_clangs() {
        let known = [
            (
                "6a000515000080020000000000000000000000000000626173653a3a696e7465726e616c3a3a46656174757265506172616d5472616974733c626f6f6c3e002e3f41553f2446656174757265506172616d547261697473405f4e40696e7465726e616c4062617365404000f1",
                0xa8ec_1f64_9753_f324_u64,
            ),
            (
                "3a000312101500003000000044656661756c7456616c75655479706500f3f2f11015000030000000436163686553746f726167655479706500f3f2f1",
                0xfa26_e885_8b1b_f302,
            ),
            (
                "6a000515020010020110000000000000000000000100626173653a3a696e7465726e616c3a3a46656174757265506172616d5472616974733c626f6f6c3e002e3f41553f2446656174757265506172616d547261697473405f4e40696e7465726e616c4062617365404000f1",
                0x1323_f9ea_29e1_37bd,
            ),
            (
                "32000516000000002e5c2e2e5c2e2e5c626173655c6d6574726963735c6669656c645f747269616c5f706172616d732e6800f2f1",
                0x3389_8cc5_d083_e94d,
            ),
            ("0e000616021000000310000024000000", 0xd340_6b42_4808_25cc),
            ("0a000110300000000100f2f1", 0xee4f_f4f4_ab4e_b413),
            ("0a000210051000002c000100", 0xb100_de1f_870b_4f1c),
            ("0a0001120100000006100000", 0x4f2a_b4b4_7884_2466),
        ];
        let records: Vec<Vec<u8>> = known.iter().map(|(r, _)| hex(r)).collect();
        let ours = of_object(records.iter().map(Vec::as_slice)).unwrap();
        let theirs: Vec<u64> = known.iter().map(|&(_, h)| h).collect();
        assert_eq!(ours, theirs);
        // (As a `.debug$H` holds them.)
        let mut section = MAGIC.to_le_bytes().to_vec();
        section.extend_from_slice(&[0, 0, 2, 0]);
        for h in &theirs {
            section.extend_from_slice(&h.to_le_bytes());
        }
        let hashes = of_section(&section).unwrap();
        assert_eq!(at(hashes, 7), Some(theirs[7]));
        assert_eq!(at(hashes, 8), None);
        // (Another algorithm's, or version's, or a part of a hash: none.)
        for (at, b) in [(6, 1), (4, 1)] {
            let mut other = section.clone();
            other[at] = b;
            assert!(of_section(&other).is_none());
        }
        assert!(of_section(&section[..section.len() - 1]).is_none());
    }

    /// A record naming one after it: none (clang's all zeros), and those
    /// that name it none.
    #[test]
    fn a_forward_reference_has_none() {
        let pointer_to_next = hex("0a000210011000002c000100");
        let int_pointer = hex("0a000210740000002c000100");
        let pointer_to_first = hex("0a000210001000002c000100");
        let h = of_object([
            &pointer_to_next[..],
            &int_pointer[..],
            &pointer_to_first[..],
        ])
        .unwrap();
        assert_eq!(h[0], 0);
        assert_ne!(h[1], 0);
        assert_eq!(h[2], 0);
    }
}

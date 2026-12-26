//! The tables of names that `.debug_names` replaced: `.debug_pubnames` and
//! `.debug_pubtypes`, GNU's of them (`.debug_gnu_pubnames`, which say what
//! each name is too), and Apple's hash tables (`__apple_names`,
//! `__apple_types`, `__apple_namespac`, `__apple_objc`).

use alloc::vec::Vec;

use turbonop_core::Endian;

use crate::Reader;
use crate::consts::*;

/// A name in `.debug_pubnames` or a table like it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicName<'d> {
    /// The unit it is in, by its `.debug_info` offset.
    pub unit: u64,
    /// Its entry's offset in the unit.
    pub entry: u64,
    /// The name.
    pub name: &'d [u8],
    /// In GNU's tables, what it is: its kind (bits 4 to 6), and whether it
    /// is static (bit 7).
    pub flags: Option<u8>,
}

/// The names of `data`, such a table; `gnu`, one of GNU's.
pub fn public_names(data: &[u8], endian: Endian, gnu: bool) -> Vec<PublicName<'_>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let mut r = Reader::new(data, pos, endian);
        let Some((_, end, dwarf64)) = r.initial_length() else {
            break;
        };
        r.data = &data[..end];
        pos = end;
        let (Some(_version), Some(unit), Some(_size)) =
            (r.uint(2), r.offset(dwarf64), r.offset(dwarf64))
        else {
            continue;
        };
        while let Some(entry) = r.offset(dwarf64).filter(|&o| o != 0) {
            let flags = if gnu { r.u8() } else { None };
            let Some(name) = r.cstr() else { break };
            out.push(PublicName {
                unit,
                entry,
                name,
                flags,
            });
        }
    }
    out
}

/// The names of `data`, one of Apple's tables, and the offset of each entry
/// that has it in `.debug_info`. `strings` is `.debug_str`.
pub fn apple_names<'d>(data: &[u8], strings: &'d [u8], endian: Endian) -> Vec<(&'d [u8], u64)> {
    let mut out = Vec::new();
    // (Tables that overlap can't say more than the bytes there are.)
    let most = data.len();
    let _ = read_apple(data, strings, endian, most, &mut out);
    out
}

fn read_apple<'d>(
    data: &[u8],
    strings: &'d [u8],
    endian: Endian,
    most: usize,
    out: &mut Vec<(&'d [u8], u64)>,
) -> Option<()> {
    let mut r = Reader::new(data, 0, endian);
    if r.uint(4)? != u64::from(APPLE_HASH_MAGIC) || r.uint(2)? != 1 {
        return None;
    }
    r.uint(2)?; // the hash function
    let buckets = r.uint(4)?;
    let hashes = r.uint(4)?;
    let header = usize::try_from(r.uint(4)?).ok()?;
    let tables = APPLE_HEADER_SIZE.checked_add(header)?;
    let base = r.uint(4)?;
    let mut atoms = Vec::new();
    for _ in 0..r.uint(4)?.min(64) {
        let kind = u16::try_from(r.uint(2)?).ok()?;
        let width = match u16::try_from(r.uint(2)?).ok()? {
            DW_FORM_DATA1 | DW_FORM_FLAG | DW_FORM_REF1 => 1,
            DW_FORM_DATA2 | DW_FORM_REF2 => 2,
            DW_FORM_DATA4 | DW_FORM_REF4 | DW_FORM_STRP | DW_FORM_SEC_OFFSET => 4,
            DW_FORM_DATA8 | DW_FORM_REF8 => 8,
            _ => return None,
        };
        atoms.push((kind, width));
    }
    // The buckets, each name's hash, and where each hash's names are.
    let skipped = buckets.checked_add(hashes)?.checked_mul(4)?;
    let mut offsets = Reader::new(data, tables, endian);
    offsets.bytes(skipped)?;
    for _ in 0..hashes {
        let at = usize::try_from(offsets.uint(4)?).ok()?;
        let mut r = Reader::new(data, at, endian);
        while let Some(string) = r.uint(4).filter(|&o| o != 0) {
            let string = usize::try_from(string).ok()?;
            let name = Reader::new(strings, string, endian).cstr();
            for _ in 0..r.uint(4)? {
                let mut entry = None;
                for &(kind, width) in &atoms {
                    let value = r.uint(width)?;
                    if kind == DW_ATOM_DIE_OFFSET {
                        entry = base.checked_add(value);
                    }
                }
                if out.len() >= most || atoms.is_empty() {
                    return None;
                }
                if let (Some(name), Some(entry)) = (name, entry) {
                    out.push((name, entry));
                } else {
                    out.push((b"", u64::MAX));
                }
            }
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gnu_public_names() {
        let mut data = alloc::vec![0u8; 0];
        let body = b"\x02\0\x10\0\0\0\x50\0\0\0\x2A\0\0\0\x30main\0\x3B\0\0\0\xA0n\0\0\0\0\0";
        data.extend(u32::try_from(body.len()).unwrap().to_le_bytes());
        data.extend(body);
        let all = public_names(&data, Endian::Little, true);
        let one = |entry, name, flags| PublicName {
            unit: 0x10,
            entry,
            name,
            flags: Some(flags),
        };
        assert_eq!(all, [one(0x2A, &b"main"[..], 0x30), one(0x3B, b"n", 0xA0)]);
        for n in 0..data.len() {
            let _ = public_names(&data[..n], Endian::Little, true);
        }
    }

    #[test]
    fn a_damaged_apple_table_ends() {
        let mut data = Vec::new();
        for word in [
            APPLE_HASH_MAGIC,
            1,
            1,
            2,
            12,
            0x100,
            1,
            0x0006_0001,
            0,
            7,
            8,
            48,
            48,
            1,
            2,
            0x20,
            0x30,
            0,
        ] {
            data.extend(word.to_le_bytes());
        }
        let strings = b"\0add\0";
        // (Both hashes' names are at 48, one name with two entries, of
        // which as many are read as there are bytes at most.)
        let all = apple_names(&data, strings, Endian::Little);
        assert!(all.len() <= data.len());
        for n in 0..data.len() {
            let _ = apple_names(&data[..n], strings, Endian::Little);
        }
    }
}

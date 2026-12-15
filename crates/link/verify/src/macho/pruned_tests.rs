//! Trees read from crafted DWARF.

use super::*;

/// A DWARF 4 unit of `depth` lexical blocks, each inside the one before:
/// (`.debug_info`, `.debug_abbrev`).
fn nested(depth: u32) -> (Vec<u8>, Vec<u8>) {
    // 1: a compile unit with children; 2: a lexical block with children.
    // Neither has attributes.
    let mut abbrev = vec![1, DW_TAG_COMPILE_UNIT as u8, 1, 0, 0];
    abbrev.extend([2, DW_TAG_LEXICAL_BLOCK as u8, 1, 0, 0, 0]);
    // The header (length, version, abbreviations' offset, address size),
    // the DIEs, and the ends of their children.
    let mut info = Vec::new();
    info.extend((7 + 2 * (depth + 1)).to_le_bytes());
    info.extend(4u16.to_le_bytes());
    info.extend(0u32.to_le_bytes());
    info.push(8);
    info.push(1);
    info.extend(std::iter::repeat_n(2, depth as usize));
    info.extend(std::iter::repeat_n(0, depth as usize + 1));
    (info, abbrev)
}

fn read(info: &[u8], abbrev: &[u8]) -> Option<usize> {
    let mut s = Sections::new(turbonop_core::Endian::Little);
    s.set(b"info", info);
    s.set(b"abbrev", abbrev);
    tree_in(s).map(|t| t.dies.len())
}

#[test]
fn a_tree_nested_past_the_limit_doesnt_read() {
    let (info, abbrev) = nested(10);
    assert_eq!(read(&info, &abbrev), Some(11));
    let (info, abbrev) = nested(MAX_DEPTH as u32 - 1);
    assert_eq!(read(&info, &abbrev), Some(MAX_DEPTH));
    // (Its comparison would recurse that deep.)
    let (info, abbrev) = nested(100_000);
    assert_eq!(read(&info, &abbrev), None);
}

/// An Apple accelerator table (`HASH`, version 1, no header data): `atoms`
/// as (kind, form), `buckets`, then `hashes` and an offset to `data` for
/// each, then `data`.
fn accelerator(atoms: &[(u16, u16)], buckets: &[u32], hashes: &[u32], data: &[u8]) -> Vec<u8> {
    let mut t = Vec::new();
    t.extend(APPLE_HASH_MAGIC.to_le_bytes());
    t.extend(1u16.to_le_bytes());
    t.extend(0u16.to_le_bytes());
    t.extend((buckets.len() as u32).to_le_bytes());
    t.extend((hashes.len() as u32).to_le_bytes());
    // Header data: the DIE offset base and the atoms.
    t.extend((8 + 4 * atoms.len() as u32).to_le_bytes());
    t.extend(0u32.to_le_bytes());
    t.extend((atoms.len() as u32).to_le_bytes());
    for &(kind, form) in atoms {
        t.extend(kind.to_le_bytes());
        t.extend(form.to_le_bytes());
    }
    for &b in buckets {
        t.extend(b.to_le_bytes());
    }
    for &h in hashes {
        t.extend(h.to_le_bytes());
    }
    let data_at = t.len() + 4 * hashes.len();
    for _ in hashes {
        t.extend((data_at as u32).to_le_bytes());
    }
    t.extend(data);
    t
}

/// The DJB hash of `name`, as the tables hash names.
fn djb(name: &[u8]) -> u32 {
    name.iter().fold(5381u32, |h, &c| {
        h.wrapping_mul(33).wrapping_add(u32::from(c))
    })
}

#[test]
fn an_accelerator_table_without_buckets_is_read_without_dividing_by_zero() {
    // Two hashes and no buckets, so the first bucket reads as the first
    // hash, 0: checking that the second hash is in the first's bucket
    // divides by the bucket count. (Neither hash has names.)
    let table = accelerator(
        &[(DW_ATOM_DIE_OFFSET, DW_FORM_DATA4)],
        &[],
        &[0, 1],
        &0u32.to_le_bytes(),
    );
    assert_eq!(apple_entries(&table, b"\0"), Ok(Vec::new()));
}

#[test]
fn an_accelerator_table_with_one_byte_die_offsets_is_an_error() {
    // A DIE offset of one byte, the only atom: an entry is one byte.
    let h = djb(b"f");
    let mut data = Vec::new();
    data.extend(1u32.to_le_bytes());
    data.extend(1u32.to_le_bytes());
    data.extend([7, 0, 0, 0, 0]);
    let table = accelerator(&[(DW_ATOM_DIE_OFFSET, DW_FORM_DATA1)], &[0], &[h], &data);
    assert!(apple_entries(&table, b"\0f\0").is_err());
}

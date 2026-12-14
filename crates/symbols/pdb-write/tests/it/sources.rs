//! `/src/headerblock`, as link.exe 14.52 writes it for `/NATVIS` files.

use turbonop_pdb_write::streams::{SourceFile, source_header_block};

/// A `/NATVIS` file's entry: its name and virtual name at `ni`.
fn natvis(ni: u32, sig: u32, size: u32) -> SourceFile {
    SourceFile {
        file: ni,
        object: 0,
        virtual_name: ni,
        sig,
        size,
    }
}

/// The map's buckets, from the stream: (capacity, the present bits' first
/// word, each present bucket's key in order).
fn buckets(block: &[u8]) -> (u32, u32, Vec<u32>) {
    let u = |at: usize| u32::from_le_bytes(block[at..at + 4].try_into().unwrap());
    let capacity = u(68);
    assert_eq!(u(72), 1, "one word of present bits");
    let present = u(76);
    assert_eq!(u(80), 0, "no deleted bits");
    let keys = (0..u(64) as usize).map(|k| u(84 + 44 * k)).collect();
    (capacity, present, keys)
}

/// Two files (a C program's): the header, then a map of four buckets,
/// byte for byte as link.exe's.
#[test]
fn two_files_are_link_exes() {
    let block = source_header_block(
        1,
        0x01DD_87DA_1CB7_3951,
        &[
            natvis(0x64BC, 0x7D40_C3D5, 217),
            natvis(0x64C7, 0xF278_9CDF, 204),
        ],
    );
    let mut want = Vec::new();
    for v in [19_980_827u32, 172, 0x1CB7_3951, 0x01DD_87DA, 1] {
        want.extend_from_slice(&v.to_le_bytes());
    }
    want.extend_from_slice(&[0; 44]);
    for v in [2u32, 4, 1, 9, 0] {
        want.extend_from_slice(&v.to_le_bytes());
    }
    for (ni, sig, size) in [
        (0x64BCu32, 0x7D40_C3D5u32, 217u32),
        (0x64C7, 0xF278_9CDF, 204),
    ] {
        for v in [ni, 40, 19_980_827, sig, size, ni, 0, ni] {
            want.extend_from_slice(&v.to_le_bytes());
        }
        want.extend_from_slice(&[0; 12]);
    }
    assert_eq!(block, want);
}

/// Four files (rustc's): the map grows to six buckets, the keys where
/// link.exe's are (its keys' low 16 bits modulo the capacity, probing on,
/// rehashed in bucket order as it grows).
#[test]
fn four_files_grow_the_map_as_link_exes() {
    let block = source_header_block(
        1,
        0,
        &[
            natvis(0x1_5CD4, 1, 38_682),
            natvis(0x1_5D35, 2, 7_985),
            natvis(0x1_5D95, 3, 4_453),
            natvis(0x1_5DF4, 4, 4_749),
        ],
    );
    assert_eq!(block.len(), 260);
    assert_eq!(
        buckets(&block),
        (6, 0x33, vec![0x1_5D95, 0x1_5DF4, 0x1_5CD4, 0x1_5D35])
    );
}

/// A later file of the same virtual name replaces the earlier (link.exe
/// keeps the last name given: `ONE.natvis` after `one.natvis`).
#[test]
fn a_later_file_of_a_virtual_name_replaces_the_earlier() {
    let mut later = natvis(0x64BC, 5, 6);
    later.file = 0x7000;
    let block = source_header_block(1, 0, &[natvis(0x64BC, 1, 2), later]);
    let (capacity, present, keys) = buckets(&block);
    assert_eq!((capacity, present, keys), (2, 1, vec![0x64BC]));
    assert_eq!(
        &block[84 + 4 + 8..84 + 4 + 20],
        &[5, 0, 0, 0, 6, 0, 0, 0, 0, 0x70, 0, 0]
    );
}

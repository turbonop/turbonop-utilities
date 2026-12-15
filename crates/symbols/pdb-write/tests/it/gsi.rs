use turbonop_pdb_write::gsi::records;

/// Whole records, one after another, each its length first.
#[test]
fn records_walk_a_buffer() {
    let mut buffer = Vec::new();
    buffer.extend_from_slice(&[6, 0, 0x08, 0x11, 1, 2, 3, 4]);
    buffer.extend_from_slice(&[2, 0, 0x07, 0x11]);
    let found: Vec<&[u8]> = records(&buffer).collect();
    assert_eq!(found, [&buffer[..8], &buffer[8..]]);
    assert_eq!(records(&[]).count(), 0);
}

/// A record whose length runs past the end ends the walk.
#[test]
fn records_stop_at_a_short_record() {
    let buffer = [2, 0, 0x07, 0x11, 9, 0, 1];
    let found: Vec<&[u8]> = records(&buffer).collect();
    assert_eq!(found, [&buffer[..4]]);
}

/// A hash table updated (records dropped, others added, its buckets read
/// back from its stream) is the table built afresh over what is left.
#[test]
fn a_hash_table_updated_is_one_built_afresh() {
    use turbonop_pdb_write::gsi::{hash_stream, hash_table, read_buckets, update_buckets};
    // (Names that share buckets, of several lengths and cases.)
    let name = |i: u32| -> Vec<u8> {
        match i % 4 {
            0 => format!("f{i}").into_bytes(),
            1 => format!("Name_{i}_x").into_bytes(),
            2 => format!("name_{}_X", i - 1).into_bytes(),
            _ => format!("?g@@YAH{i}@Z").into_bytes(),
        }
    };
    let first: Vec<(Vec<u8>, u32)> = (0..9000).map(|i| (name(i), 16 * i)).collect();
    let names: Vec<&[u8]> = first.iter().map(|x| x.0.as_slice()).collect();
    let offsets: Vec<u32> = first.iter().map(|x| x.1).collect();
    let table = hash_table(&names, &offsets);
    let mut buckets = read_buckets(&table).expect("a table");
    assert_eq!(hash_stream(&buckets), table);
    // Every third dropped; new records (some names again, at new offsets).
    let removed: turbonop_hash::Set<u32> = (0..9000).step_by(3).map(|i| 16 * i).collect();
    let added: Vec<(Vec<u8>, u32)> = (9000..10500).map(|i| (name(i % 9500), 16 * i)).collect();
    let all: std::collections::HashMap<u32, Vec<u8>> = first
        .iter()
        .chain(&added)
        .map(|(n, o)| (*o, n.clone()))
        .collect();
    let adds: Vec<(&[u8], u32)> = added.iter().map(|(n, o)| (n.as_slice(), *o)).collect();
    update_buckets(&mut buckets, &removed, &adds, &|o| all.get(&o).cloned());
    let left: Vec<&(Vec<u8>, u32)> = first
        .iter()
        .filter(|x| !removed.contains(&x.1))
        .chain(&added)
        .collect();
    let names: Vec<&[u8]> = left.iter().map(|x| x.0.as_slice()).collect();
    let offsets: Vec<u32> = left.iter().map(|x| x.1).collect();
    assert_eq!(hash_stream(&buckets), hash_table(&names, &offsets));
}

/// A table whose record names no offset (its offset plus one 0, or the
/// least there is) isn't one to update: not a panic, nor a table that
/// can't be written again.
#[test]
fn a_hash_table_with_a_record_of_no_offset_is_none() {
    use turbonop_pdb_write::gsi::{hash_table, read_buckets};
    let table = hash_table(&[b"f", b"g"], &[0, 16]);
    // (The header, then each record: its offset plus one, its count.)
    let first = size_of::<turbonop_pdb::gsi::GsiHeader>();
    for bad in [0, i32::MIN] {
        let mut damaged = table.clone();
        damaged[first..first + 4].copy_from_slice(&bad.to_le_bytes());
        assert!(read_buckets(&damaged).is_none(), "{bad}");
    }
    assert!(read_buckets(&table).is_some());
}

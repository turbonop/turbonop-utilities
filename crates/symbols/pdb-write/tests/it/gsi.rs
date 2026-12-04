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

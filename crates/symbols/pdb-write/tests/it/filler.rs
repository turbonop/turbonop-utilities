//! `Written::filler`: a PDB written part by part (as turbonop-link writes
//! one, unbuffered) is the file `Written::to_vec` builds, its GUID too.

use turbonop_pdb_write::merge::{Merged, Stream};
use turbonop_pdb_write::streams::type_hash;
use turbonop_pdb_write::{GUID_UNIT, PART, Written, unit_hash};

/// An LF_POINTER to `to`.
fn ptr(to: u32) -> Vec<u8> {
    let mut v = vec![14, 0, 0x02, 0x10];
    v.extend_from_slice(&to.to_le_bytes());
    v.extend_from_slice(&0x0001_000Cu32.to_le_bytes());
    v.extend_from_slice(&[0xF4, 0xF3, 0xF2, 0xF1]);
    v
}

fn stream(records: &[Vec<u8>]) -> Stream {
    let mut s = Stream::default();
    for r in records {
        s.offsets.push(u32::try_from(s.records.len()).unwrap());
        s.hashes.push(type_hash(r));
        s.records.extend_from_slice(r);
    }
    s
}

/// A PDB of several parts: 300,000 type records (4.8 MB).
fn written(block_size: u32) -> Written {
    let records: Vec<Vec<u8>> = (0..300_000u32).map(|i| ptr(0x70 + (i % 7))).collect();
    turbonop_pdb_write::write(
        turbonop_pdb_write::Input {
            machine: 0x8664,
            age: 1,
            signature: 0x1234_5678,
            stripped: false,
            merged: Merged {
                types: stream(&records),
                ids: stream(&[ptr(0x74)]),
                ..Merged::default()
            },
            modules: Vec::new(),
            contribs: Vec::new(),
            sections: Vec::new(),
            section_headers: vec![0; 40],
            publics: Vec::new(),
            globals: Vec::new(),
            names: turbonop_pdb_write::StringTable::default(),
            ec_names: turbonop_pdb_write::StringTable::default(),
            new_fpo: Vec::new(),
            debug_streams: Vec::new(),
            named_streams: Vec::new(),
            gsi_update: None,
            gsi_built: None,
            file_info: None,
            ahead: None,
        },
        block_size,
    )
    .unwrap()
}

/// The file, part by part: each part filled into a buffer of its own (of
/// stale bytes, as a writer's is), hashed; then, its GUID the content's,
/// the parts it is in filled again.
fn by_parts(w: &mut Written) -> Vec<u8> {
    let mut file = vec![0u8; w.len()];
    let content = w.guid_from_content();
    let filler = w.filler();
    let mut hashes = Vec::new();
    let mut buffer = vec![0xCDu8; PART];
    for i in 0..filler.parts() {
        let len = filler.part_len(i);
        filler.fill(i, &mut buffer[..len]);
        for (k, unit) in buffer[..len].chunks(GUID_UNIT).enumerate() {
            hashes.push(unit_hash(i * PART / GUID_UNIT + k, unit));
        }
        file[i * PART..i * PART + len].copy_from_slice(&buffer[..len]);
    }
    drop(filler);
    if content {
        let again = w.set_content_guid(&hashes);
        let filler = w.filler();
        for i in again {
            let len = filler.part_len(i);
            filler.fill(i, &mut buffer[..len]);
            file[i * PART..i * PART + len].copy_from_slice(&buffer[..len]);
        }
    }
    file
}

#[test]
fn a_pdb_written_by_parts_is_the_whole_files() {
    for block_size in [4096, 16384] {
        let mut whole = written(block_size);
        let expected = whole.to_vec();
        assert!(expected.len() > 3 * PART, "{block_size}: parts enough");
        let mut parted = written(block_size);
        assert_eq!(
            by_parts(&mut parted),
            expected,
            "{block_size}: the content's GUID"
        );
        assert_eq!(parted.guid, whole.guid);
        let guid = [7u8; 16];
        let mut whole = written(block_size);
        whole.set_guid(guid);
        let expected = whole.to_vec();
        let mut parted = written(block_size);
        parted.set_guid(guid);
        assert_eq!(
            by_parts(&mut parted),
            expected,
            "{block_size}: a given GUID"
        );
    }
}

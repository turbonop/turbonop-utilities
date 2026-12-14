//! Type records packed (an offset each) are the records read in place.

use turbonop_global_alloc as _;

use turbonop_pdb::Pdb;

#[test]
fn packed_records_are_the_records_in_place() {
    let data = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/test-x64.pdb"
    ))
    .unwrap();
    let pdb = Pdb::parse(&data).unwrap();
    for (packed, in_place) in [
        (
            pdb.packed_type_records().unwrap(),
            pdb.whole_type_records().unwrap(),
        ),
        (
            pdb.packed_id_records().unwrap(),
            pdb.whole_id_records().unwrap(),
        ),
    ] {
        assert!(!in_place.is_empty());
        // (This PDB has a record that crosses blocks in each stream: both
        // kinds are checked.)
        assert!(
            packed
                .offsets
                .iter()
                .filter(|&&o| o & turbonop_pdb::tpi::PackedRecords::COPIED != 0)
                .count()
                > 0
        );
        assert_eq!(packed.len(), in_place.len());
        for (i, r) in in_place.iter().enumerate() {
            assert_eq!(packed.get(&data, i), Some(&r[..]), "record {i}");
        }
        assert_eq!(packed.get(&data, in_place.len()), None);
    }
}

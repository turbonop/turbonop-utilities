//! Images raised without their FIXUP streams (raising-images tiers B and
//! C): references inferred from the image (and its PDB's symbols, in tier
//! B), unprovable data pinned, lowered back byte for byte, and scored
//! against tier A's references from the FIXUP stream.

use turbonop_raise::pe::{self, Confidence, Tier};

use super::pe::{IMAGES, THUNK_IMAGES, read};

/// Tiers B and C lower every image to itself.
#[test]
fn inferred_images_lower_to_themselves() {
    for &(image, pdb) in IMAGES.iter().chain(THUNK_IMAGES) {
        let data = read(image);
        let pdb_data = read(pdb);
        let pdb = turbonop_pdb::Pdb::parse(&pdb_data).unwrap();
        let debug = pe::Debug::read(&pdb).unwrap();
        for debug in [Some(&debug), None] {
            let inference = pe::infer(&data, debug).unwrap_or_else(|e| panic!("{image}: {e}"));
            let tier = inference.tier;
            assert_eq!(tier, if debug.is_some() { Tier::B } else { Tier::C });
            let module = pe::raise_inferred(&data, &inference)
                .unwrap_or_else(|e| panic!("{image} {tier:?}: {e}"));
            let lowered = pe::lower(&module).unwrap_or_else(|e| panic!("{image} {tier:?}: {e}"));
            assert!(
                lowered.image == data,
                "{image} {tier:?}: lowered differently"
            );
        }
    }
}

/// Scored against tier A: what tier B calls certain names tier A's place,
/// it makes up no references in the x64 images, and it finds nearly all
/// of tier A's.
#[test]
fn inferred_references_score() {
    for &(image, pdb) in IMAGES {
        let data = read(image);
        let pdb_data = read(pdb);
        let pdb = turbonop_pdb::Pdb::parse(&pdb_data).unwrap();
        let debug = pe::Debug::read(&pdb).unwrap();
        let truth = pe::references(&data, &debug).unwrap();
        let x64 = !image.contains("arm64");
        for (tier, debug) in [(Tier::B, Some(&debug)), (Tier::C, None)] {
            let inference = pe::infer(&data, debug).unwrap();
            let score = pe::score(&data, &truth, &inference).unwrap();
            let found: u64 = score.lines.iter().map(|l| l.same + l.same_place).sum();
            let missed: u64 = score.lines.iter().map(|l| l.missed).sum();
            let wrong: u64 = score.lines.iter().map(|l| l.wrong).sum();
            let total = truth.len() as u64;
            assert!(
                found * 100 >= total * 90,
                "{image} {tier:?}: found {found} of {total}"
            );
            assert!(
                missed * 100 <= total * 2,
                "{image} {tier:?}: missed {missed} of {total}"
            );
            if x64 {
                assert_eq!(wrong, 0, "{image} {tier:?}: wrong");
                assert!(
                    score.false_positives.is_empty(),
                    "{image} {tier:?}: {:?}",
                    score.false_positives
                );
            }
            if tier == Tier::B {
                for &(confidence, n, right) in &score.by_confidence {
                    if confidence == Confidence::Certain {
                        assert_eq!(n, right, "{image}: certain but not tier A's place");
                    }
                }
            }
        }
    }
}

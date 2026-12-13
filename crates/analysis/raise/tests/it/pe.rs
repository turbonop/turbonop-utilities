//! x64 images raised from their PDBs' FIXUP streams and lowered back:
//! testdata/fixup's (link.exe, plain and LTCG) and testdata/raise-image's
//! (a DLL with exports, resources, TLS and guard tables, linked by link.exe
//! and by turbonop-link), byte for byte; and moved,
//! with bytes inserted before every code piece, then raised again from
//! the moved image and found the same, reference by reference.

use std::path::PathBuf;

use turbonop_raise::{RaiseError, Unsupported, pe};

use super::{rewrite, spread};

fn read(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The x64 images, each with its PDB.
const IMAGES: &[(&str, &str)] = &[
    ("fixup/fixup-x64.exe", "fixup/fixup-x64.pdb"),
    ("fixup/fixup-x64-ltcg.exe", "fixup/fixup-x64-ltcg.pdb"),
    ("raise-image/image.dll", "raise-image/image.pdb"),
    ("raise-image/image-tnl.dll", "raise-image/image-tnl.pdb"),
    ("raise-image/fixup-tnl.exe", "raise-image/fixup-tnl.pdb"),
];

#[test]
fn x64_images_lower_to_themselves() {
    for &(image, pdb) in IMAGES {
        let data = read(image);
        let pdb_data = read(pdb);
        let pdb = turbonop_pdb::Pdb::parse(&pdb_data).unwrap();
        let debug = pe::Debug::read(&pdb).unwrap();
        let module = pe::raise(&data, &debug).unwrap_or_else(|e| panic!("{image}: {e}"));
        let code = module
            .sections
            .iter()
            .filter(|s| matches!(s.contents, turbonop_raise::Contents::Code(_)))
            .count();
        assert!(code > 50, "{image}: {code} code pieces");
        let lowered = pe::lower(&module).unwrap_or_else(|e| panic!("{image}: {e}"));
        assert!(lowered.image == data, "{image}: lowered differently");
        assert!(!lowered.certificate_dropped);
    }
}

#[test]
fn x64_images_move() {
    for &(image, pdb) in IMAGES {
        let data = read(image);
        let pdb_data = read(pdb);
        let pdb = turbonop_pdb::Pdb::parse(&pdb_data).unwrap();
        let debug = pe::Debug::read(&pdb).unwrap();
        for padding in [1, 16, 4096] {
            let moved = spread::check(&data, &debug, padding)
                .unwrap_or_else(|e| panic!("{image}, {padding} bytes before each code piece: {e}"));
            assert!(moved.pieces > 50, "{image}: {} pieces moved", moved.pieces);
            assert!(
                moved.references > 500,
                "{image}: {} records",
                moved.references
            );
            assert!(
                padding < 4096 || moved.image.len() > data.len(),
                "{image}: the image didn't grow"
            );
        }
    }
}

#[test]
fn images_raising_refuses() {
    // ARM64 comes in 8.6.4.
    let data = read("fixup/fixup-arm64.exe");
    let pdb_data = read("fixup/fixup-arm64.pdb");
    let pdb = turbonop_pdb::Pdb::parse(&pdb_data).unwrap();
    let debug = pe::Debug::read(&pdb).unwrap();
    assert!(matches!(
        pe::raise(&data, &debug),
        Err(RaiseError::Unsupported(Unsupported::Machine(_)))
    ));
    // Tier A needs the FIXUP stream.
    let data = read("fixup/fixup-x64.exe");
    let pdb_data = read("fixup/fixup-x64.pdb");
    let pdb = turbonop_pdb::Pdb::parse(&pdb_data).unwrap();
    let mut debug = pe::Debug::read(&pdb).unwrap();
    debug.fixups = None;
    assert!(matches!(
        pe::raise(&data, &debug),
        Err(RaiseError::Unsupported(Unsupported::NoFixups))
    ));
    // A FIXUP record dropped: the base relocation it covered is found
    // unaccounted for.
    let mut debug = pe::Debug::read(&pdb).unwrap();
    let fixups = debug.fixups.as_mut().unwrap();
    let k = fixups.iter().position(|f| f.kind == 1).unwrap();
    let site = fixups.remove(k).site;
    match pe::raise(&data, &debug) {
        Err(RaiseError::Image {
            rva,
            problem: turbonop_raise::ImageProblem::BaseRelocationUnaccounted,
        }) => assert_eq!(rva, site),
        other => panic!("{other:?}"),
    }
    // A REL32 record dropped: its PC-relative operand leaves its piece
    // with no reference.
    let mut debug = pe::Debug::read(&pdb).unwrap();
    let fixups = debug.fixups.as_mut().unwrap();
    let k = fixups.iter().position(|f| f.kind == 4).unwrap();
    fixups.remove(k);
    match pe::raise(&data, &debug) {
        Err(RaiseError::Image {
            problem: turbonop_raise::ImageProblem::PcRelativeUnaccounted,
            ..
        }) => {}
        other => panic!("{:?}", other.map(|_| ())),
    }
}

/// Lowered with nothing moved, the PDB rewritten reads as the original:
/// every stream the same bytes but the PDB's identity (the info stream's
/// GUID and age, the DBI's age).
#[test]
fn x64_pdbs_rewrite_to_themselves() {
    for &(image, pdb) in IMAGES {
        let data = read(image);
        let pdb_data = read(pdb);
        let pdb = turbonop_pdb::Pdb::parse(&pdb_data).unwrap();
        let debug = pe::Debug::read(&pdb).unwrap();
        let identity =
            rewrite::identity(&data, &pdb_data, &debug).unwrap_or_else(|e| panic!("{image}: {e}"));
        // (The info stream; the DBI's age, if it wasn't 1.)
        assert!(
            identity.differing == [1] || identity.differing == [1, 3],
            "{image}: {:?}",
            identity.differing
        );
        // turbonop-link's PDBs have no dead blocks: the same bytes but the
        // identity. link.exe's have (the directory before last, and
        // others), which the new file doesn't.
        if image.contains("-tnl") {
            assert_eq!(identity.file, None, "{image}");
        } else {
            assert!(
                identity.sizes.1 < identity.sizes.0,
                "{image}: {:?}",
                identity.sizes
            );
        }
        assert!(
            identity.streams > 4,
            "{image}: {} streams",
            identity.streams
        );
    }
}

/// Lowered with bytes before every code piece, the PDB rewritten
/// describes the moved image: equivalent by `compare-images`, every
/// public, procedure, and line at its moved address, the symbolizer
/// agreeing, and the new FIXUP stream raising the image again.
#[test]
fn x64_pdbs_rewrite_for_moved_images() {
    for &(image, pdb) in IMAGES {
        let data = read(image);
        let pdb_data = read(pdb);
        let pdb = turbonop_pdb::Pdb::parse(&pdb_data).unwrap();
        let debug = pe::Debug::read(&pdb).unwrap();
        for padding in [1, 16, 4096] {
            let moved = rewrite::moved(&data, &pdb_data, &debug, padding)
                .unwrap_or_else(|e| panic!("{image}, {padding} bytes before each code piece: {e}"));
            if let Err(report) = &moved.equivalent {
                panic!("{image}, {padding} bytes: compare-images: {report}");
            }
            assert_eq!(moved.with.fixups.dropped, 0, "{image}");
            assert!(
                moved.procedures > 50,
                "{image}: {} procedures",
                moved.procedures
            );
            assert!(moved.lines > 200, "{image}: {} lines", moved.lines);
            assert!(moved.publics > 50, "{image}: {} publics", moved.publics);
            assert!(
                moved.symbolized > 100,
                "{image}: {} symbolized",
                moved.symbolized
            );
            assert_eq!(
                moved.fixups,
                debug.fixups.as_ref().unwrap().len(),
                "{image}"
            );
        }
    }
}

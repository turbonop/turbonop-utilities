//! x64 and ARM64 images raised from their PDBs' FIXUP streams and lowered
//! back: testdata/fixup's (link.exe, plain and LTCG) and
//! testdata/raise-image's (a DLL with exports, resources, TLS and guard
//! tables, linked by link.exe and by turbonop-link; and ARM64 images with
//! range-extension thunks), byte for byte; and moved,
//! with bytes inserted before every code piece, then raised again from
//! the moved image and found the same, reference by reference.

use std::path::PathBuf;

use turbonop_raise::{RaiseError, Unsupported, pe};

use super::{rewrite, spread};

pub(crate) fn read(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The x64 and ARM64 images, each with its PDB.
pub(crate) const IMAGES: &[(&str, &str)] = &[
    ("fixup/fixup-x64.exe", "fixup/fixup-x64.pdb"),
    ("fixup/fixup-x64-ltcg.exe", "fixup/fixup-x64-ltcg.pdb"),
    ("raise-image/image.dll", "raise-image/image.pdb"),
    ("raise-image/image-tnl.dll", "raise-image/image-tnl.pdb"),
    ("raise-image/fixup-tnl.exe", "raise-image/fixup-tnl.pdb"),
    ("fixup/fixup-arm64.exe", "fixup/fixup-arm64.pdb"),
    ("raise-image/image-arm64.dll", "raise-image/image-arm64.pdb"),
    (
        "raise-image/image-arm64-tnl.dll",
        "raise-image/image-arm64-tnl.pdb",
    ),
    (
        "raise-image/fixup-arm64-tnl.exe",
        "raise-image/fixup-arm64-tnl.pdb",
    ),
];

/// x86 (32-bit) images, each with its PDB: testdata/raise-image's DLL and
/// fixup.cpp's program (`/O2`, and `/Od` with its frames and scope
/// tables), linked with `/SAFESEH` by link.exe and by turbonop-link.
/// Checks that `data` (image `name`, lowered) is laid out as link.exe
/// lays one out: no field a base relocation patches crosses a page (in an
/// image that may move anywhere), and PE32's `BaseOfData` is its first
/// section that isn't code.
pub(crate) fn laid_out_as_link_exe(data: &[u8], name: &str) {
    let image = turbonop_pe_image::model::Image::parse(data).unwrap();
    let dynamic = image.headers.dll_characteristics
        & turbonop_pe_image::dll_characteristics::DYNAMIC_BASE
        != 0;
    let table = image.directories.get(5).copied().unwrap_or_default();
    if dynamic && table.address != 0 {
        let section = image
            .sections
            .iter()
            .find(|s| s.virtual_address == table.address)
            .unwrap_or_else(|| panic!("{name}: no section of base relocations"));
        let bytes = &section.data[..table.size as usize];
        let mut at = 0;
        while at + 8 <= bytes.len() {
            let page = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
            let size = u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap()) as usize;
            for e in bytes[at + 8..at + size].as_chunks::<2>().0 {
                let e = u16::from_le_bytes(*e);
                let width = match e >> 12 {
                    3 => 4,
                    10 => 8,
                    _ => continue,
                };
                let offset = u32::from(e & 0xFFF);
                assert!(
                    offset <= 0x1000 - width,
                    "{name}: a field at {:#x} crosses a page",
                    page + offset
                );
            }
            at += size.max(8);
        }
    }
    if image.headers.machine == 0x14c {
        let first = image
            .sections
            .iter()
            .find(|s| s.characteristics & 0x20 == 0)
            .map_or(0, |s| s.virtual_address);
        assert_eq!(image.headers.base_of_data, first, "{name}: BaseOfData");
    }
}

pub(crate) const X86_IMAGES: &[(&str, &str)] = &[
    ("raise-image/fixup-x86.exe", "raise-image/fixup-x86.pdb"),
    (
        "raise-image/fixup-x86-tnl.exe",
        "raise-image/fixup-x86-tnl.pdb",
    ),
    (
        "raise-image/fixup-x86-od.exe",
        "raise-image/fixup-x86-od.pdb",
    ),
    ("raise-image/image-x86.dll", "raise-image/image-x86.pdb"),
    (
        "raise-image/image-x86-tnl.dll",
        "raise-image/image-x86-tnl.pdb",
    ),
];

/// ARM64 images whose branches go through range-extension thunks
/// (`tbz`'s, `cbz`'s, and `b`'s past their reach), each with its PDB:
/// link.exe's (whose FIXUP stream and linker module list the thunks) and
/// turbonop-link's (whose don't).
pub(crate) const THUNK_IMAGES: &[(&str, &str)] = &[
    ("raise-image/thunk-arm64.exe", "raise-image/thunk-arm64.pdb"),
    (
        "raise-image/thunk-arm64-tnl.exe",
        "raise-image/thunk-arm64-tnl.pdb",
    ),
];

#[test]
fn images_lower_to_themselves() {
    for &(image, pdb) in IMAGES.iter().chain(THUNK_IMAGES).chain(X86_IMAGES) {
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
        assert!(
            code > 50 || THUNK_IMAGES.iter().any(|t| t.0 == image),
            "{image}: {code} code pieces"
        );
        let lowered = pe::lower(&module).unwrap_or_else(|e| panic!("{image}: {e}"));
        assert!(lowered.image == data, "{image}: lowered differently");
        assert!(!lowered.certificate_dropped);
    }
}

#[test]
fn images_move() {
    for &(image, pdb) in IMAGES.iter().chain(X86_IMAGES) {
        let data = read(image);
        let pdb_data = read(pdb);
        let pdb = turbonop_pdb::Pdb::parse(&pdb_data).unwrap();
        let debug = pe::Debug::read(&pdb).unwrap();
        for padding in [1, 16, 4096] {
            let moved = spread::check(&data, &debug, padding)
                .unwrap_or_else(|e| panic!("{image}, {padding} bytes before each code piece: {e}"));
            assert!(moved.pieces > 50, "{image}: {} pieces moved", moved.pieces);
            assert!(
                moved.references > 400,
                "{image}: {} records",
                moved.references
            );
            assert!(
                padding < 4096 || moved.image.len() > data.len(),
                "{image}: the image didn't grow"
            );
            laid_out_as_link_exe(&moved.image, image);
        }
    }
}

#[test]
fn images_raising_refuses() {
    // An ARM64 image said to be ARMNT's (`0x1c4`) is refused for its
    // machine.
    let mut data = read("fixup/fixup-arm64.exe");
    let pdb_data = read("fixup/fixup-arm64.pdb");
    let pdb = turbonop_pdb::Pdb::parse(&pdb_data).unwrap();
    let mut debug = pe::Debug::read(&pdb).unwrap();
    let pe_header = u32::from_le_bytes(data[0x3c..0x40].try_into().unwrap()) as usize;
    data[pe_header + 4..pe_header + 6].copy_from_slice(&0x1c4u16.to_le_bytes());
    debug.machine = 0;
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
/// every stream the same bytes, its identity too (the image, unchanged,
/// keeps its GUID and age).
#[test]
fn pdbs_rewrite_to_themselves() {
    for &(image, pdb) in IMAGES.iter().chain(THUNK_IMAGES).chain(X86_IMAGES) {
        let data = read(image);
        let pdb_data = read(pdb);
        let pdb = turbonop_pdb::Pdb::parse(&pdb_data).unwrap();
        let debug = pe::Debug::read(&pdb).unwrap();
        let identity =
            rewrite::identity(&data, &pdb_data, &debug).unwrap_or_else(|e| panic!("{image}: {e}"));
        assert!(
            identity.differing.is_empty(),
            "{image}: {:?}",
            identity.differing
        );
        // turbonop-link's PDBs have no dead blocks: the same bytes.
        // link.exe's have (the directory before last, and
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
fn pdbs_rewrite_for_moved_images() {
    for &(image, pdb) in IMAGES.iter().chain(X86_IMAGES) {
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
            // (x86's frame data: one record or more for each function.)
            if X86_IMAGES.iter().any(|x| x.0 == image) {
                assert!(moved.frames > 50, "{image}: {} frame records", moved.frames);
            }
        }
    }
}

/// ARM64 images with range-extension thunks, moved: the thunks are made
/// again where the moved code needs them (and the image still raises the
/// same, reference by reference); the PDB rewritten lists the new thunks
/// (`S_TRAMPOLINE`, the rooms' contributions, and FIXUP records, as the
/// old one did) and is equivalent by `compare-images`.
#[test]
fn thunk_images_move() {
    for &(image, pdb) in THUNK_IMAGES {
        let data = read(image);
        let pdb_data = read(pdb);
        let pdb = turbonop_pdb::Pdb::parse(&pdb_data).unwrap();
        let debug = pe::Debug::read(&pdb).unwrap();
        for padding in [1, 16, 4096] {
            let moved = spread::check(&data, &debug, padding)
                .unwrap_or_else(|e| panic!("{image}, {padding} bytes before each code piece: {e}"));
            assert!(moved.pieces >= 3, "{image}: {} pieces moved", moved.pieces);
            assert!(
                moved.references > 10,
                "{image}: {} records",
                moved.references
            );
            let moved = rewrite::moved(&data, &pdb_data, &debug, padding)
                .unwrap_or_else(|e| panic!("{image}, {padding} bytes before each code piece: {e}"));
            if let Err(report) = &moved.equivalent {
                panic!("{image}, {padding} bytes: compare-images: {report}");
            }
            assert_eq!(moved.with.fixups.dropped, 0, "{image}");
            assert_eq!(moved.with.fixups.added, 0, "{image}");
            assert!(moved.publics >= 4, "{image}: {} publics", moved.publics);
        }
    }
}

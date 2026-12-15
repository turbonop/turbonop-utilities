//! Images' functions of blocks (raising 8.6.3, 8.6.4, 8.6.6): the x64,
//! ARM64, and x86 images of
//! tests/it/pe.rs raised to functions from their PDBs' procedures and
//! `.pdata`, then lowered.
//!
//! - **Identity:** each function in its order, the image comes out the
//!   same bytes, and its PDB rewritten keeps the image's identity.
//! - **Shuffled:** each function's blocks in a seeded order, the image
//!   lowers, its PDB is rewritten over the functions' code maps, and the
//!   new image raises again from the new PDB's FIXUP stream and lowers to
//!   the same bytes.

use std::path::PathBuf;

use turbonop_raise::function::shuffle_placed;
use turbonop_raise::pe::{self, ImageFunctions};

fn read(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The x64, ARM64, and x86 images, each with its PDB.
const IMAGES: &[(&str, &str)] = &[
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
    ("raise-image/image-x86.dll", "raise-image/image-x86.pdb"),
    (
        "raise-image/image-x86-tnl.dll",
        "raise-image/image-x86-tnl.pdb",
    ),
    ("raise-image/fixup-x86.exe", "raise-image/fixup-x86.pdb"),
    (
        "raise-image/fixup-x86-tnl.exe",
        "raise-image/fixup-x86-tnl.pdb",
    ),
    (
        "raise-image/fixup-x86-od.exe",
        "raise-image/fixup-x86-od.pdb",
    ),
];

#[test]
fn image_functions_lower_to_themselves() {
    for &(image, pdb) in IMAGES {
        let data = read(image);
        let pdb_data = read(pdb);
        let parsed = turbonop_pdb::Pdb::parse(&pdb_data).unwrap();
        let debug = pe::Debug::read(&parsed).unwrap();
        let modules = pe::read_modules(&parsed).unwrap();
        let module = pe::raise(&data, &debug).unwrap_or_else(|e| panic!("{image}: {e}"));
        let functions =
            ImageFunctions::new(module, &modules).unwrap_or_else(|e| panic!("{image}: {e}"));
        assert!(
            functions.functions.functions.len() > 20,
            "{image}: {} functions",
            functions.functions.functions.len()
        );
        let original = functions.lower_original().unwrap();
        assert!(
            original.image == data,
            "{image}: lowered as raised, differently"
        );
        let lowered = functions
            .lower(&functions.identity())
            .unwrap_or_else(|e| panic!("{image}: {e}"));
        let image_lowered = pe::lower(&lowered.lowered.module).unwrap();
        assert!(
            image_lowered.image == data,
            "{image}: in order, lowered differently"
        );
        let fixups = debug.fixups.as_deref().unwrap();
        let with = pe::with_pdb_functions(
            &original,
            &image_lowered,
            &pdb_data,
            Some(fixups),
            &lowered.procedures,
        )
        .unwrap_or_else(|e| panic!("{image}: {e}"));
        assert!(with.image == data, "{image}: the image's identity changed");
        let new_pdb = turbonop_pdb::Pdb::parse(&with.pdb).unwrap();
        assert_eq!(new_pdb.info().guid(), parsed.info().guid(), "{image}");
        assert_eq!(new_pdb.info().age(), parsed.info().age(), "{image}");
    }
}

#[test]
fn image_functions_shuffle() {
    for &(image, pdb) in IMAGES {
        let data = read(image);
        let pdb_data = read(pdb);
        let parsed = turbonop_pdb::Pdb::parse(&pdb_data).unwrap();
        let debug = pe::Debug::read(&parsed).unwrap();
        let modules = pe::read_modules(&parsed).unwrap();
        let module = pe::raise(&data, &debug).unwrap();
        let functions = ImageFunctions::new(module, &modules).unwrap();
        let original = functions.lower_original().unwrap();
        let fm = &functions.functions;
        let placements = fm.placements().unwrap();
        for seed in [1u64, 2] {
            let orders: Vec<Vec<usize>> = fm
                .functions
                .iter()
                .zip(&placements)
                .enumerate()
                .map(|(k, (f, p))| shuffle_placed(f, p, seed.wrapping_mul(0x9E37_79B9) ^ k as u64))
                .collect();
            let moved = orders
                .iter()
                .filter(|o| o.windows(2).any(|w| w[0] > w[1]))
                .count();
            assert!(moved > 10, "{image}, seed {seed}: {moved} functions moved");
            let lowered = functions
                .lower(&orders)
                .unwrap_or_else(|e| panic!("{image}, seed {seed}: {e}"));
            let image_lowered = pe::lower(&lowered.lowered.module)
                .unwrap_or_else(|e| panic!("{image}, seed {seed}: {e}"));
            assert!(
                image_lowered.image != data,
                "{image}, seed {seed}: nothing moved"
            );
            let fixups = debug.fixups.as_deref().unwrap();
            let with = pe::with_pdb_functions(
                &original,
                &image_lowered,
                &pdb_data,
                Some(fixups),
                &lowered.procedures,
            )
            .unwrap_or_else(|e| panic!("{image}, seed {seed}: {e}"));
            assert_eq!(with.fixups.dropped, 0, "{image}, seed {seed}");
            super::pe::laid_out_as_link_exe(&with.image, image);
            assert!(
                with.rewritten.functions_rebuilt > 10,
                "{image}, seed {seed}"
            );

            // Raised again from the new PDB, it lowers to itself.
            let again_pdb = turbonop_pdb::Pdb::parse(&with.pdb).unwrap();
            let again_debug = pe::Debug::read(&again_pdb).unwrap();
            let again = pe::raise(&with.image, &again_debug)
                .unwrap_or_else(|e| panic!("{image}, seed {seed}: raised again: {e}"));
            let again_lowered = pe::lower(&again).unwrap();
            assert!(
                again_lowered.image == with.image,
                "{image}, seed {seed}: raised again, lowered differently"
            );
        }
    }
}

/// Whether `function`'s x64 unwind information chains to another's (its
/// flags' `UNW_FLAG_CHAININFO`).
fn chained(fm: &turbonop_raise::function::FunctionModule<'_>, f: usize) -> bool {
    let Some(info) = fm.functions[f].unwind.as_ref().and_then(|u| u.information) else {
        return false;
    };
    match &fm.module.sections[info.section.0 as usize].contents {
        turbonop_raise::Contents::Data(d) => d
            .bytes
            .get(info.start as usize)
            .is_some_and(|&b| (b >> 3) & 4 != 0),
        _ => false,
    }
}

/// x64 functions with chained unwind information (MSVC's fragments, whose
/// records chain to their parent's) move in tier A, where their chains
/// end in a record that names no handler (or one whose tables don't name
/// their code), and none of the fixtures' is kept: each one's record is
/// rewritten (its codes for its new layout, the function it chains to
/// after them), and in the new image every chained record names a
/// function `.pdata` holds, begin and end.
#[test]
fn chained_unwind_information_moves() {
    use turbonop_core::Rva;
    use turbonop_pe_image::ImageFile;
    use turbonop_pe_image::exception::{RuntimeFunction, X64Unwind, X64UnwindTail};
    use turbonop_raise::function::KeepReason;
    let mut moved_chained = 0;
    for &(image, pdb) in &IMAGES[..5] {
        let data = read(image);
        let pdb_data = read(pdb);
        let parsed = turbonop_pdb::Pdb::parse(&pdb_data).unwrap();
        let debug = pe::Debug::read(&parsed).unwrap();
        let modules = pe::read_modules(&parsed).unwrap();
        let module = pe::raise(&data, &debug).unwrap();
        let functions = ImageFunctions::new(module, &modules).unwrap();
        let fm = &functions.functions;
        let placements = fm.placements().unwrap();
        for seed in [1u64, 2, 3] {
            let orders: Vec<Vec<usize>> = fm
                .functions
                .iter()
                .zip(&placements)
                .enumerate()
                .map(|(k, (f, p))| shuffle_placed(f, p, seed.wrapping_mul(0x9E37_79B9) ^ k as u64))
                .collect();
            let lowered = functions
                .lower(&orders)
                .unwrap_or_else(|e| panic!("{image}, seed {seed}: {e}"));
            let l = &lowered.lowered;
            assert!(
                !l.kept.iter().any(|k| k.reason == KeepReason::Chained),
                "{image}, seed {seed}: a function with chained unwind information kept"
            );
            moved_chained += (0..fm.functions.len())
                .filter(|&f| chained(fm, f) && l.maps[f].is_some())
                .count();
            let new = pe::lower(&l.module)
                .unwrap_or_else(|e| panic!("{image}, seed {seed}: {e}"))
                .image;
            let file = ImageFile::parse(&new).unwrap();
            let entries: Vec<(u32, u32)> = file
                .runtime_functions()
                .filter_map(|e| match e.function {
                    RuntimeFunction::X64 { begin, end, .. } => Some((begin.0, end.0)),
                    RuntimeFunction::Arm { .. } => None,
                })
                .collect();
            for e in file.runtime_functions() {
                let RuntimeFunction::X64 { unwind, .. } = e.function else {
                    continue;
                };
                // (The header, the codes, and what follows them: a
                // chained function's 12 bytes, a handler's 4.)
                let head = file.bytes_at_rva(Rva(unwind.0), 4).unwrap();
                let tail = match head[0] >> 3 {
                    f if f & 4 != 0 => 12,
                    f if f & 3 != 0 => 4,
                    _ => 0,
                };
                let size = 4 + u32::from(head[2]).div_ceil(2) * 4 + tail;
                let bytes = file.bytes_at_rva(Rva(unwind.0), size).unwrap();
                let decoded = X64Unwind::decode(bytes)
                    .unwrap_or_else(|e| panic!("{image}, seed {seed}: {e:?}"));
                if let X64UnwindTail::Chained(parent) = decoded.tail {
                    assert!(
                        entries.contains(&(parent.begin, parent.end)),
                        "{image}, seed {seed}: a chain to {:#x}..{:#x}, which no entry names",
                        parent.begin,
                        parent.end
                    );
                }
            }
        }
    }
    assert!(
        moved_chained > 0,
        "no function with chained unwind information moved"
    );
}

//! link.exe's FIXUP stream (MSVC 14.52, testdata/fixup, built by
//! tools/fixup/build.cmd: x64, ARM64, and x64 with LTCG), read and checked
//! against the image it describes:
//!
//! - every base relocation's site is a record's, of the machine's
//!   absolute type;
//! - every `.pdata` entry's fields are records' sites;
//! - every record's site and target are in the image, and each absolute
//!   or image-relative field holds its target plus a small addend;
//! - the tables link.exe makes itself are named too: the guard CF and EH
//!   continuation tables, the load config's pointers, the import
//!   descriptors, and the IAT; of the debug directory, only the CodeView
//!   entry's data.

#![allow(
    clippy::cast_possible_truncation,
    reason = "RVAs and counts of small test images"
)]

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

use turbonop_global_alloc as _;
use turbonop_pdb::Pdb;
use turbonop_pdb::fixup::Fixup;
use turbonop_pe_image::ImageFile;
use turbonop_pe_image::directory;
use turbonop_pe_image::exception::RuntimeFunction;
use turbonop_pe_image::load_config::field;

// COFF relocation types (winnt.h).
const AMD64_ADDR64: u16 = 0x1;
const AMD64_ADDR32NB: u16 = 0x3;
const ARM64_ADDR32NB: u16 = 0x2;
const ARM64_ADDR64: u16 = 0xE;

/// Base relocation type `DIR64`.
const DIR64: u8 = 10;

struct Fixture {
    name: &'static str,
    arm64: bool,
}

const FIXTURES: [Fixture; 3] = [
    Fixture {
        name: "fixup-x64",
        arm64: false,
    },
    Fixture {
        name: "fixup-arm64",
        arm64: true,
    },
    Fixture {
        name: "fixup-x64-ltcg",
        arm64: false,
    },
];

fn read(name: &str, extension: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata/fixup")
        .join(format!("{name}.{extension}"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn link_exes_fixup_stream_accounts_for_the_image() {
    for fixture in &FIXTURES {
        let image_bytes = read(fixture.name, "exe");
        let pdb_bytes = read(fixture.name, "pdb");
        let image = ImageFile::parse(&image_bytes).unwrap();
        let pdb = Pdb::parse(&pdb_bytes).unwrap();
        let fixups = pdb.fixups().unwrap().expect("a FIXUP stream");
        let name = fixture.name;
        let (absolute, image_relative) = if fixture.arm64 {
            (ARM64_ADDR64, ARM64_ADDR32NB)
        } else {
            (AMD64_ADDR64, AMD64_ADDR32NB)
        };

        let mut kinds = BTreeMap::<u16, usize>::new();
        for f in &fixups {
            *kinds.entry(f.kind).or_default() += 1;
        }
        println!("{name}: {} records, by type {kinds:x?}", fixups.len());

        let by_site: BTreeMap<u32, &Fixup> = fixups.iter().map(|f| (f.site, f)).collect();
        let size_of_image = image.optional_header().size_of_image();
        let base = image.optional_header().image_base().get();
        for f in &fixups {
            assert!(f.site < size_of_image, "{name}: {f:x?}");
            assert!(f.target < size_of_image, "{name}: {f:x?}");
            let width = match f.kind {
                k if k == absolute => 8,
                k if k == image_relative => 4,
                _ => continue,
            };
            let Ok(bytes) = image.bytes_at_rva(turbonop_core::Rva(f.site), width) else {
                continue; // (In zero-fill: written at run time.)
            };
            let value = if width == 8 {
                u64::from_le_bytes(bytes.try_into().unwrap()).wrapping_sub(base)
            } else {
                u64::from(u32::from_le_bytes(bytes.try_into().unwrap()))
            };
            let addend = value.wrapping_sub(u64::from(f.target)) as i64;
            assert!(addend.abs() < 0x1_0000, "{name}: {f:x?} holds {value:#x}");
        }

        // Every base relocation is a record's.
        let mut relocations = 0;
        for r in image.base_relocations() {
            if r.kind == 0 {
                continue; // (Padding.)
            }
            relocations += 1;
            assert_eq!(r.kind, DIR64, "{name}");
            let f = by_site.get(&r.rva.get());
            assert!(
                f.is_some_and(|f| f.kind == absolute),
                "{name}: base relocation at {:#x} is {f:x?}",
                r.rva.get()
            );
        }

        // Every .pdata entry's fields are records' (link.exe moves them
        // with the sorted table).
        let mut entries = 0;
        for entry in image.runtime_functions() {
            entries += 1;
            let at = entry.rva.get();
            let fields: &[u32] = match entry.function {
                RuntimeFunction::X64 { .. } => &[at, at + 4, at + 8],
                RuntimeFunction::Arm { unwind, .. } if unwind & 3 == 0 => &[at, at + 4],
                RuntimeFunction::Arm { .. } => &[at],
            };
            for &field in fields {
                assert!(
                    by_site
                        .get(&field)
                        .is_some_and(|f| f.kind == image_relative),
                    "{name}: .pdata field at {field:#x}"
                );
            }
        }

        // The tables the linker makes itself: which of their fields the
        // stream names.
        let sites: HashSet<u32> = fixups.iter().map(|f| f.site).collect();
        let mut coverage = Vec::new();
        let mut cover = |what: &'static str, fields: Vec<u32>| {
            let named = fields.iter().filter(|f| sites.contains(f)).count();
            coverage.push((what, named, fields.len()));
        };
        let config = image.load_config().expect("a load config (/guard:cf)");
        let stride = 4 + config
            .get(field::GUARD_FLAGS)
            .map_or(0, |f| (f >> 28) & 0xF) as u32;
        for (what, table, count) in [
            (
                "guard CF functions",
                field::GUARD_CF_FUNCTION_TABLE,
                config.guard_cf_functions().len(),
            ),
            (
                "guard address-taken IAT entries",
                field::GUARD_ADDRESS_TAKEN_IAT_ENTRY_TABLE,
                config.guard_address_taken_iat_entries().len(),
            ),
            (
                "guard long jump targets",
                field::GUARD_LONG_JUMP_TARGET_TABLE,
                config.guard_long_jump_targets().len(),
            ),
            (
                "guard EH continuations",
                field::GUARD_EH_CONTINUATION_TABLE,
                config.guard_eh_continuations().len(),
            ),
        ] {
            let rva = config
                .get(table)
                .filter(|&va| va != 0)
                .map(|va| (va - base) as u32);
            let fields = rva.map_or(Vec::new(), |rva| {
                (0..count as u32).map(|i| rva + i * stride).collect()
            });
            cover(what, fields);
        }
        let config_rva = image
            .data_directory(directory::LOAD_CONFIG)
            .unwrap()
            .virtual_address
            .get();
        let pointers = [
            field::SECURITY_COOKIE,
            field::GUARD_CF_CHECK_FUNCTION_POINTER,
            field::GUARD_CF_DISPATCH_FUNCTION_POINTER,
            field::GUARD_CF_FUNCTION_TABLE,
            field::GUARD_ADDRESS_TAKEN_IAT_ENTRY_TABLE,
            field::GUARD_LONG_JUMP_TARGET_TABLE,
            field::GUARD_EH_CONTINUATION_TABLE,
            field::GUARD_XFG_CHECK_FUNCTION_POINTER,
            field::GUARD_XFG_DISPATCH_FUNCTION_POINTER,
            field::GUARD_XFG_TABLE_DISPATCH_FUNCTION_POINTER,
        ];
        cover(
            "load config pointers",
            pointers
                .iter()
                .filter(|&&f| config.get(f).is_some_and(|v| v != 0))
                .map(|f| config_rva + u32::from(f.1))
                .collect(),
        );
        let debug_rva = image
            .data_directory(directory::DEBUG)
            .unwrap()
            .virtual_address
            .get();
        cover(
            "debug directory entries' data",
            image
                .debug_entries()
                .enumerate()
                .filter(|(_, e)| e.header.address_of_raw_data.get() != 0)
                .map(|(i, _)| debug_rva + 28 * i as u32 + 20)
                .collect(),
        );
        let mut iat = Vec::new();
        let mut descriptors = Vec::new();
        let import_rva = image
            .data_directory(directory::IMPORT)
            .unwrap()
            .virtual_address
            .get();
        for (index, dll) in image.imports().enumerate() {
            let at = import_rva + 20 * index as u32;
            descriptors.extend([at, at + 12, at + 16]);
            iat.extend(dll.thunks().map(|t| t.iat_rva.get()));
        }
        cover("import descriptors' fields", descriptors);
        cover("IAT slots", iat);
        for &(what, named, total) in &coverage {
            println!("{name}: {what}: {named} of {total} named");
            // All of each, but the debug directory: only the CodeView
            // entry's data is named, not POGO's, VC feature's, or
            // repro's.
            let expected = if what.starts_with("debug") { 1 } else { total };
            assert_eq!(named, expected, "{name}: {what}");
        }
        assert!(
            coverage
                .iter()
                .any(|&(w, _, t)| w == "guard CF functions" && t > 10)
        );
        assert!(
            coverage
                .iter()
                .any(|&(w, _, t)| w == "guard EH continuations" && t > 0)
        );
        assert!(relocations > 0 && entries > 0, "{name}");
        println!("{name}: {relocations} base relocations and {entries} .pdata entries, all named");
    }
}

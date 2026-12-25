//! Libraries with bitcode among their members: every byte is in one part,
//! and a bitcode member's functions have the bytes a file of its own gives
//! them.

use std::collections::BTreeMap;

use super::*;
use crate::sources::Maps;

fn fixture(name: &str) -> Vec<u8> {
    let folder = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../testdata/llvm-bitcode/"
    );
    std::fs::read(format!("{folder}{name}")).unwrap()
}

/// A library of the fixtures `names`.
fn library(names: &[&str]) -> Vec<u8> {
    let mut out = turbonop_archive::MAGIC.to_vec();
    for name in names {
        let data = fixture(name);
        let title = format!("{name}/");
        let header = format!("{title:<16}{:<30}{:<2}{:<10}`\n", "0", "", data.len());
        out.extend(header.into_bytes());
        out.extend(&data);
        if data.len() % 2 == 1 {
            out.push(b'\n');
        }
    }
    out
}

fn maps_of(data: &[u8], sources: &[Source]) -> Maps {
    if crate::elf::is_elf_input(data) {
        crate::elf::maps(data, "x.a", sources).unwrap()
    } else if crate::macho::is_macho_input(data) {
        crate::macho::maps(data, "x.a", sources).unwrap()
    } else {
        crate::objects::maps(data, "x.a", sources).unwrap()
    }
}

/// Bytes in the file and in memory, by label.
fn totals(maps: &Maps, source: usize) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    for e in maps.sources[source].1.file.iter() {
        *out.entry(maps.labels.name(e.label).to_string())
            .or_default() += e.end - e.start;
    }
    out
}

#[test]
fn a_library_s_bitcode_is_by_function() {
    let bitcode = fixture("rare.bc");
    let info = BitcodeInfo::parse(&bitcode).unwrap();
    let mut own: BTreeMap<String, u64> = BTreeMap::new();
    for s in turbonop_program_model::bitcode::symbols(&info) {
        *own.entry(shown_name(&s).to_string()).or_default() += s.size.file;
    }
    assert_eq!(own.values().sum::<u64>(), bitcode.len() as u64);
    // (By itself, and with each format's objects, before and after it.)
    for names in [
        &["rare.bc"][..],
        &["rare.bc", "embed-elf.o"],
        &["embed-elf.o", "rare.bc"],
        &["rare.bc", "embed-macho.o"],
        &["embed-macho.o", "rare.bc"],
        &["rare.bc", "embed-coff.obj"],
        &["embed-coff.obj", "rare.bc"],
    ] {
        let data = library(names);
        let maps = maps_of(
            &data,
            &[
                Source::Symbols,
                Source::Sections,
                Source::Archs,
                Source::ArMembers,
                Source::CompileUnits,
            ],
        );
        let len = data.len() as u64;
        assert_eq!(maps.base.file.total(), len, "{names:?}");
        for (source, m) in &maps.sources {
            assert_eq!(m.file.total(), len, "{names:?}: {source:?}");
        }
        let symbols = totals(&maps, 0);
        for (name, size) in &own {
            let theirs = symbols.get(name).copied().unwrap_or_default();
            assert!(theirs >= *size, "{names:?}: {name}: {theirs} and {size}");
        }
        let functions = totals(&maps, 1)["FUNCTION_BLOCK"];
        let blocks = info.bitcode().modules[0].bodies.iter().map(|b| b.bits / 8);
        assert!(functions.abs_diff(blocks.sum()) < 64, "{functions}");
        let ir = totals(&maps, 2)[Arch::LlvmIr.name()];
        if names.len() == 1 {
            assert_eq!(ir, len);
        } else {
            assert_eq!(ir, bitcode.len() as u64, "{names:?}");
        }
        for source in [3, 4] {
            let member = totals(&maps, source)["rare.bc"];
            assert_eq!(member, bitcode.len() as u64, "{names:?}");
        }
    }
}

/// One that can't be read is what any other such member is.
#[test]
fn damaged_bitcode_is_a_member_like_any_other() {
    let data = library(&["embed-elf.o", "rare.bc", "embed-elf.o"]);
    let at = data.len() - fixture("embed-elf.o").len() - 2000;
    for cut in (0..data.len()).step_by(997) {
        if let Ok(maps) = crate::elf::maps(&data[..cut], "x.a", Source::ALL) {
            assert_eq!(maps.base.file.total(), cut as u64);
        }
    }
    let mut damaged = data.clone();
    for i in (at..at + 1500).step_by(37) {
        damaged[i] ^= 0x55;
        let maps = maps_of(&damaged, &[Source::Symbols]);
        assert_eq!(maps.base.file.total(), data.len() as u64);
    }
}

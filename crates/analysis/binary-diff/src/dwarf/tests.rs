//! Pairs of images with DWARF compared: two builds of one program, one
//! program's DWARF in other forms and other files, and damaged DWARF.

use std::path::{Path, PathBuf};

use crate::images_tests::{Copy, diff, lines, options, testdata};
use crate::{Options, Report};

fn dwarf_options(a: &Path, b: &Path) -> Options {
    Options {
        only: Some(super::PARTS.iter().map(ToString::to_string).collect()),
        ..options(a, b)
    }
}

fn dwarf(a: &Path, b: &Path) -> Report {
    diff(&dwarf_options(a, b)).unwrap()
}

/// That each part of `r` was compared, had something to compare, was read
/// whole, and is the same.
fn all_the_same(r: &Report, what: &str) {
    assert_eq!(r.parts.len(), super::PARTS.len(), "{what}");
    for p in &r.parts {
        let key = p.key;
        assert_eq!(p.not_compared, None, "{what}: {key}");
        assert_eq!(p.differences, 0, "{what}: {key}: {:?}", p.lines);
        let compared = p.summary.iter().any(|l| l.contains(" the same, 0 differ"));
        assert!(compared, "{what}: {key}: {:?}", p.summary);
        assert!(
            !p.summary.iter().any(|l| l.starts_with("0 in a")),
            "{what}: {key}: {:?}",
            p.summary
        );
        assert!(
            !p.summary.iter().any(|l| l.starts_with("not ")),
            "{what}: {key}: {:?}",
            p.summary
        );
    }
}

/// The differences of part `key`, without its summary's lines.
fn differences<'r>(r: &'r Report, key: &str) -> &'r [String] {
    let p = r.parts.iter().find(|p| p.key == key).unwrap();
    assert_eq!(p.not_compared, None, "{key}");
    &p.lines
}

/// Where the ELF file `data` has section `name`.
fn section(data: &[u8], name: &str) -> std::ops::Range<usize> {
    let elf = turbonop_elf::Elf::parse(data).unwrap();
    let s = elf.sections().iter().find(|s| s.name == name.as_bytes());
    let start = usize::try_from(s.unwrap().offset).unwrap();
    start..start + usize::try_from(s.unwrap().size).unwrap()
}

#[test]
fn two_builds_of_a_program_with_dwarf_in_every_format() {
    for format in ["elf", "macho", "wasm"] {
        let r = dwarf(
            &testdata(&format!("four-formats/shop.{format}")),
            &testdata(&format!("four-formats/shop-v2.{format}")),
        );
        let units = differences(&r, "modules");
        assert_eq!(units.len(), 1, "{format}: {units:?}");
        assert!(units[0].starts_with("shop.cpp: code: size 0x"), "{units:?}");
        assert!(differences(&r, "types").is_empty(), "{format}");
        let symbols = differences(&r, "symbols");
        assert_eq!(symbols.len(), 3, "{format}: {symbols:?}");
        assert!(symbols[0].starts_with("run: size 0x"), "{symbols:?}");
        assert_eq!(symbols[1], "shop::refund(int): only in b");
        assert_eq!(symbols[2], "shop::scratch: type char[4096] | char[8192]");
        let lines = differences(&r, "lines");
        assert_eq!(lines.len(), 2, "{format}: {lines:?}");
        assert!(lines[0].starts_with("run: ") && lines[0].contains(" rows; first +0x"));
        assert_eq!(lines[1], "shop::refund(int): only in b");
    }
}

/// What a program's DWARF says is the same whatever its version, however
/// it is compressed, and whichever file it is in.
#[test]
fn one_programs_dwarf_in_other_forms() {
    for (a, b) in [
        ("elf/dwarf4-x86_64-linux-gnu", "elf/dwarf5-x86_64-linux-gnu"),
        (
            "elf/dwarf5-x86_64-linux-gnu",
            "elf/dwarf5-x86_64-linux-gnu.zlib",
        ),
        (
            "elf/dwarf5-x86_64-linux-gnu",
            "elf/dwarf5-x86_64-linux-gnu.zstd",
        ),
        (
            "elf/dwarf5-x86_64-linux-gnu.zdebug",
            "elf/dwarf5-x86_64-linux-gnu",
        ),
        (
            "types/types-x86_64-linux-gnu",
            "types/types-x86_64-linux-gnu-names",
        ),
        ("elf/program-split", "elf/program-split.debug"),
        ("mingw/program.exe", "mingw/program.debug"),
        (
            "lines/lines-x86_64-linux-gnu",
            "lines/lines-split-x86_64-linux-gnu",
        ),
        ("types/types-split4-plain", "types/types-split4"),
        ("types/types-split5-plain", "types/types-split5"),
    ] {
        all_the_same(&dwarf(&testdata(a), &testdata(b)), &format!("{a} | {b}"));
    }
}

/// Clang says where a variable is after its loop only in DWARF 5, by an
/// address DWARF 4 can't index: one difference, whatever else is written
/// otherwise.
#[test]
fn what_one_version_says_and_the_other_does_not() {
    let r = dwarf(
        &testdata("elf/dwarf4-aarch64_be-linux-gnu"),
        &testdata("elf/dwarf5-aarch64_be-linux-gnu"),
    );
    for key in ["modules", "types", "lines"] {
        assert!(differences(&r, key).is_empty(), "{key}");
    }
    let symbols = differences(&r, "symbols");
    assert_eq!(symbols.len(), 1, "{symbols:?}");
    assert!(
        symbols[0].starts_with("second_sum: ")
            && symbols[0].contains("variable i: location +0x0 (0x24 bytes)")
            && symbols[0].contains("addr second_table, minus"),
        "{symbols:?}"
    );
}

/// The units in another order, so that every entry is at another offset.
#[test]
fn units_in_another_order() {
    let old = testdata("elf/dwarf5-x86_64-linux-gnu");
    let mut data = std::fs::read(&old).unwrap();
    let info = section(&data, ".debug_info");
    let first = u32::from_le_bytes(data[info.start..info.start + 4].try_into().unwrap());
    let first = usize::try_from(first).unwrap() + 4;
    assert!(first < info.len());
    data[info].rotate_left(first);
    let new = Copy::new("reordered", &data);
    all_the_same(&dwarf(&old, &new.0), "reordered");
}

#[test]
fn types_are_told_apart_by_what_they_are_made_of() {
    let r = dwarf(
        &testdata("types/types-x86_64-linux-gnu"),
        &testdata("types/types-x86_64-linux-gnu-v2"),
    );
    assert_eq!(
        differences(&r, "types"),
        [
            "Grows: size 4 | 8; member second only in b",
            "Padded: size 12 | 8; member a: offset 0 | 4; member b: offset 4 | 0; \
             member c: offset 8 | 5",
            "Sample: member bits: offset 12 | 8; member color: offset 20 | 16",
        ]
    );
}

/// The parts are named as a PDB's; without them asked for, an image's other
/// parts come with them.
#[test]
fn the_parts_asked_for() {
    let (a, b) = (
        testdata("four-formats/shop.elf"),
        testdata("four-formats/shop-v2.elf"),
    );
    let whole = diff(&options(&a, &b)).unwrap();
    for key in super::PARTS {
        assert!(whole.parts.iter().any(|p| p.key == key), "{key}");
        let mut o = options(&a, &b);
        o.only = Some(vec![key.into()]);
        let one = diff(&o).unwrap();
        assert_eq!(one.parts.len(), 1, "{key}");
        assert_eq!(lines(&one, key), lines(&whole, key));
    }
    // Laid out differently, its DWARF says so everywhere: only if asked.
    let mut o = options(&a, &b);
    o.equivalent = true;
    let r = diff(&o).unwrap();
    assert!(r.parts.iter().all(|p| p.key != "symbols"));
}

#[test]
fn dwarf_that_isnt_there_is_not_the_same() {
    let r = dwarf(
        &testdata("elf/program-split"),
        &testdata("elf/program-stripped"),
    );
    for p in &r.parts {
        assert_eq!(p.not_compared.as_deref(), Some("only a has DWARF"));
    }
    // A program whose `.dwo` isn't found has units, that say nothing.
    let split = testdata("lines/lines-split-x86_64-linux-gnu");
    let alone = Copy::new("without-dwo", &std::fs::read(&split).unwrap());
    let r = dwarf(&split, &alone.0);
    let symbols = r.parts.iter().find(|p| p.key == "symbols").unwrap();
    let why = symbols.not_compared.as_deref().unwrap_or_default();
    assert!(
        why.contains("units of b whose entries are in .dwo files that weren't found"),
        "{why}"
    );
}

/// DWARF without lines says nothing of them.
#[test]
fn what_dwarf_does_not_record_is_not_the_same() {
    let old = testdata("elf/dwarf5-x86_64-linux-gnu");
    let mut data = std::fs::read(&old).unwrap();
    let name = b"\0.debug_line\0";
    let at = data.windows(name.len()).position(|w| w == name).unwrap();
    data[at + 1..at + 6].copy_from_slice(b".none");
    let new = Copy::new("without-lines", &data);
    let r = dwarf(&old, &new.0);
    let said = |r: &Report, key: &str| {
        let p = r.parts.iter().find(|p| p.key == key).unwrap();
        p.not_compared.clone()
    };
    assert_eq!(said(&r, "lines").as_deref(), Some("b's DWARF records none"));
    assert_eq!(said(&r, "types"), None);
    let r = dwarf(&new.0, &new.0);
    assert_eq!(
        said(&r, "lines").as_deref(),
        Some("a's DWARF records none; b's DWARF records none")
    );
}

/// A location list that differs is a difference of its variable; one that
/// can't be read is said not to have been.
#[test]
fn location_lists() {
    let old = testdata("elf/dwarf5-x86_64-linux-gnu");
    let good = std::fs::read(&old).unwrap();
    let lists = section(&good, ".debug_loclists");

    // The last list's last expression, before its end: a register's.
    let mut data = good.clone();
    let end = lists.end - 1;
    assert_eq!(data[end], 0);
    data[end - 1] ^= 1;
    let changed = Copy::new("location-changed", &data);
    let r = dwarf(&old, &changed.0);
    let symbols = differences(&r, "symbols");
    assert!(!symbols.is_empty());
    assert!(
        symbols.iter().all(|l| l.contains(": location ")),
        "{symbols:?}"
    );
    assert!(differences(&r, "types").is_empty());
    assert!(differences(&r, "lines").is_empty());

    let mut data = good;
    data[lists.start + 12..lists.end].fill(0xFF);
    let damaged = Copy::new("locations-damaged", &data);
    let r = dwarf(&old, &damaged.0);
    let symbols = r.parts.iter().find(|p| p.key == "symbols").unwrap();
    assert!(
        (symbols.summary.iter()).any(|l| l.starts_with("not wholly compared: b's DWARF")),
        "{:?}",
        symbols.summary
    );
}

/// Objects not linked yet, their debug sections' relocations applied: for
/// every processor.
#[test]
fn objects_of_every_processor() {
    for processor in [
        "aarch64-linux-gnu",
        "aarch64_be-linux-gnu",
        "arm-linux-gnueabihf",
        "i386-linux-gnu",
        "loongarch32-linux-gnu",
        "loongarch64-linux-gnu",
        "mips-linux-gnu",
        "mips64el-linux-gnu",
        "mipsel-linux-gnu",
        "powerpc-linux-gnu",
        "powerpc64-linux-gnu",
        "powerpc64le-linux-gnu",
        "riscv32-linux-gnu",
        "riscv64-linux-gnu",
        "x86_64-linux-gnu",
    ] {
        let object = testdata(&format!("elf/program-{processor}.o"));
        all_the_same(&dwarf(&object, &object), processor);
    }
}

/// Debug sections with bytes changed are compared or refused: never a
/// panic, nor without end.
#[test]
fn damaged_dwarf() {
    let files: [(&str, &[&str]); 4] = [
        (
            "elf/dwarf5-x86_64-linux-gnu",
            &[
                ".debug_info",
                ".debug_abbrev",
                ".debug_loclists",
                ".debug_rnglists",
                ".debug_line",
                ".debug_str_offsets",
                ".debug_addr",
            ],
        ),
        (
            "elf/dwarf5-x86_64-linux-gnu.zlib",
            &[".debug_info", ".debug_loclists", ".debug_line"],
        ),
        (
            "types/types-x86_64-linux-gnu",
            &[".debug_info", ".debug_abbrev"],
        ),
        (
            "four-formats/shop.elf",
            &[".debug_info", ".debug_abbrev", ".debug_line"],
        ),
    ];
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    let mut next = |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state % below as u64).unwrap()
    };
    for (file, sections) in files {
        let old: PathBuf = testdata(file);
        let good = std::fs::read(&old).unwrap();
        for name in sections {
            let range = section(&good, name);
            for _ in 0..12 {
                let mut data = good.clone();
                for _ in 0..4 {
                    data[range.start + next(range.len())] = [0, 0xFF, 0x7F, 0x80, 1, 0x13][next(6)];
                }
                let copy = Copy::new("damaged-dwarf", &data);
                let _ = diff(&dwarf_options(&old, &copy.0));
                let _ = diff(&dwarf_options(&copy.0, &copy.0));
            }
        }
    }
}

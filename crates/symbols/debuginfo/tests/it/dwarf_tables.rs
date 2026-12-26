//! Macros and tables of names (testdata/dwarf-tables), against
//! llvm-dwarfdump's text of them.

use std::path::{Path, PathBuf};

use turbonop_debuginfo::DebugInfo;
use turbonop_dwarf::Sections;
use turbonop_dwarf::accelerators::{apple_names, public_names};
use turbonop_dwarf::macros::{MacroEntry, Macros};

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata")
        .join(name)
}

fn with_sections(file: &str, check: impl FnOnce(&Sections<'_>)) {
    let data = std::fs::read(testdata(file)).unwrap();
    let info = DebugInfo::parse(&data).unwrap();
    check(&info.dwarf().unwrap().sections());
}

/// The lines of the dump `text` of section `name`.
fn part<'t>(text: &'t str, name: &str) -> Vec<&'t str> {
    let title = format!("{name} contents:");
    let lines = text.lines().skip_while(|l| *l != title).skip(1);
    lines.take_while(|l| !l.ends_with(" contents:")).collect()
}

fn number(text: &str) -> u64 {
    let text = text.trim_end_matches(',');
    match text.strip_prefix("0x") {
        Some(digits) => u64::from_str_radix(digits, 16).unwrap(),
        None => text.parse().unwrap(),
    }
}

/// The word after `label` in `line`.
fn after<'t>(line: &'t str, label: &str) -> &'t str {
    let rest = line.split_once(label).unwrap().1.trim_start();
    rest.split(' ').next().unwrap()
}

/// `entry` as llvm-dwarfdump has it, without how its string is encoded.
fn spelled(entry: MacroEntry<'_>) -> String {
    let text = |t: &[u8]| String::from_utf8_lossy(t).into_owned();
    match entry {
        MacroEntry::Define { line, text: t } => format!("define {line} {}", text(t)),
        MacroEntry::Undefine { line, name } => format!("undef {line} {}", text(name)),
        MacroEntry::StartFile { line, file } => format!("start_file {line} {file}"),
        MacroEntry::EndFile => "end_file".into(),
        MacroEntry::Import(at) => format!("import {at:#x}"),
        MacroEntry::Other => "other".into(),
    }
}

/// The lists of macros in the dump's `lines`: each one's offset, and its
/// entries.
fn lists(lines: &[&str]) -> Vec<(u64, Vec<String>)> {
    let mut out: Vec<(u64, Vec<String>)> = Vec::new();
    for line in lines {
        let line = line.trim_start();
        if let Some(at) = line.strip_suffix(':').filter(|l| l.starts_with("0x")) {
            out.push((number(at), Vec::new()));
            continue;
        }
        let Some(entry) = (line.strip_prefix("DW_MACRO_GNU_"))
            .or_else(|| line.strip_prefix("DW_MACRO_"))
            .or_else(|| line.strip_prefix("DW_MACINFO_"))
        else {
            continue;
        };
        let macro_of = || entry.split_once(" macro: ").unwrap().1;
        let said = if entry.starts_with("define") {
            format!("define {} {}", after(entry, "lineno:"), macro_of())
        } else if entry.starts_with("undef") {
            format!("undef {} {}", after(entry, "lineno:"), macro_of())
        } else if entry.starts_with("start_file") {
            let (line, file) = (after(entry, "lineno:"), after(entry, "filenum:"));
            format!("start_file {line} {file}")
        } else if entry.starts_with("import") || entry.starts_with("transparent_include") {
            format!("import {:#x}", number(after(entry, "offset:")))
        } else {
            entry.trim_end().to_owned()
        };
        out.last_mut().unwrap().1.push(said);
    }
    out
}

#[test]
fn macros() {
    for (file, macinfo, least) in [
        ("clang5", false, 700),
        ("clang4", true, 700),
        ("gcc5", false, 350),
        ("gcc4", false, 350),
        ("gcc4-strict", true, 700),
    ] {
        let text = testdata(&format!("dwarf-tables/{file}.txt"));
        let text = std::fs::read_to_string(text).unwrap();
        let name = if macinfo {
            ".debug_macinfo"
        } else {
            ".debug_macro"
        };
        let theirs = lists(&part(&text, name));
        with_sections(&format!("dwarf-tables/{file}"), |s| {
            let mut count = 0;
            for (at, theirs) in &theirs {
                // (Clang's string offsets start after the section's header;
                // each unit's base says so.)
                let bases = [8, base_of_second(s)];
                let ours = |base| -> Vec<String> {
                    let read = if macinfo {
                        Macros::of_macinfo(s, *at)
                    } else {
                        Macros::new(s, *at, base)
                    };
                    read.unwrap().map(spelled).collect()
                };
                count += theirs.len();
                assert!(
                    bases.iter().any(|&b| ours(b) == *theirs),
                    "{file} {at:#x}: {:?}",
                    ours(8)
                );
            }
            assert!(count > least, "{file}: {count}");
        });
    }
}

/// Where the second unit's string offsets start.
fn base_of_second(s: &Sections<'_>) -> u64 {
    let length = s.str_offsets.first_chunk::<4>();
    length.map_or(0, |n| u64::from(u32::from_le_bytes(*n)) + 4 + 8)
}

#[test]
fn public_names_of_both_kinds() {
    for (file, names, types) in [
        ("clang4", ".debug_pubnames", ".debug_pubtypes"),
        ("gcc5", ".debug_gnu_pubnames", ".debug_gnu_pubtypes"),
    ] {
        let text = testdata(&format!("dwarf-tables/{file}.txt"));
        let text = std::fs::read_to_string(text).unwrap();
        with_sections(&format!("dwarf-tables/{file}"), |s| {
            let gnu = names.contains("gnu");
            let tables = if gnu {
                [(names, s.gnu_pubnames), (types, s.gnu_pubtypes)]
            } else {
                [(names, s.pubnames), (types, s.pubtypes)]
            };
            for (name, data) in tables {
                let mut theirs = Vec::new();
                let mut unit = 0;
                for line in part(&text, name) {
                    if line.starts_with("length") {
                        unit = number(after(line, "unit_offset ="));
                    } else if let Some((left, right)) = line.split_once('"') {
                        let is_static = gnu.then(|| left.contains(" STATIC "));
                        let at = number(left.split(' ').next().unwrap());
                        theirs.push((unit, at, right.trim_end_matches('"').to_owned(), is_static));
                    }
                }
                let ours: Vec<_> = public_names(data, s.endian, gnu)
                    .into_iter()
                    .map(|n| {
                        let name = String::from_utf8_lossy(n.name).into_owned();
                        (n.unit, n.entry, name, n.flags.map(|f| f & 0x80 != 0))
                    })
                    .collect();
                assert_eq!(ours, theirs, "{file} {name}");
                assert!(ours.len() >= 4, "{file} {name}");
            }
        });
    }
}

#[test]
fn apples_tables() {
    let text = std::fs::read_to_string(testdata("dwarf-tables/apple.txt")).unwrap();
    with_sections("four-formats/shop.macho.dwarf", |s| {
        for (name, data, least) in [
            (".apple_names", s.apple_names, 70),
            (".apple_types", s.apple_types, 5),
            (".apple_namespaces", s.apple_namespaces, 1),
            (".apple_objc", s.apple_objc, 0),
        ] {
            let mut theirs = Vec::new();
            let mut string = "";
            for line in part(&text, name) {
                let line = line.trim_start();
                if line.starts_with("String:") {
                    string = line.split_once('"').unwrap().1.trim_end_matches('"');
                } else if line.starts_with("Atom[0]:") {
                    theirs.push((string.to_owned(), number(after(line, "Atom[0]:"))));
                }
            }
            let mut ours: Vec<(String, u64)> = apple_names(data, s.str, s.endian)
                .into_iter()
                .map(|(n, at)| (String::from_utf8_lossy(n).into_owned(), at))
                .collect();
            ours.sort();
            theirs.sort();
            assert_eq!(ours, theirs, "{name}");
            assert!(ours.len() >= least, "{name}: {}", ours.len());
        }
    });
}

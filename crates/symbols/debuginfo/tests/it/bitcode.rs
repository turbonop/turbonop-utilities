//! Files of LLVM bitcode, against what llvm-dis says of the same ones
//! (`testdata/llvm-bitcode`: each file's `.ll`).

use std::collections::{BTreeMap, BTreeSet};

use turbonop_debuginfo::DebugInfo;
use turbonop_debuginfo::bitcode_backend::{BitcodeInfo, ObjectKind};

/// Those of one module, whose `.ll` is llvm-dis's.
const FILES: [&str; 6] = [
    "kinds.bc",
    "kinds-thin.bc",
    "every.bc",
    "shapes-linux.bc",
    "shapes-windows.bc",
    "embed-darwin.bc",
];

fn read(name: &str) -> Vec<u8> {
    let folder = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../testdata/llvm-bitcode/"
    );
    std::fs::read(format!("{folder}{name}")).unwrap()
}

/// The global names (`@name`) in `text`, as linkers see them: but for
/// what follows a `;`, and debug information's.
fn names(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let is_debug = |l: &&str| l.trim_start().starts_with("#dbg");
    for line in text.lines().filter(|l| !is_debug(l)) {
        let line = line.split(" ; ").next().unwrap();
        let mut rest = line;
        while let Some(at) = rest.find(['@', '"']) {
            let quoted = rest[at..].starts_with('"');
            rest = &rest[at + 1..];
            if quoted {
                // (A string: names of metadata, bundles, and sections.)
                rest = rest.split_once('"').map_or("", |(_, rest)| rest);
                continue;
            }
            let name;
            if let Some(q) = rest.strip_prefix('"') {
                (name, rest) = q.split_once('"').unwrap();
            } else {
                let is_end = |c: char| !c.is_ascii_alphanumeric() && !"-$._".contains(c);
                (name, rest) = rest.split_at(rest.find(is_end).unwrap_or(rest.len()));
            }
            // (`\01` keeps the target from adding to a name.)
            out.push(name.replace("\\01", "\u{1}"));
        }
    }
    out
}

/// Each function defined in `ll`: its name, and its text from there on
/// (parameters, personality routine, and body).
fn functions(ll: &str) -> BTreeMap<String, &str> {
    ll.split("\ndefine ")
        .skip(1)
        .map(|f| {
            let end = f.find("\n}").unwrap();
            (names(&f[..end]).remove(0), &f[f.find('(').unwrap()..end])
        })
        .collect()
}

/// That a function refers to what its text names, and nothing else.
#[test]
fn references_are_what_the_text_names() {
    let mut compared = 0;
    for file in FILES {
        let data = read(file);
        let ll = String::from_utf8(read(&format!("{file}.ll"))).unwrap();
        let info = BitcodeInfo::parse(&data).unwrap();
        let objects = &info.contents().objects;
        let by_address: BTreeMap<u64, &str> = objects
            .iter()
            .map(|o| (o.addr, o.linkage_name.as_str()))
            .collect();
        let references = info.references();
        let functions = functions(&ll);
        let defined = objects
            .iter()
            .filter(|o| o.is_defined && o.kind == ObjectKind::Function);
        let mut count = 0;
        for f in defined {
            count += 1;
            let Some(body) = functions.get(&f.linkage_name) else {
                panic!("{file}: {}", f.linkage_name);
            };
            // (A nameless one is a number in the text, and nothing here; the
            // address of a function's own block is no reference.)
            let is_named = |n: &str| {
                !n.is_empty() && !n.starts_with(|c: char| c.is_ascii_digit()) && n != f.linkage_name
            };
            let theirs: BTreeSet<String> = names(body)
                .into_iter()
                .filter(|n| is_named(n) && !n.starts_with("llvm."))
                .collect();
            let ours: BTreeSet<String> = references
                .iter()
                .filter(|r| (f.addr..f.addr + f.size).contains(&r.from))
                .map(|r| by_address[&r.to].to_string())
                .filter(|n| is_named(n) && !n.starts_with("llvm."))
                .collect();
            assert_eq!(ours, theirs, "{file}: {}", f.name);
            compared += theirs.len();
        }
        assert_eq!(count, functions.len(), "{file}");
    }
    assert!(compared > 100, "{compared}");
}

/// Each instruction's line is that of the location the text gives it.
#[test]
fn lines_are_the_texts() {
    let mut compared = 0;
    for file in FILES {
        let data = read(file);
        let ll = String::from_utf8(read(&format!("{file}.ll"))).unwrap();
        let locations: BTreeMap<&str, u32> = ll
            .lines()
            .filter_map(|l| {
                let (id, rest) = l.split_once(" = ")?;
                let at = rest.find("!DILocation(line: ")? + "!DILocation(line: ".len();
                let digits = rest[at..].split([',', ')']).next()?;
                Some((id, digits.parse().ok()?))
            })
            .collect();
        let info = BitcodeInfo::parse(&data).unwrap();
        let functions = functions(&ll);
        for f in &info.contents().objects {
            let Some((m, body)) = info.body(f) else {
                continue;
            };
            let theirs: Vec<u32> = functions[&f.linkage_name]
                .lines()
                .filter(|l| !l.trim_start().starts_with("#dbg"))
                .filter_map(|l| l.split_once(", !dbg "))
                .map(|(_, id)| locations[id.split(',').next().unwrap()])
                // (Line 0 is no line: what a compiler made up.)
                .filter(|&line| line != 0)
                .collect();
            let places = info.places(m, body);
            let ours: Vec<u32> = places.iter().flatten().map(|p| p.1).collect();
            assert_eq!(ours, theirs, "{file}: {}", f.name);
            compared += theirs.len();
        }
    }
    assert!(compared > 300, "{compared}");
}

/// Source lines, and functions inlined: `shapes.cpp` optimized.
#[test]
fn lines_and_inlined_functions() {
    let data = read("shapes-windows.bc");
    let debug = DebugInfo::parse(&data).unwrap();
    let lines = debug.source_lines().unwrap();
    assert!(lines.files.iter().any(|f| f.ends_with("shapes.cpp")));
    assert!(lines.spans.is_sorted_by_key(|s| s.addr));
    let sites = debug.inline_sites().unwrap();
    assert!(!sites.sites.is_empty());
    let functions: BTreeSet<u64> = debug
        .bitcode()
        .unwrap()
        .contents()
        .objects
        .iter()
        .map(|o| o.addr)
        .collect();
    for s in &sites.sites {
        assert!(functions.contains(&s.function));
        assert!(s.size() > 0);
    }
    // (Without `-g`, there are none to have.)
    let data = read("every.bc");
    let debug = DebugInfo::parse(&data).unwrap();
    assert!(debug.inline_sites().unwrap().sites.is_empty());
}

/// Two modules in one file: what one declares and the other defines is one.
#[test]
fn modules_of_one_file() {
    let data = read("multi.bc");
    let info = BitcodeInfo::parse(&data).unwrap();
    assert_eq!(info.bitcode().modules.len(), 2);
    let parts = &info.contents().parts;
    let mut at = 0;
    for p in parts {
        assert_eq!(p.addr, at);
        at += p.size;
    }
    assert_eq!(at, data.len() as u64);
    let of = |module| {
        info.contents()
            .objects
            .iter()
            .filter(move |o| o.module == module)
    };
    assert!(of(0).count() > 0 && of(1).count() > 0);
}

/// A damaged file gives less, or an error.
#[test]
fn damaged_files() {
    for file in ["kinds.bc", "shapes-windows.bc"] {
        let whole = read(file);
        for i in (0..whole.len()).step_by(whole.len() / 60 + 1) {
            let mut data = whole.clone();
            data[i] ^= 0x55;
            for data in [&data[..], &whole[..i]] {
                let Ok(info) = BitcodeInfo::parse(data) else {
                    continue;
                };
                let total: u64 = info.contents().parts.iter().map(|p| p.size).sum();
                assert_eq!(total, data.len() as u64, "{file}: {i}");
                let _ = info.references();
                if let Ok(debug) = DebugInfo::parse(data) {
                    let _ = (debug.source_lines(), debug.inline_sites());
                }
            }
        }
    }
}

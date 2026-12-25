//! Files of LLVM bitcode, against what llvm-dis says of the same ones
//! (`testdata/llvm-bitcode`: each file's `.ll`).

use std::collections::{BTreeMap, BTreeSet};

use turbonop_debuginfo::bitcode_backend::{BitcodeInfo, ObjectKind};
use turbonop_debuginfo::layout::{Layout, Part};
use turbonop_debuginfo::{DebugInfo, Place, SymbolKind, TypeRef, TypeShape};

/// Those of one module, whose `.ll` is llvm-dis's.
const FILES: [&str; 9] = [
    "linked.bc",
    "layouts.bc",
    "enums.bc",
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

/// A layout's text, but for what differs between files (its types'
/// references): each part's place, kind, name, and type.
fn layout_text(l: &Layout) -> String {
    let part = |p: &Part| {
        let (at, size, bits) = (p.offset, p.size, p.bits);
        format!(
            "{at}+{size} {bits:?} {:?} {}: {}",
            p.kind, p.name, p.type_name
        )
    };
    let mut out = format!(
        "{} {} union={} incomplete={} {:?}\n",
        l.name, l.size, l.union, l.incomplete, l.spelling
    );
    for p in &l.parts {
        out += &format!("  {}\n", part(p));
    }
    for v in &l.variant_parts {
        let discriminant = v.discriminant.as_ref().map(part);
        out += &format!("  by {discriminant:?} signed={}\n", v.signed);
        for v in &v.variants {
            out += &format!("    {} {:?} {}\n", v.name, v.selector, v.uninhabited);
            for p in &v.parts {
                out += &format!("      {}\n", part(p));
            }
        }
    }
    out
}

/// The types of a module are those that the DWARF says of the object that
/// LLVM made of it: layouts, classes, enumerators, and where each is defined.
#[test]
fn types_are_the_objects() {
    for (file, least) in [("layouts", 14), ("enums", 6)] {
        let (bitcode, object) = (read(&format!("{file}.bc")), read(&format!("{file}.o")));
        let bitcode = DebugInfo::parse(&bitcode).unwrap();
        let object = DebugInfo::parse(&object).unwrap();
        // (An unnamed type's key is its place in its file.)
        let layouts = |debug: &DebugInfo<'_>| -> BTreeSet<String> {
            let all = debug.layouts().unwrap();
            all.iter().map(layout_text).collect()
        };
        let (ours, theirs) = (layouts(&bitcode), layouts(&object));
        for l in ours.symmetric_difference(&theirs) {
            println!("{} {l}", if ours.contains(l) { "ours" } else { "theirs" });
        }
        assert!(ours == theirs, "{file}");
        assert!(ours.len() >= least, "{file}: {}", ours.len());

        let classes = |debug: &DebugInfo<'_>| -> BTreeSet<String> {
            let all = debug.program_classes().unwrap();
            all.iter()
                .map(|c| {
                    let bases: Vec<String> = c.bases.iter().map(|&b| debug.type_name(b)).collect();
                    let methods = c.methods.iter().map(|m| {
                        // (A method's type is a declaration's node: its shape
                        // is what can be compared.)
                        let args = match debug.type_shape(m.ty) {
                            TypeShape::Function { ret, args, .. } => {
                                let args = args.iter().map(|&a| debug.type_name(a));
                                (debug.type_name(ret), args.collect::<Vec<_>>())
                            }
                            other => panic!("{other:?}"),
                        };
                        format!("{} {:?} {args:?}", m.name, m.kind)
                    });
                    let methods: Vec<String> = methods.collect();
                    let at = debug.type_definition(c.ty);
                    format!("{} {bases:?} {methods:?} {at:?}", c.name)
                })
                .collect()
        };
        assert_eq!(classes(&bitcode), classes(&object), "{file}");

        let enumerators = |debug: &DebugInfo<'_>| -> BTreeSet<String> {
            let all = debug.layouts().unwrap();
            let members = all.iter().flat_map(|l| &l.parts);
            members
                .filter_map(|p| Some(format!("{} {:?}", p.type_name, debug.enumerators(p.ty)?)))
                .collect()
        };
        assert_eq!(enumerators(&bitcode), enumerators(&object), "{file}");

        // Each variable's and function's type.
        let types = |debug: &DebugInfo<'_>| -> BTreeMap<String, (String, Option<u64>)> {
            let all = debug.symbols().unwrap();
            all.iter()
                .filter(|s| s.kind == SymbolKind::Data && s.type_index != 0)
                .map(|s| {
                    let ty = TypeRef(s.type_index);
                    let name = s.name.rsplit("::").next().unwrap().to_string();
                    (name, (debug.type_name(ty), debug.type_size(ty)))
                })
                .collect()
        };
        assert_eq!(types(&bitcode), types(&object), "{file}");
        assert!(!types(&bitcode).is_empty());
    }
}

#[test]
fn enumerators_are_the_sources() {
    let data = read("layouts.bc");
    let debug = DebugInfo::parse(&data).unwrap();
    let layouts = debug.layouts().unwrap();
    let book = layouts.iter().find(|l| l.name == "shop::Book").unwrap();
    let member = |name: &str| book.parts.iter().find(|p| p.name == name).unwrap().ty;
    let color = debug.enumerators(member("color")).unwrap();
    assert!(color.signed);
    let values: Vec<(&str, i64)> = color
        .values
        .iter()
        .map(|(n, v)| (n.as_str(), v.cast_signed()))
        .collect();
    assert_eq!(values, [("RED", 0), ("GREEN", 5), ("BLUE", -3)]);
    let level = debug.enumerators(member("level")).unwrap();
    assert!(!level.signed);
    assert_eq!(level.values[1], ("HIGH".to_string(), 250));
    assert!(debug.enumerators(member("pages")).is_none());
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

/// Each function of a module that several were linked into is of its own
/// compile unit.
#[test]
fn functions_are_of_their_compile_units() {
    let ll = String::from_utf8(read("linked.bc.ll")).unwrap();
    let nodes: BTreeMap<&str, &str> = ll.lines().filter_map(|l| l.split_once(" = ")).collect();
    // What `field` of a node is: `unit: !7`.
    let field = |id: &str, field: &str| -> String {
        let rest = nodes[id].split_once(&format!("{field}: ")).unwrap().1;
        rest.split([',', ')']).next().unwrap().to_string()
    };
    let debug = DebugInfo::parse(&read("linked.bc"))
        .unwrap()
        .compilands()
        .unwrap();
    let data = read("linked.bc");
    let info = BitcodeInfo::parse(&data).unwrap();
    let mut seen = BTreeMap::new();
    for l in ll.lines().filter(|l| l.starts_with("define ")) {
        let name = names(l).remove(0);
        let mut objects = info.contents().objects.iter();
        let o = objects.find(|o| o.linkage_name == name).unwrap();
        let unit = &debug[o.compiland as usize];
        let file = match l.split_once("!dbg ") {
            Some((_, rest)) => {
                let function = rest.split(' ').next().unwrap();
                field(&field(&field(function, "unit"), "file"), "filename")
            }
            // (One the compiler made is the module's.)
            None => "llvm-link".into(),
        };
        let last = file.trim_matches('"').rsplit('\\').next().unwrap();
        assert!(
            unit.name.ends_with(last),
            "{name}: {} and {file}",
            unit.name
        );
        *seen.entry(last.to_string()).or_insert(0) += 1;
    }
    assert!(seen["kinds.c"] > 5 && seen["shapes.cpp"] > 5, "{seen:?}");
}

/// A damaged file gives less, or an error.
#[test]
fn damaged_files() {
    for file in ["kinds.bc", "shapes-windows.bc", "layouts.bc", "enums.bc"] {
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
                    let _ = (debug.layouts(), debug.program_classes(), debug.symbols());
                }
            }
        }
    }
}

/// A static library of `members`, and where each one's data is.
fn library(members: &[(&str, &[u8])]) -> (Vec<u8>, Vec<u64>) {
    let mut out = b"!<arch>\n".to_vec();
    let mut places = Vec::new();
    for (name, data) in members {
        let title = format!("{name}/");
        let header = format!("{title:<16}{:<32}{:<10}`\n", "0", data.len());
        out.extend(header.into_bytes());
        places.push(out.len() as u64);
        out.extend(*data);
        if data.len() % 2 == 1 {
            out.push(b'\n');
        }
    }
    (out, places)
}

/// A static library of bitcode is its objects, one after another: each has
/// what it has as a file, and every byte of the library is in one part.
#[test]
fn a_library_is_its_objects() {
    let names = ["shapes-linux.bc", "rare.bc", "multi.bc", "embed-darwin.bc"];
    let files: Vec<Vec<u8>> = names.iter().map(|n| read(n)).collect();
    let mut members: Vec<(&str, &[u8])> = names
        .into_iter()
        .zip(files.iter().map(|f| &f[..]))
        .collect();
    // (What isn't an object is no one's, and one cut short is what it is.)
    members.insert(1, ("notes.txt", b"odd"));
    members.push(("cut.bc", &files[0][..files[0].len() / 2]));
    let (data, places) = library(&members);
    let info = BitcodeInfo::parse(&data).unwrap();
    let mut at = 0;
    for p in &info.contents().parts {
        assert_eq!(p.addr, at);
        assert!(p.size > 0);
        at += p.size;
    }
    assert_eq!(at, data.len() as u64);
    let unread = &info.contents().unread;
    assert!(
        unread.iter().all(|e| e.starts_with("cut.bc: ")),
        "{unread:?}"
    );
    assert!(!unread.is_empty());

    let debug = DebugInfo::parse(&data).unwrap();
    let compilands = debug.compilands().unwrap();
    let mut modules = 0;
    let mut compared = 0;
    for ((name, own), &place) in members.iter().zip(&places) {
        if !turbonop_image::is_bitcode(own) {
            continue;
        }
        let alone = BitcodeInfo::parse(own).unwrap();
        let count = u32::try_from(alone.bitcode().modules.len()).unwrap();
        let here = info.contents().objects.iter();
        let here: Vec<_> = here
            .filter(|o| (modules..modules + count).contains(&o.module))
            .collect();
        assert_eq!(here.len(), alone.contents().objects.len(), "{name}");
        for (o, a) in here.iter().zip(&alone.contents().objects) {
            assert_eq!((o.addr, o.size), (place + a.addr, a.size), "{name}");
            assert_eq!((&o.name, o.module), (&a.name, modules + a.module));
            let compiland = &compilands[o.compiland as usize];
            if count == 1 {
                assert_eq!(compiland.name, *name);
            }
            // (Its instructions are where they are in the file.)
            let ranges = |i: &BitcodeInfo<'_>, o, by: u64| {
                let (_, body) = i.body(o)?;
                let all = i.instruction_ranges(o, body).into_iter();
                Some(all.map(|r| r.start + by..r.end + by).collect::<Vec<_>>())
            };
            assert_eq!(ranges(&info, o, 0), ranges(&alone, a, place), "{name}");
            compared += 1;
        }
        let end = place + own.len() as u64;
        let lines = |debug: &DebugInfo<'_>, by: u64| {
            let lines = debug.source_lines().unwrap();
            let spans = lines.spans.iter().map(|s| (s.addr + by, s.size, s.line));
            let spans = spans.filter(|s| (place..end).contains(&s.0));
            spans.collect::<Vec<_>>()
        };
        let alone = DebugInfo::parse(own).unwrap();
        assert_eq!(lines(&debug, 0), lines(&alone, place), "{name}");
        modules += count;
    }
    assert!(compared > 50, "{compared}");

    // With an object of machine code, it isn't one of bitcode.
    let native = read("embed-elf.o");
    let (mixed, _) = library(&[("a.bc", &files[0]), ("b.o", &native)]);
    assert!(!turbonop_image::is_bitcode(&mixed));
    assert!(!turbonop_image::is_bitcode(
        &library(&[("a.txt", b"text")]).0
    ));
}

/// Which values a function's variables are, and where, is what the debug
/// records of its text say.
#[test]
fn variables_are_the_text_s() {
    let (mut declared, mut values) = (0, 0);
    for file in FILES {
        let data = read(file);
        let ll = String::from_utf8(read(&format!("{file}.ll"))).unwrap();
        let ll = ll.replace('\r', "");
        // Each variable's name, by its number; and each location inlined.
        let nodes: BTreeMap<&str, &str> = ll.lines().filter_map(|l| l.split_once(" = ")).collect();
        let name = |id: &str| {
            let node = nodes[id].split_once("name: \"").unwrap().1;
            node.split('"').next().unwrap().to_string()
        };
        let info = BitcodeInfo::parse(&data).unwrap();
        let debug = DebugInfo::parse(&data).unwrap();
        let functions = functions(&ll);
        for o in &info.contents().objects {
            let Some((_, body)) = info.body(o) else {
                continue;
            };
            let ranges = info.instruction_ranges(o, body);
            // What each record says: (variable, value, where from).
            let mut theirs = BTreeSet::new();
            let mut instruction = 0;
            let mut depth = 0;
            for line in functions[&o.linkage_name].lines().skip(1) {
                let line = line.trim_start();
                let Some(record) = line.strip_prefix("#dbg_") else {
                    // (A line an instruction, but for labels, and the cases
                    // of a switch and what an invoke or landingpad has.)
                    let goes_on = ["to label", "cleanup", "catch ", "filter "];
                    let is_label = line.split(' ').next().unwrap().ends_with(':');
                    let is_more = depth > 0 || goes_on.iter().any(|g| line.starts_with(g));
                    if line.ends_with('[') {
                        depth += 1;
                    } else if line.starts_with(']') {
                        depth -= 1;
                        continue;
                    }
                    if !line.is_empty() && !line.starts_with(';') && !is_label && !is_more {
                        instruction += 1;
                    }
                    continue;
                };
                let (kind, rest) = record.split_once('(').unwrap();
                let parts: Vec<&str> = rest.split(", ").collect();
                let value = parts[0].split(' ').next_back().unwrap();
                let field: Option<u32> = match parts.get(2).copied() {
                    Some("!DIExpression()") => None,
                    Some("!DIExpression(DW_OP_LLVM_fragment") => {
                        Some(parts[3].parse::<u32>().unwrap() / 8)
                    }
                    _ => continue,
                };
                if !value.starts_with('%') {
                    continue;
                }
                let start: u64 = ranges[instruction].start;
                let start = if kind == "declare" { o.addr } else { start };
                theirs.insert((
                    name(parts[1]),
                    kind == "declare",
                    value.to_string(),
                    field,
                    start,
                ));
            }
            let all = debug.variables(None, o.addr).unwrap().unwrap();
            let mut ours = BTreeSet::new();
            for v in &all.variables {
                assert!(
                    debug.type_size(TypeRef(v.type_index)).is_some(),
                    "{file}: {}",
                    v.name
                );
                for r in &v.ranges {
                    assert!(o.addr <= r.start && r.start < r.end && r.end <= all.end);
                    ours.insert(match &r.place {
                        Place::Value { value, field } => {
                            (v.name.clone(), false, value.clone(), *field, r.start)
                        }
                        Place::AtValue { value, offset: 0 } => {
                            (v.name.clone(), true, value.clone(), None, r.start)
                        }
                        // (Those of an expression.)
                        _ => continue,
                    });
                }
            }
            assert_eq!(ours, theirs, "{file}: {}", o.name);
            declared += ours.iter().filter(|v| v.1).count();
            values += ours.iter().filter(|v| !v.1).count();
        }
    }
    assert!(declared > 30 && values > 30, "{declared}, {values}");
}

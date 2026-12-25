//! Files of Java's and Android's bytecode, against their own tables and
//! what javap and dexdump say of them (`testdata/java`, `testdata/dex`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use turbonop_core::Arch;
use turbonop_debuginfo::DebugInfo;
use turbonop_debuginfo::bytecode_backend::{
    BytecodeInfo, Callee, Charge, Control, Owner, Part, Shares, Wanted,
};
use turbonop_dex::Dex;
use turbonop_java::ClassFile;
use turbonop_java::jar::Jar;
use turbonop_zip::Archive;

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata")
        .join(name)
}

/// The fixtures under `folder` whose extension is `extension`, by path.
fn fixtures(folder: &str, extension: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut folders = vec![testdata(folder)];
    while let Some(folder) = folders.pop() {
        for e in std::fs::read_dir(folder).unwrap() {
            let path = e.unwrap().path();
            if path.is_dir() {
                folders.push(path);
            } else if path.extension().is_some_and(|e| e == extension) {
                found.push(path);
            }
        }
    }
    found.sort();
    assert!(!found.is_empty(), "{folder} has no .{extension}");
    found
}

fn all() -> Vec<PathBuf> {
    let mut all = fixtures("dex", "dex");
    all.extend(fixtures("java", "class"));
    all.extend(fixtures("java", "jar"));
    all.extend(packages());
    all
}

/// The packages, and archives of archives.
fn packages() -> Vec<PathBuf> {
    ["apk", "aab", "aar", "war", "ear", "jmod"]
        .iter()
        .flat_map(|e| fixtures("android", e))
        .collect()
}

/// That the parts of `info` are every byte of a file of `len`, each once.
fn assert_whole(info: &BytecodeInfo<'_>, len: usize, what: &str) {
    let mut at = 0;
    for p in &info.contents().parts {
        assert_eq!(p.addr, at, "{what}");
        assert!(p.size > 0, "{what}: {at:#x}");
        at += p.size;
    }
    assert_eq!(at, len as u64, "{what}");
}

#[test]
fn every_byte_is_one_part_s() {
    for path in all() {
        let data = std::fs::read(&path).unwrap();
        let info = BytecodeInfo::parse(&data).unwrap();
        let name = path.display().to_string();
        assert_whole(&info, data.len(), &name);
        assert_eq!(info.contents().unread, Vec::<String>::new(), "{name}");
    }
}

/// What each class has, with its members, and what no class has.
fn by_class(info: &BytecodeInfo<'_>) -> (Vec<u64>, u64) {
    let contents = info.contents();
    let mut sizes = vec![0; contents.classes.len()];
    let mut others = 0;
    for p in &contents.parts {
        match contents.class_of(p.owner) {
            Some(c) => sizes[c as usize] += p.size,
            None => others += p.size,
        }
    }
    (sizes, others)
}

/// Charged to what alone uses them, constants, strings, and ids are still
/// each counted once: a class file's class has as much as before, and a DEX
/// file's no less.
#[test]
fn constants_by_use_are_every_byte_too() {
    let (mut of_dex, mut of_members) = (0, 0);
    for path in all() {
        let data = std::fs::read(&path).unwrap();
        let name = path.display().to_string();
        let plain = BytecodeInfo::parse(&data).unwrap();
        let info = BytecodeInfo::parse(&data).unwrap();
        let info = info.charging(Charge::ToUsers);
        assert_whole(&info, data.len(), &name);
        // (The hand-made files name ids that aren't there.)
        if !name.contains("Handmade") {
            assert_eq!(info.contents().uncharged, Vec::<String>::new(), "{name}");
        }
        let ((before, others), (after, others_after)) = (by_class(&plain), by_class(&info));
        assert_eq!(before.len(), after.len(), "{name}");
        if name.ends_with(".class") {
            assert_eq!(before, after, "{name}");
        }
        let grew = |(b, a): (&u64, &u64)| a >= b;
        if name.ends_with(".dex") {
            assert!(before.iter().zip(&after).all(grew), "{name}");
            of_dex += others - others_after;
        }
        let of_member = |info: &BytecodeInfo<'_>| -> u64 {
            let parts = info.contents().parts.iter();
            let members = parts.filter(|p| matches!(p.owner, Owner::Method(_) | Owner::Field(_)));
            members.map(|p| p.size).sum()
        };
        of_members += of_member(&info) - of_member(&plain);
    }
    assert!(
        of_dex > 10_000 && of_members > 10_000,
        "{of_dex} {of_members}"
    );
}

/// Whose the byte at `at` is.
fn owner_at(info: &BytecodeInfo<'_>, at: usize) -> String {
    let contents = info.contents();
    let part = contents.parts.iter().rfind(|p| p.addr <= at as u64);
    match part.unwrap().owner {
        Owner::Class(c) => contents.classes[c as usize].name.clone(),
        Owner::Method(m) | Owner::Code(m) => contents.methods[m as usize].name.clone(),
        Owner::Field(f) => contents.fields[f as usize].name.clone(),
        Owner::Other(o) => contents.others[o as usize].name.clone(),
    }
}

/// Strings that javap's and dexdump's listings show one method alone to
/// use, several, and none.
#[test]
fn a_string_is_its_user_s() {
    let find = |data: &[u8], text: &str| {
        let mut all = data.windows(text.len());
        all.position(|w| w == text.as_bytes()).unwrap()
    };
    let class = std::fs::read(testdata("java/main/fixture/Color.class")).unwrap();
    let dex = std::fs::read(testdata("dex/Sample-039.dex")).unwrap();
    for (data, text, plain, by_use) in [
        (
            &class,
            "describe",
            "fixture.Color",
            "fixture.Color.describe()",
        ),
        (&class, "$VALUES", "fixture.Color", "fixture.Color"),
        (
            &dex,
            "shape of area ",
            "[string data]",
            "dex.sample.Shape.describe()",
        ),
        (&dex, "<init>", "[string data]", "[string data]"),
        (
            &dex,
            "~~D8{",
            "[string data]",
            "[string data nothing refers to]",
        ),
    ] {
        let at = find(data, text);
        let info = BytecodeInfo::parse(data).unwrap();
        assert_eq!(owner_at(&info, at), plain, "{text}");
        let info = info.charging(Charge::ToUsers);
        assert_eq!(owner_at(&info, at), by_use, "{text}");
    }
}

/// The sizes of a DEX file's classes and methods are those its own reader
/// adds up from its tables.
#[test]
fn a_dex_file_s_classes_are_their_sizes() {
    for path in fixtures("dex", "dex") {
        let data = std::fs::read(&path).unwrap();
        let all = Dex::parse_all(&data).unwrap();
        // (A container's second file's classes come after the first's.)
        let expected: Vec<_> = all
            .iter()
            .flat_map(turbonop_dex::size::class_sizes)
            .collect();
        let info = BytecodeInfo::parse(&data).unwrap();
        let contents = info.contents();
        assert_eq!(contents.classes.len(), expected.len());
        let mut sizes = vec![0; expected.len()];
        let mut code = 0;
        for p in &contents.parts {
            if let Some(c) = contents.class_of(p.owner) {
                sizes[c as usize] += p.size;
            }
            if matches!(p.owner, Owner::Code(_)) {
                code += p.size;
            }
        }
        let mut expected_code = 0;
        for ((class, size), expected) in contents.classes.iter().zip(sizes).zip(expected) {
            let expected = expected.unwrap();
            assert_eq!(size, expected.total(), "{}: {}", path.display(), class.name);
            let of_code = expected.methods.iter().map(|m| u64::from(m.code));
            expected_code += of_code.sum::<u64>();
        }
        assert_eq!(code, expected_code, "{}", path.display());
    }
}

/// A class file's fields and methods are where, and as large as, it says.
#[test]
fn a_class_s_members_are_their_sizes() {
    for path in fixtures("java", "class") {
        let data = std::fs::read(&path).unwrap();
        let class = ClassFile::parse(&data).unwrap();
        let info = BytecodeInfo::parse(&data).unwrap();
        let contents = info.contents();
        let ours: Vec<(u64, u64)> = contents.methods.iter().map(|m| (m.addr, m.size)).collect();
        let theirs: Vec<(u64, u64)> = class.methods.iter().map(|m| (m.offset, m.size)).collect();
        assert_eq!(ours, theirs, "{}", path.display());
        let ours: Vec<(u64, u64)> = contents.fields.iter().map(|f| (f.addr, f.size)).collect();
        let theirs: Vec<(u64, u64)> = class.fields.iter().map(|m| (m.offset, m.size)).collect();
        assert_eq!(ours, theirs, "{}", path.display());
        assert_eq!(info.shares(), Shares::None);
    }
}

/// A JAR's classes are what the archive spends on each: its compressed data,
/// and its headers.
#[test]
fn a_jar_s_classes_are_their_entries() {
    for path in fixtures("java", "jar") {
        let data = std::fs::read(&path).unwrap();
        let jar = Jar::parse(&data).unwrap();
        let info = BytecodeInfo::parse(&data).unwrap();
        assert_eq!(info.shares(), Shares::Members);
        let contents = info.contents();
        let mut sizes: BTreeMap<(String, Option<u32>), (u64, u64)> = BTreeMap::new();
        for p in &contents.parts {
            if let Some(c) = contents.class_of(p.owner) {
                let c = &contents.classes[c as usize];
                let of = sizes.entry((c.internal.clone(), c.release)).or_default();
                *if p.is_zip { &mut of.1 } else { &mut of.0 } += p.size;
            }
        }
        assert_eq!(sizes.len(), jar.classes().len(), "{}", path.display());
        for c in jar.classes() {
            let expected = (c.compressed_size, c.overhead);
            let of = &sizes[&(c.class_name.clone(), c.release)];
            assert_eq!(*of, expected, "{}: {}", path.display(), c.class_name);
        }
    }
}

/// What a package's entries take is what its directory says: a class's, a
/// DEX file's classes', and an archive's files' add up to it.
#[test]
fn a_package_s_parts_are_its_entries() {
    for path in packages() {
        let data = std::fs::read(&path).unwrap();
        let archive = Archive::parse(&data).unwrap();
        let info = BytecodeInfo::parse(&data).unwrap();
        let parts = &info.contents().parts;
        for e in archive.entries() {
            let extent = archive.extent(e).unwrap();
            let within = |p: &&Part| extent.data.contains(&p.addr);
            let sum: u64 = parts.iter().filter(within).map(|p| p.size).sum();
            assert_eq!(sum, e.compressed_size, "{}: {}", path.display(), e.name());
        }
    }
}

/// Classes in two DEX files are told apart, and those in a compressed one
/// are shares.
#[test]
fn a_package_s_classes_are_its_dex_files() {
    let names = |info: &BytecodeInfo<'_>| -> Vec<String> {
        let classes = info.contents().classes.iter();
        classes.map(|c| c.name.clone()).collect()
    };
    let data = std::fs::read(testdata("android/debug.apk")).unwrap();
    let info = BytecodeInfo::parse(&data).unwrap();
    assert_eq!(info.shares(), Shares::Classes);
    let found = names(&info);
    for dex in ["classes.dex", "classes2.dex"] {
        let name = format!("org.turbonop.shared.Shared [{dex}]");
        assert!(found.contains(&name), "{found:?}");
    }
    let c = info.contents();
    let method = c
        .methods
        .iter()
        .find(|m| m.name.contains("[classes2.dex]."));
    assert!(method.is_some());
    let arches: Vec<_> = c
        .native_libraries
        .iter()
        .map(|l| (l.path.as_str(), l.arch, l.is_stored))
        .collect();
    assert_eq!(
        arches,
        [
            ("lib/arm64-v8a/libsample.so", Some(Arch::Arm64), true),
            ("lib/armeabi-v7a/libsample.so", Some(Arch::Arm), true),
            ("lib/x86_64/libsample.so", Some(Arch::X64), true),
        ]
    );
    // What the DEX file alone has, by place: each method within its share.
    let archive = Archive::parse(&data).unwrap();
    let entry = archive.find("classes.dex").unwrap();
    let extent = archive.extent(entry).unwrap().data;
    let alone = archive.read(entry).unwrap();
    let alone = BytecodeInfo::parse(&alone).unwrap();
    assert_eq!(alone.shares(), Shares::None);
    let here = c.methods.iter().filter(|m| extent.contains(&m.addr));
    let here: Vec<_> = here.filter(|m| m.has_code).collect();
    let theirs = alone.contents().methods.iter().filter(|m| m.has_code);
    let theirs: Vec<_> = theirs.collect();
    assert_eq!(here.len(), theirs.len());
    for (here, m) in here.iter().zip(theirs) {
        assert_eq!((&here.simple, here.code_size), (&m.simple, m.code_size));
        assert!(here.size <= m.size);
        assert_eq!(info.body(here), alone.body(m), "{}", m.name);
    }

    let data = std::fs::read(testdata("android/release.apk")).unwrap();
    let info = BytecodeInfo::parse(&data).unwrap();
    assert_eq!(info.shares(), Shares::Classes);
    assert!(!info.references().is_empty());
    assert!(
        info.contents()
            .native_libraries
            .iter()
            .all(|l| !l.is_stored)
    );
}

/// An archive's archives are read, as deep as they are.
#[test]
fn archives_in_archives_are_read() {
    let data = std::fs::read(testdata("android/suite.ear")).unwrap();
    let info = BytecodeInfo::parse(&data).unwrap();
    assert_eq!(info.shares(), Shares::Classes);
    let c = info.contents();
    assert_eq!(c.unread, Vec::<String>::new());
    let origins: Vec<Option<&str>> = c.classes.iter().map(|c| c.origin.as_deref()).collect();
    for origin in [
        "web.war",
        "web.war!/WEB-INF/lib/shared.jar",
        "lib/shared.jar",
    ] {
        assert!(origins.contains(&Some(origin)), "{origins:?}");
    }
    let named = |name: &str| c.others.iter().any(|o| o.name == name);
    assert!(named(
        "web.war!/WEB-INF/lib/shared.jar!/META-INF/MANIFEST.MF"
    ));
    // Every method that has code still reads, from its blob.
    let with_code: Vec<_> = c.methods.iter().filter(|m| m.has_code).collect();
    assert!(!with_code.is_empty());
    for m in with_code {
        assert!(!info.body(m).unwrap().instructions.is_empty(), "{}", m.name);
    }
}

/// Every method's instructions are dexdump's, each at its address.
#[test]
fn a_dex_file_s_instructions_are_dexdump_s() {
    for path in fixtures("dex", "dex") {
        let data = std::fs::read(&path).unwrap();
        let info = BytecodeInfo::parse(&data).unwrap();
        let dump = std::fs::read(format!("{}.txt", path.display())).unwrap();
        let dump = String::from_utf8_lossy(&dump);
        // `0019ba: 3902 0400          |0001: if-nez v2, 0005 // +0004`
        let mut theirs: BTreeMap<u64, &str> = BTreeMap::new();
        for line in dump.lines() {
            let Some((at, rest)) = line.split_once(": ") else {
                continue;
            };
            let Some((_, text)) = rest.split_once('|') else {
                continue;
            };
            let Some((_, text)) = text.split_once(": ") else {
                continue;
            };
            if let Ok(at) = u64::from_str_radix(at, 16) {
                theirs.insert(at, text);
            }
        }
        let mut checked = 0;
        for m in &info.contents().methods {
            let Some(body) = info.body(m) else { continue };
            for i in &body.instructions {
                let at = body.start + u64::from(i.offset);
                let what = format!("{}: {} at {at:#x}", path.display(), m.name);
                let Some(text) = theirs.get(&at) else {
                    panic!("{what}: dexdump has none");
                };
                checked += 1;
                // (Strings that aren't UTF-8 are read otherwise, and a
                // table's data, and what a container's offsets are from.)
                if i.text.contains('"') || i.control == Control::Data {
                    continue;
                }
                assert!(text.starts_with(&i.text), "{what}: {text} | {}", i.text);
                let is_switch = matches!(i.control, Control::Switch { .. });
                // (The handmade files' jumps are to nowhere.)
                let is_within = |t: &&u32| (**t as usize) < body.bytes.len();
                for t in i.targets.iter().filter(is_within).filter(|_| !is_switch) {
                    let t = format!("{:04x}", t / 2);
                    assert!(text.contains(&t), "{what}: {text} to {t}");
                }
            }
        }
        // (Where dexdump names two methods of one code, it has it twice.)
        assert_eq!(checked, theirs.len(), "{}", path.display());
    }
}

/// Every method's instructions are javap's: each one's place, name, and
/// where it goes.
#[test]
fn a_class_s_instructions_are_javap_s() {
    let mut checked = 0;
    for path in fixtures("java", "class") {
        let data = std::fs::read(&path).unwrap();
        let info = BytecodeInfo::parse(&data).unwrap();
        let dump = std::fs::read_to_string(format!("{}.javap.txt", path.display())).unwrap();
        // `        16: invokedynamic #15,  0        // InvokeDynamic ...`
        let mut theirs: Vec<(u32, String)> = Vec::new();
        let mut in_code = false;
        for line in dump.lines() {
            match line.trim() {
                "Code:" => in_code = true,
                l if l.ends_with("Table:") || l.is_empty() => in_code = false,
                l if in_code => {
                    if let Some((at, text)) = l.split_once(": ")
                        && let Ok(at) = at.parse()
                        && text.starts_with(|c: char| c.is_ascii_lowercase())
                    {
                        theirs.push((at, text.to_string()));
                    }
                }
                _ => {}
            }
        }
        let mut theirs = theirs.into_iter();
        for m in &info.contents().methods {
            let Some(body) = info.body(m) else { continue };
            for i in &body.instructions {
                let what = format!("{}: {} at {}", path.display(), m.name, i.offset);
                let (at, text) = theirs.next().unwrap_or_else(|| panic!("{what}"));
                assert_eq!(at, i.offset, "{what}");
                let name = |t: &str| t.split_whitespace().next().unwrap_or_default().to_string();
                assert_eq!(name(&text), name(&i.text), "{what}");
                if matches!(i.control, Control::Jump | Control::Branch) {
                    let to = text.split_whitespace().nth(1).map(str::parse);
                    assert_eq!(to, Some(Ok(i.targets[0])), "{what}");
                }
                checked += 1;
            }
        }
        assert_eq!(theirs.next(), None, "{}", path.display());
    }
    assert!(checked > 1000, "{checked}");
}

/// A method's lines are of all of its instructions, from the first that has
/// one to the last.
#[test]
fn lines_are_of_every_instruction_after_the_first() {
    for path in [
        testdata("dex/Sample-035.dex"),
        testdata("java/main/fixture/Everything.class"),
    ] {
        let data = std::fs::read(&path).unwrap();
        let debug = DebugInfo::parse(&data).unwrap();
        let info = debug.bytecode().unwrap();
        let lines = debug.source_lines().unwrap();
        let mut checked = 0;
        for m in &info.contents().methods {
            let Some(body) = info.body(m) else { continue };
            let Some(first) = body.lines.first() else {
                continue;
            };
            let (start, end) = (m.code, m.code + u64::from(m.code_size));
            let mut at = start + u64::from(first.offset);
            for s in lines
                .spans
                .iter()
                .filter(|s| (start..end).contains(&s.addr))
            {
                assert_eq!(s.addr, at, "{}", m.name);
                at += s.size;
            }
            assert_eq!(at, end, "{}", m.name);
            checked += 1;
        }
        assert!(checked > 10, "{}", path.display());
    }
}

/// What each method calls, and the fields it uses.
#[test]
fn references_are_to_what_is_named_or_inherited() {
    let data = std::fs::read(testdata("dex/Sample-035.dex")).unwrap();
    let info = BytecodeInfo::parse(&data).unwrap();
    let contents = info.contents();
    let method = |name: &str| contents.methods.iter().find(|m| m.name == name).unwrap();
    let references = info.references();
    let exceptions = method("dex.sample.Sample.exceptions(java.lang.String)");
    let calls: Vec<&str> = references
        .iter()
        .filter(|r| r.call && r.to == exceptions.addr)
        .filter_map(|r| info.method_at(r.from))
        .map(|m| m.name.as_str())
        .collect();
    assert_eq!(calls, ["dex.sample.Sample.main(java.lang.String[])"]);
    let counter = contents
        .fields
        .iter()
        .find(|f| f.name == "dex.sample.Sample.counter")
        .unwrap();
    // (dexdump shows its two pairs of a read and a write.)
    let uses = references
        .iter()
        .filter(|r| r.to == counter.addr && !r.call)
        .filter(|r| {
            info.method_at(r.from)
                .is_some_and(|m| m.addr == exceptions.addr)
        });
    assert_eq!(uses.count(), 4);
}

/// Damaged files are read as far as they can be, each byte still one part's,
/// or refused.
#[test]
fn damaged_files_are_no_worse_than_unread() {
    let read = |data: &[u8], what: &str| {
        let Ok(info) = BytecodeInfo::parse(data) else {
            return;
        };
        assert_whole(&info, data.len(), what);
        for m in &info.contents().methods {
            info.body(m);
        }
        info.references();
    };
    let small = [
        "dex/Sample-041.dex",
        "dex/Handmade-container.dex",
        "java/main/fixture/Color.class",
        "java/mr.jar",
        "android/web.war",
        "android/suite.ear",
        "android/release.apk",
    ];
    for name in small {
        let data = std::fs::read(testdata(name)).unwrap();
        // (Shorter, and with one byte of it another: some hundreds of each.)
        let step = (data.len() / 300).max(1);
        for at in (0..data.len()).step_by(step) {
            read(&data[..at], &format!("{name} cut at {at:#x}"));
            for value in [0, 0xff, data[at] ^ 1, data[at] ^ 0x80] {
                let mut damaged = data.clone();
                damaged[at] = value;
                read(&damaged, &format!("{name} with {value:#x} at {at:#x}"));
            }
        }
    }
}

/// Each method overridden and what overrides it, by name.
fn overrides(name: &str) -> Vec<(String, String)> {
    let data = std::fs::read(testdata(name)).unwrap();
    let info = BytecodeInfo::parse(&data).unwrap();
    let methods = &info.contents().methods;
    let name = |m: u32| methods[m as usize].name.clone();
    let mut all: Vec<(String, String)> = info
        .overrides()
        .iter()
        .map(|o| (name(o.base), name(o.by)))
        .collect();
    all.sort();
    all
}

/// What the Java language says of tools/java/program: neither private and
/// static methods nor another package's own are overridden; and a class may
/// have what an interface asks for from a superclass that doesn't know of it.
#[test]
fn what_overrides_what() {
    let expected = [
        ("shapes.Round.area()", "other.Pie.area()"),
        ("shapes.Round.corners()", "shapes.Circle.corners()"),
        ("shapes.Shape.area()", "other.Pie.area()"),
        ("shapes.Shape.area()", "shapes.Round.area()"),
        ("shapes.Shape.name()", "other.Pie.name()"),
    ];
    let expected = expected.map(|(a, b)| (a.to_string(), b.to_string()));
    assert_eq!(overrides("java/program.jar"), expected);
    // (A DEX file alike.)
    let of_dex = overrides("dex/Sample-039.dex");
    let area = ("dex.sample.Shape.area()", "dex.sample.Sample.area()");
    assert!(
        of_dex.contains(&(area.0.into(), area.1.into())),
        "{of_dex:#?}"
    );
}

/// A listing's calls, by what each instruction calls: of a class file's
/// instructions, by their offsets as `javap -c` has them.
#[test]
fn what_an_instruction_calls() {
    let data = std::fs::read(testdata("java/program.jar")).unwrap();
    let info = BytecodeInfo::parse(&data).unwrap();
    let mut methods = info.contents().methods.iter();
    let main = methods.find(|m| m.name == "other.Main.main(java.lang.String[])");
    let calls = info.calls(main.unwrap());
    let calls: Vec<(u32, &str)> = calls.iter().map(|(at, m)| (*at, &*m.name)).collect();
    let expected = [
        (11, "other.Main.more(boolean)"),
        (25, "shapes.Circle.<init>(double)"),
        (38, "other.Pie.<init>(double)"),
        (42, "other.Pie.total(shapes.Shape[])"),
        (45, "other.Main.draw(double)"),
    ];
    assert_eq!(calls, expected);
}

/// What tools/java/program/other/Main.java passes to what loads a library:
/// a constant by whichever way it gets there, either of two, or its own
/// argument; of a class file and a DEX file alike.
#[test]
fn what_a_call_passes() {
    for file in ["java/program.jar", "dex/Program-035.dex"] {
        let data = std::fs::read(testdata(file)).unwrap();
        let info = BytecodeInfo::parse(&data).unwrap();
        let methods = &info.contents().methods;
        let named = |class: &str, name: &str, argument| Wanted {
            callee: Callee::Named {
                class: class.into(),
                name: name.into(),
                descriptor: "(Ljava/lang/String;)V".into(),
            },
            argument,
        };
        let own = methods
            .iter()
            .position(|m| m.name == "other.Main.load(java.lang.String)");
        let wanted = [
            named("java/lang/System", "loadLibrary", 0),
            named("java/lang/System", "load", 0),
            named("java/lang/Runtime", "loadLibrary", 1),
            Wanted {
                callee: Callee::Own(u32::try_from(own.unwrap()).unwrap()),
                argument: 0,
            },
        ];
        let mut found: Vec<String> = info
            .passed(&wanted)
            .iter()
            .map(|p| {
                let from = &methods[p.method as usize].simple;
                let (strings, arguments) = (p.strings.join("|"), &p.arguments);
                format!("{from} {} {strings} {arguments:?} {}", p.wanted, p.others)
            })
            .collect();
        found.sort();
        let expected = [
            "<clinit> 0 paint [] false",
            "load 0  [0] false",
            "more 0 kept [] false",
            "more 0 large|small [] false",
            "more 1 /opt/shapes/libfast.so [] false",
            "more 2 extra [] false",
            "more 3 passed [] false",
        ];
        assert_eq!(found, expected, "{file}");
    }
}

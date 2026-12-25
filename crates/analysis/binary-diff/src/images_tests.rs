//! Pairs of images of every format compared: two builds of one program,
//! copies changed in one place, and images that aren't alike.

use std::path::{Path, PathBuf};

use super::{Error, Options, Report, compare};

const FORMATS: [&str; 4] = ["exe", "elf", "macho", "wasm"];

pub(super) fn testdata(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata")
        .join(rel)
}

pub(super) fn options(a: &Path, b: &Path) -> Options {
    Options {
        a: a.into(),
        b: b.into(),
        debug: [None, None],
        map: [None, None],
        rows: usize::MAX,
        only: None,
        equivalent: false,
    }
}

pub(super) fn diff(o: &Options) -> Result<Report, Error> {
    compare(o, turbonop_macho::SliceChoice::default())
}

/// The lines of part `key`, and those of its summary.
pub(super) fn lines<'r>(r: &'r Report, key: &str) -> Vec<&'r str> {
    let p = r
        .parts
        .iter()
        .find(|p| p.key == key)
        .unwrap_or_else(|| panic!("no part {key}"));
    assert_eq!(p.not_compared, None, "{key}");
    assert_eq!(p.differences == 0, p.lines.is_empty(), "{key}");
    p.lines
        .iter()
        .chain(&p.summary)
        .map(String::as_str)
        .collect()
}

/// A file of a test's, removed with it.
pub(super) struct Copy(pub(super) PathBuf);

impl Copy {
    pub(super) fn new(name: &str, data: &[u8]) -> Copy {
        let path = std::env::temp_dir().join(format!("binary-diff-{}-{name}", std::process::id()));
        std::fs::write(&path, data).unwrap();
        Copy(path)
    }
}

impl Drop for Copy {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
fn an_image_is_the_same_as_itself_part_by_part() {
    for format in FORMATS {
        let path = testdata(&format!("four-formats/shop.{format}"));
        let r = diff(&options(&path, &path)).unwrap();
        assert!(r.identical(), "{format}");
        for p in &r.parts {
            assert_eq!(p.not_compared, None, "{format}: {}", p.key);
            assert_eq!(p.differences, 0, "{format}: {}: {:?}", p.key, p.lines);
        }
        assert!(
            lines(&r, "functions")
                .iter()
                .any(|l| l.contains(" 0 differ; "))
        );
    }
}

#[test]
fn two_builds_of_a_program_in_every_format() {
    for format in FORMATS {
        let r = diff(&options(
            &testdata(&format!("four-formats/shop.{format}")),
            &testdata(&format!("four-formats/shop-v2.{format}")),
        ))
        .unwrap();
        assert!(!r.identical());
        // One function changed, one is new; those that only call or refer
        // to what moved are neither.
        let functions = lines(&r, "functions");
        let changed: Vec<&&str> = functions
            .iter()
            .filter(|l| !l.starts_with("names from") && !l.contains("names in both"))
            .collect();
        assert_eq!(changed.len(), 2, "{format}: {functions:?}");
        assert!(changed[0].starts_with("run(int): size 0x"), "{format}");
        assert!(
            changed[1].starts_with("shop::refund(int): only in b ("),
            "{format}"
        );
        let data = lines(&r, "data");
        assert!(
            data.contains(&"shop::scratch: size 0x1000 | 0x2000"),
            "{format}: {data:?}"
        );
        for same in ["libraries", "imports", "initializers"] {
            let l = lines(&r, same);
            assert!(!l.iter().any(|l| l.contains("only in")), "{format}: {l:?}");
        }
        // Each section's fields are its own.
        let sections = lines(&r, "sections");
        let says: &[&str] = match format {
            "elf" => &[".text size: 0x462 | 0x4b2", ".bss size: 0x1004 | 0x2004"],
            "macho" => &[
                "__TEXT,__text size: 0x5e8 | 0x628",
                "__DATA,__common size: 0x1004 | 0x2004",
            ],
            "wasm" => &["Code size: 0x539 | 0x5aa", "Function size: 0x17 | 0x18"],
            _ => &[],
        };
        for s in says {
            assert!(sections.contains(s), "{format}: {s}: {sections:?}");
        }
        // Every byte that differs is held by something.
        for l in lines(&r, "bytes") {
            assert!(
                !l.starts_with("0x") || l.contains(") ") && l.contains(": "),
                "{format}: {l}"
            );
        }
    }
}

#[test]
fn a_string_changed_changes_what_reads_it() {
    for format in FORMATS {
        let old = testdata(&format!("four-formats/shop.{format}"));
        let mut data = std::fs::read(&old).unwrap();
        let text = b"welcome to the shop\0";
        let at = data.windows(text.len()).position(|w| w == text).unwrap();
        data[at] = b'W';
        let copy = Copy::new(&format!("string.{format}"), &data);
        let mut o = options(&old, &copy.0);
        if format == "exe" {
            let pdb = testdata("four-formats/shop.pdb");
            o.debug = [Some(pdb.clone()), Some(pdb)];
        }
        let r = diff(&o).unwrap();
        let bytes = lines(&r, "bytes");
        assert!(
            bytes
                .iter()
                .any(|l| l.contains("(1 byte)") && l.ends_with(": 77 | 57")),
            "{format}: {bytes:?}"
        );
        let data = lines(&r, "data");
        assert!(
            data.iter().any(|l| l.contains("elcome to the shop")),
            "{format}: {data:?}"
        );
    }
}

/// A function whose bytes are the same, that calls another function: the
/// one at the same place in each image is not the same one.
#[test]
fn the_same_bytes_may_call_another_function() {
    let exe = testdata("linkopts/msvc-strs-gf.exe");
    let map = |name: &str, first: &str, second: &str| {
        let text = format!(
            "00001000  {first}  a.obj\n00001020  {second}  a.obj\n00001028  start  b.obj\n"
        );
        Copy::new(name, text.as_bytes())
    };
    let (ma, mb) = (map("a.map", "one", "two"), map("b.map", "two", "one"));
    let mut o = options(&exe, &exe);
    o.map = [Some(ma.0.clone()), Some(mb.0.clone())];
    let r = diff(&o).unwrap();
    let functions = lines(&r, "functions");
    assert!(
        functions
            .iter()
            .any(|l| l.starts_with("start") && l.contains("one") && l.contains("two")),
        "{functions:?}"
    );
    o.map = [Some(ma.0.clone()), Some(ma.0.clone())];
    assert_eq!(
        diff(&o)
            .unwrap()
            .parts
            .iter()
            .map(|p| p.differences)
            .sum::<usize>(),
        0
    );
    // Another name for the same code.
    let mc = Copy::new(
        "c.map",
        b"00001000  one  a.obj\n00001020  two  a.obj\n00001028  begin  b.obj\n",
    );
    o.map = [Some(ma.0.clone()), Some(mc.0.clone())];
    let r = diff(&o).unwrap();
    let functions = lines(&r, "functions");
    assert!(
        functions.contains(&"start | begin: renamed"),
        "{functions:?}"
    );
}

#[test]
fn what_only_one_format_has() {
    let r = diff(&options(
        &testdata("linkopts/libexp.so"),
        &testdata("linkopts/libexp-hidden.so"),
    ))
    .unwrap();
    assert!(lines(&r, "dynamic").contains(&"PLTRELSZ: 0x108 | 0x30"));
    assert!(lines(&r, "exports").contains(&"exp_internal_a(int): only in a"));
    assert!(
        lines(&r, "relocations")
            .iter()
            .any(|l| l.contains("R_X86_64_JUMP_SLOT"))
    );
    let r = diff(&options(
        &testdata("linkopts/libneeded-used.dylib"),
        &testdata("linkopts/libneeded-unused.dylib"),
    ))
    .unwrap();
    assert!(
        lines(&r, "loadcommands")
            .iter()
            .any(|l| l.starts_with("LC_ID_DYLIB @rpath/libneeded-used.dylib"))
    );
    assert_eq!(
        lines(&r, "signature"),
        ["identifier: libneeded-used.dylib | libneeded-unused.dylib"]
    );
    let r = diff(&options(
        &testdata("layouts/layouts-wasm.wasm"),
        &testdata("layouts/layouts-v2-wasm.wasm"),
    ))
    .unwrap();
    assert!(lines(&r, "memories").contains(&".rodata: size 0x38 | 0x30"));
}

/// A PE image's initializers are named, not numbers; the zeros around
/// them aren't any.
#[test]
fn a_pe_images_initializers() {
    let r = diff(&options(
        &testdata("diff/diff-v1.exe"),
        &testdata("diff/diff-v2.exe"),
    ))
    .unwrap();
    let l = lines(&r, "initializers");
    assert!(!l.iter().any(|l| l.contains("only in")), "{l:?}");
}

#[test]
fn unlike_images_are_refused() {
    let elf = testdata("four-formats/shop.elf");
    let error = |b: &str| diff(&options(&elf, &testdata(b))).err().unwrap();
    let e = error("four-formats/shop.exe");
    assert!(matches!(e, Error::Formats(..)) && e.to_string().contains("one format"));
    let e = error("four-formats/shop.pdb");
    assert!(matches!(e, Error::PdbAndNot) && e.to_string().contains("like with like"));
    // (An error in a file names it.)
    let e = error("no-such-file");
    assert!(
        matches!(&e, Error::Program(turbonop_program::Error::Io { path, .. })
        if path.ends_with("no-such-file"))
    );
    assert!(e.to_string().contains("no-such-file: "));
    let object = testdata("layouts/layouts-arm64-macos.o");
    let macho = testdata("four-formats/shop.macho");
    let e = diff(&options(&macho, &object)).err().unwrap();
    assert!(matches!(e, Error::Kinds) && e.to_string().contains("like with like"));
    let mut o = options(&elf, &elf);
    o.map = [Some(elf.clone()), None];
    assert!(matches!(diff(&o), Err(Error::MapNotOfPe)));
    let mut o = options(&elf, &elf);
    o.only = Some(vec!["loadconfig".into()]);
    let e = diff(&o).err().unwrap();
    assert!(
        matches!(&e, Error::NoPart { part, known }
            if part == "loadconfig" && known.iter().any(|k| k == "dynamic")),
        "{e}"
    );
    let e = e.to_string();
    assert!(e.contains("no part 'loadconfig'") && e.contains("dynamic"));
}

/// Files cut short, and with bytes changed at places spread over them,
/// are compared, or refused: never a panic.
#[test]
fn damaged_images() {
    for file in [
        "four-formats/shop.exe",
        "four-formats/shop.elf",
        "four-formats/shop.macho",
        "four-formats/shop.wasm",
        "linkopts/libexp.so",
        "layouts/layouts-arm64-macos.o",
    ] {
        let old = testdata(file);
        let good = std::fs::read(&old).unwrap();
        let name = file.replace('/', "-");
        let mut state = 0x2545_F491_4F6C_DD1D_u64;
        let mut next = |below: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state % below as u64).unwrap()
        };
        for i in 0..24 {
            let mut data = good.clone();
            if i % 6 == 0 {
                data.truncate(next(good.len()));
            }
            // (The headers most of all.)
            for _ in 0..8 {
                let within = if i % 2 == 0 { data.len() } else { 1024 };
                let at = next(within.min(data.len()).max(1));
                if let Some(b) = data.get_mut(at) {
                    *b = [0, 0xFF, 0x7F, 0x80, 1][next(5)];
                }
            }
            let copy = Copy::new(&format!("damaged-{name}"), &data);
            let _ = diff(&options(&old, &copy.0));
            let _ = diff(&options(&copy.0, &old));
        }
    }
}

/// Sections of one name (an object's, one for each function) are told apart
/// by what they hold, whatever their order: two objects of one source, one
/// `/bigobj`, and one with a section fewer.
#[test]
fn sections_of_one_name() {
    use crate::layout::{order, paired};
    use crate::tables::Row;
    let row = |name: &str, holds: Option<&str>| Row {
        name: name.into(),
        holds: holds.map(Into::into),
        values: Vec::new(),
    };
    let x = [
        row(".data", Some("a")),
        row(".text", Some("f")),
        row(".text", Some("g")),
        row(".debug", None),
        row(".debug", None),
    ];
    let y = [
        row(".text", Some("g")),
        row(".text", Some("h")),
        row(".debug", None),
        row(".data", Some("b")),
        row(".text", Some("f")),
        row(".text", Some("f")),
        row(".debug", None),
    ];
    // (Alone of its name, a section is itself, whatever it holds.)
    let same = [(0, 3), (1, 4), (2, 0), (3, 2), (4, 6)];
    assert_eq!(paired(&x, &y, false), same);
    // What only one holds: of a linked image, still its section.
    assert_eq!(paired(&x[1..3], &y[1..2], false), []);
    assert_eq!(paired(&x[1..3], &y[1..2], true), [(0, 0)]);
    assert_eq!(order(&x, &x), None);
    assert_eq!(
        order(&x[..2], &y[..1]).as_deref(),
        Some("order: .data .text | .text")
    );
    let many: Vec<Row> = (0..100).map(|_| row("s", None)).collect();
    let told = order(&many, &many[..99]).unwrap();
    assert_eq!(told, "order, from number 100 on: s | ");
}

/// Sections of one name that nothing tells apart (each function's debug
/// information in an object) are compared together, not paired as they come;
/// and the lines of contents that differ are no more than were asked for.
#[test]
fn sections_nothing_tells_apart() {
    let (old, new) = (
        testdata("coff/loose/msvc-od-a.obj"),
        testdata("coff/loose/msvc-od-b.obj"),
    );
    let r = diff(&options(&old, &new)).unwrap();
    let told = lines(&r, "sections");
    let debug: Vec<_> = told.iter().filter(|l| l.contains(".debug$S")).collect();
    assert_eq!(debug.len(), 1, "{told:#?}");
    assert!(debug[0].starts_with(".debug$S: 17 | 17 sections, "));
    assert!(debug[0].ends_with(" are the same in both"), "{debug:?}");

    let mut few = options(&old, &new);
    few.rows = 2;
    let r = diff(&few).unwrap();
    let part = r.parts.iter().find(|p| p.key == "sections").unwrap();
    assert_eq!(part.summary.len(), 3, "{:#?}", part.summary);
    assert_eq!(part.summary[2], "2 more sections' contents differ");

    // Of one object, nothing.
    let r = diff(&options(&old, &old)).unwrap();
    assert_eq!(lines(&r, "sections"), [""; 0]);
}

/// A static library of `objects`, each a name and its contents.
fn library(objects: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    for (name, data) in objects {
        let name = format!("{name}/");
        let size = data.len();
        let header = format!("{name:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`\n", 0, 0, 0, 644);
        out.extend(header.as_bytes());
        out.extend(*data);
        if size % 2 == 1 {
            out.push(b'\n');
        }
    }
    out
}

/// Of the functions of one name that a library's objects have each its own
/// of, one is compared with the same object's; and one whose object has it
/// no more is gone, not another's.
#[test]
fn an_objects_own_functions() {
    let read = |name: &str| std::fs::read(testdata("coff/loose").join(name)).unwrap();
    let (x, y) = (read("msvc-od-a.obj"), read("msvc-od-b.obj"));
    let old = Copy::new("own-old.lib", &library(&[("x.obj", &x), ("y.obj", &y)]));
    let new = Copy::new("own-new.lib", &library(&[("y.obj", &x), ("x.obj", &y)]));
    let r = diff(&options(&old.0, &new.0)).unwrap();
    let told = lines(&r, "functions");
    assert!(told[0].starts_with("refers() (x.obj): contents differ (0xe bytes"));
    assert!(told[1].starts_with("refers() (y.obj): contents differ (0xe bytes"));
    assert!(told[2].starts_with("variant() (x.obj): contents differ (0x6 bytes"));
    assert!(told[3].starts_with("variant() (y.obj): contents differ (0x6 bytes"));
    assert!(told[5].starts_with("30 names in both: 26 identical, "));
    assert_eq!(told.len(), 6, "{told:#?}");
    let new = Copy::new("own-one.lib", &library(&[("y.obj", &y)]));
    let r = diff(&options(&old.0, &new.0)).unwrap();
    let told = lines(&r, "functions");
    assert_eq!(
        told[0],
        "`anonymous namespace'::thrice(int): 2 | 1 of that name; one (x.obj's, 44 bytes) only in a"
    );
    assert!(told[16].contains(" where they refer to what only one image names, 0 differ; "));
    assert!(told[16].ends_with("; 15 only in a, 0 only in b"));
    assert_eq!(told.len(), 17, "{told:#?}");
}

/// An object's code and data refer to things by its relocations: its bytes
/// say nothing of what. A function that calls another function than it did
/// differs, though its bytes are the same.
#[test]
fn what_an_objects_relocations_refer_to() {
    let old = testdata("coff/loose/msvc-od-a.obj");
    let r = diff(&options(&old, &testdata("coff/loose/msvc-od-b.obj"))).unwrap();
    let told = lines(&r, "functions");
    // (The same call, in the file, of another function.)
    assert!(told[0].starts_with("refers(): contents differ (0xe bytes"));
    assert!(told[1].starts_with("variant(): contents differ (0x6 bytes"));
    assert!(told[9].starts_with("11 names in both: 9 identical, 0 differ only"));
    assert_eq!(
        lines(&r, "relocations"),
        [
            "refers() refers to ext_one(void): 1 | 0",
            "refers() refers to ext_two(void): 0 | 1",
            "56 relocations | 55",
        ]
    );
    // (Its own, not a PDB's.)
    assert!(told.contains(&"names from: the debug information | the debug information"));
    // What only a linked image has isn't said to be the same.
    assert!(r.parts.iter().all(|p| p.key != "exports"));
}

/// An object, of each format, and a static library, is as itself.
#[test]
fn objects_are_as_themselves() {
    let mut files = vec![
        testdata("coff/objects.obj"),
        testdata("coff/objects.lib"),
        testdata("elf/program.a"),
        testdata("macho/libprogram-arm64.a"),
        testdata("layouts/layouts-arm64-macos.o"),
    ];
    // (Every instruction set's.)
    let alike = std::fs::read_dir(testdata("alike/objects")).unwrap();
    files.extend(
        alike
            .map(|f| f.unwrap().path())
            .filter(|f| f.extension().is_some_and(|e| e == "o")),
    );
    assert!(files.len() > 30);
    for path in files {
        let file = path.display();
        let r = diff(&options(&path, &path)).unwrap();
        for p in &r.parts {
            assert_eq!(p.differences, 0, "{file} {}: {:#?}", p.key, p.lines);
        }
        let of = r.parts.iter().find(|p| p.key == "functions").unwrap();
        assert!(of.summary.iter().any(|l| l.contains("names in both")));
    }
}

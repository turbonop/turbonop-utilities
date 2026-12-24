//! What exported symbols cost (turbonop_advice::exports), of
//! testdata/linkopts's libexp*.so (and exp-main, which imports exp_used)
//! and macho-plain (an executable exporting its global symbols).

use turbonop_advice::exports::{Exporter, Imports, exports, imports_from, imports_of, recommend};
use turbonop_image::AnyImage;

fn read(name: &str) -> Vec<u8> {
    let p = format!(
        "{}/../../../testdata/linkopts/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

#[test]
fn elf_costs() {
    let data = read("libexp.so");
    let image = AnyImage::parse(&data).unwrap();
    let ex = exports(&image).unwrap();
    assert_eq!(ex.exporter, Exporter::ElfShared);
    assert_eq!(ex.name, Some(&b"libexp.so"[..]));
    assert_eq!(ex.list.len(), 13);
    // _Z8exp_usedi: its .dynsym entry (24), its name (13), and its share
    // of .gnu.hash (112 bytes, 13 defined symbols: 8); no .gnu.version.
    let used = ex.list.iter().find(|e| e.name == b"_Z8exp_usedi").unwrap();
    assert_eq!(used.table, 24 + 13 + 8);
    // Called through the PLT: its share of .plt (192 bytes, 11 slots: 17),
    // its .got.plt slot (8), and its JUMP_SLOT relocation (24).
    assert_eq!(used.plt, 17 + 8 + 24);
    assert!(used.function && !used.vague);
    let unused = ex
        .list
        .iter()
        .find(|e| e.name == b"_Z10exp_unusedi")
        .unwrap();
    assert_eq!(unused.plt, 0);
    // Box<T>'s members: weak, so of vague linkage.
    let vague: Vec<&[u8]> = ex.list.iter().filter(|e| e.vague).map(|e| e.name).collect();
    assert_eq!(vague.len(), 8);
    assert!(vague.iter().all(|n| n.starts_with(b"_ZNK3Box")));
}

#[test]
fn importers() {
    // exp-main loads libexp.so (DT_NEEDED) and imports exp_used.
    let main = read("exp-main");
    let names = imports_of(&main, Some(b"libexp.so")).unwrap();
    assert!(names.contains(&b"_Z8exp_usedi".to_vec()), "{names:?}");
    // By file name too; and not an importer of another library.
    assert!(imports_of(&main, Some(b"/opt/lib/libexp.so")).is_some());
    assert!(imports_of(&main, Some(b"libother.so")).is_none());
    // Without a name: whatever it imports.
    assert!(imports_of(&main, None).is_some());
    // Not an image.
    assert!(imports_of(b"not an image", None).is_none());
    // What hiding the rest would save: the four not imported.
    let data = read("libexp.so");
    let image = AnyImage::parse(&data).unwrap();
    let ex = exports(&image).unwrap();
    let imports = Imports {
        importers: 1,
        names: names.into_iter().collect(),
    };
    let name = |n: &[u8]| String::from_utf8_lossy(n).into_owned();
    let recs = recommend(&ex, Some(&imports), &name);
    let hide = recs.iter().find(|r| r.kind == "visibility").unwrap();
    let mut hidden: Vec<&str> = hide.examples.iter().map(|e| e.0.as_str()).collect();
    hidden.sort_unstable();
    assert_eq!(
        hidden,
        [
            "_Z10exp_helperi",
            "_Z10exp_unusedi",
            "_Z14exp_internal_ai",
            "_Z14exp_internal_bi"
        ]
    );
    assert_eq!(hide.saving, hide.examples.iter().map(|e| e.1).sum::<u64>());
}

#[test]
fn macho_executable() {
    let data = read("macho-plain");
    let image = AnyImage::parse(&data).unwrap();
    let ex = exports(&image).unwrap();
    assert_eq!(ex.exporter, Exporter::MachOExecutable);
    // Its global symbols, less __mh_execute_header, each with its share of
    // the exports trie.
    let mut names: Vec<&[u8]> = ex.list.iter().map(|e| e.name).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            &b"__start"[..],
            b"_add_a",
            b"_add_b",
            b"_add_c",
            b"_sink",
            b"_table2",
            b"_unused1",
            b"_unused2"
        ]
    );
    assert!(
        ex.list
            .iter()
            .all(|e| e.table > 0 && e.plt == 0 && !e.vague)
    );
    let name = |n: &[u8]| String::from_utf8_lossy(n).into_owned();
    let recs = recommend(&ex, None, &name);
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].kind, "visibility");
    assert!(
        recs[0]
            .advice
            .starts_with("link with -Wl,-no_exported_symbols")
    );
}

#[test]
fn not_exporters() {
    // An object: none. A PE image without an export table: none.
    let data = read("macho-funcs.o");
    assert!(exports(&AnyImage::parse(&data).unwrap()).is_none());
    let pe = std::fs::read(format!(
        "{}/../../../testdata/arm32/program.exe",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    assert!(exports(&AnyImage::parse(&pe).unwrap()).is_none());
}

/// A DLL's exports (testdata/pe-exports): each one's address table entry,
/// its name's pointer and ordinal entries, and its name; and those its
/// importer (app.exe, which imports two) doesn't import.
#[test]
fn pe_exports_and_importers() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/pe-exports");
    let dll = std::fs::read(dir.join("exp.dll")).unwrap();
    let image = turbonop_image::AnyImage::parse(&dll).unwrap();
    let ex = exports(&image).unwrap();
    assert_eq!(ex.exporter, Exporter::Pe);
    assert_eq!(ex.name, Some(&b"exp.dll"[..]));
    assert_eq!(ex.list.len(), 24);
    let e = ex
        .list
        .iter()
        .find(|e| e.name == b"exported_function_number_07")
        .unwrap();
    // (4 address, 4 name pointer, 2 ordinal, 27 + 1 name.)
    assert_eq!(e.table, 4 + 4 + 2 + 28);
    assert!(e.function && e.ordinal.is_some());
    let app = std::fs::read(dir.join("app.exe")).unwrap();
    let imported = imports_of(&app, ex.name).unwrap();
    assert_eq!(imported.len(), 2, "{imported:?}");
    // (None of a DLL it doesn't load.)
    assert!(imports_of(&app, Some(b"other.dll")).is_none());
    let imports = Imports {
        importers: 1,
        names: imported.into_iter().collect(),
    };
    let recs = recommend(&ex, Some(&imports), &|n| {
        String::from_utf8_lossy(n).into_owned()
    });
    let r = recs.iter().find(|r| r.kind == "visibility").unwrap();
    assert!(
        r.advice.contains("22 exports aren't imported"),
        "{}",
        r.advice
    );
    assert_eq!(r.saving, 22 * 38);
}

fn wasm(name: &str) -> Vec<u8> {
    let dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/wasm/exports");
    std::fs::read(dir.join(name)).unwrap()
}

/// What stopping the exports of `library` that aren't among `imported`
/// would save, by name; none if it isn't recommended.
fn wasm_unused(library: &[u8], imported: &[&str]) -> Vec<(String, u64)> {
    let image = AnyImage::parse(library).unwrap();
    let imports = Imports {
        importers: 1,
        names: imported.iter().map(|n| n.as_bytes().to_vec()).collect(),
    };
    let name = |n: &[u8]| String::from_utf8_lossy(n).into_owned();
    let recs = recommend(&exports(&image).unwrap(), Some(&imports), &name);
    let mut found = recs.into_iter().filter(|r| r.kind == "visibility");
    let Some(r) = found.next() else {
        return Vec::new();
    };
    assert_eq!(r.saving, r.examples.iter().map(|e| e.1).sum::<u64>());
    r.examples
}

/// A WebAssembly module's exports: each one's entry in the export section
/// (its name and its length, its kind, and its index), and, of those not
/// imported, the functions kept for them alone.
#[test]
fn wasm_exports_and_what_they_keep() {
    let data = wasm("library.wasm");
    let image = AnyImage::parse(&data).unwrap();
    let ex = exports(&image).unwrap();
    assert_eq!(ex.exporter, Exporter::Wasm);
    // (Not its memory, nor _initialize: they are its host's.)
    let list: Vec<(&[u8], u64)> = ex.list.iter().map(|e| (e.name, e.table)).collect();
    assert_eq!(
        list,
        [
            (&b"used"[..], 1 + 4 + 1 + 1),
            (b"unused", 1 + 6 + 1 + 1),
            (b"another_unused", 1 + 14 + 1 + 1),
        ]
    );
    // Not `shared`, which `used` calls too, nor `indirect`, in a table.
    let names = |found: Vec<(String, u64)>| -> Vec<String> {
        let mut names: Vec<String> = found.into_iter().map(|e| e.0).collect();
        names.sort_unstable();
        names
    };
    assert_eq!(
        names(wasm_unused(&data, &["used"])),
        ["another_unused", "deepest", "helper", "unused"]
    );
    // One of the two that call `helper`: the other keeps it.
    // (And what is then left to save is too little to say.)
    assert!(wasm_unused(&data, &["used", "another_unused"]).is_empty());
    // All imported: nothing. None: what `used` alone calls too.
    assert!(wasm_unused(&data, &["used", "unused", "another_unused"]).is_empty());
    assert!(names(wasm_unused(&data, &[])).contains(&"shared".to_string()));
    // Without names, by their indices.
    let unnamed = wasm_unused(&wasm("library-unnamed.wasm"), &["used"]);
    assert_eq!(unnamed.len(), 4);
    let known = |n: &str| n == "unused" || n == "another_unused" || n.starts_with("function[");
    assert!(unnamed.iter().all(|e| known(&e.0)), "{unnamed:?}");
}

/// Without importers, nothing is said of what is unused: a host may use any
/// of it.
#[test]
fn wasm_without_importers() {
    let data = wasm("library.wasm");
    let image = AnyImage::parse(&data).unwrap();
    let name = |n: &[u8]| String::from_utf8_lossy(n).into_owned();
    assert!(recommend(&exports(&image).unwrap(), None, &name).is_empty());
    // An object's exports are its link's to decide.
    let object = std::fs::read(format!(
        "{}/../../../testdata/wasm/data.o",
        env!("CARGO_MANIFEST_DIR")
    ));
    assert!(exports(&AnyImage::parse(&object.unwrap()).unwrap()).is_none());
}

/// If any code can't be read, what it calls isn't known: no function is
/// said to be there for an export alone.
#[test]
fn wasm_code_that_can_t_be_read() {
    let mut data = wasm("library.wasm");
    let last = {
        let image = AnyImage::parse(&data).unwrap();
        let functions = image.wasm().unwrap().functions();
        let f = functions.last().unwrap();
        usize::try_from(f.offset + f.size).unwrap() - 1
    };
    assert_eq!(data[last], 0x0B);
    data[last] = 0xFF;
    // (The entries alone are too little to say.)
    assert!(wasm_unused(&data, &["used"]).is_empty());
}

#[test]
fn wasm_importers() {
    let library = wasm("library.wasm");
    let image = AnyImage::parse(&library).unwrap();
    let ex = exports(&image).unwrap();
    let of = |importer: &[u8], name: &[u8]| imports_from(importer, &ex, Some(name));
    let importer = wasm("importer.wasm");
    // It imports from "library", as its file is named.
    let used = Some(vec![b"used".to_vec()]);
    assert_eq!(of(&importer, b"library.wasm"), used);
    // A host may name modules otherwise: what is exported here may be what
    // it imports.
    assert_eq!(of(&importer, b"renamed.wasm"), used);
    // One that imports nothing, or isn't a module.
    let startup = std::fs::read(format!(
        "{}/../../../testdata/wasm/startup.wasm",
        env!("CARGO_MANIFEST_DIR")
    ));
    assert!(of(&startup.unwrap(), b"library.wasm").is_none());
    assert!(of(&read("exp-main"), b"library.wasm").is_none());
    assert!(of(b"not an image", b"library.wasm").is_none());
}

//! Relinks: what a patch does, and what makes a relink a full link.

use std::path::Path;
use turbonop_linker::diagnostic::Diagnostic;

#[cfg(windows)]
use crate::common::link_outcome;
use crate::common::{
    Section, Sym, Symbol, archive, at_rva, checksum, code, coff, contribution_crcs, debug_link,
    defining, directory, import, import_names, incremental_link, injected_sources, link_to,
    linked_apart, main_returning, n32, object, optional_header, patched_apart, pointer_section,
    procedures_with_types, publics_of, relocated, returned_types, run, scratch,
    section_characteristics, sections, source_links, thin_archive, u16_at, u32_at, weak_alias,
    with_checksums, with_directives, write_aged,
};

/// A repro case of an incremental relink has its objects' type servers,
/// though the relink could copy their modules from the last PDB.
#[cfg(windows)]
#[test]
fn a_relinks_repro_case_has_its_type_servers() {
    let testdata = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/coff");
    let dir = scratch("repro-relink");
    let case = dir.join("case");
    std::fs::create_dir_all(&case).unwrap();
    for name in ["objects-zi.obj", "objects-zi.pdb"] {
        std::fs::copy(testdata.join(name), dir.join(name)).unwrap();
    }
    let mut words: Vec<String> = [
        "/DLL",
        "/NOENTRY",
        "/NODEFAULTLIB",
        "/FORCE:UNRESOLVED",
        "/DEBUG",
        "/TURBONOP:incremental",
        "objects-zi.obj",
    ]
    .map(str::to_owned)
    .into();
    words.push(format!("/OUT:{}", dir.join("x.dll").display()));
    let outcome = link_outcome(&dir, &words);
    assert!(outcome.written, "{:?}", outcome.diagnostics);
    words.push(format!("/LINKREPRO:{}", case.display()));
    let outcome = link_outcome(&dir, &words);
    assert!(outcome.written, "{:?}", outcome.diagnostics);
    let copied = case.join("objects-zi.pdb").is_file();
    std::fs::remove_file(case.join("env.setting")).unwrap();
    assert!(copied, "{:?}", outcome.messages);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Links `words` (a command line) in `dir` into `out.img`: whether a patch
/// relink did it (`/TURBONOP:incremental`'s), and the errors' codes.
fn run_patching(dir: &Path, words: &[&str]) -> (bool, Vec<u32>, Vec<String>) {
    let linked = link_to(dir, words, "out.img");
    // (Not counted: a section /SECTION names that isn't there.)
    let warned = (linked.messages.iter())
        .filter(|m| !m.is_error() && !m.is_note() && m.number() != 4039)
        .map(Diagnostic::line)
        .collect();
    (linked.patched, linked.codes(false), warned)
}

/// A link of the command line `TURBONOP_RULES_WORDS` (one word a line) in
/// `TURBONOP_RULES_DIR`, for a test that needs it done in a process of its
/// own: what [`run_patching`] says, printed.
#[test]
#[ignore = "a test's link in a process of its own (a_patch_relinks_contribution_crcs')"]
fn link_in_a_process_of_its_own() {
    let (Ok(dir), Ok(words)) = (
        std::env::var("TURBONOP_RULES_DIR"),
        std::env::var("TURBONOP_RULES_WORDS"),
    ) else {
        return;
    };
    let words: Vec<&str> = words.lines().collect();
    let (patch, errors, warned) = run_patching(Path::new(&dir), &words);
    println!("patch={patch} errors={errors:?} warnings={warned:?}");
}

/// Code told by `name`, its first bytes `mov al, name`, of `size` bytes.
fn named_code(name: u8, size: usize) -> Vec<u8> {
    let mut bytes = vec![0x90; size];
    bytes[..2].copy_from_slice(&[0xB0, name]);
    bytes[size - 1] = 0xC3;
    bytes
}

/// What the function at `rva` of `image` is told by ([`named_code`]), by way
/// of the stubs that lead there.
fn name_at(image: &[u8], mut rva: u32) -> u8 {
    loop {
        match at_rva(image, rva, 5) {
            [0xE9, offset @ ..] => {
                let offset = i32::from_le_bytes(offset.try_into().unwrap());
                rva = (rva + 5).wrapping_add_signed(offset);
            }
            [0xB0, name, ..] => return *name,
            other => panic!("{other:x?} at {rva:#x}"),
        }
    }
}

/// What the function that `main` (the entry point) calls first is told by.
fn called_by_main(image: &[u8]) -> u8 {
    let main = u32_at(image, optional_header(image) + 16);
    let call = at_rva(image, main, 5);
    assert_eq!(call[0], 0xE8);
    let offset = i32::from_le_bytes(call[1..].try_into().unwrap());
    name_at(image, (main + 5).wrapping_add_signed(offset))
}

/// `main`, which calls `callee`.
fn main_calling(callee: &'static str) -> Vec<u8> {
    coff(
        &[code(&[0xE8, 0, 0, 0, 0, 0xC3], &[(1, 3, 4)], false)],
        &[Symbol("main", 0, 1, 0x20, 2), Symbol(callee, 0, 0, 0x20, 2)],
    )
}

/// A thin library's members change without it: each relink reads them.
#[test]
fn relinks_read_a_thin_librarys_members() {
    let dir = scratch("relink-thin");
    write_aged(&dir.join("main.obj"), &main_calling("f"));
    let member = |name: u8| {
        coff(
            &[code(&named_code(name, 16), &[], true)],
            &[Symbol("f", 0, 1, 0x20, 2)],
        )
    };
    std::fs::write(dir.join("f.obj"), member(1)).unwrap();
    let thin = thin_archive(&dir, "thin.lib", &[("f.obj", &["f"])]);
    write_aged(&dir.join("thin.lib"), &thin);
    let words = incremental_link(&["main.obj", "thin.lib"]);
    for name in 1..5u8 {
        std::fs::write(dir.join("f.obj"), member(name)).unwrap();
        patched_apart(&dir, &words);
        let image = std::fs::read(dir.join("out.img")).unwrap();
        assert_eq!(called_by_main(&image), name);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// An object whose symbol table alone changed, another function's name in
/// the place of the one it called, calls that one after a relink.
#[test]
fn a_relink_sees_a_symbols_other_name() {
    let dir = scratch("relink-symbol");
    let functions = coff(
        &[
            code(&named_code(1, 16), &[], true),
            code(&named_code(2, 16), &[], true),
        ],
        &[Symbol("foo", 0, 1, 0x20, 2), Symbol("bar", 0, 2, 0x20, 2)],
    );
    std::fs::write(dir.join("functions.obj"), functions).unwrap();
    let words = incremental_link(&["main.obj", "functions.obj"]);
    for (callee, name) in [("foo", 1u8), ("bar", 2), ("foo", 1)] {
        std::fs::write(dir.join("main.obj"), main_calling(callee)).unwrap();
        patched_apart(&dir, &words);
        let image = std::fs::read(dir.join("out.img")).unwrap();
        assert_eq!(called_by_main(&image), name, "{callee}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A function that moved within its object's section, one before it grown,
/// is exported, or the entry point, where it is now.
#[test]
fn a_relink_moves_the_exports_and_entry_point() {
    let dir = scratch("relink-shifted");
    for (what, options) in [
        ("exported", &["/DLL", "/EXPORT:g"][..]),
        ("the entry point", &["/ENTRY:g"][..]),
    ] {
        let _ = std::fs::remove_file(dir.join("out.ilk"));
        let mut words = incremental_link(options);
        if what == "exported" {
            words.push("/NOENTRY");
            words.retain(|w| *w != "/ENTRY:main");
        }
        words.push("fg.obj");
        for size in [16usize, 19, 17] {
            let mut both = named_code(1, size);
            both.extend(named_code(2, 16));
            let object = coff(
                &[code(&both, &[], false)],
                &[
                    Symbol("f", 0, 1, 0x20, 2),
                    Symbol("g", n32(size), 1, 0x20, 2),
                ],
            );
            std::fs::write(dir.join("fg.obj"), object).unwrap();
            patched_apart(&dir, &words);
            let image = std::fs::read(dir.join("out.img")).unwrap();
            let g = if what == "exported" {
                let (exports, _) = directory(&image, 0);
                let addresses = u32_at(at_rva(&image, exports, 40), 28);
                u32_at(at_rva(&image, addresses, 4), 0)
            } else {
                u32_at(&image, optional_header(&image) + 16)
            };
            assert_eq!(name_at(&image, g), 2, "{what}, f of {size} bytes");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A patch that adds an import gives it what a full link does in the PDB's
/// contributions: one for each entry of its DLL's tables, the tables' ends
/// after them, one for its name; all in their places' order.
#[test]
fn a_patch_gives_added_imports_their_contributions() {
    let dir = scratch("relink-added-import");
    // (`call [__imp_one]`, and `two` too.)
    let main = |imports: &[&'static str]| {
        let mut bytes = Vec::new();
        let mut relocations = Vec::new();
        let mut symbols = vec![Symbol("main", 0, 1, 0x20, 2)];
        for (k, &name) in (0u32..).zip(imports) {
            bytes.extend_from_slice(&[0xFF, 0x15, 0, 0, 0, 0]);
            relocations.push((6 * k + 2, 3 + k, 4));
            symbols.push(Symbol(name, 0, 0, 0, 2));
        }
        // (As long with one as with two.)
        bytes.resize(15, 0x90);
        bytes.push(0xC3);
        coff(&[code(&bytes, &relocations, false)], &symbols)
    };
    let library = archive(&[
        (
            "one.obj/",
            import("a.dll", "one", 0),
            &["one", "__imp_one"][..],
        ),
        (
            "two.obj/",
            import("a.dll", "two", 0),
            &["two", "__imp_two"][..],
        ),
    ]);
    write_aged(&dir.join("a.lib"), &library);
    let words = incremental_link(&["main.obj", "a.lib"]);
    write_aged(&dir.join("main.obj"), &main(&["__imp_one"]));
    patched_apart(&dir, &words);
    std::fs::write(dir.join("main.obj"), main(&["__imp_one", "__imp_two"])).unwrap();
    let said = linked_apart(&dir, &words);
    assert!(said.contains("patch=true"), "{said}");
    let data = std::fs::read(dir.join("out.pdb")).unwrap();
    let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
    let all = pdb.dbi().unwrap().section_contribs().unwrap();
    let place =
        |c: &turbonop_pdb::dbi::SectionContrib| (c.section.get(), c.offset.get(), c.size.get());
    let places: Vec<_> = all.iter().map(place).collect();
    for w in places.windows(2) {
        assert!((w[0].0, w[0].1 + w[0].2) <= (w[1].0, w[1].1), "{places:?}");
    }
    let count = |characteristics: u32, size: i32| {
        all.iter()
            .filter(|c| c.characteristics.get() == characteristics && c.size.get() == size)
            .count()
    };
    // (Two entries in each of two tables; two names, "one" and "two".)
    assert_eq!(count(0xC040_1040, 8), 4);
    assert_eq!(count(0xC020_1040, 6), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A function's other name (an `/ALTERNATENAME`'s here) moves with it in a
/// patch: its public is where the function is.
#[test]
fn a_patch_moves_a_functions_other_names() {
    let dir = scratch("relink-other-name-moved");
    let f = |size: usize| {
        coff(
            &[code(&named_code(1, size), &[], false)],
            &[Symbol("f", 0, 1, 0x20, 2)],
        )
    };
    write_aged(&dir.join("main.obj"), &main_calling("other"));
    write_aged(&dir.join("f.obj"), &f(32));
    let words = incremental_link(&["/ALTERNATENAME:other=f", "main.obj", "f.obj"]);
    patched_apart(&dir, &words);
    let place = |name: &str| {
        let publics = publics_of(&dir.join("out.pdb"));
        let p = publics.iter().find(|p| p.0 == name).expect(name);
        (p.1, p.2)
    };
    let first = place("f");
    assert_eq!(place("other"), first);
    std::fs::write(dir.join("f.obj"), f(400)).unwrap();
    let said = linked_apart(&dir, &words);
    assert!(said.contains("patch=true"), "{said}");
    assert_ne!(place("f"), first, "moved");
    assert_eq!(place("other"), place("f"));
    assert_eq!(
        called_by_main(&std::fs::read(dir.join("out.img")).unwrap()),
        1
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A definition removed that another object has as a weak external: that
/// object's is its default again.
#[test]
fn a_relink_gives_a_weak_external_its_default_back() {
    let dir = scratch("relink-weak-default");
    write_aged(&dir.join("main.obj"), &weak_alias(3));
    let b = |name: &'static str| {
        coff(
            &[
                code(&named_code(7, 32), &[], false),
                code(&named_code(8, 32), &[], false),
            ],
            &[Symbol("b", 0, 1, 0x20, 2), Symbol(name, 0, 2, 0x20, 2)],
        )
    };
    write_aged(&dir.join("b.obj"), &b("alias"));
    let words = incremental_link(&["main.obj", "b.obj"]);
    patched_apart(&dir, &words);
    let read = || std::fs::read(dir.join("out.img")).unwrap();
    assert_eq!(called_by_main(&read()), 8);
    std::fs::write(dir.join("b.obj"), b("unrelated")).unwrap();
    patched_apart(&dir, &words);
    let image = read();
    let mut at = u32_at(&image, optional_header(&image) + 16);
    // (The call, then any stubs, to `target`: a `ret`.)
    while let [0xE8 | 0xE9, offset @ ..] = at_rva(&image, at, 5) {
        let offset = i32::from_le_bytes(offset.try_into().unwrap());
        at = (at + 5).wrapping_add_signed(offset);
    }
    assert_eq!(at_rva(&image, at, 1), [0xC3]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Two members of a library with one name, their sections alike, each keep
/// a place of their own in a relink that isn't a patch (`/MAP`'s).
#[test]
fn a_relink_keeps_members_of_one_name_apart() {
    let dir = scratch("relink-twins-placed");
    let member = |symbol: &'static str, name: u8| {
        coff(
            &[code(&named_code(name, 32), &[], false)],
            &[Symbol(symbol, 0, 1, 0x20, 2)],
        )
    };
    let words = incremental_link(&["/MAP", "/INCLUDE:a", "/INCLUDE:b", "main.obj", "twins.lib"]);
    std::fs::write(dir.join("main.obj"), defining("main")).unwrap();
    for (a, b) in [(0x11u8, 0x12u8), (0x11, 0x13), (0x14, 0x13)] {
        let members = [
            ("util.obj/", member("a", a), &["a"][..]),
            ("util.obj/", member("b", b), &["b"][..]),
        ];
        std::fs::write(dir.join("twins.lib"), archive(&members)).unwrap();
        patched_apart(&dir, &words);
        let image = std::fs::read(dir.join("out.img")).unwrap();
        for name in [a, b] {
            let code = named_code(name, 32);
            assert!(image.windows(32).any(|w| w == code), "{name:#x}");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A datum whose alignment grew is aligned after a relink that isn't a
/// patch, too.
#[test]
fn a_relink_aligns_what_needs_more() {
    let dir = scratch("relink-aligned");
    let data = |fill: u8, size: usize, alignment: u32| {
        let section = Section {
            name: ".data",
            characteristics: 0xC000_0040 | alignment,
            data: vec![fill; size],
            relocations: Vec::new(),
            comdat: None,
        };
        coff(&[section], &[])
    };
    std::fs::write(dir.join("main.obj"), defining("main")).unwrap();
    std::fs::write(dir.join("first.obj"), data(0x55, 4, 0x0030_0000)).unwrap();
    for options in [&["/MAP"][..], &[]] {
        let _ = std::fs::remove_file(dir.join("out.ilk"));
        let mut words = incremental_link(options);
        words.extend(["main.obj", "first.obj", "v.obj"]);
        for (alignment, bytes) in [(0x0030_0000, 4u32), (0x0050_0000, 16)] {
            std::fs::write(dir.join("v.obj"), data(0x77, 16, alignment)).unwrap();
            patched_apart(&dir, &words);
            let image = std::fs::read(dir.join("out.img")).unwrap();
            let at = image.windows(16).position(|w| w == [0x77; 16]).unwrap();
            let (_, _, rva, _, file) = sections(&image)
                .into_iter()
                .filter(|s| s.4 as usize <= at)
                .max_by_key(|s| s.4)
                .unwrap();
            let rva = rva + n32(at) - file;
            assert!(rva.is_multiple_of(bytes), "{rva:#x}, {options:?}");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// An import library that couldn't be written, or that is gone, is written
/// by the next relink, though nothing changed.
#[test]
fn a_relink_writes_a_missing_import_library() {
    let dir = scratch("relink-implib");
    let object = coff(
        &[code(&named_code(1, 16), &[], true)],
        &[Symbol("g", 0, 1, 0x20, 2)],
    );
    std::fs::write(dir.join("g.obj"), object).unwrap();
    let mut words = incremental_link(&["/DLL", "/NOENTRY", "/EXPORT:g", "g.obj"]);
    words.retain(|w| *w != "/ENTRY:main");
    // (A directory of its name: it can't be written.)
    let library = dir.join("out.lib");
    std::fs::create_dir(&library).unwrap();
    let said = linked_apart(&dir, &words);
    assert!(said.contains("errors=[1104]"), "{said}");
    std::fs::remove_dir(&library).unwrap();
    for what in ["after it couldn't be", "once it was removed"] {
        patched_apart(&dir, &words);
        assert!(library.is_file(), "{what}");
        std::fs::remove_file(&library).unwrap();
    }
    patched_apart(&dir, &words);
    assert!(dir.join("out.exp").is_file());
    let _ = std::fs::remove_dir_all(&dir);
}

/// A relink with `/Brepro` is a patch, as link.exe's is, and says that its
/// image's time stamp, now the time, is no hash of its contents. The debug
/// directory's stamps and hash stay the full link's.
#[test]
fn a_reproducible_relink_is_a_patch_that_warns() {
    let dir = scratch("relink-brepro");
    let words = incremental_link(&["/Brepro", "main.obj", "f.obj"]);
    std::fs::write(dir.join("main.obj"), main_calling("f")).unwrap();
    let mut full = Vec::new();
    for name in [1u8, 2] {
        let object = coff(
            &[code(&named_code(name, 16), &[], true)],
            &[Symbol("f", 0, 1, 0x20, 2)],
        );
        std::fs::write(dir.join("f.obj"), object).unwrap();
        let said = linked_apart(&dir, &words);
        assert!(said.contains("errors=[]"), "{said}");
        let image = std::fs::read(dir.join("out.img")).unwrap();
        let stamp = u32_at(&image, u32_at(&image, 0x3C) as usize + 8);
        assert_ne!(stamp, 0);
        if name == 1 {
            assert!(said.contains("patch=false errors=[] warnings=[]"), "{said}");
            full = image;
            continue;
        }
        assert!(said.contains("patch=true"), "{said}");
        assert!(said.contains("Brepro: the image was patched"), "{said}");
        // (The time now, not the full link's hash.)
        let full_stamp = u32_at(&full, u32_at(&full, 0x3C) as usize + 8);
        assert_ne!(stamp, full_stamp);
        // (The full link's stamp kept wherever it was but the file
        // header: in each debug directory entry, and the hash.)
        let count = |image: &[u8]| {
            let full_stamp = full_stamp.to_le_bytes();
            image.windows(4).filter(|w| *w == full_stamp).count()
        };
        assert_eq!(count(&image), count(&full) - 1);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A warning `/WX` makes an error of is one again in the next relink.
#[test]
fn a_relink_says_again_what_wx_refused() {
    let dir = scratch("relink-wx");
    std::fs::write(dir.join("main.obj"), defining("main")).unwrap();
    let words = incremental_link(&["/WX", "/SECTION:.none,R", "main.obj"]);
    for _ in 0..3 {
        let said = linked_apart(&dir, &words);
        assert!(said.contains("errors=[1218]"), "{said}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A link that can't replace the image (it is running, say) leaves its PDB
/// as it was.
#[cfg(windows)]
#[test]
fn an_image_that_stays_keeps_its_pdb() {
    use std::os::windows::fs::OpenOptionsExt;
    const SHARE_READ: u32 = 1;
    let dir = scratch("image-locked");
    for words in [debug_link(&["main.obj"]), incremental_link(&["main.obj"])] {
        std::fs::write(dir.join("main.obj"), defining("main")).unwrap();
        patched_apart(&dir, &words);
        let pdb = std::fs::read(dir.join("out.pdb")).unwrap();
        let image = std::fs::read(dir.join("out.img")).unwrap();
        let running = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(SHARE_READ)
            .open(dir.join("out.img"))
            .unwrap();
        let main = [code(&named_code(1, 64), &[], false)];
        let main = coff(&main, &[Symbol("main", 0, 1, 0x20, 2)]);
        std::fs::write(dir.join("main.obj"), main).unwrap();
        let said = linked_apart(&dir, &words);
        assert!(said.contains("errors=[1104]"), "{said}");
        drop(running);
        assert!(std::fs::read(dir.join("out.img")).unwrap() == image);
        assert!(std::fs::read(dir.join("out.pdb")).unwrap() == pdb);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A file an option names (`/ORDER`'s, `/STUB`'s, `/BASE:@`'s) that changed
/// makes the relink a full one, which takes the new file: its stub, its
/// base, and its order (which the last layout, kept, wouldn't have). With
/// the files as they were, a changed object is patched in.
#[test]
fn a_relink_takes_the_files_options_name() {
    let dir = scratch("named-files");
    let at = |n: &str| std::path::absolute(dir.join(n)).unwrap();
    let options = [
        format!("/ORDER:@{}", at("order.txt").display()),
        format!("/STUB:{}", at("stub.exe").display()),
        format!("/BASE:@{},me", at("bases.txt").display()),
    ];
    let mut words = vec![
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/DEBUG",
        "/OPT:NOREF",
        "/TURBONOP:incremental",
    ];
    words.extend(options.iter().map(String::as_str));
    words.push("main.obj");
    let stub = |fill: u8| {
        let mut b = vec![fill; 0x80];
        b[..2].copy_from_slice(b"MZ");
        b[0x18] = 0x40;
        b
    };
    for (what, fill, order, stub_fill, base, patched) in [
        ("the first link", 1u8, "f g", 1u8, "0x180000000", false),
        ("an object changed", 2, "f g", 1, "0x180000000", true),
        ("the order changed", 2, "g f", 1, "0x180000000", false),
        ("an object changed", 3, "g f", 1, "0x180000000", true),
        ("the stub changed", 3, "g f", 2, "0x180000000", false),
        ("an object changed", 4, "g f", 2, "0x180000000", true),
        ("the base changed", 4, "g f", 2, "0x190000000", false),
    ] {
        // (main, f and g, each told by its first bytes.)
        let body = |name: u8| code(&[0xB0, name, 0xB0, fill, 0xC3], &[], true);
        let mut main = [body(0), body(b'f'), body(b'g')];
        main[0].comdat = None;
        let symbols = [
            Symbol("main", 0, 1, 0x20, 2),
            Symbol("f", 0, 2, 0x20, 2),
            Symbol("g", 0, 3, 0x20, 2),
        ];
        std::fs::write(dir.join("main.obj"), coff(&main, &symbols)).unwrap();
        std::fs::write(dir.join("order.txt"), order.replace(' ', "\r\n")).unwrap();
        std::fs::write(dir.join("stub.exe"), stub(stub_fill)).unwrap();
        std::fs::write(dir.join("bases.txt"), format!("me {base} 0x10000000\r\n")).unwrap();
        assert_eq!(patched_apart(&dir, &words), patched, "{what}: patched");

        let image = std::fs::read(dir.join("out.img")).unwrap();
        let place = |name: u8| {
            let wanted = [0xB0, name, 0xB0, fill, 0xC3];
            let mut found = image.windows(5).enumerate().filter(|w| w.1 == wanted);
            let at = found.next().expect("the function, as it is now").0;
            assert!(found.next().is_none());
            at
        };
        assert_eq!(
            place(b'f') < place(b'g'),
            order == "f g",
            "{what}: the functions' order"
        );
        assert_eq!(image[0x7F], stub_fill, "{what}: the stub");
        let pe = u32_at(&image, 0x3C) as usize;
        assert_eq!(
            format!(
                "{:#x}",
                u64::from_le_bytes(image[pe + 48..pe + 56].try_into().unwrap())
            ),
            base,
            "{what}: the base"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// With `/MAP` no relink is a patch, which writes no map: the map is the
/// image's, each time.
#[test]
fn a_relink_writes_its_map() {
    let dir = scratch("map-relink");
    let words = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/DEBUG",
        "/TURBONOP:incremental",
        "/MAP",
        "main.obj",
    ];
    for fill in [1u8, 2] {
        let main = [code(&[0xB0, fill, 0xC3], &[], false)];
        std::fs::write(
            dir.join("main.obj"),
            coff(&main, &[Symbol("main", 0, 1, 0x20, 2)]),
        )
        .unwrap();
        let _ = std::fs::remove_file(dir.join("out.map"));
        assert!(!patched_apart(&dir, &words), "patched");
        let map = std::fs::read_to_string(dir.join("out.map")).unwrap();
        assert!(map.contains(" main "), "{map}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// An image made native by an object's directive has its checksum, after a
/// relink too.
#[test]
fn a_native_images_relink_has_its_checksum() {
    let dir = scratch("native-relink");
    std::fs::write(
        dir.join("says.obj"),
        with_directives("says", " /SUBSYSTEM:NATIVE "),
    )
    .unwrap();
    let words = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/DEBUG",
        "/TURBONOP:incremental",
        "main.obj",
        "says.obj",
    ];
    for fill in [1u8, 2] {
        let main = [code(&[0xB0, fill, 0xC3], &[], false)];
        std::fs::write(
            dir.join("main.obj"),
            coff(&main, &[Symbol("main", 0, 1, 0x20, 2)]),
        )
        .unwrap();
        patched_apart(&dir, &words);
        let image = std::fs::read(dir.join("out.img")).unwrap();
        let at = optional_header(&image) + 64;
        assert_eq!(u16_at(&image, at + 4), 1, "a native image");
        assert_eq!(u32_at(&image, at), checksum(&image, at), "link {fill}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// An incremental link keeps the imports apart, in `.idata`: one section,
/// with the import library's characteristics (its null descriptor's, read
/// and write), the directory's null entry right after the DLLs' (it once
/// went to a second `.idata` of its own, leaving the directory unended).
#[test]
fn an_incremental_links_import_directory_ends_with_its_null_entry() {
    let dir = scratch("incremental-idata");
    std::fs::write(dir.join("x.obj"), object(&[0xC3], &[], &[Sym("f", 1)])).unwrap();
    run(
        &dir,
        &["/NODEFAULTLIB", "/NOENTRY", "/DLL", "/EXPORT:f", "x.obj"],
    )
    .expect("the DLL links");
    std::fs::rename(dir.join("out.lib"), dir.join("x.lib")).unwrap();
    let main = object(
        &[0xFF, 0x15, 0, 0, 0, 0, 0xC3],
        &[(2, 1, 4)], // REL32 to __imp_f
        &[Sym("main", 1), Sym("__imp_f", 0)],
    );
    std::fs::write(dir.join("main.obj"), main).unwrap();
    let image = run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/TURBONOP:incremental",
            "main.obj",
            "x.lib",
        ],
    )
    .expect("links");
    let idata: Vec<(String, u32)> = section_characteristics(&image)
        .into_iter()
        .filter(|s| s.0 == ".idata")
        .collect();
    assert_eq!(idata, [(".idata".to_owned(), 0xC000_0040)]);
    let (rva, size) = directory(&image, 1);
    assert_eq!(size, 2 * 20, "x.dll's entry and the null one");
    assert_eq!(at_rva(&image, rva + 20, 20), [0; 20], "the null entry");
    assert_eq!(
        import_names(&image),
        [("out.img".to_owned(), vec!["f".to_owned()])]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// An incremental link's contributions carry their sections' CRCs as a
/// full link's do (an incremental link folds nothing: the checksum each
/// one's definition gives), and a patch relink has a changed section's.
#[test]
fn a_patch_relinks_contribution_crcs() {
    let dir = scratch("crcs-patch");
    let data = |seed: u8| Section {
        name: ".data",
        characteristics: 0xC030_0040,
        data: (0..44u8).map(|i| i.wrapping_mul(7) ^ seed).collect(),
        relocations: Vec::new(),
        comdat: None,
    };
    let main = [code(&[0x90, 0xC3], &[], false)];
    std::fs::write(
        dir.join("main.obj"),
        coff(&main, &[Symbol("main", 0, 1, 0x20, 2)]),
    )
    .unwrap();
    let words = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/DEBUG",
        "/TURBONOP:incremental",
        "main.obj",
        "data.obj",
    ];
    for (seed, patched) in [(1u8, false), (2, true)] {
        let d = [data(seed)];
        std::fs::write(
            dir.join("data.obj"),
            with_checksums(
                coff(&d, &[Symbol("table", 0, 1, 0, 2)]),
                &[0x5000_0000 | u32::from(seed)],
            ),
        )
        .unwrap();
        // (Each link in a process of its own: a link's inputs stay mapped
        // until its process ends, and the next link's is rewritten.)
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "relink::link_in_a_process_of_its_own",
                "--ignored",
                "--nocapture",
            ])
            .env("TURBONOP_RULES_DIR", &dir)
            .env("TURBONOP_RULES_WORDS", words.join("\n"))
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&child.stdout);
        assert!(said.contains("errors=[]"), "{said}");
        assert!(
            said.contains(&format!("patch={patched}")),
            "a patch relink: {said}"
        );
        let crcs = contribution_crcs(&dir.join("out.pdb"));
        let want = (44, 0x5000_0000 | u32::from(seed));
        assert!(crcs.contains(&want), "{want:x?} in {crcs:x?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A patch relink keeps the last PDB's injected sources (`/NATVIS`'s) if
/// the files are as they were; one that changed makes the relink a full
/// one, its new bytes in the PDB.
#[test]
fn a_patch_keeps_the_natvis_files() {
    let dir = scratch("natvis-patch");
    let natvis = std::path::absolute(dir.join("a.natvis")).unwrap();
    let flag = format!("/NATVIS:{}", natvis.display());
    let words = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/DEBUG",
        "/TURBONOP:incremental",
        &flag,
        "main.obj",
    ];
    for (code_byte, text, patched) in [
        (0x90u8, &b"<first/>"[..], false),
        (0xCC, b"<first/>", true),
        (0xCC, b"<second/>", false),
    ] {
        let main = [code(&[code_byte, 0xC3], &[], false)];
        std::fs::write(
            dir.join("main.obj"),
            coff(&main, &[Symbol("main", 0, 1, 0x20, 2)]),
        )
        .unwrap();
        std::fs::write(&natvis, text).unwrap();
        assert_eq!(patched_apart(&dir, &words), patched, "a patch relink");
        let (sources, checksums) = injected_sources(&dir.join("out.pdb"));
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0].4, text, "the file's bytes");
        assert_eq!(checksums.len(), 1);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A relink's unchanged objects keep their types when the PDB there isn't
/// the last incremental link's: one a link without the incremental layout
/// wrote since, say. (Their modules can't be copied from it.)
#[test]
fn a_relink_over_another_links_pdb_keeps_the_types() {
    let dir = scratch("relink-other-pdb");
    std::fs::write(dir.join("p.obj"), procedures_with_types()).unwrap();
    let plain = debug_link(&["/OPT:NOREF", "p.obj"]);
    let incremental = debug_link(&["/OPT:NOREF", "/TURBONOP:incremental", "p.obj"]);
    let types = [
        ("dropped".to_owned(), Some(0x40)),
        ("main".to_owned(), Some(0x74)),
    ];
    for (what, words) in [
        ("the first link", &incremental),
        ("one without the layout", &plain),
        ("a relink", &incremental),
        ("another", &incremental),
    ] {
        patched_apart(&dir, words);
        assert_eq!(returned_types(&dir.join("out.pdb")), types, "{what}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A patch relink keeps the last PDB's source link if its file is as it
/// was, and makes the stripped PDB of the new one; a file that changed
/// makes the relink a full one.
#[test]
fn a_patch_keeps_the_source_link_and_strips_again() {
    let dir = scratch("sourcelink-patch");
    let file = std::path::absolute(dir.join("a.json")).unwrap();
    let flag = format!("/SOURCELINK:{}", file.display());
    let words = debug_link(&["/TURBONOP:incremental", "/PDBSTRIPPED", &flag, "main.obj"]);
    for (code_byte, text, patched) in [
        (0x90u8, &b"{}"[..], false),
        (0xCC, b"{}", true),
        (0xCC, b"{ }", false),
    ] {
        std::fs::write(dir.join("main.obj"), main_returning(code_byte)).unwrap();
        std::fs::write(&file, text).unwrap();
        assert_eq!(patched_apart(&dir, &words), patched, "a patch relink");
        let pdb = dir.join("out.pdb");
        assert_eq!(source_links(&pdb), [text.to_vec(), Vec::new()]);
        let [full, stripped] = [pdb, dir.join("out.stripped.pdb")].map(|p| {
            let data = std::fs::read(p).unwrap();
            turbonop_pdb::Pdb::parse(&data).unwrap().info().guid()
        });
        assert_eq!(full, stripped, "the stripped PDB is the new one's");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/PDBINJECT:MAPFILE`'s map is of the whole link: no relink with it is a
/// patch, so the PDB has the new image's.
#[test]
fn a_relink_with_an_injected_map_is_a_full_one() {
    let dir = scratch("map-patch");
    let words = debug_link(&["/TURBONOP:incremental", "/PDBINJECT:MAPFILE", "main.obj"]);
    for code_byte in [0x90, 0xCC] {
        std::fs::write(dir.join("main.obj"), main_returning(code_byte)).unwrap();
        assert!(!patched_apart(&dir, &words), "a full relink");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// An address in a discardable section is right after a patch relink moves
/// the function it is of.
#[test]
fn a_patch_keeps_discardable_sections_addresses() {
    let dir = scratch("patch-discardable");
    let words = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/DEBUG",
        "/TURBONOP:incremental",
        "main.obj",
        "f.obj",
    ];
    // (After two sections' symbols, main and then f.)
    let main = coff(
        &[
            code(&[0xC3; 16], &[], false),
            pointer_section("INITDATA", 0xC240_0040, 5),
        ],
        &[Symbol("main", 0, 1, 0x20, 2), Symbol("f", 0, 0, 0x20, 2)],
    );
    std::fs::write(dir.join("main.obj"), main).unwrap();
    for (size, patched) in [(0x10, false), (0x1000, true)] {
        let mut body = vec![0x90; size];
        body[..3].copy_from_slice(&[0xB0, b'f', 0xB4]);
        let f = coff(&[code(&body, &[], false)], &[Symbol("f", 0, 1, 0x20, 2)]);
        std::fs::write(dir.join("f.obj"), f).unwrap();
        assert_eq!(patched_apart(&dir, &words), patched, "{size:#x}: patched");
        let image = std::fs::read(dir.join("out.img")).unwrap();
        let s = sections(&image);
        let data = s.iter().find(|s| s.0 == "INITDATA").expect("INITDATA");
        assert!(relocated(&image).contains(&data.2));
        let pointer = at_rva(&image, data.2, 8);
        let mut to = u32_at(pointer, 0) - 0x4000_0000;
        // (Through its stub, or not.)
        if at_rva(&image, to, 1) == [0xE9] {
            to = to + 5 + u32_at(at_rva(&image, to, 5), 1);
        }
        assert_eq!(at_rva(&image, to, 3), &body[..3], "{size:#x}");
        assert_eq!(at_rva(&image, to, size), body, "{size:#x}");
    }
}

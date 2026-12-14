//! The PDB's types, with those of type servers and precompiled headers.

#[cfg(windows)]
use std::path::Path;

use crate::common::{
    Section, Symbol, archive, code, coff, debug_link, defining, link_outcome, patched_apart,
    procedures_with_types, returned_types, run, scratch, typed_procedures, with_directives,
    write_all,
};
#[cfg(windows)]
use crate::common::{response_lines, run_with_warnings};

/// A `/Zi` object's type server, in a repro case: copied, and mapped to
/// its copy by `/PDBMAP:from=to` (`from` where it was found, a full path
/// in lower case, as link.exe writes it); `/PDBMAP` read: the type server
/// at `from` read from `to`. `/LINKREPROFULLPATHRSP`: the inputs' full
/// paths, and (as a case is made too) each type server's map to itself.
// (Windows paths: `link.rsp` names its files `.\x`, as link.exe's.)
#[cfg(windows)]
#[test]
fn a_type_server_is_mapped_to_its_copy() {
    let testdata = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/coff");
    let dir = scratch("pdbmap");
    for sub in ["orig", "else", "case"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    std::fs::copy(
        testdata.join("objects-zi.obj"),
        dir.join("orig").join("objects-zi.obj"),
    )
    .unwrap();
    // (Its type server elsewhere, of another name: found by the map only.)
    let server = dir.join("else").join("servers.pdb");
    std::fs::copy(testdata.join("objects-zi.pdb"), &server).unwrap();
    // (It names it so, where it was built.)
    let named = r"R:\testdata\coff\objects-zi.pdb";
    let base = [
        "/DLL",
        "/NOENTRY",
        "/NODEFAULTLIB",
        "/FORCE:UNRESOLVED",
        "/DEBUG",
    ];
    let object = r"orig\objects-zi.obj";
    if !Path::new(named).exists() {
        let mut w = base.to_vec();
        w.push(object);
        let (image, warnings) = run_with_warnings(&dir, &w);
        assert!(image.is_ok());
        assert!(warnings.contains(&4099), "{warnings:?}");
    }
    let map = format!("/PDBMAP:{named}={}", server.display());
    let mut w = base.to_vec();
    w.extend([map.as_str(), object]);
    let (image, warnings) = run_with_warnings(&dir, &w);
    assert!(image.is_ok());
    assert!(!warnings.contains(&4099), "{warnings:?}");

    // A case of a link that finds it beside its object.
    std::fs::copy(
        testdata.join("objects-zi.pdb"),
        dir.join("orig").join("objects-zi.pdb"),
    )
    .unwrap();
    let full_rsp = dir.join("full.rsp");
    let mut words: Vec<String> = base.iter().map(|w| (*w).to_owned()).collect();
    words.extend([
        format!("/LINKREPRO:{}", dir.join("case").display()),
        format!("/LINKREPROFULLPATHRSP:{}", full_rsp.display()),
        format!("/OUT:{}", dir.join("x.dll").display()),
        object.to_owned(),
    ]);
    let outcome = link_outcome(&dir, &words);
    assert!(outcome.written, "{:?}", outcome.diagnostics);
    let found = std::path::absolute(dir.join("orig").join("objects-zi.pdb")).unwrap();
    let found = found.display().to_string().to_lowercase();
    let case = dir.join("case");
    assert_eq!(
        response_lines(&std::fs::read(case.join("link.rsp")).unwrap()),
        [
            "/DLL",
            "/NOENTRY",
            "/NODEFAULTLIB",
            "/FORCE:UNRESOLVED",
            "/DEBUG",
            r"/out:.\x.dll",
            r".\objects-zi.obj",
            &format!(r"/pdbmap:{found}=.\objects-zi.pdb"),
        ]
    );
    assert_eq!(
        outcome.messages.last().unwrap(),
        &format!("Copying: {found}")
    );
    assert_eq!(
        std::fs::read(case.join("objects-zi.pdb")).unwrap(),
        std::fs::read(testdata.join("objects-zi.pdb")).unwrap()
    );
    let object_full = std::path::absolute(dir.join("orig").join("objects-zi.obj")).unwrap();
    assert_eq!(
        response_lines(&std::fs::read(&full_rsp).unwrap()),
        [
            object_full.display().to_string(),
            format!("/pdbmap:{found}={found}"),
        ]
    );
    // (The environment first: the directory may stay, its inputs mapped.)
    std::fs::remove_file(case.join("env.setting")).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

/// A `/Zi` object's type server is the one it was compiled with: a PDB of
/// another GUID (made again since), an older age than the object's, or that
/// isn't a PDB has link.exe's warning, and the object's module is empty (not
/// its symbols with another PDB's types). It is looked for where it was,
/// beside the object, and beside the PDB the link writes.
#[cfg(windows)]
#[test]
fn a_type_server_is_the_one_the_object_was_compiled_with() {
    let testdata = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/coff");
    let dir = scratch("type-server");
    let object = std::fs::read(testdata.join("objects-zi.obj")).unwrap();
    // (Its LF_TYPESERVER2: the kind, the GUID, the age, the path.)
    let name = br"\testdata\coff\objects-zi.pdb";
    let at = object.windows(name.len()).position(|w| w == name).unwrap();
    let record = object[..at]
        .windows(2)
        .rposition(|w| w == [0x15, 0x15])
        .unwrap();
    let (guid, age) = (record + 2, record + 18);
    let mut other = object.clone();
    other[guid] ^= 1;
    let mut later = object.clone();
    later[age..age + 4].copy_from_slice(&1000u32.to_le_bytes());
    let server = std::fs::read(testdata.join("objects-zi.pdb")).unwrap();
    // The warnings about the object, and whether its module has symbols.
    let links = std::cell::Cell::new(0);
    let link = |object: &[u8], beside: Option<&[u8]>, at_pdb: Option<&[u8]>| {
        // (A directory for each link: one keeps its inputs mapped.)
        links.set(links.get() + 1);
        let dir = dir.join(links.get().to_string());
        for (sub, server) in [("o", beside), ("p", at_pdb)] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
            if let Some(b) = server {
                std::fs::write(dir.join(sub).join("objects-zi.pdb"), b).unwrap();
            }
        }
        std::fs::write(dir.join("o").join("x.obj"), object).unwrap();
        let pdb = dir.join("p").join("x.pdb");
        let mut words: Vec<String> = [
            "/DLL",
            "/NOENTRY",
            "/NODEFAULTLIB",
            "/FORCE:UNRESOLVED",
            "/DEBUG",
        ]
        .map(str::to_owned)
        .into();
        words.push(format!("/PDB:{}", pdb.display()));
        words.push(format!("/OUT:{}", dir.join("x.dll").display()));
        words.push(r"o\x.obj".to_owned());
        let outcome = link_outcome(&dir, &words);
        assert!(outcome.written, "{:?}", outcome.diagnostics);
        let said: Vec<u32> = outcome
            .diagnostics
            .iter()
            .filter(|d| {
                d.source.as_deref() == Some("x.obj")
                    && d.message.contains("debug information is left out")
            })
            .map(turbonop_linker::diagnostic::Diagnostic::number)
            .collect();
        let data = std::fs::read(&pdb).unwrap();
        let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
        let dbi = pdb.dbi().unwrap();
        let module = dbi
            .modules()
            .iter()
            .find(|m| m.name.ends_with(b"x.obj"))
            .expect("the object's module");
        (said, module.header.sym_byte_size.get() > 4)
    };
    // (Two servers of one GUID, each its object's by its name: the Visual
    // C++ libraries' have all the same.)
    let two = dir.join("two");
    std::fs::create_dir_all(&two).unwrap();
    let renamed = |byte: u8| {
        let mut o = object.clone();
        o[at + name.len() - 5] = byte;
        o
    };
    let mut older = server.clone();
    older.truncate(64);
    write_all(
        &two,
        &[
            ("a.obj", renamed(b'a')),
            ("b.obj", renamed(b'b')),
            ("objects-za.pdb", server.clone()),
            ("objects-zb.pdb", older),
        ],
    );
    let mut words: Vec<String> = [
        "/DLL",
        "/NOENTRY",
        "/NODEFAULTLIB",
        "/FORCE",
        "/DEBUG",
        "a.obj",
        "b.obj",
    ]
    .map(str::to_owned)
    .into();
    words.push(format!("/OUT:{}", two.join("x.dll").display()));
    let about: Vec<(u32, Option<String>)> = link_outcome(&two, &words)
        .diagnostics
        .into_iter()
        .filter(|d| d.message.contains("debug information is left out"))
        .map(|d| (d.number(), d.source))
        .collect();
    assert_eq!(about, [(4203, Some("b.obj".to_owned()))]);
    // (Where the test data's object was compiled, there is none.)
    if Path::new(r"R:\testdata\coff\objects-zi.pdb").exists() {
        return;
    }
    let garbage = &b"not a PDB"[..];
    assert_eq!(link(&object, Some(&server), None), (vec![], true));
    assert_eq!(link(&object, None, Some(&server)), (vec![], true));
    assert_eq!(link(&object, Some(garbage), Some(&server)), (vec![], true));
    assert_eq!(link(&object, None, None), (vec![4099], false));
    assert_eq!(link(&object, None, Some(garbage)), (vec![4203], false));
    assert_eq!(link(&other, None, Some(&server)), (vec![4204], false));
    assert_eq!(link(&later, None, Some(&server)), (vec![4205], false));
    let _ = std::fs::remove_dir_all(&dir);
}

/// An object that uses a precompiled header whose object isn't in the link:
/// LNK2011 about the first that does (they want a symbol of its by an
/// `/INCLUDE` directive); and, if the symbol is there but the header isn't
/// the one it was compiled with, LNK4206, its module without symbols.
#[test]
fn a_precompiled_headers_object_is_needed() {
    let dir = scratch("precompiled-missing");
    write_all(
        &dir,
        &[
            ("main.obj", defining("start")),
            ("u.obj", with_directives("u", " /INCLUDE:__@@_PchSym_x")),
            ("v.obj", with_directives("v", " /INCLUDE:__@@_PchSym_x")),
        ],
    );
    let words = [
        "/NODEFAULTLIB",
        "/ENTRY:start",
        "/SUBSYSTEM:CONSOLE",
        "main.obj",
        "u.obj",
        "v.obj",
    ];
    let outcome = link_outcome(&dir, &words.map(str::to_owned));
    let errors: Vec<String> = outcome
        .diagnostics
        .iter()
        .map(turbonop_linker::diagnostic::Diagnostic::line)
        .collect();
    assert_eq!(
        errors[0],
        "u.obj : error LNK2011: its precompiled header's object isn't in the link; the image may not work"
    );
    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(errors[1].ends_with("fatal error LNK1120: 1 undefined symbols"));

    // (.debug$T: LF_PRECOMP, 2 records from 0x1000, signature 7, h.obj.)
    let mut types = vec![4, 0, 0, 0];
    types.extend_from_slice(&22u16.to_le_bytes());
    types.extend_from_slice(&0x1509u16.to_le_bytes());
    for v in [0x1000u32, 2, 7] {
        types.extend_from_slice(&v.to_le_bytes());
    }
    types.extend_from_slice(b"h.obj\0\xF2\xF1");
    let debug = Section {
        name: ".debug$T",
        characteristics: 0x4210_0040,
        data: types,
        relocations: Vec::new(),
        comdat: None,
    };
    let user = coff(
        &[code(&[0xC3], &[], false), debug],
        &[Symbol("start", 0, 1, 0x20, 2)],
    );
    std::fs::write(dir.join("w.obj"), user).unwrap();
    // (h.obj made again, of that signature, with one record: an
    // LF_ENDPRECOMP.)
    let mut records = vec![4, 0, 0, 0, 6, 0, 0x14, 0];
    records.extend_from_slice(&7u32.to_le_bytes());
    let header = Section {
        name: ".debug$P",
        characteristics: 0x4210_0040,
        data: records,
        relocations: Vec::new(),
        comdat: None,
    };
    std::fs::write(dir.join("h.obj"), coff(&[header], &[])).unwrap();
    for objects in [&["w.obj"][..], &["w.obj", "h.obj"]] {
        let out = format!("/OUT:{}", dir.join("w.exe").display());
        let words = [
            &[
                "/NODEFAULTLIB",
                "/ENTRY:start",
                "/SUBSYSTEM:CONSOLE",
                "/DEBUG",
                &out,
            ][..],
            objects,
        ]
        .concat();
        let words: Vec<String> = words.into_iter().map(str::to_owned).collect();
        let outcome = link_outcome(&dir, &words);
        assert!(outcome.written);
        let said: Vec<String> = outcome
            .diagnostics
            .iter()
            .map(turbonop_linker::diagnostic::Diagnostic::line)
            .collect();
        assert_eq!(
            said,
            [
                "w.obj : warning LNK4206: its precompiled header's types can't be found: 'h.obj' isn't in the link, or has changed; its debug information is left out"
            ]
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Two precompiled headers of one signature are told apart by the names
/// their objects were compiled to, in any case, wherever they are in the
/// link; objects that name neither lose their types (LNK4206).
#[test]
fn precompiled_headers_of_one_signature_are_told_apart() {
    const SIGNATURE: u32 = 7;
    let dir = scratch("precompiled-signature");
    let debug = |name: &'static str, data: Vec<u8>| Section {
        name,
        characteristics: 0x4210_0040,
        data,
        relocations: Vec::new(),
        comdat: None,
    };
    let record = |kind: u16, body: &[u8]| {
        let mut body = body.to_vec();
        while !(body.len() + 4).is_multiple_of(4) {
            body.push(0);
        }
        let len = u16::try_from(body.len() + 2).unwrap();
        [&len.to_le_bytes()[..], &kind.to_le_bytes(), &body].concat()
    };
    // (A header's object, compiled to `name`: `pointers` LF_POINTERs to
    // int, each with other attributes, and its LF_ENDPRECOMP.)
    let header = |name: &str, pointers: u32| {
        let mut types = 4u32.to_le_bytes().to_vec();
        for i in 0..pointers {
            let attributes = 0x0001_000C | i << 8;
            let body = [0x74u32.to_le_bytes(), attributes.to_le_bytes()].concat();
            types.extend(record(0x1002, &body));
        }
        types.extend(record(0x0014, &SIGNATURE.to_le_bytes()));
        // (S_OBJNAME, in a subsection of symbols.)
        let objname = [&SIGNATURE.to_le_bytes()[..], name.as_bytes(), b"\0"].concat();
        let objname = record(0x1101, &objname);
        let mut symbols = 4u32.to_le_bytes().to_vec();
        symbols.extend(0xF1u32.to_le_bytes());
        symbols.extend(u32::try_from(objname.len()).unwrap().to_le_bytes());
        symbols.extend(objname);
        let sections = [debug(".debug$S", symbols), debug(".debug$P", types)];
        coff(&sections, &[])
    };
    // (An object that uses `count` records of the header of `name`.)
    let user = |function: &'static str, name: &str, count: u32| {
        let mut body = Vec::new();
        for v in [0x1000, count, SIGNATURE] {
            body.extend(v.to_le_bytes());
        }
        body.extend(name.as_bytes());
        body.push(0);
        let types = [4u32.to_le_bytes().to_vec(), record(0x1509, &body)].concat();
        coff(
            &[code(&[0xC3], &[], false), debug(".debug$T", types)],
            &[Symbol(function, 0, 1, 0x20, 2)],
        )
    };
    let objects = [
        ("few.obj", header("c:\\x\\few.obj", 1)),
        ("many.obj", header("c:\\x\\many.obj", 4)),
        ("a.obj", user("start", "c:\\x\\FEW.obj", 2)),
        ("b.obj", user("b", "C:\\x\\many.obj", 5)),
        ("c.obj", user("c", "c:\\x\\neither.obj", 1)),
    ];
    write_all(&dir, &objects);
    let link = |objects: &[&str]| -> Vec<(u32, Option<String>)> {
        let mut words: Vec<String> = [
            "/NODEFAULTLIB",
            "/ENTRY:start",
            "/SUBSYSTEM:CONSOLE",
            "/DEBUG",
        ]
        .map(str::to_owned)
        .into();
        words.push(format!("/OUT:{}", dir.join("out.exe").display()));
        words.extend(objects.iter().map(|&o| o.to_owned()));
        let outcome = link_outcome(&dir, &words);
        assert!(outcome.written);
        (outcome.diagnostics.iter())
            .map(|d| (d.number(), d.source.clone()))
            .collect()
    };
    // (With the other's records, `b.obj` would have too few.)
    for order in [
        ["few.obj", "many.obj", "a.obj", "b.obj"],
        ["many.obj", "few.obj", "b.obj", "a.obj"],
        ["a.obj", "b.obj", "many.obj", "few.obj"],
    ] {
        assert_eq!(link(&order), [], "{order:?}");
    }
    assert_eq!(
        link(&["a.obj", "c.obj", "few.obj", "many.obj"]),
        [(4206, Some("c.obj".to_owned()))]
    );
    // (The only one of its signature is the one, whatever its name.)
    assert_eq!(link(&["a.obj", "c.obj", "few.obj"]), []);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Two members of a library with one name keep their own types through
/// relinks, with neither changed and with each.
#[test]
fn members_of_one_name_keep_their_types() {
    let dir = scratch("relink-twins");
    std::fs::write(dir.join("p.obj"), procedures_with_types()).unwrap();
    let words = debug_link(&[
        "/OPT:NOREF",
        "/TURBONOP:incremental",
        "/INCLUDE:a",
        "/INCLUDE:c",
        "p.obj",
        "twins.lib",
    ]);
    let full = debug_link(&[
        "/OPT:NOREF",
        "/INCLUDE:a",
        "/INCLUDE:c",
        "p.obj",
        "twins.lib",
    ]);
    for (what, a, c) in [
        ("the first link", 0x10, 0x20),
        ("the first changed", 0x11, 0x20),
        ("the second changed", 0x11, 0x21),
        ("both changed", 0x10, 0x20),
    ] {
        let members = [
            (
                "util.obj/",
                typed_procedures([("a", a), ("b", 0x12)]),
                &["a", "b"][..],
            ),
            (
                "util.obj/",
                typed_procedures([("c", c), ("d", 0x13)]),
                &["c", "d"][..],
            ),
        ];
        std::fs::write(dir.join("twins.lib"), archive(&members)).unwrap();
        patched_apart(&dir, &words);
        let relinked = returned_types(&dir.join("out.pdb"));
        let want = [
            ("a", a),
            ("b", 0x12),
            ("c", c),
            ("d", 0x13),
            ("dropped", 0x40),
            ("main", 0x74),
        ];
        assert_eq!(
            relinked,
            want.map(|(n, t)| (n.to_owned(), Some(t))),
            "{what}"
        );
        // (And relinked with nothing changed, the PDB not the last one's.)
        patched_apart(&dir, &full);
        patched_apart(&dir, &words);
        assert_eq!(returned_types(&dir.join("out.pdb")), relinked, "{what}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The PDB keeps the types of what /OPT:REF removed, as link.exe 14.52's
/// does (the same types with /OPT:REF as without), though not its symbols:
/// `dropped`'s `float ()` is in the TPI, `dropped` in no module.
#[test]
fn types_of_what_opt_ref_removed_stay() {
    let dir = scratch("types-ref");
    std::fs::write(dir.join("p.obj"), procedures_with_types()).unwrap();
    for opt in ["/OPT:REF", "/OPT:NOREF"] {
        run(
            &dir,
            &[
                "/NODEFAULTLIB",
                "/ENTRY:main",
                "/SUBSYSTEM:CONSOLE",
                "/DEBUG",
                opt,
                "p.obj",
            ],
        )
        .expect("links");
        let data = std::fs::read(dir.join("out.pdb")).unwrap();
        let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
        let returns: Vec<u32> = pdb
            .types()
            .unwrap()
            .iter()
            .filter(|(_, r)| r.kind == 0x1008)
            .map(|(_, r)| u32::from_le_bytes(r.data[0..4].try_into().unwrap()))
            .collect();
        assert_eq!(returns, [0x74, 0x40], "{opt}: both procedures' types");
        let dbi = pdb.dbi().unwrap();
        let named = |name: &[u8]| {
            dbi.modules().iter().any(|m| {
                pdb.module_stream(m)
                    .unwrap()
                    .is_some_and(|s| s.symbol_bytes().windows(name.len()).any(|w| w == name))
            })
        };
        assert!(named(b"main\0"), "{opt}: main's symbols");
        assert_eq!(named(b"dropped\0"), opt == "/OPT:NOREF", "{opt}: dropped's");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

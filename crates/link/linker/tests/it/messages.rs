//! What a link says, and the links that are refused.

use crate::common::{
    Section, Sym, Symbol, archive, archive_with, code, coff, coff_for, debug_link, defining, input,
    link_outcome, object, output_lines, scratch, started, taking, u32_at, with_directives,
    write_all,
};

/// link.exe's messages, line for line (link.exe 14.52):
/// - An unresolved symbol is LNK2019 "referenced in function" by its
///   first reference, in the sections' order, when that is in a function;
///   otherwise LNK2001, though a function refers to it later (a table of
///   functions in `.rdata` before the code: cl's order).
/// - `/FORCE:MULTIPLE`: each symbol defined again is LNK4006, and the image
///   made says LNK4088, last.
/// - A DLL's import library and export object: "Creating library x.lib
///   and object x.exp" (or the one of them made), before LNK4088.
#[test]
fn link_exes_messages() {
    let dir = scratch("messages");
    // `b` referred to at 0 (before any function) and from main, at 0x11.
    let mut text = vec![0u8; 0x20];
    text[0x10] = 0xE8;
    text[0x15] = 0xC3;
    let first_from_data = object(
        &text,
        &[(0, 1, 1), (0x11, 1, 4)],
        &[Sym("main", 1), Sym("b", 0)],
    );
    // With main at 0, the first reference is in it.
    let mut text = vec![0u8; 0x20];
    text[0] = 0xE8;
    text[5] = 0xC3;
    let first_from_code = object(
        &text,
        &[(1, 1, 4), (0x10, 1, 1)],
        &[Sym("main", 1), Sym("b", 0)],
    );
    // (main at 0x10: a symbol's value.)
    let first_from_data = {
        let mut o = first_from_data;
        let symbols = u32_at(&o, 8) as usize;
        o[symbols + 8..symbols + 12].copy_from_slice(&0x10u32.to_le_bytes());
        o
    };
    std::fs::write(dir.join("data.obj"), first_from_data).unwrap();
    std::fs::write(dir.join("code.obj"), first_from_code).unwrap();
    let base = ["/NODEFAULTLIB", "/ENTRY:main", "/SUBSYSTEM:CONSOLE"];
    let with = |more: &[&str]| -> Vec<String> {
        let words: Vec<&str> = base.iter().chain(more).copied().collect();
        output_lines(&dir, &words)
    };
    assert_eq!(
        with(&["data.obj"])[0],
        "data.obj : error LNK2001: undefined symbol b"
    );
    assert_eq!(
        with(&["code.obj"])[0],
        "code.obj : error LNK2019: undefined symbol b, used by function main"
    );
    // /FORCE:MULTIPLE, in a DLL with an export.
    std::fs::write(dir.join("one.obj"), defining("f")).unwrap();
    std::fs::write(dir.join("two.obj"), defining("f")).unwrap();
    let lines = output_lines(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/DLL",
            "/NOENTRY",
            "/EXPORT:f",
            "/FORCE:MULTIPLE",
            "one.obj",
            "two.obj",
        ],
    );
    let out = input(&dir, "out");
    assert_eq!(
        lines,
        [
            "two.obj : warning LNK4006: f is also defined in one.obj; the first definition is used"
                .to_owned(),
            format!("   Creating library {out}.lib and object {out}.exp"),
            // (The output as the command line names it, its directory too.)
            format!(
                "{out}.dll : warning LNK4088: the image is made in spite of the errors, as /FORCE asks; it may not work"
            ),
        ]
    );
    // Without the export object, or the import library.
    let lines = output_lines(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/DLL",
            "/NOENTRY",
            "/EXPORT:f",
            "/NOEXP",
            "one.obj",
        ],
    );
    assert_eq!(lines, [format!("   Creating library {out}.lib")]);
    let lines = output_lines(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/DLL",
            "/NOENTRY",
            "/EXPORT:f",
            "/NOIMPLIB",
            "one.obj",
        ],
    );
    assert_eq!(lines, [format!("   Creating object {out}.exp")]);
}

/// An object of another machine than the target's, as link.exe 14.52 says
/// it: `/MACHINE`'s, or the first file's; LNK1112 (fatal: the link goes no
/// further), about the object as the command line names it. A library
/// whose members are of another machine gives the link nothing: its names
/// stay unresolved, and LNK4272 about it follows them.
#[test]
fn a_file_of_another_machine() {
    let dir = scratch("machine");
    std::fs::write(dir.join("one.obj"), defining("f")).unwrap();
    // (An x86 object: the same, its machine 0x14C.)
    let mut x86 = defining("g");
    x86[..2].copy_from_slice(&0x014Cu16.to_le_bytes());
    std::fs::write(dir.join("x86.obj"), &x86).unwrap();
    let dll = ["/NODEFAULTLIB", "/DLL", "/NOENTRY"];
    let with = |more: &[&str]| -> Vec<String> {
        let words: Vec<&str> = dll.iter().chain(more).copied().collect();
        output_lines(&dir, &words)
    };
    let one = input(&dir, "one.obj");
    let x86_path = input(&dir, "x86.obj");
    assert_eq!(
        with(&["/MACHINE:X86", "one.obj"]),
        [format!(
            "{one} : fatal error LNK1112: an object for x64, in a link for x86"
        )]
    );
    assert_eq!(
        with(&["one.obj", "x86.obj"]),
        [format!(
            "{x86_path} : fatal error LNK1112: an object for x86, in a link for x64"
        )]
    );
    // A library of x86 members: nothing in it for main's `g`.
    std::fs::write(dir.join("x86.lib"), archive(&[("x86.obj", x86, &["g"])])).unwrap();
    let main = object(
        &[0xE8, 0, 0, 0, 0, 0xC3],
        &[(1, 1, 4)],
        &[Sym("main", 1), Sym("g", 0)],
    );
    std::fs::write(dir.join("main.obj"), main).unwrap();
    let lib = input(&dir, "x86.lib");
    let out = input(&dir, "out.img");
    let whole = format!("/WHOLEARCHIVE:{lib}");
    for library in ["x86.lib", &whole] {
        let options = ["/NODEFAULTLIB", "/ENTRY:main", "/SUBSYSTEM:CONSOLE"];
        assert_eq!(
            output_lines(&dir, &[&options[..], &["main.obj", library]].concat()),
            [
                "main.obj : error LNK2019: undefined symbol g, used by function main".to_owned(),
                format!("{lib} : warning LNK4272: a library for x86, in a link for x64"),
                format!("{out} : fatal error LNK1120: 1 undefined symbols"),
            ]
        );
    }
    // (Loaded whole, its members are passed over without a word.)
    assert_eq!(with(&["one.obj", &whole]), Vec::<String>::new());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Every library is searched, whatever its first member is, as link.exe
/// 14.52 does: a Windows SDK's import library with a table of type hashes
/// (`/<XFGHASHMAP>/`) first, which isn't an object at all; one with a stray
/// file first; and one whose first member is of another machine. LNK4272 is
/// only about a library that gave nothing to a link with undefined symbols,
/// told by the member of its first symbol, by name.
#[test]
fn a_library_is_searched_whatever_its_first_member_is() {
    let dir = scratch("first-member");
    let x64 = |name| defining(name);
    let x86 = |name| {
        let mut object = defining(name);
        object[..2].copy_from_slice(&0x014Cu16.to_le_bytes());
        object
    };
    // (As user32.lib's begins: the first member's offset, and a hash.)
    let hashes: &[u8] = &[
        0x1A, 0x03, 0, 0, 0x70, 0x6B, 0x59, 0x50, 0x76, 0x0E, 0x31, 0xBB,
    ];
    let main = object(
        &[0xE8, 0, 0, 0, 0, 0xC3],
        &[(1, 1, 4)],
        &[Sym("main", 1), Sym("g", 0)],
    );
    std::fs::write(dir.join("main.obj"), main).unwrap();
    // (Each library a file of its own: one read stays open.)
    let link = |name: &str, library: Vec<u8>| {
        std::fs::write(dir.join(name), library).unwrap();
        let options = ["/NODEFAULTLIB", "/ENTRY:main", "/SUBSYSTEM:CONSOLE"];
        output_lines(&dir, &[&options[..], &["main.obj", name]].concat())
    };
    let none = Vec::<String>::new();
    let g = || ("g.obj", x64("g"), &["g"][..]);
    let hash_map = ("/<XFGHASHMAP>/", hashes);
    assert_eq!(link("map.lib", archive_with(&[hash_map], &[g()])), none);
    assert_eq!(
        link(
            "stray.lib",
            archive(&[("a.txt", hashes.to_vec(), &[]), g()])
        ),
        none
    );
    assert_eq!(
        link("other.lib", archive(&[("f.obj", x86("f"), &["f"]), g()])),
        none
    );

    // Undefined, the first symbol's member x64's: not a word of the
    // library; x86's, though the first member is x64's: LNK4272.
    let undefined = "main.obj : error LNK2019: undefined symbol g, used by function main";
    let out = input(&dir, "out.img");
    let ends = format!("{out} : fatal error LNK1120: 1 undefined symbols");
    let x86_g = || ("g.obj", x86("g"), &["g"][..]);
    assert_eq!(
        link(
            "mixed.lib",
            archive(&[
                ("z.obj", x86("z"), &["z"]),
                ("f.obj", x64("f"), &["f"]),
                x86_g()
            ])
        ),
        [undefined.to_owned(), ends.clone()]
    );
    let lib = input(&dir, "foreign.lib");
    assert_eq!(
        link(
            "foreign.lib",
            archive(&[
                ("z.obj", x64("z"), &["z"]),
                ("f.obj", x86("f"), &["f"]),
                x86_g()
            ])
        ),
        [
            undefined.to_owned(),
            format!("{lib} : warning LNK4272: a library for x86, in a link for x64"),
            ends
        ]
    );
    // (ARM64EC's is a machine, though no image is for it.)
    let mut ec = defining("g");
    ec[..2].copy_from_slice(&0xA641u16.to_le_bytes());
    let said = link("ec.lib", archive(&[("g.obj", ec, &["g"])]));
    let lib = input(&dir, "ec.lib");
    assert_eq!(
        said[1],
        format!("{lib} : warning LNK4272: a library for ARM64EC, in a link for x64")
    );
    // A machine that isn't one ends the link there.
    let mut odd = defining("a");
    odd[..2].copy_from_slice(&0x031Au16.to_le_bytes());
    assert_eq!(
        link("odd.lib", archive(&[("a.obj", odd, &["a"]), x86_g()])),
        [
            undefined.to_owned(),
            "LINK : fatal error LNK1113: a library for machine 0x31A, which isn't known".to_owned()
        ]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// More of link.exe 14.52's messages, line for line:
/// - an export nothing defines: from the command line, about the link,
///   from the `.def` file, about it; either ends the link there (the
///   objects' unresolved symbols unsaid), LNK1120 about the import library;
///   from a directive, about `<out>.exp`, among the others;
/// - `/SECTION` naming a section the image hasn't: LNK4039;
/// - a C++ name: as undname shows it (without `__ptr64`), quoted, then as
///   decorated.
#[test]
fn more_of_link_exes_messages() {
    let dir = scratch("messages2");
    std::fs::write(dir.join("one.obj"), defining("f")).unwrap();
    // main: calls `g`, which nothing defines.
    let main = object(
        &[0xE8, 0, 0, 0, 0, 0xC3],
        &[(1, 1, 4)],
        &[Sym("main", 1), Sym("g", 0)],
    );
    std::fs::write(dir.join("main.obj"), main).unwrap();
    std::fs::write(dir.join("x.def"), "EXPORTS\n  nothere\n").unwrap();
    let dll = ["/NODEFAULTLIB", "/DLL", "/NOENTRY"];
    let with = |more: &[&str]| -> Vec<String> {
        let words: Vec<&str> = dll.iter().chain(more).copied().collect();
        output_lines(&dir, &words)
    };
    let lib = input(&dir, "out.lib");
    assert_eq!(
        with(&["/EXPORT:nothere", "main.obj"]),
        [
            "LINK : error LNK2001: undefined symbol nothere".to_owned(),
            format!("{lib} : fatal error LNK1120: 1 undefined symbols"),
        ]
    );
    let def = format!("/DEF:{}", input(&dir, "x.def"));
    assert_eq!(
        with(&[&def, "main.obj"]),
        [
            "x.def : error LNK2001: undefined symbol nothere".to_owned(),
            format!("{lib} : fatal error LNK1120: 1 undefined symbols"),
        ]
    );
    let lines = with(&["/SECTION:.nothere,R", "one.obj"]);
    assert_eq!(
        lines,
        ["LINK : warning LNK4039: /SECTION names '.nothere', which the image doesn't have"]
    );
    assert_eq!(
        turbonop_linker::resolve::shown_symbol("?m@K@ns@@QEBAHN@Z"),
        "\"public: int __cdecl ns::K::m(double)const \" (?m@K@ns@@QEBAHN@Z)"
    );
    assert_eq!(turbonop_linker::resolve::shown_symbol("cfunc"), "cfunc");
    let _ = std::fs::remove_dir_all(&dir);
}

/// link.exe 14.52's unresolved symbols, line for line: what the command
/// line wants first (the `/INCLUDE`s in order, then the entry point), a
/// line for each object that refers to it (LNK2001), or the link's if none
/// does; then the rest by first reference, each followed by a line for
/// each other object that refers to it (LNK2001, though from a function),
/// in the objects' order. LNK1120 counts symbols.
#[test]
fn every_object_that_refers_to_an_unresolved_symbol_is_said() {
    let dir = scratch("unresolved-objects");
    // fa calls alpha; fb calls alpha and beta.
    let a = object(
        &[0xE8, 0, 0, 0, 0, 0xC3],
        &[(1, 1, 4)],
        &[Sym("fa", 1), Sym("alpha", 0)],
    );
    let b = object(
        &[0xE8, 0, 0, 0, 0, 0xE8, 0, 0, 0, 0, 0xC3],
        &[(1, 1, 4), (6, 2, 4)],
        &[Sym("fb", 1), Sym("alpha", 0), Sym("beta", 0)],
    );
    std::fs::write(dir.join("a.obj"), a).unwrap();
    std::fs::write(dir.join("b.obj"), b).unwrap();
    let lines = output_lines(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:fa",
            "/SUBSYSTEM:CONSOLE",
            "/INCLUDE:fb",
            "/INCLUDE:beta",
            "/INCLUDE:gamma",
            "a.obj",
            "b.obj",
        ],
    );
    let out = input(&dir, "out.img");
    assert_eq!(
        lines,
        [
            "b.obj : error LNK2001: undefined symbol beta".to_owned(),
            "LINK : error LNK2001: undefined symbol gamma".to_owned(),
            "a.obj : error LNK2019: undefined symbol alpha, used by function fa".to_owned(),
            "b.obj : error LNK2001: undefined symbol alpha".to_owned(),
            format!("{out} : fatal error LNK1120: 3 undefined symbols"),
        ]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// What link.exe 14.52 won't read as an object: a COMDAT section nothing
/// names (LNK1143), a machine it doesn't know (LNK1136; 32-bit Arm's too),
/// and ARM64EC's without `/MACHINE` (LNK1392).
#[test]
fn objects_link_exe_refuses_are_refused() {
    let dir = scratch("refused-objects");
    let unnamed = coff(
        &[Section {
            name: ".rdata$a",
            characteristics: 0x4030_0040,
            data: vec![1; 8],
            relocations: Vec::new(),
            comdat: Some((2, 0)),
        }],
        &[],
    );
    let mut undefined = object(&[0xC3], &[], &[Sym("f", 1)]);
    // (Its one section made a COMDAT, with no definition.)
    let characteristics = 20 + 36;
    undefined[characteristics + 1] |= 0x10;
    write_all(
        &dir,
        &[
            ("s.obj", taking(&[])),
            ("unnamed.obj", unnamed),
            ("undefined.obj", undefined),
        ],
    );
    assert_eq!(started(&dir, &["s.obj", "unnamed.obj"]).0, [1143]);
    assert_eq!(started(&dir, &["s.obj", "undefined.obj"]).0, [1143]);
    for (machine, code) in [
        (0x0166u16, 1136),
        (0x01C4, 1136),
        (0x0200, 1136),
        (0x9041, 1136),
        (0xA641, 1392),
        (0x0EBC, 0),
    ] {
        let mut o = taking(&[]);
        o[..2].copy_from_slice(&machine.to_le_bytes());
        let name = format!("m{machine:x}.obj");
        std::fs::write(dir.join(&name), o).unwrap();
        assert_eq!(started(&dir, &[&name]).0, [code], "{machine:#x}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// When link.exe 14.52 warns of a subsystem version too low (LNK4010), an
/// entry point that isn't a DLL's (LNK4086, x86) and a missing load
/// configuration (LNK4266).
#[test]
fn warnings_about_the_kind_of_image() {
    let dir = scratch("kind-of-image");
    let object = |machine, name, calls: Option<&'static str>| {
        let call: &[(u32, u32, u16)] = match (calls, machine) {
            (None, _) => &[],
            (_, 0x14C) => &[(1, 3, 0x14)],
            _ => &[(1, 3, 4)],
        };
        let mut symbols = vec![Symbol(name, 0, 1, 0x20, 2)];
        symbols.extend(calls.map(|name| Symbol(name, 0, 0, 0x20, 2)));
        coff_for(
            machine,
            &[code(&[0xE8, 0, 0, 0, 0, 0xC3], call, false)],
            &symbols,
        )
    };
    let data = Section {
        name: ".data",
        characteristics: 0xC030_0040,
        data: vec![1; 8],
        relocations: Vec::new(),
        comdat: None,
    };
    write_all(
        &dir,
        &[
            ("f.obj", object(0x8664, "f", None)),
            ("calls.obj", object(0x8664, "f", Some("none"))),
            ("f86.obj", object(0x14C, "_f", None)),
            ("calls86.obj", object(0x14C, "_f", Some("_none"))),
            ("data.obj", coff(&[data], &[Symbol("d", 0, 1, 0, 2)])),
            (
                "directive.obj",
                with_directives("g", "/SUBSYSTEM:CONSOLE,4.0"),
            ),
        ],
    );
    let said = |words: &str| -> Vec<u32> {
        let out = format!("/OUT:{}", input(&dir, "out.img"));
        let words: Vec<String> = ["/NODEFAULTLIB".to_owned(), out]
            .into_iter()
            .chain(words.split(' ').map(str::to_owned))
            .collect();
        let outcome = link_outcome(&dir, &words);
        outcome
            .diagnostics
            .iter()
            .map(turbonop_linker::diagnostic::Diagnostic::number)
            .collect()
    };
    for (words, codes) in [
        // (The version is said whatever else is wrong, and first.)
        (
            "/ENTRY:f calls.obj /SUBSYSTEM:CONSOLE,4.0",
            &[4010, 2019, 1120][..],
        ),
        ("/ENTRY:f calls.obj directive.obj", &[4010, 2019, 1120]),
        (
            "/ENTRY:f f.obj none.obj /SUBSYSTEM:CONSOLE,4.0",
            &[4010, 1181],
        ),
        // (Not yet known to be x64, x86's least is enough.)
        ("/ENTRY:f none.obj /SUBSYSTEM:CONSOLE,5.1", &[1181]),
        ("/ENTRY:f f.obj /SUBSYSTEM:CONSOLE,5.1", &[4010]),
        ("/ENTRY:f f86.obj /SUBSYSTEM:CONSOLE,5.1", &[]),
        // (Before the unresolved symbols; not for these subsystems' DLLs.)
        ("/ENTRY:f f86.obj /DLL", &[4086]),
        ("/ENTRY:f calls86.obj /DLL", &[4086, 2019, 1120]),
        ("/ENTRY:f f86.obj /DLL /SUBSYSTEM:NATIVE", &[]),
        ("/ENTRY:f f86.obj /DLL /SUBSYSTEM:POSIX", &[]),
        ("/ENTRY:f f86.obj /SUBSYSTEM:EFI_APPLICATION", &[]),
        ("/ENTRY:f f86.obj /SUBSYSTEM:BOOT_APPLICATION", &[4086]),
        ("/ENTRY:f f86.obj /DLL /SUBSYSTEM:BOOT_APPLICATION", &[]),
        // (Of an image Windows loads, and with a function for the table.)
        ("/ENTRY:f f.obj /SUBSYSTEM:CONSOLE /GUARD:CF", &[4266]),
        ("/ENTRY:f f.obj /SUBSYSTEM:EFI_APPLICATION /GUARD:CF", &[]),
        ("/ENTRY:f f.obj /SUBSYSTEM:BOOT_APPLICATION /GUARD:CF", &[]),
        ("/NOENTRY /DLL data.obj /GUARD:CF", &[]),
        (
            "/ENTRY:f f.obj /SUBSYSTEM:CONSOLE /GUARD:CF /SECTION:.none,R /DEPENDENTLOADFLAG:2048",
            &[4266, 4039, 4266],
        ),
        (
            "/ENTRY:f f.obj /SUBSYSTEM:EFI_APPLICATION /DEPENDENTLOADFLAG:2048",
            &[],
        ),
    ] {
        assert_eq!(said(words), codes, "{words}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// What the messages about directives name: an `/INCLUDE`'s unresolved
/// symbol and a `/MERGE`'s warnings, the object that gave it.
#[test]
fn messages_name_the_object_whose_directive_it_is() {
    let dir = scratch("directive-messages");
    let object = with_directives("main", "/include:nosuch");
    std::fs::write(dir.join("a.obj"), object).unwrap();
    let base = ["/NODEFAULTLIB", "/SUBSYSTEM:CONSOLE", "/ENTRY:main"];
    let lines = output_lines(&dir, &[&base[..], &["a.obj"]].concat());
    assert!(
        lines[0].ends_with("a.obj : error LNK2001: undefined symbol nosuch"),
        "{lines:?}"
    );
    let object = with_directives("main", "/merge:.text=.data /merge:.text=.rdata");
    std::fs::write(dir.join("b.obj"), object).unwrap();
    let lines = output_lines(&dir, &[&base[..], &["b.obj"]].concat());
    assert!(
        lines
            .iter()
            .any(|l| l.contains("b.obj : warning LNK4253: section '.text' isn't merged")),
        "{lines:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// After an unresolved symbol's lines, link.exe hints at every symbol
/// defined under the same undecorated name, by decorated name: not for an
/// operator or an import.
#[test]
fn unresolved_symbols_are_hinted_at() {
    let dir = scratch("hints");
    let wanted = ["?f@@YAHXZ", "??0S@@QEAA@XZ", "g@8", "__imp_?f@@YAHXZ"];
    let mut symbols = vec![Symbol("main", 0, 1, 0x20, 2)];
    symbols.extend(wanted.map(|name| Symbol(name, 0, 0, 0, 2)));
    let main = coff(&[code(&[0xC3], &[], false)], &symbols);
    std::fs::write(dir.join("main.obj"), main).unwrap();
    let like = [
        Symbol("f", 0, 1, 0x20, 2),
        Symbol("?f@N@@YAHXZ", 0, 1, 0x20, 2),
        Symbol("?f@@YAHH@Z", 0, 1, 0x20, 2),
        Symbol("?f@@YAHD@Z", 0, 1, 0x20, 3),
        Symbol("??0S@@QEAA@H@Z", 0, 1, 0x20, 2),
        Symbol("g", 0, 1, 0x20, 2),
    ];
    let like = coff(&[code(&[0xC3], &[], false)], &like);
    std::fs::write(dir.join("like.obj"), like).unwrap();
    let lines = output_lines(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/DLL",
            "/NOENTRY",
            "/OPT:NOREF",
            "main.obj",
            "like.obj",
        ],
    );
    let lines: Vec<&str> = lines
        .iter()
        .map(|l| l.rsplit_once("error ").map_or(l.as_str(), |(_, said)| said))
        .collect();
    let hint = "  Defined symbols with similar names:";
    let after = |start: &str, n: usize| {
        let at = lines.iter().position(|l| l.contains(start)).unwrap();
        lines[at + 1..].iter().take(n).copied().collect::<Vec<_>>()
    };
    assert_eq!(
        after("symbol \"int __cdecl f(void)\" (?f@@YAHXZ)", 4),
        [
            hint,
            "    \"int __cdecl f(int)\" (?f@@YAHH@Z)",
            "    \"int __cdecl N::f(void)\" (?f@N@@YAHXZ)",
            "    f",
        ]
    );
    assert_eq!(after("symbol g@8", 2), [hint, "    g"]);
    for none in [
        "(??0S@@QEAA@XZ)",
        "symbol \"__declspec(dllimport) int __cdecl f(void)\" (__imp_?f@@YAHXZ)",
    ] {
        assert_ne!(after(none, 1), [hint], "{lines:?}");
    }
    assert!(
        lines.last().unwrap().contains("LNK1120: 4 undefined"),
        "{lines:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// An ARM64 image that asks to be fixed is refused before anything else is
/// read; one that doesn't fit at its base, once it is laid out; and a file
/// that isn't a PDB is not written over.
#[test]
fn links_that_cannot_be_made_are_refused() {
    let dir = scratch("refused");
    let arm = coff_for(
        0xAA64,
        &[code(&[0xC0, 0x03, 0x5F, 0xD6], &[], false)],
        &[Symbol("f", 0, 1, 0x20, 2)],
    );
    std::fs::write(dir.join("arm.obj"), arm).unwrap();
    std::fs::write(dir.join("one.obj"), defining("f")).unwrap();
    let large = coff(
        &[code(&[0xC3; 0x1_0000], &[], false)],
        &[Symbol("f", 0, 1, 0x20, 2)],
    );
    std::fs::write(dir.join("large.obj"), large).unwrap();
    std::fs::write(dir.join("out.pdb"), "something of the user's").unwrap();
    let link = |words: &[&str]| {
        let base = ["/NODEFAULTLIB", "/DLL", "/NOENTRY"];
        output_lines(&dir, &[&base[..], words].concat())
    };
    assert_eq!(
        link(&["arm.obj", "missing.obj", "/FIXED"]),
        ["LINK : fatal error LNK1246: '/FIXED' can't be used with ARM64; remove '/FIXED'"]
    );
    assert!(link(&["one.obj", "/BASE:0xFFFFFFFFFFFF0000"]).is_empty());
    let lines = link(&["large.obj", "/BASE:0xFFFFFFFFFFFF0000"]);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].starts_with(
        "LINK : fatal error LNK1249: the image doesn't fit in the address space from base FFFFFFFFFFFF0000 with size 0x"
    ));
    let lines = link(&["one.obj", "/DEBUG"]);
    assert!(
        lines.len() == 1 && lines[0].contains("fatal error LNK1201: can't write the PDB"),
        "{lines:?}"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("out.pdb")).unwrap(),
        "something of the user's"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A damaged object is the error link.exe has for what is wrong with it,
/// and a name or section number that means nothing is never taken.
#[test]
fn damaged_objects_are_link_exes_errors() {
    let dir = scratch("damaged");
    let good = coff(
        &[code(&[0xC3; 8], &[(0, 2, 4)], false)],
        &[
            Symbol("f", 0, 1, 0x20, 2),
            Symbol("a_long_name", 1, 1, 0x20, 2),
        ],
    );
    let symbols = u32_at(&good, 8) as usize;
    let patched = |at: usize, bytes: &[u8]| {
        let mut o = good.clone();
        o[at..at + bytes.len()].copy_from_slice(bytes);
        o
    };
    let far = 0x1000_0000u32.to_le_bytes();
    let table = "fatal error LNK1235: the object's symbol table is damaged";
    let cases: Vec<(&str, Vec<u8>, String)> = vec![
        (
            "empty",
            Vec::new(),
            "LNK1136: not a file of a known kind, or a damaged one".to_owned(),
        ),
        (
            "short",
            good[..10].to_vec(),
            "LNK1107: the file is damaged: it ends before 0xA".to_owned(),
        ),
        (
            "contents",
            patched(20 + 20, &far),
            "LNK1107: the file is damaged: it ends before 0x10000008".to_owned(),
        ),
        (
            "relocations",
            patched(20 + 24, &far),
            "LNK1107: the file is damaged: it ends before 0x1000000A".to_owned(),
        ),
        ("symbols", patched(8, &far), table.to_owned()),
        (
            "section",
            patched(symbols + 18 * 2 + 12, &[9, 0]),
            table.to_owned(),
        ),
        (
            "name",
            patched(symbols + 18 * 3 + 4, &[0xFF]),
            table.to_owned(),
        ),
        ("section-name", patched(20, b"/999\0"), table.to_owned()),
    ];
    for (name, object, said) in cases {
        let file = format!("{name}.obj");
        std::fs::write(dir.join(&file), object).unwrap();
        let lines = output_lines(&dir, &["/NODEFAULTLIB", "/DLL", "/NOENTRY", &file]);
        assert!(
            lines.len() == 1 && lines[0].ends_with(&said),
            "{name}: {lines:?}"
        );
    }
    let missing = output_lines(&dir, &["/DLL", "/NOENTRY", "missing.lib"]);
    assert!(
        missing.len() == 1 && missing[0].contains("LNK1181"),
        "{missing:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A name too long for a public symbol's record ends a link with a PDB, as
/// link.exe's does; a shorter one is warned about.
#[test]
fn very_long_names_are_said() {
    let dir = scratch("long-names");
    let link = |length: usize, words: &[&str]| -> Vec<String> {
        let file = format!("{length}.obj");
        let name: &'static str = Box::leak("x".repeat(length).into_boxed_str());
        let object = coff(
            &[code(&[0xC3, 0xC3], &[], false)],
            &[Symbol("main", 0, 1, 0x20, 2), Symbol(name, 1, 1, 0x20, 2)],
        );
        std::fs::write(dir.join(&file), object).unwrap();
        let lines = output_lines(&dir, &[words, &[&file]].concat());
        let code = |line: &String| line.split(": ").nth(1).unwrap_or_default().to_owned();
        lines.iter().map(code).collect()
    };
    let words = debug_link(&[]);
    assert!(link(0xF000, &words).is_empty());
    assert_eq!(link(0xF001, &words), ["warning LNK4318"]);
    assert_eq!(link(65_521, &words), ["warning LNK4318"]);
    let too_long = ["warning LNK4318", "fatal error LNK4319"];
    assert_eq!(link(65_522, &words), too_long);
    let without = ["/NODEFAULTLIB", "/ENTRY:main", "/SUBSYSTEM:CONSOLE"];
    assert!(link(70_000, &without).is_empty());
    // (Names that aren't a section's: an absolute, a common.)
    let long: &'static str = Box::leak("x".repeat(70_000).into_boxed_str());
    for (value, section) in [(5, -1), (8, 0)] {
        let object = coff(
            &[code(&[0xC3], &[], false)],
            &[
                Symbol("main", 0, 1, 0x20, 2),
                Symbol(long, value, section, 0, 2),
            ],
        );
        let file = format!("other{section}.obj");
        std::fs::write(dir.join(&file), object).unwrap();
        let lines = output_lines(&dir, &[&words[..], &[&file]].concat());
        let codes: Vec<&str> = lines.iter().filter_map(|l| l.split(": ").nth(1)).collect();
        assert_eq!(codes, too_long, "{section}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Inputs and options that can't be used, each with link.exe's code for it
/// and what it is about: the link ends there, but for LNK4286, a warning
/// (an import, by data, of a symbol that is in the image).
#[test]
fn what_cannot_be_used_is_said_with_its_code() {
    let dir = scratch("cannot-be-used");
    // (`.long`, named as a long name is, without a string table.)
    let unnamed = Section {
        name: "/4",
        characteristics: 0x4000_0040,
        data: vec![0; 4],
        relocations: Vec::new(),
        comdat: None,
    };
    let importing = Section {
        name: ".rdata",
        characteristics: 0x4000_0040,
        data: vec![0; 8],
        // (`ADDR64` to `__imp_f`, the first symbol after the section's.)
        relocations: vec![(0, 2, 1)],
        comdat: None,
    };
    write_all(
        &dir,
        &[
            ("f.obj", defining("f")),
            ("value.obj", with_directives("g", " /SUBSYSTEM:bogus")),
            ("missing.obj", with_directives("g", " /OUT")),
            ("long.obj", coff(&[unnamed], &[])),
            (
                "import.obj",
                coff(&[importing], &[Symbol("__imp_f", 0, 0, 0, 2)]),
            ),
            // (A .res file's first, empty, resource; then one without a
            // header.)
            (
                "bad.res",
                [
                    &[0, 0, 0, 0, 32, 0, 0, 0][..],
                    &[0xFF, 0xFF, 0, 0, 0xFF, 0xFF, 0, 0],
                    &[0; 32],
                ]
                .concat(),
            ),
            ("bad.manifest", b"not a manifest".to_vec()),
        ],
    );
    let manifest = format!("/MANIFESTINPUT:{}", input(&dir, "bad.manifest"));
    // (mt.exe, which merges manifests: not there, or failing.)
    let mt = std::process::Command::new("mt.exe").output().is_ok();
    let merge = if mt { 1327 } else { 1158 };
    let cases: [(&[&str], u32, bool); 7] = [
        (&["f.obj", "value.obj"], 1117, false),
        (&["f.obj", "missing.obj"], 1146, false),
        (&["f.obj", "long.obj"], 1328, false),
        (&["f.obj", "bad.res"], 1123, false),
        (&["f.obj", "/WHOLEARCHIVE:none"], 1356, false),
        (&["f.obj", "/MANIFEST:EMBED", &manifest], merge, false),
        (&["f.obj", "import.obj", "/OPT:NOREF"], 4286, true),
    ];
    for (words, code, written) in cases {
        let out = format!("/OUT:{}", input(&dir, "out.dll"));
        let base = ["/NODEFAULTLIB", "/DLL", "/NOENTRY", &out];
        let words: Vec<String> = (base.iter().chain(words)).map(|&w| w.to_owned()).collect();
        let outcome = link_outcome(&dir, &words);
        let codes: Vec<u32> = outcome
            .diagnostics
            .iter()
            .map(turbonop_linker::diagnostic::Diagnostic::number)
            .collect();
        assert_eq!(codes, [code], "{words:?}: {:?}", outcome.diagnostics);
        assert_eq!(outcome.written, written, "{words:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

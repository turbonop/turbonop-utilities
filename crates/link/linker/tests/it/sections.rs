//! Where sections go: their order, merges, alignment and padding.

use std::path::Path;

use crate::common::{
    Section, Symbol, archive, associative, at_rva, code, coff, coff_groups, debug_stream,
    import_for, input, lines_but_merges, n32, optional_header, output_lines, pointer_section,
    rel32, relocated, run, run_warning, run_with_warnings, said, scratch, section_characteristics,
    sections, sections_object, u16_at, u32_at, write_all,
};

/// The thread-local template's first group (.tls) starts at the
/// template's largest alignment: merged into .rdata after an 8-byte
/// .rtc$IAA, the 8-byte .tls (aligned on 8) starts on 16 for its .tls$
/// (aligned on 16), and the .rtc$IAA group takes the 8 bytes between.
/// (/Z7 clang's `_tls_start` after `.rtc$TZZ`, under /DEBUG.)
#[test]
fn the_tls_template_starts_at_its_alignment() {
    let dir = scratch("tls-align");
    let lea = [0x48, 0x8D, 0x05, 0, 0, 0, 0];
    let code_bytes: Vec<u8> = lea.iter().copied().cycle().take(21).chain([0xC3]).collect();
    let data = |name: &'static str, characteristics: u32, byte: u8, n: usize| Section {
        name,
        characteristics,
        data: vec![byte; n],
        relocations: Vec::new(),
        comdat: None,
    };
    // (Symbols 8 to 11: main, r, t, u.)
    let sections = [
        code(&code_bytes, &[(3, 9, 4), (10, 10, 4), (17, 11, 4)], false),
        data(".rtc$IAA", 0x4040_0040, 0x11, 8),
        data(".tls", 0xC040_0040, 0x22, 8),
        data(".tls$", 0xC050_0040, 0x33, 16),
    ];
    let symbols = [
        Symbol("main", 0, 1, 0x20, 2),
        Symbol("r", 0, 2, 0, 2),
        Symbol("t", 0, 3, 0, 2),
        Symbol("u", 0, 4, 0, 2),
    ];
    std::fs::write(dir.join("t.obj"), coff(&sections, &symbols)).unwrap();
    let image = run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/MERGE:.rtc=.rdata",
            "t.obj",
        ],
    )
    .expect("links");
    let code = at_rva(&image, 0x1000, 21).to_vec();
    // link.exe 14.52: .rtc$IAA at 0x20C0 (16 bytes), .tls at 0x20D0, .tls$
    // at 0x20E0.
    assert_eq!(
        [
            rel32(&code, 0x1000, 3),
            rel32(&code, 0x1000, 10),
            rel32(&code, 0x1000, 17)
        ],
        [0x20C0, 0x20D0, 0x20E0]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `main` (a function) calling `a`..`f`, each code of its own object
/// (`mov al, n; ret`, or with a byte before it):
/// - a: not a COMDAT, a function;
/// - b: not a COMDAT, a symbol without a type (as an assembler's);
/// - c: a COMDAT without a type;
/// - d: a COMDAT function;
/// - e: a static function at 1, `e` (no type) at 0;
/// - f: `f` (no type) at 0 and a function `ff` at 0 too (padded).
fn padded_inputs(dir: &Path) {
    let calls: Vec<u8> = (0..6)
        .flat_map(|_| [0xE8, 0, 0, 0, 0])
        .chain([0xC3])
        .collect();
    let relocations: Vec<(u32, u32, u16)> = (0..6).map(|k| (1 + 5 * k, 3 + k, 4)).collect();
    let mut symbols = vec![Symbol("main", 0, 1, 0x20, 2)];
    for n in ["a", "b", "c", "d", "e", "f"] {
        symbols.push(Symbol(n, 0, 0, 0, 2));
    }
    std::fs::write(
        dir.join("main.obj"),
        coff(&[code(&calls, &relocations, false)], &symbols),
    )
    .unwrap();
    let one = |name: &str, body: &[u8], comdat: bool, symbols: &[Symbol]| {
        std::fs::write(
            dir.join(format!("{name}.obj")),
            coff(&[code(body, &[], comdat)], symbols),
        )
        .unwrap();
    };
    one("a", &[0xB0, 1, 0xC3], false, &[Symbol("a", 0, 1, 0x20, 2)]);
    one("b", &[0xB0, 2, 0xC3], false, &[Symbol("b", 0, 1, 0, 2)]);
    one("c", &[0xB0, 3, 0xC3], true, &[Symbol("c", 0, 1, 0, 2)]);
    one("d", &[0xB0, 4, 0xC3], true, &[Symbol("d", 0, 1, 0x20, 2)]);
    one(
        "e",
        &[0xB0, 5, 0xC3, 0xC3],
        false,
        &[Symbol("e", 0, 1, 0, 2), Symbol("s", 1, 1, 0x20, 3)],
    );
    one(
        "f",
        &[0xB0, 6, 0xC3],
        false,
        &[Symbol("f", 0, 1, 0, 2), Symbol("ff", 0, 1, 0x20, 2)],
    );
}

/// /FUNCTIONPADMIN: padding (int3) before each piece of code with a
/// function at its start (COMDAT or not: by the symbol's type), then its
/// alignment; none before code an assembler's symbols name. The group
/// starts before the padding. Without a number, x64's is 6 bytes.
#[test]
fn function_padding_is_link_exes() {
    let dir = scratch("padmin");
    padded_inputs(&dir);
    let link = |pad: &str| {
        let mut words = vec![
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            pad,
            "main.obj",
        ];
        words.extend(["a.obj", "b.obj", "c.obj", "d.obj", "e.obj", "f.obj"]);
        run(&dir, &words).expect("links")
    };
    let targets = |image: &[u8], main: u32| {
        let code = at_rva(image, main, 30).to_vec();
        (0..6)
            .map(|k| rel32(&code, main, 1 + 5 * k))
            .collect::<Vec<u32>>()
    };
    let plain = link("/OPT:NOREF");
    assert_eq!(
        targets(&plain, 0x1000),
        [0x1020, 0x1030, 0x1040, 0x1050, 0x1060, 0x1070]
    );
    // main: 16 bytes of padding, then main (31 bytes); a padded (16, then
    // aligned to 16); b, c not; d padded; e not; f padded.
    let sixteen = link("/FUNCTIONPADMIN:16");
    assert_eq!(
        targets(&sixteen, 0x1010),
        [0x1040, 0x1050, 0x1060, 0x1080, 0x1090, 0x10B0]
    );
    assert!(at_rva(&sixteen, 0x1000, 16).iter().all(|&b| b == 0xCC));
    assert!(at_rva(&sixteen, 0x1043, 13).iter().all(|&b| b == 0xCC));
    let groups = coff_groups(&sixteen);
    assert_eq!(
        (groups[0].0, groups[0].1, groups[0].2.as_str()),
        (0x1000, 0xB3, ".text$mn")
    );
    // 6: main on 16 after the padding, a 6 bytes past its end, aligned.
    let six = link("/FUNCTIONPADMIN");
    assert_eq!(
        targets(&six, 0x1010),
        [0x1040, 0x1050, 0x1060, 0x1070, 0x1080, 0x1090]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `main` calls `f` and `g`, COMDATs, each with unwind data (`.xdata`,
/// associative): the order main, f, g.
fn ordered_inputs(dir: &Path) {
    let xdata = |n: u8, with: u16| Section {
        name: ".xdata",
        characteristics: 0x4030_0040,
        data: vec![1, 4, 1, 0, 4, 0x42, 0, 0, n],
        relocations: Vec::new(),
        comdat: Some((5, with)),
    };
    let sections = [
        code(
            &[0xE8, 0, 0, 0, 0, 0xE8, 0, 0, 0, 0, 0xC3],
            &[(1, 11, 4), (6, 12, 4)],
            true,
        ),
        code(&[0xB0, 1, 0xC3], &[], true),
        xdata(1, 2),
        code(&[0xB0, 2, 0xC3], &[], true),
        xdata(2, 4),
    ];
    let symbols = [
        Symbol("main", 0, 1, 0x20, 2),
        Symbol("f", 0, 2, 0x20, 2),
        Symbol("g", 0, 4, 0x20, 2),
    ];
    std::fs::write(dir.join("o.obj"), coff(&sections, &symbols)).unwrap();
}

/// /ORDER:@file: the functions it names go first in their group, in its
/// order, the rest after them as they were; their associative sections
/// (unwind data) follow them. A name nothing defines is LNK4037.
#[test]
fn order_is_link_exes() {
    let dir = scratch("order");
    ordered_inputs(&dir);
    std::fs::write(dir.join("order.txt"), "g\nnosuchfunction\nf\n").unwrap();
    let order = format!("/ORDER:@{}", input(&dir, "order.txt"));
    let words = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        order.as_str(),
        "o.obj",
    ];
    let (image, warnings) = run_with_warnings(&dir, &words);
    let image = image.expect("links");
    assert_eq!(warnings, [4037]);
    // g, f, main.
    let code = at_rva(&image, 0x1020, 11).to_vec();
    assert_eq!(at_rva(&image, 0x1000, 3), [0xB0, 2, 0xC3]);
    assert_eq!(at_rva(&image, 0x1010, 3), [0xB0, 1, 0xC3]);
    assert_eq!(
        [rel32(&code, 0x1020, 1), rel32(&code, 0x1020, 6)],
        [0x1010, 0x1000]
    );
    // g's unwind data first.
    let groups = coff_groups(&image);
    let xdata = groups
        .iter()
        .find(|g| g.2 == ".xdata")
        .expect("an .xdata group");
    assert_eq!(at_rva(&image, xdata.0 + 8, 1), [2]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// link.exe's order of sections (link.exe 14.52): code first, then
/// uninitialized data, then initialized data, each as the link meets them
/// (its own .rdata, .data and .pdata first among initialized data). An
/// object's code section of its own (a driver's `PAGE`) follows `.text`,
/// and its uninitialized data comes before `.rdata`.
#[test]
fn sections_are_in_link_exes_order() {
    let dir = scratch("section-order");
    std::fs::write(dir.join("a.obj"), sections_object()).unwrap();
    let base = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/INCLUDE:paged",
        "/Brepro",
        "a.obj",
    ];
    let image = run(&dir, &base).expect("links");
    assert_eq!(
        section_characteristics(&image),
        [
            (".text".to_owned(), 0x6000_0020),
            ("PAGE".to_owned(), 0x6000_0020),
            (".u".to_owned(), 0xC000_0080),
            (".rdata".to_owned(), 0x4000_0040),
            (".r".to_owned(), 0x4000_0040),
            (".w".to_owned(), 0xC000_0040),
        ]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/MERGE` as link.exe carries it out (link.exe 14.52): the destination
/// keeps its memory attributes and takes the stronger contents (code over
/// initialized data over uninitialized), and with them its place; a
/// section a merge makes comes after the inputs'. Its diagnostics, line
/// for line: LNK4254 for attributes that differ (not read-only data into
/// code), LNK4253 for a section merged already (link.exe's own `.xdata`
/// merge too), LNK1145 for a cycle, LNK1272 and LNK1184 for names that
/// can't be merged.
#[test]
fn merges_are_link_exes() {
    let dir = scratch("merges");
    std::fs::write(dir.join("a.obj"), sections_object()).unwrap();
    let base = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/INCLUDE:paged",
        "/Brepro",
        "a.obj",
    ];
    let with = |more: &[&str]| -> (Vec<(String, u32)>, Vec<String>) {
        let words: Vec<&str> = base.iter().chain(more).copied().collect();
        let image = run_warning(&[4253, 4254], &dir, &words).expect("links");
        (section_characteristics(&image), output_lines(&dir, &words))
    };
    let names = |s: &[(String, u32)]| s.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>();
    // Code into read-only data: code, read-only, first.
    let (s, lines) = with(&["/MERGE:.text=.r"]);
    assert_eq!(s[0], (".r".to_owned(), 0x4000_0020));
    assert_eq!(names(&s)[1], "PAGE");
    assert_eq!(
        lines,
        [
            "LINK : warning LNK4254: merging section '.text' (60000020) into '.r' (40000040), whose attributes it takes"
        ]
    );
    // Read-only data into code: no warning.
    let (s, lines) = with(&["/MERGE:.r=.text"]);
    assert!(!names(&s).contains(&".r".to_owned()));
    assert_eq!(lines, Vec::<String>::new());
    // Into a section no input has: made, after the inputs' sections.
    let (s, lines) = with(&["/MERGE:.r=.x"]);
    assert_eq!(names(&s), [".text", "PAGE", ".u", ".rdata", ".w", ".x"]);
    assert_eq!(s[5].1, 0x4000_0040);
    assert_eq!(lines, Vec::<String>::new());
    // Initialized data into uninitialized: initialized.
    let (s, _) = with(&["/MERGE:.r=.u"]);
    assert_eq!(names(&s), [".text", "PAGE", ".rdata", ".u", ".w"]);
    assert_eq!(s[3].1, 0xC000_0040);
    // Merged twice: the first stays.
    let (_, lines) = with(&["/MERGE:.r=.w", "/MERGE:.r=.data"]);
    assert_eq!(
        lines,
        [
            "LINK : warning LNK4254: merging section '.r' (40000040) into '.w' (C0000040), whose attributes it takes",
            "LINK : warning LNK4254: merging section '.r' (40000040) into '.data' (C0000040), whose attributes it takes",
            "LINK : warning LNK4253: section '.r' isn't merged into '.data': an earlier /MERGE took it to '.w'",
        ]
    );
    // link.exe's own merge of .xdata, after the command line's.
    let (_, lines) = with(&["/MERGE:.xdata=.w"]);
    assert_eq!(
        lines,
        [
            "LINK : warning LNK4254: merging section '.xdata' (40000040) into '.w' (C0000040), whose attributes it takes",
            "LINK : warning LNK4253: section '.xdata' isn't merged into '.rdata': an earlier /MERGE took it to '.w'",
        ]
    );
    let fails = |more: &[&str]| {
        let words: Vec<&str> = base.iter().chain(more).copied().collect();
        output_lines(&dir, &words)
    };
    assert_eq!(
        fails(&["/MERGE:.text=.text"]),
        ["LINK : fatal error LNK1145: the /MERGE options go round in a circle at section '.text'"]
    );
    assert_eq!(
        fails(&["/MERGE:.text=.r", "/MERGE:.r=.text"]),
        [
            "LINK : warning LNK4254: merging section '.text' (60000020) into '.r' (40000040), whose attributes it takes",
            "LINK : warning LNK4254: merging section '.r' (40000020) into '.text' (60000020), whose attributes it takes",
            "LINK : fatal error LNK1145: the /MERGE options go round in a circle at section '.r'",
        ]
    );
    assert_eq!(
        fails(&["/MERGE:.w=.rsrc"]),
        ["LINK : fatal error LNK1272: section '.rsrc' can't be merged"]
    );
    assert_eq!(
        fails(&["/MERGE:.idata$5=.w"]),
        ["LINK : fatal error LNK1184: '.idata$5' can't name a section, in 'MERGE:.idata$5=.w'"]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A `/MERGE` from `.tls`, as link.exe 14.52 carries it out: its own
/// placing of the TLS template in `.rdata` comes after the command line's
/// merges and is of wherever `.tls` went, changing no attributes:
/// `/MERGE:.tls=.r` takes `.r` into `.rdata`, and `.tls=.text` takes the
/// code there, `.rdata` staying read-only data. `.tls=.rdata` and
/// `.rdata=.tls` close cycles (LNK1145, for `.rdata` and for `.tls`).
#[test]
fn merges_from_tls_are_link_exes() {
    let dir = scratch("merges-tls");
    std::fs::write(dir.join("a.obj"), sections_object()).unwrap();
    let tls = coff(
        &[Section {
            name: ".tls$",
            characteristics: 0xC030_0040,
            data: vec![5, 0, 0, 0],
            relocations: Vec::new(),
            comdat: None,
        }],
        &[],
    );
    std::fs::write(dir.join("t.obj"), tls).unwrap();
    let base = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/INCLUDE:paged",
        "/Brepro",
        "a.obj",
        "t.obj",
    ];
    let words = |more: &[&'static str]| base.iter().chain(more).copied().collect::<Vec<_>>();
    let with = |more: &[&'static str]| {
        let image = run_warning(&[4254], &dir, &words(more)).expect("links");
        (
            section_characteristics(&image),
            output_lines(&dir, &words(more)),
        )
    };
    let names = |s: &[(String, u32)]| s.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>();
    let (s, _) = with(&[]);
    assert_eq!(names(&s), [".text", "PAGE", ".u", ".rdata", ".r", ".w"]);
    let (s, lines) = with(&["/MERGE:.tls=.r"]);
    assert_eq!(names(&s), [".text", "PAGE", ".u", ".rdata", ".w"]);
    assert_eq!(
        lines,
        [
            "LINK : warning LNK4254: merging section '.tls' (C0000040) into '.r' (40000040), whose attributes it takes"
        ]
    );
    let (s, _) = with(&["/MERGE:.tls=.text"]);
    assert_eq!(names(&s), ["PAGE", ".u", ".rdata", ".r", ".w"]);
    assert_eq!(s[2], (".rdata".to_owned(), 0x4000_0040));
    // (Into a section no input has: nothing.)
    let (s, lines) = with(&["/MERGE:.tls=.new"]);
    assert_eq!(names(&s), [".text", "PAGE", ".u", ".rdata", ".r", ".w"]);
    assert_eq!(lines, Vec::<String>::new());
    assert_eq!(
        output_lines(&dir, &words(&["/MERGE:.tls=.rdata"])),
        [
            "LINK : warning LNK4254: merging section '.tls' (C0000040) into '.rdata' (40000040), whose attributes it takes",
            "LINK : fatal error LNK1145: the /MERGE options go round in a circle at section '.rdata'",
        ]
    );
    assert_eq!(
        output_lines(&dir, &words(&["/MERGE:.rdata=.tls"])),
        [
            "LINK : warning LNK4254: merging section '.rdata' (40000040) into '.tls' (C0000040), whose attributes it takes",
            "LINK : fatal error LNK1145: the /MERGE options go round in a circle at section '.tls'",
        ]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `.rdata` merged into a section link.exe would place in `.rdata` itself:
/// no cycle where it doesn't place it (`.edata` then takes the exports
/// too; `.00cfg` with `/GUARD`'s tables and no import loaded), LNK1145
/// where it does, and where `.edata` was merged in turn.
#[test]
fn read_only_data_merged_into_the_linkers_sections() {
    let dir = scratch("merges-placed");
    let object = coff(
        &[
            code(&[0xC3], &[], false),
            Section {
                name: ".rdata",
                characteristics: 0x4040_0040,
                data: vec![1; 8],
                relocations: Vec::new(),
                comdat: None,
            },
        ],
        &[Symbol("main", 0, 1, 0x20, 2)],
    );
    std::fs::write(dir.join("a.obj"), object).unwrap();
    let link = |more: &[&str]| {
        let options = [
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "a.obj",
        ];
        run_warning(&[4216, 4266], &dir, &[&options[..], more].concat()).map(|image| {
            let names = sections(&image).into_iter().map(|s| s.0);
            names.collect::<Vec<_>>()
        })
    };
    let edata = "/MERGE:.rdata=.edata";
    for more in [
        &[edata][..],
        &[edata, "/EXPORT:main"],
        &["/MERGE:.rdata=.x", "/MERGE:.x=.edata"],
    ] {
        assert_eq!(link(more).expect("links"), [".text", ".edata"], "{more:?}");
    }
    let guard_pointers = "/MERGE:.rdata=.00cfg";
    assert_eq!(
        link(&[guard_pointers, "/GUARD:CF"]).expect("links"),
        [".text", ".00cfg"]
    );
    for more in [
        &[edata, "/MERGE:.edata=.foo"][..],
        &["/MERGE:.edata=.foo", edata],
        &["/MERGE:.rdata=.x", "/MERGE:.x=.edata", "/MERGE:.edata=.foo"],
        &[guard_pointers],
        &["/MERGE:.rdata=.gfids", "/GUARD:CF"],
        &["/MERGE:.rdata=.xdata"],
        &[edata, "/MERGE:.edata=.rdata"],
    ] {
        assert!(link(more).is_err(), "{more:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// An imported function has a `.text`, its thunk's, whether or not it's
/// used, so a program with code in `PAGE` alone has one to merge
/// `.rdata` into: code, which the imports then stay out of (`.idata`).
/// Without an import, `.text` is as `.rdata` is.
#[test]
fn an_imported_function_has_text() {
    let dir = scratch("thunk-text");
    let program = |symbol: &'static str| {
        // (Symbol 5: after the sections' own two each, and main.)
        let call = code(&[0xFF, 0x15, 0, 0, 0, 0, 0xC3], &[(2, 5, 4)], false);
        let page = Section {
            name: "PAGE",
            ..call
        };
        coff(
            &[
                page,
                Section {
                    name: ".rdata",
                    characteristics: 0x4040_0040,
                    data: vec![1; 8],
                    relocations: Vec::new(),
                    comdat: None,
                },
            ],
            &[
                Symbol("main", 0, 1, 0x20, 2),
                Symbol(symbol, 0, i16::from(symbol == "local") * 2, 0, 2),
            ],
        )
    };
    let library = archive(&[(
        "x.dll",
        import_for(0x8664, "x.dll", "g", 0),
        &["g", "__imp_g"],
    )]);
    write_all(
        &dir,
        &[
            ("by_pointer.obj", program("__imp_g")),
            ("by_thunk.obj", program("g")),
            ("without.obj", program("local")),
            ("x.lib", library),
        ],
    );
    for (object, expected) in [
        ("by_pointer.obj", &["PAGE", ".text", ".idata"][..]),
        ("by_thunk.obj", &["PAGE", ".text", ".idata"]),
        ("without.obj", &["PAGE", ".text"]),
    ] {
        let words = [
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/MERGE:.rdata=.text",
            object,
            "x.lib",
        ];
        let image = run(&dir, &words).expect("links");
        let names: Vec<_> = sections(&image).into_iter().map(|s| s.0).collect();
        assert_eq!(names, expected, "{object}");
    }
    let words = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/MERGE:.text=.rdata",
        "by_pointer.obj",
        "x.lib",
    ];
    assert_eq!(run_with_warnings(&dir, &words).1, [4254]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Uninitialized data (.bss) goes where .data goes, after the inputs'
/// groups, as link.exe lays it out; merged by name (`/MERGE:.bss=.data`),
/// it is a group as any, by name: before .data's, its zeros in the file.
#[test]
fn uninitialized_data_goes_after_data_unless_merged_by_name() {
    let dir = scratch("bss-merge");
    let object = coff(
        &[
            code(&[0xC3], &[], false),
            Section {
                name: ".data",
                characteristics: 0xC030_0040,
                data: vec![7, 0, 0, 0],
                relocations: Vec::new(),
                comdat: None,
            },
            Section {
                name: ".bss",
                characteristics: 0xC030_0080,
                data: vec![0; 4],
                relocations: Vec::new(),
                comdat: None,
            },
        ],
        &[Symbol("main", 0, 1, 0x20, 2)],
    );
    std::fs::write(dir.join("a.obj"), object).unwrap();
    let base = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/Brepro",
        "a.obj",
    ];
    let data = |more: &[&str]| {
        let words: Vec<&str> = base.iter().chain(more).copied().collect();
        let image = run_warning(&[4254], &dir, &words).expect("links");
        let (_, size, rva, raw, _) = sections(&image)
            .into_iter()
            .find(|s| s.0 == ".data")
            .expect(".data");
        (size, raw, at_rva(&image, rva, 8).to_vec())
    };
    let (size, raw, bytes) = data(&[]);
    assert_eq!((size, raw), (8, 0x200));
    assert_eq!(bytes[..4], [7, 0, 0, 0]);
    let (size, _, bytes) = data(&["/MERGE:.bss=.data"]);
    assert_eq!(size, 8);
    assert_eq!(bytes, [0, 0, 0, 0, 7, 0, 0, 0]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A .CRT section in the image (one the CRT's directives didn't merge
/// into .rdata): link.exe's LNK4210, about each object in it, in the order
/// of their contributions (groups by name), a library member's as
/// `lib(member)`.
#[test]
fn a_crt_section_of_its_own_is_warned_of() {
    let dir = scratch("crt-section");
    let object = coff(
        &[
            code(&[0xC3], &[], false),
            Section {
                name: ".CRT$XCU",
                characteristics: 0x4030_0040,
                data: vec![0; 8],
                relocations: Vec::new(),
                comdat: None,
            },
        ],
        &[Symbol("main", 0, 1, 0x20, 2)],
    );
    std::fs::write(dir.join("a.obj"), object).unwrap();
    let base = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "a.obj",
    ];
    assert_eq!(
        output_lines(&dir, &base),
        [
            "a.obj : warning LNK4210: has a .CRT section that stays in the image: its static constructors or destructors may never run"
        ]
    );
    let merged: Vec<&str> = base.iter().copied().chain(["/MERGE:.CRT=.rdata"]).collect();
    assert_eq!(output_lines(&dir, &merged), Vec::<String>::new());
    // Several objects: by their groups (`$XCA` before `$XCU`), the
    // library's member in its place.
    let crt = |group: &'static str, name: &'static str| {
        coff(
            &[Section {
                name: group,
                characteristics: 0x4030_0040,
                data: vec![0; 8],
                relocations: Vec::new(),
                comdat: None,
            }],
            &[Symbol(name, 0, 1, 0, 2)],
        )
    };
    std::fs::write(dir.join("z.obj"), crt(".CRT$XCZ", "z")).unwrap();
    std::fs::write(dir.join("b.obj"), crt(".CRT$XCA", "b")).unwrap();
    let lib = archive(&[("m.obj", crt(".CRT$XCL", "m"), &["m"])]);
    std::fs::write(dir.join("m.lib"), lib).unwrap();
    let several: Vec<&str> = base
        .iter()
        .copied()
        .chain(["z.obj", "b.obj", "/INCLUDE:m", "m.lib"])
        .collect();
    let warned = |name: &str| {
        format!(
            "{name} : warning LNK4210: has a .CRT section that stays in the image: its static constructors or destructors may never run"
        )
    };
    assert_eq!(
        output_lines(&dir, &several),
        [
            warned("b.obj"),
            warned("m.lib(m.obj)"),
            warned("a.obj"),
            warned("z.obj"),
        ]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// An object defining `function` (code) with a `.foo` section of
/// `characteristics`.
fn foo_object(function: &'static str, characteristics: u32) -> Vec<u8> {
    coff(
        &[
            code(&[0xC3], &[], false),
            Section {
                name: ".foo",
                characteristics,
                data: vec![1, 0, 0, 0],
                relocations: Vec::new(),
                comdat: None,
            },
        ],
        &[Symbol(function, 0, 1, 0x20, 2)],
    )
}

/// LNK4078 (link.exe 14.52): each new set of attributes of a section name
/// after its first, about the object it first comes in, with that
/// section's characteristics, as each object loads (a library member's
/// after the command line's objects); alignment doesn't count.
#[test]
fn sections_of_a_name_with_other_attributes_are_said() {
    let dir = scratch("lnk4078");
    std::fs::write(dir.join("a.obj"), foo_object("main", 0x4030_0040)).unwrap();
    std::fs::write(dir.join("g.obj"), foo_object("getg", 0x4050_0040)).unwrap();
    std::fs::write(dir.join("f.obj"), foo_object("getf", 0x6030_0040)).unwrap();
    std::fs::write(dir.join("f2.obj"), foo_object("getf2", 0x6030_0040)).unwrap();
    std::fs::write(
        dir.join("b.lib"),
        archive(&[("b.obj", foo_object("getb", 0xC030_0040), &["getb"])]),
    )
    .unwrap();
    let lines = output_lines(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/INCLUDE:getb",
            "/INCLUDE:getg",
            "/INCLUDE:getf",
            "/INCLUDE:getf2",
            "a.obj",
            "b.lib",
            "g.obj",
            "f.obj",
            "f2.obj",
        ],
    );
    let lnk4078 = |about: &str, characteristics: &str| {
        format!(
            "{about} : warning LNK4078: another section '.foo', with attributes of its own ({characteristics})"
        )
    };
    assert_eq!(
        lines,
        [
            lnk4078("f.obj", "60300040"),
            lnk4078("b.lib(b.obj)", "C0300040"),
        ]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A group nothing is in but sections `/OPT:REF` dropped isn't among the
/// COFF groups, and the padding after its place is the last one's, as in
/// link.exe 14.52's image of the same object: here the unwind data's, of
/// a function only the export's object has (so a DLL that exports a leaf
/// function, without `/DEBUG`).
#[test]
fn a_group_of_dropped_sections_is_not_listed() {
    let dir = scratch("dropped-group");
    let data = |name, data: &[u8], relocations: &[(u32, u32, u16)]| Section {
        name,
        characteristics: 0x4030_0040,
        data: data.to_vec(),
        relocations: relocations.to_vec(),
        comdat: Some((5, 2)),
    };
    let object = coff(
        &[
            code(&[0xB8, 1, 0, 0, 0, 0xC3], &[], true),
            code(
                &[0x48, 0x83, 0xEC, 0x28, 0x48, 0x83, 0xC4, 0x28, 0xC3],
                &[],
                true,
            ),
            data(".xdata", &[1, 4, 1, 0, 4, 0x42, 0, 0], &[]),
            data(
                ".pdata",
                &[0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0],
                &[(0, 9, 3), (4, 9, 3), (8, 4, 3)],
            ),
        ],
        &[
            Symbol("leaf", 0, 1, 0x20, 2),
            Symbol("other", 0, 2, 0x20, 2),
        ],
    );
    std::fs::write(dir.join("a.obj"), object).unwrap();
    let words = ["/NODEFAULTLIB", "/DLL", "/NOENTRY", "/EXPORT:leaf", "a.obj"];
    let image = run(&dir, &words).expect("links");
    let groups = coff_groups(&image);
    let names: Vec<&str> = groups.iter().map(|g| g.2.as_str()).collect();
    assert_eq!(
        names,
        [
            ".text$mn",
            ".rdata",
            ".rdata$voltmd",
            ".rdata$zzzdbg",
            ".edata"
        ]
    );
    // Each runs to the next.
    for w in groups[1..].windows(2) {
        assert_eq!(w[0].0 + w[0].1, w[1].0, "{} to {}", w[0].2, w[1].2);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A section aligned to more than the image's sections are is LNK1164,
/// without `/ALIGN` too (its 4096).
#[test]
fn a_section_aligned_past_the_images_is_an_error() {
    let dir = scratch("big-alignment");
    let aligned = |characteristics: u32| {
        let big = Section {
            name: "big",
            characteristics: 0xC000_0040 | characteristics,
            data: vec![1; 4],
            relocations: Vec::new(),
            comdat: None,
        };
        coff(
            &[code(&[0xC3], &[], false), big],
            &[Symbol("main", 0, 1, 0x20, 2)],
        )
    };
    std::fs::write(dir.join("4096.obj"), aligned(0x00D0_0000)).unwrap();
    std::fs::write(dir.join("8192.obj"), aligned(0x00E0_0000)).unwrap();
    let link = |more: &[&str]| {
        let mut words = vec!["/NODEFAULTLIB", "/ENTRY:main", "/SUBSYSTEM:CONSOLE"];
        words.extend(more);
        run_warning(&[4108], &dir, &words)
    };
    assert!(link(&["4096.obj"]).is_ok());
    assert_eq!(link(&["8192.obj"]).unwrap_err(), [1164]);
    let image = link(&["8192.obj", "/ALIGN:8192"]).expect("links");
    let big = sections(&image).into_iter().find(|s| s.0 == "big").unwrap();
    assert_eq!(big.2 % 8192, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Commons as link.exe 14.52 places them: with the first object that
/// declares each, though a later one's is larger; the last object's
/// first; and each object's from its last symbol to its first.
#[test]
fn commons_are_in_link_exes_order() {
    let dir = scratch("commons-order");
    let data = Section {
        name: ".data",
        characteristics: 0xC030_0040,
        data: vec![0; 32],
        relocations: (0..4).map(|k| (8 * k, 5 + k, 1)).collect(),
        comdat: None,
    };
    let common = |name, size| Symbol(name, size, 0, 0, 2);
    write_all(
        &dir,
        &[
            (
                "first.obj",
                coff(
                    &[code(&[0xC3], &[], false), data],
                    &[
                        Symbol("main", 0, 1, 0x20, 2),
                        common("b", 8),
                        common("d", 8),
                        common("a", 8),
                        common("c", 0),
                    ],
                ),
            ),
            (
                "second.obj",
                coff(
                    &[code(&[0xC3], &[], false)],
                    &[common("c", 8), common("b", 16), common("a", 4)],
                ),
            ),
        ],
    );
    let image = run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "first.obj",
            "second.obj",
        ],
    )
    .expect("links");
    let data = sections(&image)
        .into_iter()
        .find(|s| s.0 == ".data")
        .expect(".data");
    let mut places: Vec<(u64, &str)> = ["b", "d", "a", "c"]
        .into_iter()
        .enumerate()
        .map(|(k, name)| {
            let at = at_rva(&image, data.2 + 8 * n32(k), 8);
            (u64::from_le_bytes(at.try_into().unwrap()), name)
        })
        .collect();
    places.sort_unstable();
    let order: Vec<&str> = places.iter().map(|p| p.1).collect();
    // (c is the second object's: the first only refers to it.)
    assert_eq!(order, ["c", "a", "d", "b"]);
    // (b of its larger size, so aligned to 16.)
    let after_c = places.iter().map(|p| p.0 - places[0].0);
    assert_eq!(after_c.collect::<Vec<_>>(), [0, 8, 16, 32]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Commons of several files (link.exe 14.52): the command line's objects',
/// the last first, then each library's, the last loaded first.
#[test]
fn commons_go_last_file_first() {
    let dir = scratch("commons-files");
    let defining = |function: &'static str, common: &'static str| {
        coff(
            &[code(&[0xC3], &[], false)],
            &[Symbol(function, 0, 1, 0x20, 2), Symbol(common, 8, 0, 0, 2)],
        )
    };
    let names = ["a", "b", "c", "d"];
    let data = Section {
        name: ".data",
        characteristics: 0xC030_0040,
        data: vec![0; 32],
        relocations: (0..4).map(|k| (8 * k, 5 + k, 1)).collect(),
        comdat: None,
    };
    let mut symbols = vec![Symbol("main", 0, 1, 0x20, 2)];
    symbols.extend(names.map(|name| Symbol(name, 0, 0, 0, 2)));
    let main = coff(&[code(&[0xC3], &[], false), data], &symbols);
    write_all(
        &dir,
        &[
            ("main.obj", main),
            ("a.obj", defining("fa", "a")),
            ("b.obj", defining("fb", "b")),
            (
                "cd.lib",
                archive(&[
                    ("c.obj", defining("fc", "c"), &["fc", "c"]),
                    ("d.obj", defining("fd", "d"), &["fd", "d"]),
                ]),
            ),
        ],
    );
    let order = |inputs: &[&str]| -> String {
        let options = ["/NODEFAULTLIB", "/ENTRY:main", "/SUBSYSTEM:CONSOLE"];
        let image = run(&dir, &[&options[..], inputs].concat()).expect("links");
        let data = sections(&image).into_iter().find(|s| s.0 == ".data");
        let pointers = at_rva(&image, data.expect(".data").2, 32);
        let mut places: Vec<(&[u8], &str)> = pointers.chunks(8).zip(names).collect();
        places.sort_unstable_by_key(|p| u64::from_le_bytes(p.0.try_into().unwrap()));
        places.iter().map(|p| p.1).collect()
    };
    assert_eq!(order(&["main.obj", "a.obj", "b.obj", "cd.lib"]), "badc");
    assert_eq!(order(&["b.obj", "cd.lib", "a.obj", "main.obj"]), "abdc");
    let _ = std::fs::remove_dir_all(&dir);
}

/// `.bss` starts at the alignment of a common `/OPT:REF` discards, as of
/// any section it does; not at that of one something else defines.
#[test]
fn a_discarded_common_still_aligns_bss() {
    let dir = scratch("commons-discarded");
    let data = |size: usize, align: u32| Section {
        name: ".data",
        characteristics: 0xC000_0040 | align,
        data: vec![1; size],
        relocations: Vec::new(),
        comdat: None,
    };
    let main = coff(
        &[code(&[0xC3], &[], false), data(4, 0x0030_0000)],
        &[Symbol("main", 0, 1, 0x20, 2)],
    );
    let common = coff(&[], &[Symbol("unused", 64, 0, 0, 2)]);
    let defined = coff(&[data(4, 0x0030_0000)], &[Symbol("unused", 0, 1, 0, 2)]);
    write_all(
        &dir,
        &[
            ("main.obj", main),
            ("common.obj", common),
            ("defined.obj", defined),
        ],
    );
    let size = |inputs: &[&str]| {
        let options = ["/NODEFAULTLIB", "/ENTRY:main", "/SUBSYSTEM:CONSOLE"];
        let image = run(&dir, &[&options[..], inputs].concat()).expect("links");
        let data = sections(&image).into_iter().find(|s| s.0 == ".data");
        data.expect(".data").1
    };
    assert_eq!(size(&["main.obj"]), 4);
    assert_eq!(size(&["main.obj", "common.obj"]), 32);
    assert_eq!(size(&["main.obj", "common.obj", "defined.obj"]), 8);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A section that doesn't say what it contains has initialized data, as
/// link.exe 14.52 takes it: the image's section says so, and one of its
/// name that does say so is of the same attributes (no LNK4078).
#[test]
fn a_section_that_doesnt_say_has_initialized_data() {
    let dir = scratch("no-contents-flag");
    let object = |main, characteristics| {
        let foo = Section {
            name: "foo",
            characteristics,
            data: vec![1; 4],
            relocations: Vec::new(),
            comdat: None,
        };
        coff(
            &[code(&[0xC3], &[], false), foo],
            &[Symbol(main, 0, 1, 0x20, 2)],
        )
    };
    write_all(
        &dir,
        &[
            ("a.obj", object("main", 0x4030_0000)),
            ("b.obj", object("other", 0x4030_0040)),
        ],
    );
    let options = ["/NODEFAULTLIB", "/ENTRY:main", "/SUBSYSTEM:CONSOLE"];
    let words = [&options[..], &["a.obj", "b.obj", "/OPT:NOREF"]].concat();
    let (image, warnings) = run_with_warnings(&dir, &words);
    assert_eq!(warnings, [0u32; 0]);
    let image = image.expect("links");
    let pe = u32_at(&image, 0x3C) as usize;
    let headers = pe + 24 + u16_at(&image, pe + 20) as usize;
    let foo: Vec<_> = (sections(&image).iter().enumerate())
        .filter(|(_, s)| s.0 == "foo")
        .map(|(i, _)| u32_at(&image, headers + 40 * i + 36))
        .collect();
    assert_eq!(foo, [0x4000_0040]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/ORDER` orders COMDATs alone: another function is LNK4065, ignored.
#[test]
fn only_comdats_are_ordered() {
    let dir = scratch("order-comdats");
    let object = |name: &'static str, comdat: bool| {
        coff(
            &[code(&[0xC3], &[], comdat)],
            &[Symbol(name, 0, 1, 0x20, 2)],
        )
    };
    std::fs::write(dir.join("a.obj"), object("main", true)).unwrap();
    std::fs::write(dir.join("b.obj"), object("plain", false)).unwrap();
    std::fs::write(dir.join("order.txt"), "plain\nmain\nmissing\n").unwrap();
    let order = format!("/ORDER:@{}", dir.join("order.txt").display());
    let (image, warnings) = run_with_warnings(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/SUBSYSTEM:CONSOLE",
            "/ENTRY:main",
            "/OPT:NOREF",
            &order,
            "a.obj",
            "b.obj",
        ],
    );
    assert!(image.is_ok());
    assert_eq!(warnings, [4065, 4037]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A COMDAT is associated with an earlier section; with itself, a later
/// one or none, LNK1243.
#[test]
fn an_associative_comdat_follows_its_parent() {
    let dir = scratch("associative-order");
    // (Each object in its own file: an object read stays mapped.)
    let link = |with: u16| {
        let mut parent = code(&[0xC3], &[], true);
        parent.comdat = Some((2, 0));
        let data = associative(".rdata", 0x4040_0040, &[1, 2, 3, 4], with);
        let last = code(&[0xC3], &[], false);
        let object = coff(&[parent, data, last], &[Symbol("f", 0, 1, 0x20, 2)]);
        let name = format!("a{with}.obj");
        std::fs::write(dir.join(&name), object).unwrap();
        output_lines(&dir, &["/NODEFAULTLIB", "/DLL", "/NOENTRY", &name])
    };
    assert!(link(1).is_empty());
    for with in [0, 2, 3, 9] {
        let lines = link(with);
        let said = format!(
            "a{with}.obj : fatal error LNK1243: the object is damaged: COMDAT section 0x2 goes with a later one, section 0x{with:X}"
        );
        assert!(
            lines.len() == 1 && lines[0].ends_with(&said),
            "{with}: {lines:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Addresses in discardable sections have base relocations as any (a
/// driver's initialization data runs where it was loaded), and
/// `/DEBUGTYPE:FIXUP` lists them. A section named as DWARF's are is such a
/// section; `.debug` itself isn't in the image. A shared, writable one
/// with addresses is LNK4092.
#[test]
fn discardable_sections_have_base_relocations() {
    let dir = scratch("discardable-relocations");
    let function = 2 * 5; // (f: the first symbol after five sections'.)
    let obj = coff(
        &[
            code(&[0xC3; 16], &[], false),
            pointer_section("INITDATA", 0xC240_0040, function),
            pointer_section(".debug_info", 0x4240_0040, function),
            pointer_section(".debug", 0x4240_0040, function),
            pointer_section(".ptr", 0xC040_0040, function),
        ],
        &[Symbol("f", 0, 1, 0x20, 2)],
    );
    std::fs::write(dir.join("a.obj"), obj).unwrap();
    let base = [
        "/NODEFAULTLIB",
        "/ENTRY:f",
        "/SUBSYSTEM:CONSOLE",
        "/DEBUG",
        "/DEBUGTYPE:CV,FIXUP",
        "a.obj",
    ];
    let image = run(&dir, &base).expect("links");
    assert_eq!(
        section_characteristics(&image),
        [
            (".text".to_owned(), 0x6000_0020),
            (".rdata".to_owned(), 0x4000_0040),
            (".ptr".to_owned(), 0xC000_0040),
            ("INITDATA".to_owned(), 0xC200_0040),
            (".debug_i".to_owned(), 0x4200_0040),
            (".reloc".to_owned(), 0x4200_0040),
        ]
    );
    let pointers: Vec<u32> = sections(&image)[2..5].iter().map(|s| s.2).collect();
    assert_eq!(relocated(&image), pointers);
    let fixups = debug_stream(&dir.join("out.pdb"), 2).expect("the fixups");
    let listed: Vec<u32> = fixups
        .chunks(12)
        .filter(|e| u16_at(e, 0) == 1)
        .map(|e| u32_at(e, 4))
        .collect();
    let mut sorted = listed.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, pointers, "{listed:X?}");

    let words = [&base[..], &["/SECTION:INITDATA,RWS", "/SECTION:.ptr,RS"]].concat();
    assert_eq!(
        lines_but_merges(&dir, &words),
        [
            "LINK : warning LNK4223: section '.ptr' is to be shared (S) but not writable (W), so sharing it changes nothing",
            "LINK : warning LNK4092: section 'INITDATA' is shared and writable, but has addresses to relocate: processes loading the image at different bases would break each other's",
        ]
    );
    let fixed = [&words[..5], &["/FIXED", "/SECTION:INITDATA,RWS", "a.obj"]].concat();
    assert!(lines_but_merges(&dir, &fixed).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

/// In a code section, the padding after code is `int3`, after data merged
/// there zeros. BaseOfCode is the first section's address, whatever that
/// one holds.
#[test]
fn padding_in_code_is_by_what_it_follows() {
    let dir = scratch("code-padding");
    let section = |name, characteristics, byte| Section {
        name,
        characteristics,
        data: vec![byte],
        relocations: Vec::new(),
        comdat: None,
    };
    let obj = coff(
        &[
            section(".d", 0x4050_0040, 1),
            section(".text$a", 0x6050_0020, 0xC3),
            section(".text$b", 0x6050_0020, 0xC3),
            section(".data", 0xC050_0040, 1),
        ],
        &[Symbol("f", 0, 2, 0x20, 2)],
    );
    std::fs::write(dir.join("a.obj"), obj).unwrap();
    let base = [
        "/NODEFAULTLIB",
        "/ENTRY:f",
        "/SUBSYSTEM:CONSOLE",
        "a.obj",
        "/MERGE:.d=.text",
    ];
    let image = run(&dir, &base).expect("links");
    let mut expected = vec![0u8; 33];
    expected[0] = 1;
    expected[16..32].fill(0xCC);
    expected[16] = 0xC3;
    expected[32] = 0xC3;
    assert_eq!(at_rva(&image, 0x1000, 33), expected);

    let image = run(&dir, &[&base[..], &["/SECTION:.data,!P"]].concat()).expect("links");
    assert_eq!(sections(&image)[0].0, ".data");
    assert_eq!(u32_at(&image, optional_header(&image) + 20), 0x1000);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/SECTION`'s `ALIGN=` places the section, the last given counting, with
/// LNK4226 past a page; less than the other sections' is LNK1137.
#[test]
fn a_section_is_aligned_as_asked() {
    let dir = scratch("section-align");
    std::fs::write(dir.join("a.obj"), sections_object()).unwrap();
    let link = |options: &[&str]| {
        let base = ["/NODEFAULTLIB", "/ENTRY:main", "/SUBSYSTEM:CONSOLE"];
        let (codes, image) = said(&dir, &[&base[..], options, &["a.obj"]].concat());
        let w = image.and_then(|d| sections(&d).into_iter().find(|s| s.0 == ".w"));
        (codes, w.map(|s| s.2))
    };
    let natural = link(&[]).1.unwrap();
    assert_ne!(natural % 0x1_0000, 0);
    assert_eq!(
        link(&["/SECTION:.w,,ALIGN=65536"]),
        (vec![4108, 4226], Some(0x1_0000))
    );
    assert_eq!(
        link(&["/SECTION:.w,RW,ALIGN=8192", "/SECTION:.w,,ALIGN=65536"]),
        (vec![4108, 4226, 4108, 4226], Some(0x1_0000))
    );
    assert_eq!(
        link(&["/SECTION:.w,,ALIGN=4096"]),
        (vec![4108], Some(natural))
    );
    assert_eq!(link(&["/SECTION:.w,,ALIGN=64"]), (vec![4108, 1137], None));
    assert_eq!(link(&["/SECTION:.none,,ALIGN=8192"]).0, [4039]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// With `/FUNCTIONPADMIN`, the padding before a group's first function is
/// counted from the end of what is before it, not from the group's start: the
/// function is at that start, or past the padding, aligned as it asks (not as
/// the largest of the group's).
#[test]
fn padding_before_a_group_counts_from_before_its_alignment() {
    // main: 0x1010 to 0x1024, and the group on 16: at 0x1030. 8 bytes past
    // main's end is before that; 16 bytes are past it.
    for (pad, first, second) in [
        ("/FUNCTIONPADMIN:8", "0001:00000030", "0001:00000040"),
        ("/FUNCTIONPADMIN:16", "0001:00000034", "0001:00000050"),
    ] {
        padded_group(pad, first, second);
    }
}

/// Links a group of two functions, on 4 and on 16, after `main`, with the
/// option `pad`: they are at `first` and `second` in the map.
fn padded_group(pad: &str, first: &str, second: &str) {
    let dir = scratch(&format!("padded-group-{first}").replace(':', "-"));
    let function = |name, characteristics, size| Section {
        name,
        characteristics,
        data: vec![0xC3; size],
        relocations: Vec::new(),
        comdat: None,
    };
    const ON_4: u32 = 0x6030_0020;
    const ON_16: u32 = 0x6050_0020;
    let sections = [
        function(".text$mn", ON_16, 0x14),
        function(".text$x", ON_4, 4),
        function(".text$x", ON_16, 4),
    ];
    let symbols = [
        Symbol("main", 0, 1, 0x20, 2),
        Symbol("first", 0, 2, 0x20, 2),
        Symbol("second", 0, 3, 0x20, 2),
    ];
    std::fs::write(dir.join("a.obj"), coff(&sections, &symbols)).unwrap();
    let out = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/OPT:NOREF",
        pad,
        "/DEBUG",
        "/MAP",
        "a.obj",
    ];
    let image = run(&dir, &out).expect("links");
    let group = coff_groups(&image).into_iter().find(|g| g.2 == ".text$x");
    assert_eq!(group.map(|g| g.0), Some(0x1030), "{pad}");
    let map = std::fs::read_to_string(dir.join("out.map")).unwrap();
    let place = |name: &str| {
        let line = map
            .lines()
            .find(|l| l.split_whitespace().nth(1) == Some(name));
        line.and_then(|l| l.split_whitespace().next())
            .map(str::to_owned)
    };
    assert_eq!(place("first").as_deref(), Some(first), "{pad}");
    assert_eq!(place("second").as_deref(), Some(second), "{pad}");
    let _ = std::fs::remove_dir_all(&dir);
}

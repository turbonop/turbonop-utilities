//! Exports, and the import library and export object that have them.

use crate::common::{
    Section, Sym, Symbol, archive, archive_members, at_rva, code, coff, coff_for, coff_groups,
    defining, directory, feat, input, n32, object, optional_header, output_lines, run, run_warning,
    run_with_warnings, scratch, u16_at, u32_at, with_directives, x86_data,
};

/// A DLL's export object (`.exp`, beside its import library) is link.exe's:
/// an x64 object stamped 0xFFFFFFFF of `.edata` (the export directory, its
/// addresses left to relocations), `.debug$S` (the object's name, the
/// linker, its environment, and an `S_EXPORT` per export), and `.drectve`
/// (with a `.def` file's `LIBRARY`: `/DLL /OUT:` its DLL); its symbols
/// `@comp.id`, `@feat.00`, the two sections', the directory's parts, then
/// the exports' (undefined). Without a `.def` file, no `.drectve`; with
/// `/NOIMPLIB`, still an export object; none with `/NOEXP`.
#[test]
fn the_export_object_is_link_exes() {
    let dir = scratch("exp");
    std::fs::write(dir.join("f.obj"), defining("func")).unwrap();
    std::fs::write(
        dir.join("f.def"),
        "LIBRARY named
EXPORTS
    func
",
    )
    .unwrap();
    let def = format!("/DEF:{}", input(&dir, "f.def"));
    let link = |extra: &[&str]| {
        let mut words = vec!["/NODEFAULTLIB", "/NOENTRY", "/DLL"];
        words.extend_from_slice(extra);
        words.push("f.obj");
        run_warning(&[4070], &dir, &words).expect("links");
    };
    link(&[&def]);
    let exp = std::fs::read(dir.join("out.exp")).expect("the export object");
    assert!(dir.join("out.lib").exists(), "the import library");
    assert_eq!(u16_at(&exp, 0), 0x8664);
    assert_eq!(u16_at(&exp, 2), 3, "three sections");
    assert_eq!(u32_at(&exp, 4), 0xFFFF_FFFF, "the time stamp");
    let section = |i: usize| {
        let h = 20 + 40 * i;
        let name = String::from_utf8_lossy(&exp[h..h + 8])
            .trim_end_matches('\0')
            .to_owned();
        let (size, at) = (u32_at(&exp, h + 16) as usize, u32_at(&exp, h + 20) as usize);
        (name, u32_at(&exp, h + 36), exp[at..at + size].to_vec())
    };
    let (edata, debug, drectve) = (section(0), section(1), section(2));
    assert_eq!((edata.0.as_str(), edata.1), (".edata", 0x4000_0040));
    assert_eq!((debug.0.as_str(), debug.1), (".debug$S", 0x4210_0040));
    assert_eq!((drectve.0.as_str(), drectve.1), (".drectve", 0x200));
    // The directory: time stamp 0xFFFFFFFF, one function, one name.
    assert_eq!(u32_at(&edata.2, 4), 0xFFFF_FFFF);
    assert_eq!((u32_at(&edata.2, 20), u32_at(&edata.2, 24)), (1, 1));
    assert_eq!(&drectve.2[..3], b"\xEF\xBB\xBF", "a byte order mark");
    assert_eq!(&drectve.2[3..], b" /DLL /OUT:named.dll");
    // .debug$S: CodeView 4, then S_OBJNAME naming the object.
    assert_eq!(u32_at(&debug.2, 0), 4);
    assert!(debug.2.windows(7).any(|w| w == b"out.exp"), "S_OBJNAME");
    assert!(
        debug.2.windows(18).any(|w| w == b"Microsoft (R) LINK"),
        "S_COMPILE3"
    );
    assert!(debug.2.windows(5).any(|w| w == b"func\0"), "S_EXPORT");
    // Without a .def file: no .drectve.
    link(&["/EXPORT:func"]);
    let exp = std::fs::read(dir.join("out.exp")).expect("the export object");
    assert_eq!(u16_at(&exp, 2), 2, "two sections");
    // (Its relocations on 2 bytes, after an `.edata` of an odd size.)
    let (size, at, relocations) = (u32_at(&exp, 36), u32_at(&exp, 40), u32_at(&exp, 44));
    assert_eq!((size % 2, relocations), (1, at + size + 1));
    // With /NOIMPLIB, the export object alone; with /NOEXP, none.
    for f in ["out.exp", "out.lib"] {
        std::fs::remove_file(dir.join(f)).unwrap();
    }
    link(&[&def, "/NOIMPLIB"]);
    assert!(
        dir.join("out.exp").exists() && !dir.join("out.lib").exists(),
        "/NOIMPLIB"
    );
    std::fs::remove_file(dir.join("out.exp")).unwrap();
    link(&[&def, "/NOEXP"]);
    assert!(
        !dir.join("out.exp").exists() && dir.join("out.lib").exists(),
        "/NOEXP"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A DLL's export directory goes after the inputs' groups and before the
/// imports'; link.exe's .rdata$voltmd and .rdata$zzzdbg then go before the
/// first group that sorts after them: a DLL without imports or unwind
/// data has .rdata, .edata, .rdata$voltmd, .rdata$zzzdbg.
#[test]
fn the_export_directory_is_where_link_exe_puts_it() {
    let dir = scratch("edata");
    std::fs::write(dir.join("e.obj"), defining("exported")).unwrap();
    let image = run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/DLL",
            "/NOENTRY",
            "/EXPORT:exported",
            "e.obj",
        ],
    )
    .expect("links");
    let names: Vec<String> = coff_groups(&image).into_iter().map(|g| g.2).collect();
    assert_eq!(
        names,
        [
            ".text",
            ".rdata",
            ".edata",
            ".rdata$voltmd",
            ".rdata$zzzdbg"
        ]
    );
    // With unwind data (.xdata), .edata is after it, and link.exe's own
    // groups before it.
    let xdata = Section {
        name: ".xdata",
        characteristics: 0x4030_0040,
        data: vec![1, 4, 1, 0, 4, 0x42, 0, 0],
        relocations: Vec::new(),
        comdat: None,
    };
    let object = coff(
        &[code(&[0xC3], &[], false), xdata],
        &[Symbol("exported", 0, 1, 0x20, 2)],
    );
    std::fs::write(dir.join("u.obj"), object).unwrap();
    let image = run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/DLL",
            "/NOENTRY",
            "/EXPORT:exported",
            "u.obj",
        ],
    )
    .expect("links");
    let names: Vec<String> = coff_groups(&image).into_iter().map(|g| g.2).collect();
    assert_eq!(
        names,
        [
            ".text$mn",
            ".rdata",
            ".rdata$voltmd",
            ".rdata$zzzdbg",
            ".xdata",
            ".edata"
        ]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A DLL's import library, as link.exe 14.52 writes it: every member's
/// date -1; the descriptors (each with a `.debug$S` of `S_OBJNAME_ST` and
/// `S_COMPILE2_ST`, and an `@comp.id` for product 0x101), then the short
/// imports in the order of their names (bytes: `B` < `_` < `a`); the first
/// linker member's symbols in the order the exports were given, each
/// member's sorted, and the second linker member's members in that order
/// too; each member's time stamp the first 4 bytes of its SHA-256 (with the
/// stamp 0xFFFFFFFF) with the top two bits set; an export given an ordinal
/// imported by it. And the image's ordinals: the unnumbered exports, by
/// name, take the free ones from the smallest given up.
#[test]
fn the_import_library_is_link_exes() {
    use sha2::Digest;
    let dir = scratch("implib");
    let names = ["zeta", "alpha", "Beta", "_under", "impl1", "impl2", "impl4"];
    let syms: Vec<Sym> = names.iter().map(|&n| Sym(n, 1)).collect();
    std::fs::write(dir.join("f.obj"), object(&[0xC3], &[], &syms)).unwrap();
    let image = run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/NOENTRY",
            "/DLL",
            "/EXPORT:zeta",
            "/EXPORT:x=impl2,@7",
            "/EXPORT:alpha",
            "/EXPORT:Beta",
            "/EXPORT:impl1,DATA",
            "/EXPORT:impl4,@4,NONAME",
            "/EXPORT:_under",
            "f.obj",
        ],
    )
    .expect("links");
    let lib = std::fs::read(dir.join("out.lib")).expect("the import library");
    let members = archive_members(&lib);
    assert_eq!(members.len(), 2 + 3 + 7);
    for (h, _) in &members {
        assert_eq!(&h[16..48], b"-1                      0       ", "the date");
    }
    let stamp = |data: &[u8], at: usize| {
        let mut d = data.to_vec();
        d[at..at + 4].fill(0xFF);
        let h = sha2::Sha256::digest(&d);
        u32::from_le_bytes([h[0], h[1], h[2], h[3]]) | 0xC000_0000
    };
    let section_names = |o: &[u8]| -> Vec<String> {
        (0..usize::from(u16_at(o, 2)))
            .map(|i| {
                String::from_utf8_lossy(&o[20 + 40 * i..28 + 40 * i])
                    .trim_end_matches('\0')
                    .to_owned()
            })
            .collect()
    };
    // The descriptors' objects.
    let wanted: [&[&str]; 3] = [
        &[".debug$S", ".idata$2", ".idata$6"],
        &[".debug$S", ".idata$3"],
        &[".debug$S", ".idata$5", ".idata$4"],
    ];
    let mut want_debug = 2u32.to_le_bytes().to_vec();
    want_debug.extend_from_slice(&[2 + 4 + 1 + 7, 0, 9, 0, 0, 0, 0, 0, 7]);
    want_debug.extend_from_slice(b"out.img");
    want_debug.extend_from_slice(&[39, 0, 0x13, 0x10, 7, 0, 0, 0, 0xD0, 0]);
    want_debug.extend_from_slice(&[0, 0, 0, 0, 0, 0, 14, 0, 52, 0, 0xA5, 0x90, 18]);
    want_debug.extend_from_slice(b"Microsoft (R) LINK");
    for (k, want) in wanted.iter().enumerate() {
        let (h, o) = members[2 + k];
        assert_eq!(&h[..16], b"out.img/        ");
        assert_eq!(section_names(o), *want);
        assert_eq!(u32_at(o, 4), stamp(o, 4), "the time stamp");
        // .debug$S: on 1, discardable, read-only.
        assert_eq!(u32_at(o, 20 + 36), 0x4210_0040);
        let at = u32_at(o, 20 + 20) as usize;
        assert_eq!(&o[at..at + u32_at(o, 20 + 16) as usize], want_debug);
        // The first symbol: @comp.id, absolute.
        let symbols = u32_at(o, 8) as usize;
        assert_eq!(&o[symbols..symbols + 8], b"@comp.id");
        assert_eq!(u32_at(o, symbols + 8), 0x0101_90A5);
        assert_eq!(u16_at(o, symbols + 12), 0xFFFF);
    }
    // The descriptor's .idata$6 has as its relocations' pointer .idata$2's
    // (it has none).
    let d = members[2].1;
    assert_eq!(u16_at(d, 20 + 40 + 32), 3);
    assert_eq!(u32_at(d, 20 + 80 + 24), u32_at(d, 20 + 40 + 24));
    // The imports, by name: (name, hint or ordinal, type: code 0, data 1,
    // and the name type (by name 1, by ordinal 0) << 2).
    let imports: Vec<(&[u8], u16, u16)> = members[5..]
        .iter()
        .map(|(_, o)| {
            assert_eq!(u32_at(o, 8), stamp(o, 8), "the time stamp");
            let name = o[20..].split(|&b| b == 0).next().unwrap();
            (name, u16_at(o, 16), u16_at(o, 18))
        })
        .collect();
    assert_eq!(
        imports,
        [
            (&b"Beta"[..], 0, 4),
            (b"_under", 1, 4),
            (b"alpha", 2, 4),
            (b"impl1", 3, 5),
            (b"impl4", 4, 0),
            (b"x", 7, 0),
            (b"zeta", 5, 4),
        ]
    );
    // Each import member's offset in the file.
    let mut offsets = std::collections::HashMap::new();
    let mut at = 8u32;
    for (_, o) in &members {
        if o.starts_with(&[0, 0, 0xFF, 0xFF]) {
            let name = o[20..].split(|&b| b == 0).next().unwrap();
            offsets.insert(name.to_vec(), at);
        }
        at += 60 + n32(o.len() + (o.len() & 1));
    }
    // The first linker member: symbols as the exports were given, each
    // member's sorted ("Beta" < "__imp_Beta" < "__imp_alpha" < "alpha"),
    // and the offsets of the members where they are.
    let first = members[0].1;
    let count = u32::from_be_bytes(first[..4].try_into().unwrap()) as usize;
    let strings: Vec<&[u8]> = first[4 + 4 * count..]
        .split(|&b| b == 0)
        .take(count)
        .collect();
    assert_eq!(
        strings,
        [
            &b"__IMPORT_DESCRIPTOR_out"[..],
            b"__NULL_IMPORT_DESCRIPTOR",
            b"\x7fout_NULL_THUNK_DATA",
            b"__imp_zeta",
            b"zeta",
            b"__imp_x",
            b"x",
            b"__imp_alpha",
            b"alpha",
            b"Beta",
            b"__imp_Beta",
            b"__imp_impl1",
            b"__imp_impl4",
            b"impl4",
            b"__imp__under",
            b"_under",
        ]
    );
    let be = |i: usize| u32::from_be_bytes(first[4 + 4 * i..8 + 4 * i].try_into().unwrap());
    assert_eq!(be(3), offsets[&b"zeta"[..]]);
    assert_eq!(be(9), offsets[&b"Beta"[..]]);
    // The second linker member's members: in that order too.
    let second = members[1].1;
    assert_eq!(u32_at(second, 0), 10);
    let table: Vec<u32> = (3..10).map(|i| u32_at(second, 4 + 4 * i)).collect();
    let given = ["zeta", "x", "alpha", "Beta", "impl1", "impl4", "_under"];
    let want: Vec<u32> = given.iter().map(|n| offsets[n.as_bytes()]).collect();
    assert_eq!(table, want);
    // The image's ordinals: 4 and 7 given; Beta, _under, alpha, impl1,
    // zeta (by name) take 5, 6, 8, 9, 10.
    let (edata, _) = directory(&image, 0);
    let header = at_rva(&image, edata, 40);
    assert_eq!(u32_at(header, 16), 4, "the base");
    assert_eq!(u32_at(header, 20), 7, "the functions");
    let (names_at, ordinals_at) = (u32_at(header, 32), u32_at(header, 36));
    let mut by_name = Vec::new();
    for k in 0..u32_at(header, 24) {
        let name_rva = u32_at(at_rva(&image, names_at + 4 * k, 4), 0);
        let name = at_rva(&image, name_rva, 8)
            .split(|&b| b == 0)
            .next()
            .unwrap();
        let ordinal = u16_at(at_rva(&image, ordinals_at + 2 * k, 2), 0) + 4;
        by_name.push((String::from_utf8_lossy(name).into_owned(), ordinal));
    }
    let want: Vec<(String, u16)> = [
        ("Beta", 5),
        ("_under", 6),
        ("alpha", 8),
        ("impl1", 9),
        ("x", 7),
        ("zeta", 10),
    ]
    .iter()
    .map(|&(n, o)| (n.to_owned(), o))
    .collect();
    assert_eq!(by_name, want);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The export directory's strings, as link.exe lays them out: after the
/// DLL's name, by export in the order of their names (not what `EXPORTAS`
/// exports them as), each's name then its forwarder's; the name pointers
/// sorted by exported name. And a name exported twice is kept once, the
/// first (the command line's before an object's directive), by its name:
/// `EXPORTAS` aside.
#[test]
fn the_export_directorys_strings_are_link_exes() {
    let dir = scratch("edata-strings");
    // (link.exe wants the forwarded function's name defined, Target.)
    let syms = [Sym("alpha", 1), Sym("beta", 1), Sym("Target", 1)];
    std::fs::write(dir.join("f.obj"), object(&[0xC3], &[], &syms)).unwrap();
    std::fs::write(
        dir.join("f.def"),
        "LIBRARY out.img\nEXPORTS\n    fwd = other.Target\n",
    )
    .unwrap();
    let def = format!("/DEF:{}", input(&dir, "f.def"));
    let image = run_warning(
        &[4197],
        &dir,
        &[
            "/NODEFAULTLIB",
            "/NOENTRY",
            "/DLL",
            "/EXPORT:beta",
            &def,
            "/EXPORT:alpha,EXPORTAS,zz",
            "/EXPORT:alpha",
            "f.obj",
        ],
    )
    .expect("links");
    let (edata, _) = directory(&image, 0);
    let header = at_rva(&image, edata, 40);
    assert_eq!(u32_at(header, 20), 3, "three functions");
    let names = u32_at(header, 24);
    assert_eq!(names, 3);
    let want = b"out.img\0zz\0beta\0fwd\0other.Target\0";
    let strings = at_rva(&image, u32_at(header, 12), want.len());
    assert_eq!(strings, want);
    // The names sorted, and their ordinals: by name, alpha (zz), beta,
    // fwd.
    let (names_at, ordinals_at) = (u32_at(header, 32), u32_at(header, 36));
    let mut sorted = Vec::new();
    for k in 0..names {
        let rva = u32_at(at_rva(&image, names_at + 4 * k, 4), 0);
        let name = at_rva(&image, rva, 4).split(|&b| b == 0).next().unwrap();
        let ordinal = u16_at(at_rva(&image, ordinals_at + 2 * k, 2), 0) + 1;
        sorted.push((String::from_utf8_lossy(name).into_owned(), ordinal));
    }
    let want: Vec<(String, u16)> = [("beta", 2), ("fwd", 3), ("zz", 1)]
        .iter()
        .map(|&(n, o)| (n.to_owned(), o))
        .collect();
    assert_eq!(sorted, want);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/NOIMPLIB` and `/IMPLIB`: the later holds.
#[test]
fn an_import_library_named_after_noimplib_is_written() {
    let dir = scratch("implib-after");
    std::fs::write(dir.join("a.obj"), object(&[0xC3], &[], &[Sym("A0", 1)])).unwrap();
    let library = dir.join("q.lib");
    let named = format!("/IMPLIB:{}", library.display());
    for (options, written) in [
        (["/NOIMPLIB", &named], true),
        ([&named, "/NOIMPLIB"], false),
    ] {
        let base = ["/NODEFAULTLIB", "/NOENTRY", "/DLL", "/EXPORT:A0", "a.obj"];
        run(&dir, &[&base[..], &options].concat()).expect("links");
        assert_eq!(library.exists(), written, "{options:?}");
        let _ = std::fs::remove_file(&library);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// link.exe 14.52's exports, line for line:
/// - The `.def` file's exports come first, then the command line's, then
///   the objects' directives'; the first of a name is kept. A repeat is
///   LNK4197 if it says otherwise: a `.def`'s or the command line's if it
///   differs at all; a directive's (about its object, in order among its
///   other messages) if it gives another ordinal, adds `NONAME` or
///   `PRIVATE`, differs in `DATA`, or names another symbol as written, and
///   for `EXPORTAS` only against a `.def`'s or the command line's.
/// - A forwarder (`x=dll.g`) needs `g` defined (one by ordinal,
///   `dll.#5`, its own name): LNK2001 for each export of the `.def` or the
///   command line whose symbol nothing defines, by export name, about the
///   `.def` or the link, even with `/FORCE:UNRESOLVED`.
/// - An object's first bad export (LNK1161, LNK1119) ends the link.
#[test]
fn exports_are_link_exes() {
    let dir = scratch("export-repeats");
    std::fs::write(dir.join("f.obj"), defining("f")).unwrap();
    let dll = ["/NODEFAULTLIB", "/DLL", "/NOENTRY"];
    let with = |more: &[&str]| -> Vec<String> {
        let words: Vec<&str> = dll.iter().chain(more).copied().collect();
        let mut lines = output_lines(&dir, &words);
        lines.retain(|l| !l.starts_with("   Creating library"));
        lines
    };
    let repeated = |about: &str, name: &str| {
        format!(
            "{about} : warning LNK4197: '{name}' is exported more than once; the first export counts"
        )
    };
    // Directives, against the command line's `gg,@7`: `gg` (no ordinal)
    // agrees; PRIVATE added, EXPORTAS (against the command line's), DATA
    // don't; `gg,` agrees but has an extra delimiter.
    std::fs::write(
        dir.join("g.obj"),
        with_directives(
            "gg",
            "/EXPORT:gg /EXPORT:gg,PRIVATE /EXPORT:gg,EXPORTAS,zz /EXPORT:gg,DATA /EXPORT:gg,",
        ),
    )
    .unwrap();
    let g = "g.obj";
    assert_eq!(
        with(&["/EXPORT:gg,@7", "f.obj", "g.obj"]),
        [
            repeated(g, "gg"),
            repeated(g, "gg"),
            repeated(g, "gg"),
            format!("{g} : warning LNK4051: /EXPORT has a comma too many"),
        ]
    );
    // Among directives: EXPORTAS never; against the first, not the last.
    std::fs::write(
        dir.join("h.obj"),
        with_directives(
            "hh",
            "/EXPORT:hh,@3 /EXPORT:hh,EXPORTAS,zz /EXPORT:hh,@4 /EXPORT:hh,@3 /EXPORT:hh",
        ),
    )
    .unwrap();
    assert_eq!(with(&["f.obj", "h.obj"]), [repeated("h.obj", "hh")]);
    // The .def's first, then the command line's (each against the .def's
    // `f @3`; the command line's about the link). The .def's dropped
    // `f @5` still counts in the ordinals' range: three slots, 3 to 5.
    std::fs::write(dir.join("o.def"), "EXPORTS\n  f @3\n  f @3\n  f @5\n").unwrap();
    let def = format!("/DEF:{}", input(&dir, "o.def"));
    let words = ["/EXPORT:f,@4", &def, "/EXPORT:f,@4", "f.obj"];
    assert_eq!(
        with(&words),
        [
            // (Named as given, its directory too.)
            repeated(&input(&dir, "o.def"), "f"),
            repeated("LINK", "f"),
            repeated("LINK", "f")
        ]
    );
    let all: Vec<&str> = dll.iter().chain(&words).copied().collect();
    let image = run_warning(&[4197], &dir, &all).expect("links");
    let header = at_rva(&image, directory(&image, 0).0, 40);
    assert_eq!((u32_at(header, 16), u32_at(header, 20)), (3, 3));
    // Exports whose symbols nothing defines, by export name.
    std::fs::write(dir.join("mix.def"), "EXPORTS\n  m=other.k\n  c=zz1\n").unwrap();
    let def = format!("/DEF:{}", input(&dir, "mix.def"));
    let lib = input(&dir, "out.lib");
    let unresolved =
        |about: &str, name: &str| format!("{about} : error LNK2001: undefined symbol {name}");
    assert_eq!(
        with(&[
            &def,
            "/EXPORT:d=other.h",
            "/EXPORT:a=yy",
            "/EXPORT:x=other.f",
            "f.obj"
        ]),
        [
            unresolved("LINK", "yy"),
            unresolved("mix.def", "zz1"),
            unresolved("LINK", "h"),
            unresolved("mix.def", "k"),
            format!("{lib} : fatal error LNK1120: 4 undefined symbols"),
        ]
    );
    assert_eq!(
        with(&["/EXPORT:x=other.#5", "/FORCE:UNRESOLVED", "f.obj"]),
        [
            unresolved("LINK", "x"),
            format!("{lib} : fatal error LNK1120: 1 undefined symbols"),
        ]
    );
    // An object's first bad export ends the link.
    std::fs::write(
        dir.join("bad.obj"),
        with_directives("bad", "/EXPORT:bad,BAD /EXPORT:bad,@0"),
    )
    .unwrap();
    assert_eq!(
        with(&["f.obj", "bad.obj"]),
        ["bad.obj : fatal error LNK1161: malformed export"]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// link.exe 14.52's order of messages: each object's invalid directives
/// (LNK4229) and then its symbols' (LNK2005) as it is loaded; then the
/// exports pass, the command line's exports' messages and each object's
/// directives' in the objects' order; then LNK4216 for an export named for
/// the entry point.
#[test]
fn the_exports_messages_come_after_the_objects() {
    let dir = scratch("exports-pass");
    std::fs::write(dir.join("e.obj"), defining("e")).unwrap();
    std::fs::write(
        dir.join("y.obj"),
        with_directives("e", "/EXPORT:y1, /BOGUS1"),
    )
    .unwrap();
    std::fs::write(
        dir.join("z.obj"),
        with_directives("e", "/EXPORT:z1, /BOGUS2"),
    )
    .unwrap();
    std::fs::write(dir.join("y1.obj"), defining("y1")).unwrap();
    std::fs::write(dir.join("z1.obj"), defining("z1")).unwrap();
    let lines = output_lines(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/DLL",
            "/ENTRY:e",
            "/EXPORT:e,",
            "e.obj",
            "y.obj",
            "z.obj",
            "y1.obj",
            "z1.obj",
        ],
    );
    let out = input(&dir, "out.dll");
    let lnk4051 = |about: &str| format!("{about} : warning LNK4051: /EXPORT has a comma too many");
    assert_eq!(
        lines,
        [
            "y.obj : warning LNK4229: skipped a directive this linker doesn't know: '/BOGUS1'"
                .to_owned(),
            "y.obj : error LNK2005: e is also defined in e.obj".to_owned(),
            "z.obj : warning LNK4229: skipped a directive this linker doesn't know: '/BOGUS2'"
                .to_owned(),
            "z.obj : error LNK2005: e is also defined in e.obj".to_owned(),
            lnk4051("LINK"),
            lnk4051("y.obj"),
            lnk4051("z.obj"),
            "LINK : warning LNK4216: the entry point is exported too: e".to_owned(),
            format!(
                "{out} : fatal error LNK1169: no image made, because of the duplicate symbols above"
            ),
        ]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A directive this linker doesn't follow yet says so, and the link goes on;
/// `/CLRNETCORE`'s image says it is a DLL, and is otherwise the same.
#[test]
fn directives_not_followed_are_said() {
    let words = ["/NODEFAULTLIB", "/ENTRY:e", "/SUBSYSTEM:CONSOLE", "e.obj"];
    let dir = scratch("directives-not-followed");
    let object = with_directives("e", "/ICFSECTION:.data");
    std::fs::write(dir.join("e.obj"), object).unwrap();
    assert_eq!(
        output_lines(&dir, &words),
        ["e.obj : warning: '/ICFSECTION:.data' is not supported yet, skipped"]
    );
    let _ = std::fs::remove_dir_all(&dir);
    let dir = scratch("clr-net-core");
    std::fs::write(dir.join("e.obj"), with_directives("e", "/CLRNETCORE")).unwrap();
    let image = run(&dir, &words).unwrap();
    let header = u32_at(&image, 0x3C) as usize;
    assert_eq!(u16_at(&image, header + 22), 0x2022);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The import library is said where link.exe 14.52's exports pass ends
/// (before the layout's warnings). It isn't written by a link that fails,
/// though link.exe writes it if what ends the link is its unresolved symbols
/// (LNK1120) or those defined twice (LNK1169). An export's unresolved symbol
/// ends the link before LNK4216. A `.def` file
/// that can't be read is LNK1104, in the exports pass, after the objects'
/// own messages.
#[test]
fn the_import_library_is_written_where_the_exports_pass_ends() {
    let dir = scratch("creating-library");
    std::fs::write(dir.join("e.obj"), defining("e")).unwrap();
    std::fs::write(dir.join("e2.obj"), defining("e")).unwrap();
    let out = input(&dir, "out.dll");
    let lib = input(&dir, "out.lib");
    let exp = input(&dir, "out.exp");
    let creating = format!("   Creating library {lib} and object {exp}");
    let lnk4216 = "LINK : warning LNK4216: the entry point is exported too: e".to_owned();
    let base = ["/NODEFAULTLIB", "/DLL", "/ENTRY:e", "/EXPORT:e", "e.obj"];
    let lines = |more: &[&str]| {
        let _ = std::fs::remove_file(dir.join("out.lib"));
        let _ = std::fs::remove_file(dir.join("out.exp"));
        let words: Vec<&str> = base.iter().chain(more).copied().collect();
        let lines = output_lines(&dir, &words);
        let written = (dir.join("out.lib").exists(), dir.join("out.exp").exists());
        (lines, written)
    };
    assert_eq!(
        lines(&["/SECTION:.zzz,R"]),
        (
            vec![
                lnk4216.clone(),
                creating,
                "LINK : warning LNK4039: /SECTION names '.zzz', which the image doesn't have"
                    .to_owned(),
            ],
            (true, true)
        )
    );
    assert_eq!(
        lines(&["/INCLUDE:nope"]),
        (
            vec![
                lnk4216.clone(),
                "LINK : error LNK2001: undefined symbol nope".to_owned(),
                format!("{out} : fatal error LNK1120: 1 undefined symbols"),
            ],
            (false, false)
        )
    );
    assert_eq!(
        lines(&["e2.obj"]),
        (
            vec![
                "e2.obj : error LNK2005: e is also defined in e.obj".to_owned(),
                lnk4216.clone(),
                format!(
                    "{out} : fatal error LNK1169: no image made, because of the duplicate symbols above"
                ),
            ],
            (false, false)
        )
    );
    assert_eq!(
        lines(&["/EXPORT:nope2", "/INCLUDE:nope"]),
        (
            vec![
                "LINK : error LNK2001: undefined symbol nope2".to_owned(),
                format!("{lib} : fatal error LNK1120: 1 undefined symbols"),
            ],
            (false, false)
        )
    );
    let def = input(&dir, "missing.def");
    assert_eq!(
        lines(&["e2.obj", &format!("/DEF:{def}")]),
        (
            vec![
                "e2.obj : error LNK2005: e is also defined in e.obj".to_owned(),
                format!("LINK : fatal error LNK1104: cannot open file '{def}'"),
            ],
            (false, false)
        )
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A `/DEF` makes the export directory, the import library and the export
/// object though it exports nothing (its tables' addresses 0), on every
/// machine; and in its `EXPORTS`, only a statement written in capitals
/// (not `DATA`, `CODE`...) ends the list: `Data DATA` exports `Data`. (As
/// link.exe 14.52.)
#[test]
fn a_def_file_makes_exports_even_of_nothing() {
    let dir = scratch("def-empty");
    for machine in [0x14Cu16, 0x8664] {
        let c = |n: &'static str| if machine == 0x14C { n } else { &n[1..] };
        let o = coff_for(
            machine,
            &[code(&[0xC3], &[], false), x86_data(&[0; 4], 4, &[])],
            &[
                feat(1),
                Symbol(c("_Plain"), 0, 1, 0x20, 2),
                Symbol(c("_Data"), 0, 2, 0, 2),
            ],
        );
        let obj = format!("a{machine:x}.obj");
        std::fs::write(dir.join(&obj), o).unwrap();
        std::fs::write(dir.join("empty.def"), "LIBRARY\nEXPORTS\n").unwrap();
        let def = format!("/DEF:{}", input(&dir, "empty.def"));
        let image = run(&dir, &["/BREPRO", "/DLL", "/NOENTRY", &def, &obj]).expect("links");
        let opt = optional_header(&image);
        let directories = if machine == 0x14C { 96 } else { 112 };
        let (edata, size) = (
            u32_at(&image, opt + directories),
            u32_at(&image, opt + directories + 4),
        );
        assert_eq!(size, 0x28 + 8, "{machine:x}: the directory and out.img");
        let header = at_rva(&image, edata, 40);
        assert_eq!(&header[20..40], [0; 20], "{machine:x}: no tables");
        assert!(dir.join("out.lib").exists() && dir.join("out.exp").exists());
        std::fs::write(dir.join("data.def"), "EXPORTS\n  Data DATA\n  Plain\n").unwrap();
        let def = format!("/DEF:{}", input(&dir, "data.def"));
        let image = run(&dir, &["/BREPRO", "/DLL", "/NOENTRY", &def, &obj]).expect("links");
        let header = at_rva(&image, u32_at(&image, opt + directories), 40);
        assert_eq!(u32_at(header, 24), 2, "{machine:x}: Data and Plain");
        let _ = std::fs::remove_file(dir.join("out.lib"));
        let _ = std::fs::remove_file(dir.join("out.exp"));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// How link.exe 14.52's exports pass ends a link (no file is left by one that
/// fails, though link.exe leaves an empty image or the import library):
/// - A fatal error there: an export unresolved, an ordinal given twice
///   (LNK1121), a `.def` file it can't read or parse. /FORCE:UNRESOLVED
///   doesn't let an export's unresolved symbol through.
/// - An export whose symbol has an `@` (decorated) is the export object's
///   reference: unresolved, it is said after the objects', about the
///   `.exp`, with a hint of the name undecorated if that is defined;
///   /FORCE:UNRESOLVED exports it with no address.
/// - The `.def` file's `NAME` or `LIBRARY`, unlike the image's name, is
///   LNK4070 after the line about the import library.
#[test]
fn the_exports_pass_ends_the_link_as_link_exes() {
    let dir = scratch("exports-pass-ends");
    std::fs::write(dir.join("e.obj"), defining("e")).unwrap();
    std::fs::write(dir.join("f.obj"), defining("f")).unwrap();
    let out = input(&dir, "out.dll");
    let lib = input(&dir, "out.lib");
    let exp = input(&dir, "out.exp");
    let creating = format!("   Creating library {lib} and object {exp}");
    let def = input(&dir, "x.def");
    let base = ["/NODEFAULTLIB", "/DLL", "/NOENTRY", "e.obj", "f.obj"];
    // The lines, the image's size (if any) and whether the import library
    // was written.
    let lines = |more: &[&str], text: Option<&str>| {
        for f in ["out.dll", "out.lib", "out.exp"] {
            let _ = std::fs::remove_file(dir.join(f));
        }
        let mut words: Vec<&str> = base.iter().chain(more).copied().collect();
        let def_word = format!("/DEF:{def}");
        if let Some(t) = text {
            std::fs::write(dir.join("x.def"), t).unwrap();
            words.push(&def_word);
        }
        let lines = output_lines(&dir, &words);
        let image = std::fs::metadata(dir.join("out.dll")).ok().map(|m| m.len());
        (lines, image, dir.join("out.lib").exists())
    };
    assert_eq!(
        lines(&["/EXPORT:e,@3", "/EXPORT:f,@3"], None),
        (
            vec!["LINK : fatal error LNK1121: two exports have ordinal 3".to_owned(),],
            None,
            false
        )
    );
    assert_eq!(
        lines(&[], Some("EXPORTS\n e @4\n f @4\n")),
        (
            vec![format!(
                "{def} : fatal error LNK1121: two exports have ordinal 4"
            ),],
            None,
            false
        )
    );
    assert_eq!(
        lines(&["/FORCE:UNRESOLVED", "/EXPORT:nope"], None),
        (
            vec![
                "LINK : error LNK2001: undefined symbol nope".to_owned(),
                format!("{lib} : fatal error LNK1120: 1 undefined symbols"),
            ],
            None,
            false
        )
    );
    assert_eq!(
        lines(&[], Some("EXPORTS\n e @0\n")),
        (
            vec![format!(
                "{def}(2) : fatal error LNK1119: not an export ordinal: '0'"
            )],
            None,
            false
        )
    );
    let hint = "  Defined symbols with similar names:".to_owned();
    assert_eq!(
        lines(&["/EXPORT:f@8"], Some("EXPORTS\n e@4\n _e@4\n")),
        (
            vec![
                "out.exp : error LNK2001: undefined symbol _e@4".to_owned(),
                "out.exp : error LNK2001: undefined symbol e@4".to_owned(),
                hint.clone(),
                "    e".to_owned(),
                "out.exp : error LNK2001: undefined symbol f@8".to_owned(),
                hint.clone(),
                "    f".to_owned(),
                format!("{out} : fatal error LNK1120: 3 undefined symbols"),
            ],
            None,
            false
        )
    );
    let (forced, image, _) = lines(&["/FORCE:UNRESOLVED", "/EXPORT:e@4"], None);
    assert_eq!(
        forced,
        [
            creating.clone(),
            "out.exp : error LNK2001: undefined symbol e@4".to_owned(),
            hint.clone(),
            "    e".to_owned(),
            format!(
                "{out} : warning LNK4088: the image is made in spite of the errors, as /FORCE asks; it may not work"
            ),
        ]
    );
    assert!(image.is_some_and(|n| n > 0));
    assert_eq!(
        lines(&[], Some("NAME other\nEXPORTS\n e\n")).0,
        [
            creating.clone(),
            format!(
                "out.exp : warning LNK4070: the export file was made for other.exe, but the output is '{out}'; its /OUT is not followed"
            ),
        ]
    );
    assert_eq!(
        lines(&[], Some("LIBRARY OUT.DLL\nEXPORTS\n e\n")).0,
        [creating]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A `.def` file with no exports still makes link.exe's export table (no
/// address table: `AddressOfFunctions` 0), import library and export
/// object.
#[test]
fn an_empty_def_file_makes_an_empty_export_table() {
    let dir = scratch("empty-def");
    std::fs::write(dir.join("e.obj"), defining("e")).unwrap();
    std::fs::write(dir.join("x.def"), "; nothing\n").unwrap();
    let def = format!("/DEF:{}", input(&dir, "x.def"));
    let image = run(&dir, &["/NODEFAULTLIB", "/DLL", "/NOENTRY", &def, "e.obj"]).unwrap();
    let (rva, size) = directory(&image, 0);
    assert!(rva != 0 && size >= 40);
    let d = at_rva(&image, rva, 40);
    assert_eq!(u32_at(d, 20), 0, "NumberOfFunctions");
    assert_eq!(u32_at(d, 28), 0, "AddressOfFunctions");
    assert!(dir.join("out.lib").exists() && dir.join("out.exp").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// An export object of more relocations than a section's header counts
/// (two for each export by name, four for the directory): the header says
/// so, and a first relocation counts them, itself too.
#[test]
fn an_export_object_of_many_relocations_counts_them() {
    let dir = scratch("many-exports");
    std::fs::write(dir.join("f.obj"), defining("f")).unwrap();
    for (exports, overflow) in [(32_765usize, false), (32_766, true), (40_000, true)] {
        let def: String = (0..exports).map(|i| format!(" e{i:05}=f\n")).collect();
        let name = format!("x{exports}.def");
        std::fs::write(dir.join(&name), format!("EXPORTS\n{def}")).unwrap();
        let option = format!("/DEF:{}", input(&dir, &name));
        let words = ["/NODEFAULTLIB", "/DLL", "/NOENTRY", &option, "f.obj"];
        run(&dir, &words).expect("links");
        let exp = std::fs::read(dir.join("out.exp")).unwrap();
        // .edata's header, the first.
        let (relocations, characteristics) =
            (u32_at(&exp, 20 + 24) as usize, u32_at(&exp, 20 + 36));
        let count = usize::from(u16_at(&exp, 20 + 32));
        assert_eq!(characteristics & 0x0100_0000 != 0, overflow, "{exports}");
        let real = 2 * exports + 4;
        if overflow {
            assert_eq!(count, 0xFFFF);
            assert_eq!(u32_at(&exp, relocations) as usize, real + 1);
        } else {
            assert_eq!(count, real);
        }
        // What follows them starts where they end: .debug$S.
        let after = relocations + 10 * (real + usize::from(overflow));
        assert_eq!(u32_at(&exp, 20 + 40 + 20) as usize, after, "{exports}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The exports the command line names are looked up once the libraries gave
/// what the objects want: among the objects' definitions and the libraries'
/// names, as given, then as the undecorated name of one symbol. A
/// forwarder's function is only looked up, its member not loaded; an
/// alternate name isn't a definition; and what a member loaded for an
/// export exports itself is too late.
#[test]
fn exports_are_looked_up_in_objects_and_libraries() {
    let dir = scratch("export-lookup");
    std::fs::write(dir.join("main.obj"), defining("main")).unwrap();
    std::fs::write(dir.join("int.obj"), defining("?f@@YAHH@Z")).unwrap();
    let members = [
        ("void.obj", defining("?f@@YAHXZ"), &["?f@@YAHXZ"][..]),
        ("g1.obj", defining("?g@@YAHXZ"), &["?g@@YAHXZ"]),
        ("g2.obj", defining("g"), &["g"]),
        ("more.obj", with_directives("more", "/export:g"), &["more"]),
    ];
    std::fs::write(dir.join("l.lib"), archive(&members)).unwrap();
    let link = |words: &[&str]| {
        let base = ["/NODEFAULTLIB", "/DLL", "/NOENTRY", "/OPT:NOREF", "/MAP"];
        let (image, _) = run_with_warnings(&dir, &[&base[..], words, &["l.lib"]].concat());
        assert!(image.is_ok(), "{words:?}: {image:?}");
        std::fs::read_to_string(dir.join("out.map")).unwrap()
    };
    let has = |map: &str, name: &str| {
        map.lines()
            .any(|l| l.split_whitespace().nth(1) == Some(name))
    };
    let map = link(&["main.obj", "/EXPORT:f"]);
    assert!(has(&map, "?f@@YAHXZ"), "{map}");
    let map = link(&["main.obj", "/EXPORT:g"]);
    assert!(has(&map, "g") && !has(&map, "?g@@YAHXZ"), "{map}");
    let map = link(&["main.obj", "/EXPORT:h=other.f"]);
    assert!(has(&map, "?h@@YAHXZ") && !has(&map, "?f@@YAHXZ"), "{map}");
    let map = link(&["main.obj", "/EXPORT:more"]);
    assert!(has(&map, "more") && !has(&map, "g"), "{map}");

    let failed = |words: &[&str]| {
        let base = ["/NODEFAULTLIB", "/DLL", "/NOENTRY"];
        let lines = output_lines(&dir, &[&base[..], words, &["l.lib"]].concat());
        lines[..lines.len() - 1].to_vec()
    };
    let lines = failed(&["main.obj", "int.obj", "/EXPORT:f"]);
    let expected = [
        "LINK : warning LNK4022: more than one symbol could be 'f'",
        "LINK : warning LNK4002: \"int __cdecl f(int)\" (?f@@YAHH@Z) defined in ",
        "LINK : warning LNK4002: \"int __cdecl f(void)\" (?f@@YAHXZ) defined in ",
        "LINK : error LNK2001: undefined symbol f",
    ];
    assert_eq!(lines.len(), expected.len(), "{lines:?}");
    for (line, start) in lines.iter().zip(expected) {
        assert!(line.starts_with(start), "{lines:?}");
    }
    assert!(lines[1].ends_with("int.obj") && lines[2].ends_with("l.lib"));
    assert_eq!(
        failed(&["main.obj", "/ALTERNATENAME:a=main", "/EXPORT:a"]),
        ["LINK : error LNK2001: undefined symbol a"]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Exporting a deleting destructor is LNK4102, by the name it is exported
/// under.
#[test]
fn an_exported_deleting_destructor_is_warned_of() {
    let dir = scratch("export-deleting-destructor");
    let name = "??_GV@@UEAAPEAXI@Z";
    std::fs::write(dir.join("v.obj"), defining(name)).unwrap();
    let link = |export: &str| {
        let option = format!("/EXPORT:{export}");
        let lines = output_lines(
            &dir,
            &["/NODEFAULTLIB", "/DLL", "/NOENTRY", "v.obj", &option],
        );
        lines
            .into_iter()
            .filter(|l| l.contains("LNK"))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        link(name),
        [
            "LINK : warning LNK4102: 'public: virtual void * __ptr64 __cdecl V::`scalar deleting destructor'(unsigned int) __ptr64' is a deleting destructor: exporting it can make callers free memory from the wrong heap"
        ]
    );
    assert!(link(&format!("d={name}")).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

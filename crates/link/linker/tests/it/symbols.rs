//! Which definition a name has, and which library members a link loads.

use turbonop_linker::{args, config, link};

use crate::common::{
    Section, Sym, Symbol, Typed, archive, at_rva, code, coff, defining, import, input,
    link_outcome, object, object_typed, optional_header, output_lines, rel32, run, run_warning,
    run_with_warnings, said, scratch, sections, started, taking, text_rva, thin_archive, u16_at,
    u32_at, weak_alias, with_directives, write_all,
};

/// `/FAILIFMISMATCH` (an object's directive): the first value a key is
/// given, in the order the files load, is what the others must match;
/// each file that doesn't is LNK2038, and the link ends with LNK1319. The
/// same value again is fine; on the command line the option is ignored.
/// (As link.exe 14.52 does.)
#[test]
fn failifmismatch_values_must_match() {
    let dir = scratch("failifmismatch");
    let write =
        |file: &str, name, d| std::fs::write(dir.join(file), with_directives(name, d)).unwrap();
    write(
        "main.obj",
        "main",
        " /FAILIFMISMATCH:Key=One /FAILIFMISMATCH:Other=X",
    );
    write("a.obj", "a", " /FAILIFMISMATCH:Key=One");
    write("b.obj", "b", " /FAILIFMISMATCH:Key=Two");
    write("d.obj", "d", " /FAILIFMISMATCH:Other=Y");
    let base = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "main.obj",
    ];
    let link = |more: &[&str]| {
        let mut words = base.to_vec();
        words.extend_from_slice(more);
        run_with_warnings(&dir, &words)
    };
    assert!(link(&["a.obj"]).0.is_ok(), "the same value");
    assert_eq!(link(&["a.obj", "b.obj"]).0.err(), Some(vec![2038, 1319]));
    assert_eq!(
        link(&["a.obj", "d.obj", "b.obj"]).0.err(),
        Some(vec![2038, 2038, 1319])
    );
    // (On the command line: ignored, LNK4044, as config's tests check.)
    assert!(link(&["/FAILIFMISMATCH:Key=Three", "a.obj"]).0.is_ok());
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/DISALLOWLIB` (an object's directive): a default library the link
/// uses anyway is a warning (LNK4098), once, whether its members are
/// loaded or not; a library named on the command line isn't one. (As
/// link.exe 14.52 does.)
#[test]
fn a_disallowed_default_library_is_a_warning() {
    let dir = scratch("disallowlib");
    std::fs::write(
        dir.join("main.obj"),
        with_directives("main", " /DEFAULTLIB:x.lib"),
    )
    .unwrap();
    std::fs::write(dir.join("e.obj"), with_directives("e", " /DISALLOWLIB:X")).unwrap();
    std::fs::write(
        dir.join("e2.obj"),
        with_directives("e2", " /DISALLOWLIB:x.lib"),
    )
    .unwrap();
    std::fs::write(dir.join("plain.obj"), defining("main")).unwrap();
    std::fs::write(
        dir.join("x.lib"),
        archive(&[("x.obj", defining("x"), &["x"])]),
    )
    .unwrap();
    let libpath = format!("/LIBPATH:{}", dir.display());
    let link = |files: &[&str]| {
        let mut words = vec!["/ENTRY:main", "/SUBSYSTEM:CONSOLE", libpath.as_str()];
        words.extend_from_slice(files);
        run_with_warnings(&dir, &words)
    };
    for files in [
        &["main.obj", "e.obj"][..],
        &["e.obj", "main.obj"],
        &["main.obj", "e.obj", "e2.obj"],
    ] {
        let (image, warnings) = link(files);
        assert!(image.is_ok(), "{files:?}");
        assert_eq!(warnings, [4098], "{files:?}");
    }
    let (image, warnings) = link(&["plain.obj", "e.obj", "x.lib"]);
    assert!(image.is_ok());
    assert!(warnings.is_empty(), "a command line library: {warnings:?}");
    // (`/IGNORE:4098`: not reported.)
    let (image, warnings) = link(&["/IGNORE:4098", "main.obj", "e.obj"]);
    assert!(image.is_ok());
    assert!(warnings.is_empty(), "ignored: {warnings:?}");
    // (`/WX`: the warning an error, LNK1218, no image; `/WX:` naming
    // another, or the warning ignored: linked.)
    let (image, warnings) = link(&["/WX", "main.obj", "e.obj"]);
    assert_eq!(image.err(), Some(vec![1218]));
    assert_eq!(warnings, [4098]);
    assert!(!dir.join("out.img").exists(), "no image left");
    assert!(link(&["/WX:4099", "main.obj", "e.obj"]).0.is_ok());
    assert!(link(&["/WX", "/WX:NO", "main.obj", "e.obj"]).0.is_ok());
    let (image, warnings) = link(&["/WX", "/IGNORE:4098", "main.obj", "e.obj"]);
    assert!(image.is_ok());
    assert!(warnings.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/DEFAULTLIB:a.lib` (an option or an object's directive) is a library
/// of that file name the command line gives, by any path, before or after
/// the object: no other a.lib searched for. (As link.exe 14.52 and lld
/// do.) Only y\a.lib, on the library path, defines `from_y`.
#[test]
fn a_default_library_is_an_input_of_its_file_name() {
    let dir = scratch("defaultlib-file-name");
    for sub in ["x", "y"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    std::fs::write(
        dir.join("main.obj"),
        object(
            &[0xE8, 0, 0, 0, 0, 0xC3],
            &[(1, 1, 4)],
            &[Sym("main", 1), Sym("from_y", 0)],
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("d.obj"),
        with_directives("d", " /DEFAULTLIB:a.lib"),
    )
    .unwrap();
    std::fs::write(
        dir.join("x").join("a.lib"),
        archive(&[("xa.obj", defining("from_x"), &["from_x"])]),
    )
    .unwrap();
    std::fs::write(
        dir.join("y").join("a.lib"),
        archive(&[("ya.obj", defining("from_y"), &["from_y"])]),
    )
    .unwrap();
    let libpath = format!("/LIBPATH:{}", dir.join("y").display());
    let link = |files: &[&str]| {
        let mut words = vec![
            "/NODEFAULTLIB:libcmt",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            libpath.as_str(),
        ];
        words.extend_from_slice(files);
        run(&dir, &words)
    };
    assert!(link(&["main.obj", "d.obj"]).is_ok(), "y\\a.lib searched");
    for files in [
        &["main.obj", "d.obj", "x/a.lib"][..],
        &["x/a.lib", "main.obj", "d.obj"],
        &["main.obj", "x/a.lib", "/DEFAULTLIB:a.lib"],
        &["main.obj", "x/a.lib", "/DEFAULTLIB:a"],
    ] {
        let codes = link(files).expect_err("from_y unresolved");
        assert!(codes.contains(&2019), "{files:?}: {codes:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Default libraries as link.exe 14.52 searches them: the command line's
/// before the objects', each opened only when the search comes to it with a
/// name still undefined (a missing one, or a file that isn't a library, is
/// nothing until then, and the link ends at the first), and none a
/// `/NODEFAULTLIB` rules out, though a later object says so.
#[test]
fn default_libraries_are_searched_as_link_exe_does() {
    let dir = scratch("default-libraries");
    let directives: [(&str, &str); 8] = [
        ("a", " /DEFAULTLIB:liba"),
        ("b", " /DEFAULTLIB:libb"),
        ("b_none", " /DEFAULTLIB:libb /DEFAULTLIB:none"),
        ("none_b", " /DEFAULTLIB:none /DEFAULTLIB:libb"),
        ("not", " /DEFAULTLIB:notone"),
        ("no_a", " /NODEFAULTLIB:liba"),
        ("no", " /NODEFAULTLIB"),
        ("dis", " /DISALLOWLIB:none"),
    ];
    for (name, said) in directives {
        std::fs::write(dir.join(format!("{name}.obj")), with_directives(name, said)).unwrap();
    }
    // (`x`, told apart by what it returns.)
    let x = |byte: u8| object(&[0xB0, byte, 0xC3], &[], &[Sym("x", 1)]);
    write_all(
        &dir,
        &[
            ("start.obj", taking(&["x"])),
            ("nothing.obj", defining("start")),
            ("liba.lib", archive(&[("xa.obj", x(b'a'), &["x"])])),
            ("libb.lib", archive(&[("xb.obj", x(b'b'), &["x"])])),
            ("notone.lib", b"not a library".to_vec()),
        ],
    );
    let at = format!("/LIBPATH:{}", dir.display());
    // Which library's `x` the image has, or the errors.
    let link = |words: &[&str]| -> Result<char, Vec<u32>> {
        let mut all = vec!["/ENTRY:start", "/SUBSYSTEM:CONSOLE", at.as_str()];
        all.extend_from_slice(words);
        let image = run_warning(&[4098], &dir, &all)?;
        let has = |byte| image.windows(3).any(|w| w == [0xB0, byte, 0xC3]);
        Ok(match (has(b'a'), has(b'b')) {
            (true, false) => 'a',
            (false, true) => 'b',
            (false, false) => '-',
            (true, true) => '2',
        })
    };
    // (In another case than the object's, where a file's name allows it.)
    let libb = if cfg!(windows) {
        "/DEFAULTLIB:LIBB.lib"
    } else {
        "/DEFAULTLIB:libb.lib"
    };
    for (words, want) in [
        // The command line's first, though an object names another.
        (&["start.obj", "b.obj", "/DEFAULTLIB:liba"][..], Ok('a')),
        (&["start.obj", "a.obj", "b.obj", libb], Ok('b')),
        (&["start.obj", "a.obj", "b.obj"], Ok('a')),
        // A missing one: only if it is come to.
        (&["nothing.obj", "none_b.obj"], Ok('-')),
        (&["nothing.obj", "/DEFAULTLIB:none"], Ok('-')),
        (&["nothing.obj", "not.obj"], Ok('-')),
        (&["start.obj", "b_none.obj"], Ok('b')),
        (&["start.obj", "none_b.obj"], Err(vec![1104])),
        (&["start.obj", "b.obj", "/DEFAULTLIB:none"], Err(vec![1104])),
        (&["start.obj", "not.obj"], Err(vec![1136])),
        (&["start.obj", "b_none.obj", "/INCLUDE:y"], Err(vec![1104])),
        // (But one disallowed before it is named is opened there.)
        (&["start.obj", "dis.obj", "b_none.obj"], Err(vec![1104])),
        (&["start.obj", "b_none.obj", "dis.obj"], Ok('b')),
        // Ruled out, before or after it is named.
        (&["start.obj", "a.obj", "no_a.obj", "b.obj"], Ok('b')),
        (&["start.obj", "no_a.obj", "a.obj", "b.obj"], Ok('b')),
        (
            &["start.obj", "no_a.obj", "b.obj", "/DEFAULTLIB:liba"],
            Ok('b'),
        ),
        (&["start.obj", "a.obj", "no.obj"], Err(vec![2019, 1120])),
        (
            &["start.obj", "none_b.obj", "no.obj"],
            Err(vec![2019, 1120]),
        ),
        // An input that can't be opened ends the link: the first alone.
        (
            &["m1.obj", "start.obj", "m2.obj", "none_b.obj"],
            Err(vec![1181]),
        ),
    ] {
        assert_eq!(link(words), want, "{words:?}");
    }
    let missing = link_outcome(
        &dir,
        &[
            "/ENTRY:start",
            "/SUBSYSTEM:CONSOLE",
            "start.obj",
            "none_b.obj",
        ]
        .map(str::to_owned),
    );
    assert_eq!(
        missing.diagnostics[0].line(),
        "LINK : fatal error LNK1104: cannot open file 'none.lib'"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A thin library's members are read from their files (named against the
/// library's directory): its link is the regular library's, and so with
/// `/WHOLEARCHIVE`; a member's file gone is LNK1181.
#[test]
fn a_thin_library_links_as_its_members() {
    let dir = scratch("thin");
    std::fs::create_dir_all(dir.join("o")).unwrap();
    std::fs::create_dir_all(dir.join("l")).unwrap();
    // `main` calls f and g; h is defined but not wanted.
    let main = object(
        &[0xE8, 0, 0, 0, 0, 0xE8, 0, 0, 0, 0, 0xC3],
        &[(1, 1, 4), (6, 2, 4)],
        &[Sym("main", 1), Sym("f", 0), Sym("g", 0)],
    );
    std::fs::write(dir.join("main.obj"), main).unwrap();
    let h = object(&[0x90, 0xC3], &[], &[Sym("h", 1)]);
    let files = [("f", defining("f")), ("g", defining("g")), ("h", h)];
    for (n, data) in &files {
        std::fs::write(dir.join(format!("o/{n}.obj")), data).unwrap();
    }
    let members: [(&str, &[&str]); 3] = [
        ("../o/f.obj", &["f"]),
        ("../o/g.obj", &["g"]),
        ("../o/h.obj", &["h"]),
    ];
    std::fs::write(
        dir.join("l/thin.lib"),
        thin_archive(&dir, "l/thin.lib", &members),
    )
    .unwrap();
    let regular: Vec<(&str, Vec<u8>, &[&str])> = files
        .iter()
        .zip(&members)
        .map(|((_, data), (name, defined))| (*name, data.clone(), *defined))
        .collect();
    std::fs::write(dir.join("regular.lib"), archive(&regular)).unwrap();
    let words = |lib: &'static str, whole: bool| {
        let mut w = vec![
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/Brepro",
        ];
        if whole {
            w.push("/WHOLEARCHIVE");
        }
        w.extend(["main.obj", lib]);
        w
    };
    for whole in [false, true] {
        let thin = run(&dir, &words("l/thin.lib", whole)).expect("the thin library links");
        let regular = run(&dir, &words("regular.lib", whole)).expect("the regular one links");
        assert_eq!(thin, regular, "/WHOLEARCHIVE {whole}");
    }
    assert_ne!(
        run(&dir, &words("l/thin.lib", false)).unwrap(),
        run(&dir, &words("l/thin.lib", true)).unwrap(),
        "h only with /WHOLEARCHIVE"
    );
    // (Inputs are mapped for the process's life: a library of its own, its
    // member's file never read before.)
    std::fs::write(dir.join("o/gone.obj"), defining("g")).unwrap();
    let gone: [(&str, &[&str]); 2] = [("../o/f.obj", &["f"]), ("../o/gone.obj", &["g"])];
    std::fs::write(
        dir.join("l/gone.lib"),
        thin_archive(&dir, "l/gone.lib", &gone),
    )
    .unwrap();
    std::fs::remove_file(dir.join("o/gone.obj")).unwrap();
    assert_eq!(run(&dir, &words("l/gone.lib", false)), Err(vec![1181]));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A weak external that is an alias (`IMAGE_WEAK_EXTERN_SEARCH_ALIAS`,
/// clang-cl's `??_E` destructors) has no library searched for its name,
/// even where another object refers to the name plainly: link.exe takes
/// the default, and the member that defines the name (and the default, as
/// Chromium's do) isn't loaded.
#[test]
fn an_alias_weak_external_searches_no_library() {
    let dir = scratch("weak-alias");
    std::fs::write(dir.join("main.obj"), weak_alias(3)).unwrap();
    // `other` refers to alias plainly.
    let other = object(
        &[0xE8, 0, 0, 0, 0, 0xC3],
        &[(1, 1, 4)],
        &[Sym("other", 1), Sym("alias", 0)],
    );
    std::fs::write(dir.join("other.obj"), other).unwrap();
    let m = object(&[0xC3, 0xC3], &[], &[Sym("alias", 1), Sym("target", 1)]);
    std::fs::write(
        dir.join("m.lib"),
        archive(&[("m.obj", m, &["alias", "target"])]),
    )
    .unwrap();
    let options = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/Brepro",
    ];
    let link = |inputs: &[&'static str]| {
        let mut w = options.to_vec();
        w.extend(inputs);
        run(&dir, &w)
    };
    let alone = link(&["main.obj"]).expect("the default is taken");
    assert_eq!(link(&["main.obj", "m.lib"]), Ok(alone));
    for inputs in [
        ["/INCLUDE:other", "main.obj", "other.obj", "m.lib"],
        ["/INCLUDE:other", "other.obj", "main.obj", "m.lib"],
    ] {
        assert!(link(&inputs).is_ok(), "{inputs:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A label past the last of its section's data is in that section, as
/// link.exe 14.52 has it: its SECTION and SECREL are the section's number
/// and its size.
#[test]
fn a_label_at_its_sections_end_is_in_it() {
    let dir = scratch("end-label");
    let plain = |name, characteristics, data, relocations| Section {
        name,
        characteristics,
        data,
        relocations,
        comdat: None,
    };
    let object = coff(
        &[
            code(&[0xC3], &[], false),
            plain(".data", 0xC050_0040, vec![0x11; 100], vec![]),
            plain(
                ".rdata",
                0x4050_0040,
                vec![0; 8],
                vec![(0, 7, 0x0A), (4, 7, 0x0B)],
            ),
        ],
        &[Symbol("main", 0, 1, 0x20, 2), Symbol("tail", 100, 2, 0, 2)],
    );
    std::fs::write(dir.join("a.obj"), object).unwrap();
    let image = run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "a.obj",
        ],
    )
    .expect("links");
    let all = sections(&image);
    let data = all.iter().position(|s| s.0 == ".data").unwrap();
    let rdata = all.iter().find(|s| s.0 == ".rdata").unwrap();
    let field = at_rva(&image, rdata.2, 8);
    assert_eq!(usize::from(u16_at(field, 0)), data + 1);
    assert_eq!(u32_at(field, 4), 100);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Where each of the code's first `n` references (`lea rax, [x]`) goes.
fn references(image: &[u8], n: usize) -> Vec<u32> {
    let rva = text_rva(image);
    let code = at_rva(image, rva, 7 * n);
    (0..n).map(|i| rel32(code, rva, 7 * i + 3)).collect()
}

/// A COMDAT of `fill`, led by `a`, with `others` in it (4 bytes on).
fn comdat_of(selection: u8, size: usize, fill: u8, others: &[&'static str]) -> Vec<u8> {
    let section = Section {
        name: ".rdata$a",
        characteristics: 0x4030_0040,
        data: vec![fill; size],
        relocations: Vec::new(),
        comdat: Some((selection, 0)),
    };
    let symbols: Vec<Symbol> = [Symbol("a", 0, 1, 0, 2)]
        .into_iter()
        .chain(others.iter().map(|&n| Symbol(n, 4, 1, 0, 2)))
        .collect();
    coff(&[section], &symbols)
}

/// Copies of a COMDAT as link.exe 14.52 takes them: the earlier one's
/// selection decides, and its other symbols are definitions in each copy.
#[test]
fn copies_of_a_comdat_are_link_exes() {
    let dir = scratch("comdat-copies");
    write_all(
        &dir,
        &[
            ("a.obj", taking(&["a"])),
            ("ab.obj", taking(&["a", "b"])),
            ("any.obj", comdat_of(2, 8, 1, &[])),
            ("anyb.obj", comdat_of(2, 8, 2, &["b"])),
            ("anyb2.obj", comdat_of(2, 8, 3, &["b"])),
            ("largest.obj", comdat_of(6, 4, 4, &[])),
            ("nodup.obj", comdat_of(1, 8, 5, &[])),
            ("newest.obj", comdat_of(7, 8, 6, &[])),
            ("newest2.obj", comdat_of(7, 8, 7, &[])),
        ],
    );
    // LARGEST after ANY replaces it, though smaller.
    let (codes, image) = started(&dir, &["a.obj", "any.obj", "largest.obj"]);
    assert_eq!(codes, []);
    let image = image.expect("links");
    assert_eq!(at_rva(&image, references(&image, 1)[0], 4), [4; 4]);
    // Another selection is a duplicate; two NEWESTs are invalid.
    assert_eq!(
        started(&dir, &["a.obj", "any.obj", "nodup.obj"]).0,
        [2005, 1169]
    );
    assert_eq!(
        started(&dir, &["a.obj", "newest.obj", "newest2.obj"]).0,
        [1163]
    );
    assert_eq!(started(&dir, &["a.obj", "newest.obj"]).0, []);
    // Another symbol of two copies is a duplicate; of only the one dropped,
    // defined, at the image's base.
    assert_eq!(
        started(&dir, &["ab.obj", "anyb.obj", "anyb2.obj"]).0,
        [2005, 1169]
    );
    let (codes, image) = started(&dir, &["ab.obj", "any.obj", "anyb.obj"]);
    assert_eq!(codes, []);
    let image = image.expect("links");
    let [a, b] = references(&image, 2)[..] else {
        unreachable!()
    };
    assert_eq!(at_rva(&image, a, 8), [1; 8]);
    assert_eq!(b, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A symbol of a section associated with a COMDAT dropped: a definition, at
/// the image's base, and the section isn't in the image.
#[test]
fn symbols_associated_with_a_dropped_comdat_are_the_image_base() {
    let dir = scratch("dropped-associate");
    let pair = |fill: u8, b: bool| {
        let data = |name, selection| Section {
            name,
            characteristics: 0x4030_0040,
            data: vec![fill; 8],
            relocations: Vec::new(),
            comdat: Some(selection),
        };
        let mut symbols = vec![Symbol("a", 0, 1, 0, 2)];
        if b {
            symbols.push(Symbol("b", 0, 2, 0, 2));
        }
        coff(
            &[data(".rdata$a", (2, 0)), data(".rdata$b", (5, 1))],
            &symbols,
        )
    };
    write_all(
        &dir,
        &[
            ("ab.obj", taking(&["a", "b"])),
            ("one.obj", pair(1, false)),
            ("two.obj", pair(2, true)),
            ("three.obj", pair(3, true)),
        ],
    );
    let (codes, image) = started(&dir, &["ab.obj", "one.obj", "two.obj"]);
    assert_eq!(codes, []);
    let image = image.expect("links");
    assert_eq!(references(&image, 2)[1], 0);
    assert!(!image.windows(8).any(|w| w == [2; 8]));
    assert_eq!(
        started(&dir, &["ab.obj", "two.obj", "three.obj"]).0,
        [2005, 1169]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/ENTRY:f` and `/EXPORT:f` found as `?f@@YAXXZ`, and an object that refers
/// to a plain `f` nothing defines: with `/ENTRY` the image's base, with
/// `/EXPORT` unresolved, as link.exe 14.52 has them.
#[test]
fn a_name_found_decorated_is_still_the_objects_own() {
    let dir = scratch("found-decorated");
    let o = object(
        &[0xE8, 0, 0, 0, 0, 0xC3],
        &[(1, 1, 4)],
        &[Sym("?f@@YAXXZ", 1), Sym("f", 0)],
    );
    write_all(&dir, &[("f.obj", o), ("s.obj", taking(&[]))]);
    let image = run(
        &dir,
        &["/NODEFAULTLIB", "/ENTRY:f", "/SUBSYSTEM:CONSOLE", "f.obj"],
    )
    .expect("links");
    let text = text_rva(&image);
    assert_eq!(rel32(at_rva(&image, text, 6), text, 1), 0);
    for order in [["f.obj", "s.obj"], ["s.obj", "f.obj"]] {
        let words = [&["/DLL", "/EXPORT:f"][..], &order].concat();
        assert_eq!(started(&dir, &words).0, [2019, 1120]);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// An import beside another definition: a duplicate where an object or an
/// absolute symbol has the name, over a common and an `/ALTERNATENAME`'s
/// alias, as in link.exe 14.52. And a `/WHOLEARCHIVE` library's imports are
/// loaded only if something refers to them.
#[test]
fn an_import_beside_a_definition_is_link_exes() {
    let dir = scratch("import-beside");
    let typed = |section, value| {
        object_typed(
            &[0xC3],
            &[],
            &[Typed {
                name: "f",
                section,
                value,
                ty: 0,
                class: 2,
            }],
        )
    };
    write_all(
        &dir,
        &[
            ("imp.obj", taking(&["__imp_f"])),
            ("both.obj", taking(&["f", "__imp_f"])),
            ("f.obj", taking(&["f"])),
            ("defines.obj", typed(1, 0)),
            ("common.obj", typed(0, 32)),
            ("absolute.obj", typed(-1, 0x1234)),
            (
                "d.lib",
                archive(&[("d.dll", import("d.dll", "f", 0), &["f", "__imp_f"])]),
            ),
        ],
    );
    assert_eq!(
        started(&dir, &["imp.obj", "defines.obj", "d.lib"]).0,
        [2005, 1169]
    );
    assert_eq!(
        started(&dir, &["imp.obj", "absolute.obj", "d.lib"]).0,
        [2005, 1169]
    );
    let (codes, image) = started(&dir, &["both.obj", "common.obj", "d.lib"]);
    assert_eq!(codes, []);
    let image = image.expect("links");
    // (The import's thunk: `jmp [...]`.)
    assert_eq!(at_rva(&image, references(&image, 2)[0], 2), [0xFF, 0x25]);
    assert_eq!(
        started(
            &dir,
            &["f.obj", "defines.obj", "/WHOLEARCHIVE:d.lib", "d.lib"]
        )
        .0,
        []
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Weak externals and `/ALTERNATENAME`s that lead back to themselves are
/// unresolved, and `/FORCE` links them to the image's base.
#[test]
fn aliases_in_a_circle_are_unresolved() {
    let dir = scratch("alias-circle");
    let directives = Section {
        name: ".drectve",
        characteristics: 0x0010_0A00,
        data: b"/ALTERNATENAME:a=b /ALTERNATENAME:b=a ".to_vec(),
        relocations: Vec::new(),
        comdat: None,
    };
    let o = coff(
        &[
            code(&[0x48, 0x8D, 0x05, 0, 0, 0, 0, 0xC3], &[(3, 4, 4)], false),
            directives,
        ],
        &[Symbol("a", 0, 0, 0, 2), Symbol("start", 0, 1, 0x20, 2)],
    );
    std::fs::write(dir.join("a.obj"), o).unwrap();
    assert_eq!(started(&dir, &["a.obj"]).0, [2019, 1120]);
    let (_, image) = started(&dir, &["a.obj", "/FORCE"]);
    assert_eq!(references(&image.expect("links"), 1), [0]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A weak external whose default nothing defines is unresolved besides it; an
/// `/ALTERNATENAME`'s source is instead of its target, unless something
/// refers to that too: as link.exe 14.52 says them.
#[test]
fn an_alias_of_something_undefined_is_undefined_too() {
    let dir = scratch("undefined-aliases");
    let mut weak = weak_alias(3);
    // (`target` undefined: its value and section 0.)
    let symbols_at = usize::try_from(u32_at(&weak, 8)).unwrap();
    weak[symbols_at + 18 + 8..][..6].fill(0);
    write_all(
        &dir,
        &[
            ("weak.obj", weak),
            ("to_a.obj", taking(&["a"])),
            ("to_both.obj", taking(&["b", "a"])),
        ],
    );
    // Each unresolved symbol's code and name.
    let unresolved = |words: &[&str]| -> Vec<(String, String)> {
        let common = ["/NODEFAULTLIB", "/SUBSYSTEM:CONSOLE"];
        output_lines(&dir, &[&common[..], words].concat())
            .iter()
            .filter_map(|line| {
                let (before, symbol) = line.split_once("undefined symbol ")?;
                let code = before.split("LNK").nth(1)?.get(..4)?;
                Some((code.to_owned(), symbol.split(',').next()?.to_owned()))
            })
            .collect()
    };
    let expected = |lines: &[(&str, &str)]| -> Vec<(String, String)> {
        (lines
            .iter()
            .map(|(c, s)| ((*c).to_owned(), (*s).to_owned())))
        .collect()
    };
    for force in [&[][..], &["/FORCE"]] {
        let of = |words: &[&str]| unresolved(&[words, force].concat());
        assert_eq!(
            of(&["weak.obj", "/ENTRY:main"]),
            expected(&[("2001", "target"), ("2019", "alias")])
        );
        assert_eq!(
            of(&["to_a.obj", "/ENTRY:start", "/ALTERNATENAME:a=b"]),
            expected(&[("2019", "a")])
        );
        assert_eq!(
            of(&["to_both.obj", "/ENTRY:start", "/ALTERNATENAME:a=b"]),
            expected(&[("2019", "b"), ("2019", "a")])
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// One object named twice, once as it is and once as `/LIBPATH` finds it.
#[test]
fn an_object_found_twice_is_taken_once() {
    let dir = scratch("found-twice");
    std::fs::create_dir(dir.join("sub")).unwrap();
    write_all(
        &dir,
        &[("s.obj", taking(&[])), ("sub/unlike.obj", defining("x"))],
    );
    let libpath = format!("/LIBPATH:{}", dir.join("sub").display());
    let argv = [
        "/NODEFAULTLIB".to_owned(),
        "/ENTRY:start".to_owned(),
        "/SUBSYSTEM:CONSOLE".to_owned(),
        libpath,
        input(&dir, "s.obj"),
        input(&dir, "sub/unlike.obj"),
        "unlike.obj".to_owned(),
    ];
    let words = args::command_line(argv, None, None, &|p| std::fs::read(p)).unwrap();
    let mut config = config::parse(&words, &mut Vec::new());
    config.out = Some(dir.join("out.img"));
    let codes: Vec<u32> = link::link(config)
        .diagnostics
        .iter()
        .map(turbonop_linker::diagnostic::Diagnostic::number)
        .collect();
    assert_eq!(codes, [4042]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The entry point link.exe 14.52 asks for, by the subsystem and what the
/// objects define.
#[test]
fn the_entry_point_is_link_exes() {
    let dir = scratch("entry-points");
    write_all(
        &dir,
        &[
            ("main.obj", defining("main")),
            ("wmain.obj", defining("wmain")),
            ("WinMain.obj", defining("WinMain")),
            ("wWinMain.obj", defining("wWinMain")),
        ],
    );
    // (The entry point each defines: unresolved unless it's the one.)
    for entry in [
        "mainCRTStartup",
        "wmainCRTStartup",
        "WinMainCRTStartup",
        "wWinMainCRTStartup",
        "NtProcessStartup",
        "__PosixProcessStartup",
    ] {
        std::fs::write(dir.join(format!("{entry}.obj")), defining(entry)).unwrap();
    }
    for (inputs, subsystem, entry, warnings) in [
        (&["main.obj"][..], "CONSOLE", "mainCRTStartup", &[][..]),
        (&["wmain.obj"], "CONSOLE", "wmainCRTStartup", &[]),
        (&["WinMain.obj"], "CONSOLE", "mainCRTStartup", &[]),
        (&["wWinMain.obj"], "CONSOLE", "mainCRTStartup", &[]),
        (
            &["main.obj", "wmain.obj"],
            "CONSOLE",
            "mainCRTStartup",
            &[4067],
        ),
        (&["wmain.obj"], "WINDOWS", "WinMainCRTStartup", &[]),
        (&["wWinMain.obj"], "WINDOWS", "wWinMainCRTStartup", &[]),
        (
            &["WinMain.obj", "wWinMain.obj"],
            "WINDOWS",
            "WinMainCRTStartup",
            &[4067],
        ),
        (&["main.obj"], "NATIVE", "NtProcessStartup", &[]),
        (&["main.obj"], "POSIX", "__PosixProcessStartup", &[]),
        (&["wWinMain.obj"], "", "wWinMainCRTStartup", &[]),
        (&["main.obj", "wWinMain.obj"], "", "mainCRTStartup", &[4031]),
    ] {
        let option = format!("/SUBSYSTEM:{subsystem}");
        let startup = format!("{entry}.obj");
        let mut words = vec!["/NODEFAULTLIB", &startup];
        words.extend(inputs);
        if !subsystem.is_empty() {
            words.push(&option);
        }
        let (codes, image) = said(&dir, &words);
        assert_eq!(codes, warnings, "{inputs:?} {subsystem}");
        assert!(image.is_some(), "{inputs:?} {subsystem}");
    }
    let ends = |words: &[&str]| said(&dir, &[&["/NODEFAULTLIB", "main.obj"], words].concat());
    assert_eq!(ends(&["/SUBSYSTEM:EFI_APPLICATION"]).0, [1561]);
    assert_eq!(ends(&["/SUBSYSTEM:BOOT_APPLICATION"]).0, [1561]);
    // A DLL of these needs none.
    assert_eq!(ends(&["/SUBSYSTEM:NATIVE", "/DLL"]).0, []);
    assert_eq!(ends(&["/SUBSYSTEM:BOOT_APPLICATION", "/DLL"]).0, []);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/ENTRY:f` with more than one symbol it could be ends the link: LNK4022,
/// an LNK4002 for each, and LNK1152, as link.exe 14.52 says them, `/FORCE`
/// or not.
#[test]
fn an_ambiguous_entry_point_ends_the_link() {
    let dir = scratch("entry-ambiguous");
    let two = object(&[0xC3], &[], &[Sym("?f@@YAXXZ", 1), Sym("?f@@YAXH@Z", 1)]);
    std::fs::write(dir.join("two.obj"), two).unwrap();
    for force in [&[][..], &["/FORCE"]] {
        let options = ["/NODEFAULTLIB", "/ENTRY:f", "/SUBSYSTEM:CONSOLE", "two.obj"];
        let (codes, image) = said(&dir, &[&options[..], force].concat());
        assert_eq!((codes, image), (vec![4022, 4002, 4002, 1152], None));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// What only refers to `main` and its like says the subsystem and the entry
/// point too, as link.exe 14.52 has it, and, if the objects name none, what
/// the libraries' members do.
#[test]
fn the_entry_point_is_told_by_the_names_alone() {
    let dir = scratch("entry-point-names");
    let wmain_and_x = || {
        let names = [Sym("wmain", 1), Sym("x", 1)];
        archive(&[("wmain.obj", object(&[0xC3], &[], &names), &["wmain", "x"])])
    };
    write_all(
        &dir,
        &[
            ("main.obj", defining("main")),
            ("main_crt.obj", defining("mainCRTStartup")),
            ("wmain_crt.obj", defining("wmainCRTStartup")),
            ("to_wmain.obj", taking(&["wmain"])),
            ("to_WinMain.obj", taking(&["WinMain"])),
            ("to_x.obj", taking(&["x"])),
            ("wmain.lib", wmain_and_x()),
        ],
    );
    let link = |words: &[&str]| {
        let (codes, image) = said(&dir, &[&["/NODEFAULTLIB"], words].concat());
        let subsystem = image.map(|d| u16_at(&d, optional_header(&d) + 68));
        (codes, subsystem)
    };
    let ends = |codes: &[u32]| (codes.to_vec(), None);
    // (Both: `wmain` itself, and the `wmainCRTStartup` wanted for it.)
    assert_eq!(link(&["to_wmain.obj"]), ends(&[2019, 2001, 1120]));
    assert_eq!(
        link(&["main.obj", "main_crt.obj", "to_WinMain.obj"]),
        ends(&[4031, 2019, 1120])
    );
    // (Given an entry point as well.)
    assert_eq!(
        link(&["main.obj", "to_WinMain.obj", "/ENTRY:main"]),
        ends(&[4031, 2019, 1120])
    );
    // (Named by a member loaded for something else; not one left out.)
    let crts = ["to_x.obj", "main_crt.obj", "wmain_crt.obj"];
    let (codes, image) = said(&dir, &[&["/NODEFAULTLIB", "wmain.lib"], &crts[..]].concat());
    let image = image.expect("links");
    let entry = u32_at(&image, optional_header(&image) + 16);
    let code = text_rva(&image);
    assert_eq!(codes, []);
    // (`to_x.obj`'s code (8 bytes), then the two entry points', aligned.)
    assert_eq!(entry - code, 0x20);
    assert_eq!(
        link(&["main_crt.obj", "wmain_crt.obj", "wmain.lib"]),
        ends(&[1561])
    );
    // (Never a DLL's: Windows, if its own objects name none.)
    assert_eq!(
        link(&["to_x.obj", "wmain.lib", "/DLL", "/NOENTRY"]),
        (vec![], Some(2))
    );
    // (The exports the command line asks for end the link first.)
    assert_eq!(link(&["main_crt.obj", "/EXPORT:none"]), ends(&[2001, 1120]));
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/ENTRY` and `/NOENTRY`: the last given counts; before a `/NOENTRY`, an
/// `/ENTRY` nothing defines is no error.
#[test]
fn the_last_of_entry_and_noentry_counts() {
    let dir = scratch("entry-noentry");
    std::fs::write(dir.join("f.obj"), defining("f")).unwrap();
    let entry = |options: &[&str]| {
        let words = [&["/NODEFAULTLIB", "/DLL"], options, &["f.obj"]].concat();
        run(&dir, &words).map(|image| u32_at(&image, optional_header(&image) + 16))
    };
    assert_eq!(entry(&["/NOENTRY", "/ENTRY:f"]), Ok(0x1000));
    assert_eq!(entry(&["/ENTRY:f", "/NOENTRY"]), Ok(0));
    assert_eq!(entry(&["/ENTRY:missing", "/NOENTRY"]), Ok(0));
    assert_eq!(
        entry(&["/NOENTRY", "/ENTRY:missing"]),
        Err(vec![2001, 1120])
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The order the libraries are searched in: for the command line's
/// `/INCLUDE`s and its `/ENTRY`, then what the objects want (a directive's
/// `/INCLUDE` after its object's symbols), and, once nothing more of those
/// is found, for the exports, by the names they are exported by; those of
/// a member's directive too.
#[test]
fn includes_are_searched_for_first_and_exports_last() {
    let dir = scratch("search-order");
    // (Each calls the next.)
    let calls = |name: &'static str, callee: &'static str| {
        object(
            &[0xE8, 0, 0, 0, 0, 0xC3],
            &[(1, 1, 4)],
            &[Sym(name, 1), Sym(callee, 0)],
        )
    };
    std::fs::write(dir.join("main.obj"), calls("main", "near")).unwrap();
    std::fs::write(dir.join("other.obj"), calls("other", "says")).unwrap();
    let members = [
        ("x2.obj", defining("x2"), &["x2"][..]),
        ("near.obj", calls("near", "far"), &["near"]),
        ("far.obj", defining("far"), &["far"]),
        ("x1.obj", calls("x1", "deep"), &["x1"]),
        ("deep.obj", defining("deep"), &["deep"]),
        ("inc.obj", defining("inc"), &["inc"]),
        ("ent.obj", defining("ent"), &["ent"]),
        (
            "says.obj",
            with_directives("says", "/export:x2 /include:inc"),
            &["says"],
        ),
    ];
    std::fs::write(dir.join("l.lib"), archive(&members)).unwrap();
    let order = |words: &[&str]| {
        let base = ["/NODEFAULTLIB", "/DLL", "/OPT:NOREF", "/OPT:NOICF", "/MAP"];
        let (image, _) = run_with_warnings(&dir, &[&base[..], words, &["l.lib"]].concat());
        assert!(image.is_ok(), "{words:?}: {image:?}");
        let map = std::fs::read_to_string(dir.join("out.map")).unwrap();
        let mut functions: Vec<(&str, &str)> = map
            .lines()
            .filter(|l| l.starts_with(" 0001:"))
            .filter_map(|l| {
                let mut words = l.split_whitespace();
                let (_, name, rva) = (words.next()?, words.next()?, words.next()?);
                (rva.len() == 16).then_some((rva, name))
            })
            .collect();
        functions.sort_unstable();
        let names: Vec<&str> = functions.into_iter().map(|(_, name)| name).collect();
        names.join(" ")
    };
    assert_eq!(
        order(&["/NOENTRY", "main.obj", "/EXPORT:x2", "/EXPORT:x1"]),
        "main near far x1 x2 deep"
    );
    assert_eq!(
        order(&["/NOENTRY", "main.obj", "/EXPORT:b=x1", "/EXPORT:a=x2"]),
        "main near far x2 x1 deep"
    );
    assert_eq!(
        order(&["main.obj", "/ENTRY:ent", "/INCLUDE:inc"]),
        "main inc ent near far"
    );
    assert_eq!(
        order(&["/NOENTRY", "other.obj", "main.obj"]),
        "other main says near inc far x2"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/FORCE` makes an image in spite of undefined symbols, but not of an
/// undefined entry point, which ends the link as without it.
#[test]
fn force_makes_no_image_without_the_entry_point() {
    let dir = scratch("force-entry");
    let calls = object(
        &[0xE8, 0, 0, 0, 0, 0xC3],
        &[(1, 1, 4)],
        &[Sym("main", 1), Sym("nope", 0)],
    );
    std::fs::write(dir.join("a.obj"), calls).unwrap();
    for force in ["/FORCE", "/FORCE:UNRESOLVED"] {
        let link = |entry| {
            run_with_warnings(
                &dir,
                &["/NODEFAULTLIB", "/SUBSYSTEM:CONSOLE", force, entry, "a.obj"],
            )
        };
        let (image, said) = link("/ENTRY:main");
        assert!(image.is_ok(), "{force}");
        assert!(said.contains(&4088), "{force}: {said:?}");
        let (image, said) = link("/ENTRY:nowhere");
        assert_eq!(image.unwrap_err(), [2001, 2019, 1120], "{force}");
        assert!(!said.contains(&4088), "{force}: {said:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

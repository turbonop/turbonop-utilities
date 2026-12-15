use super::*;
use crate::address::Rva;

/// Reads `text` as `x.def`, its messages as link.exe says them (the
/// source, the code, the text).
fn def(text: &str) -> (DefFile, Vec<(Option<String>, u32, String)>) {
    let (d, m) = parse_def(text, "x.def");
    let m = m
        .into_iter()
        .map(|e| (e.source.clone(), e.number(), e.message))
        .collect();
    (d, m)
}

fn codes(text: &str) -> Vec<u32> {
    def(text).1.into_iter().map(|(_, c, _)| c).collect()
}

#[test]
fn def_files() {
    let (def, messages) = def("; a comment\n\
         LIBRARY \"mylib\" BASE=0x10000000\n\
         HEAPSIZE 0x20000,0x1000\n\
         VERSION 3.7\n\
         EXPORTS\n\
         \tfirst\n\
         \tsecond = impl2 @5 NONAME\n\
         \tthird=impl3 @ 6 DATA PRIVATE ; trailing comment\n\
         \tfourth @7\n\
         SECTIONS\n\
         \t.shared READ WRITE SHARED\n");
    assert!(messages.is_empty(), "{messages:?}");
    assert_eq!(def.name.as_deref(), Some("mylib"));
    assert!(def.library);
    assert_eq!(def.base, Some(0x1000_0000));
    assert_eq!(def.heap, Some((Some(0x20000), Some(0x1000))));
    assert_eq!(def.version, Some((3, 7)));
    let names: Vec<_> = def.exports.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["first", "second", "third", "fourth"]);
    assert_eq!(def.exports[1].internal.as_deref(), Some("impl2"));
    assert_eq!(def.exports[1].ordinal, Some(5));
    assert!(def.exports[1].noname);
    assert_eq!(def.exports[2].internal.as_deref(), Some("impl3"));
    assert!(def.exports[2].data && def.exports[2].private);
    assert_eq!(def.exports[3].ordinal, Some(7));
    assert_eq!(def.sections.len(), 1);
    assert_eq!(def.sections[0].name, ".shared");
    assert_eq!(def.sections[0].set, 0xD000_0000);
}

#[test]
fn def_statements_not_supported() {
    let (_, m) = def("DESCRIPTION \"x\"\nexports\n");
    assert_eq!(
        m,
        [
            (
                Some("x.def(1)".into()),
                4017,
                "DESCRIPTION means nothing for this machine; skipped".into()
            ),
            (
                Some("x.def(2)".into()),
                4017,
                "exports means nothing for this machine; skipped".into()
            ),
        ]
    );
}

#[test]
fn def_names() {
    // The first word is the name, whatever it is; NAME adds nothing here
    // (the extension is the linker's).
    assert_eq!(def("LIBRARY BASE=0x2").0.name.as_deref(), Some("BASE=0x2"));
    assert_eq!(def("LIBRARY EXPORTS").0.name.as_deref(), Some("EXPORTS"));
    assert_eq!(def("LIBRARY \"a b\"").0.name.as_deref(), Some("a b"));
    assert_eq!(def("LIBRARY \"a b").0.name.as_deref(), Some("a b"));
    assert!(!def("NAME n").0.library);
    // A bad BASE is NAME's syntax error, even for LIBRARY.
    assert_eq!(
        def("LIBRARY a BASE=zz").1[0].2,
        "syntax error in 'NAME' statement"
    );
    assert_eq!(
        def("LIBRARY a junk").1[0].2,
        "syntax error in 'LIBRARY' statement"
    );
    assert_eq!(codes(r"LIBRARY d\a"), [4093]);
    assert_eq!(codes("LIBRARY a\nNAME b"), [4275]);
}

/// What a `.def` file says besides its exports is the export object's
/// directives, in the file's order: as link.exe 14.52 writes them.
#[test]
fn def_statements_are_directives() {
    let directives = |text: &str| def(text).0.directives;
    assert_eq!(
        directives(
            "VERSION 3.07\nHEAPSIZE 0x3000\nSTACKSIZE ,0x2000\nSECTIONS\n .a WRITE READ\n\
             .b SHARED\nNAME u BASE=0xABC0000\nSTACKSIZE 8,4"
        ),
        " /VERSION:3.7 /HEAP:12288 /STACK:,8192 /SECTION:.a,RW /SECTION:.b,S /OUT:u.exe \
         /BASE:0xabc0000 /STACK:8,4"
    );
    assert_eq!(directives("LIBRARY foo\nNAME b"), " /DLL /OUT:foo.dll");
    assert_eq!(directives("LIBRARY\nEXPORTS\n a"), "");
}

#[test]
fn def_sizes_and_versions() {
    assert_eq!(def("STACKSIZE 9,2,3").0.stack, Some((Some(9), Some(2))));
    assert_eq!(def("STACKSIZE ,8").0.stack, Some((None, Some(8))));
    assert_eq!(
        def("STACKSIZE 9\nSTACKSIZE 10").0.stack,
        Some((Some(9), None))
    );
    assert_eq!(def("STACKSIZE 9,2").1, []);
    assert_eq!(codes("STACKSIZE 9,"), [1118]);
    assert_eq!(def("STACKSIZE 1,2000").1[0].1, 1229);
    assert_eq!(def("VERSION 1\nVERSION 2.5").0.version, Some((2, 5)));
    assert_eq!(def("VERSION 70000").1.len(), 1);
}

/// `.def` files link.exe 14.52 reads otherwise than turbonop-link's own
/// reader did, as measured (link.exe and lib.exe read each alike): C's
/// white space, a NUL ending a line, `BASE` in any case and in octal,
/// `WINDOWAPI` and `WINDOWCOMPAT`, text after a quoted name, `strtoll`'s
/// sizes and `strtoull`'s versions, the section attributes beyond the
/// five, and a name beginning with `.`.
#[test]
fn def_files_as_link_exe_reads_them() {
    let read = |text: &str| {
        let (d, m) = def(text);
        assert!(m.is_empty(), "{text:?}: {m:?}");
        d
    };
    assert_eq!(read("\x0BLIBRARY foo").name.as_deref(), Some("foo"));
    let d = read("LIBRARY fo\0o\nEXPORTS\n  Ab\0 x @y\n");
    assert_eq!(d.name.as_deref(), Some("fo"));
    assert_eq!(d.exports[0].name, "Ab");
    let d = read("LIBRARY foo\x0BWINDOWAPI");
    assert_eq!(d.subsystem, Some(crate::config::Subsystem::Windows));
    assert_eq!(d.directives, " /DLL /OUT:foo.dll /SUBSYSTEM:WINDOWS");
    let d = read("NAME foo WINDOWCOMPAT");
    assert_eq!(d.subsystem, Some(crate::config::Subsystem::Console));
    assert_eq!(read("LIBRARY foo BASE=010").base, Some(8));
    assert_eq!(read("LIBRARY foo base=0x10000").base, Some(0x10000));
    assert_eq!(
        read("LIBRARY \"foo.dll\"x").name.as_deref(),
        Some("foo.dllx")
    );
    assert_eq!(read("LIBRARY .foo").output.as_deref(), Some(".foo"));
    // A quoted name is quoted in the export object's `/OUT`.
    assert_eq!(
        read("LIBRARY \"x.y.dll\"").directives,
        " /DLL /OUT:\"x.y.dll\""
    );
    assert_eq!(read("HEAPSIZE 5, 3").heap, Some((Some(5), Some(3))));
    assert_eq!(read("HEAPSIZE 12 34").heap, Some((Some(12), None)));
    assert_eq!(read("HEAPSIZE 0x100k").heap, Some((Some(0x100), None)));
    assert_eq!(
        read("STACKSIZE 0xFFFFFFFFFFFFFFFF").stack,
        Some((Some(0x7FFF_FFFF_FFFF_FFFF), None))
    );
    assert_eq!(read("VERSION +5").version, Some((5, 0)));
    assert_eq!(read("VERSION 1. 2").version, Some((1, 2)));
    assert_eq!(read("VERSION -4294967295").version, Some((1, 0)));
    assert_eq!(codes("VERSION 1.2 ; c"), [1118]);
    let d = read(
        "LIBRARY foo\nSECTIONS\n .a READONLY\n .b EXECUTEREAD\n .c READWRITE NONSHARED\n \
         .d EXECUTEONLY",
    );
    assert_eq!(
        d.directives,
        " /DLL /OUT:foo.dll /SECTION:.a,R /SECTION:.b,ER /SECTION:.c,RW /SECTION:.d,E"
    );
    assert_eq!(d.sections.len(), 4);
    assert_eq!(read("EXPORTS\n\x0Cf").exports[0].name, "f");
    // The first HEAPSIZE and STACKSIZE count, the last VERSION.
    let d = read("STACKSIZE 0x9000\nSTACKSIZE 0xA000\nVERSION 2.1\nVERSION 3.4");
    assert_eq!(
        (d.stack, d.version),
        (Some((Some(0x9000), None)), Some((3, 4)))
    );
    // A commit alone, above the default reserve, is refused.
    assert_eq!(codes("STACKSIZE ,2000000"), [1229]);
}

#[test]
fn def_exports() {
    let (d, m) = def("EXPORTS\n a=\n b==f\n c = g\n d @3x\n e @3NONAME\n \"f\"\n");
    assert!(m.is_empty(), "{m:?}");
    let e = &d.exports;
    assert_eq!(e[0].internal, None);
    assert_eq!(e[1].internal.as_deref(), Some("=f"));
    assert_eq!(e[2].internal.as_deref(), Some("g"));
    assert_eq!(e[3].ordinal, Some(3));
    assert_eq!((e[4].ordinal, e[4].noname), (Some(3), false));
    assert_eq!(e[5].name, "\"f\"");
    assert_eq!(codes("EXPORTS\n f @0"), [1119]);
    assert_eq!(codes("EXPORTS\n f @65536"), [1119]);
    assert_eq!(
        def("EXPORTS\n f WHAT").1[0].2,
        "syntax error in 'WHAT' statement"
    );
    let (d, m) = def("EXPORTS\n k CONSTANT");
    assert!(d.exports[0].constant);
    assert_eq!(m[0].1, 4087);
}

#[test]
fn ordinals() {
    let e = |name: &str, ord: Option<u16>| Export {
        name: name.into(),
        internal: None,
        ordinal: ord,
        noname: false,
        data: false,
        constant: false,
        private: false,
        export_as: None,
        symbol: None,
        as_symbol: false,
    };
    let done = finish(
        &[
            e("zeta", None),
            e("alpha", Some(3)),
            e("mid", None),
            e("alpha", None),
        ],
        &[],
    )
    .unwrap();
    let got: Vec<_> = done.iter().map(|x| (x.name.as_str(), x.ordinal)).collect();
    // Duplicates dropped; unnumbered ones from the smallest given, by name.
    assert_eq!(
        got,
        [("zeta", Some(5)), ("alpha", Some(3)), ("mid", Some(4))]
    );
    assert!(finish(&[e("a", Some(1)), e("b", Some(1))], &[]).is_err());
    // The free ordinals between the given ones first (link.exe's: 4 and 7
    // given, the others 5, 6, 8), none below the smallest.
    let done = finish(
        &[
            e("c", None),
            e("x", Some(7)),
            e("a", None),
            e("n", Some(4)),
            e("b", None),
        ],
        &[],
    )
    .unwrap();
    let got: Vec<_> = done.iter().map(|x| (x.name.as_str(), x.ordinal)).collect();
    assert_eq!(
        got,
        [
            ("c", Some(8)),
            ("x", Some(7)),
            ("a", Some(5)),
            ("n", Some(4)),
            ("b", Some(6))
        ]
    );
    // One name exported twice, once as another (EXPORTAS): the first kept;
    // numbered by its name, not what it is exported as.
    let mut shown = e("alpha", None);
    shown.export_as = Some("zz".into());
    let done = finish(&[shown, e("beta", None), e("alpha", None)], &[]).unwrap();
    let got: Vec<_> = done.iter().map(|x| (exported_name(x), x.ordinal)).collect();
    assert_eq!(got, [("zz", Some(1)), ("beta", Some(2))]);
    // Too few free from the smallest given up to 65535: from as far below
    // as makes enough, still upward by name (link.exe 14.52: 65531 and
    // 65533 given; aa, dx, mm, zz 65530, 65532, 65534, 65535).
    let done = finish(
        &[
            e("f", Some(65533)),
            e("bb", Some(65531)),
            e("zz", None),
            e("aa", None),
            e("mm", None),
            e("dx", None),
        ],
        &[],
    )
    .unwrap();
    let got: Vec<_> = done.iter().map(|x| (x.name.as_str(), x.ordinal)).collect();
    assert_eq!(
        got,
        [
            ("f", Some(65533)),
            ("bb", Some(65531)),
            ("zz", Some(65535)),
            ("aa", Some(65530)),
            ("mm", Some(65534)),
            ("dx", Some(65532))
        ]
    );
    let done = finish(&[e("f", Some(65535)), e("dx", None)], &[]).unwrap();
    assert_eq!(done[1].ordinal, Some(65534));
}

/// No export by name: no name pointers or ordinals, both addresses 0, and
/// no `rgszName` or `rgwOrd` symbols, as link.exe's.
#[test]
fn a_directory_without_names() {
    let only = Export::parse("hidden,@3,NONAME").unwrap();
    let d = plan(vec![only], "x.dll", &[None], &[]);
    assert!(d.names.is_empty());
    let mut out = vec![0xAAu8; d.size as usize];
    out[..40].fill(0);
    d.write(&mut out, Rva::new(0x5000), "x.dll", 0, |_| Rva::new(0x1000));
    let u32_at = |o: usize| u32::from_le_bytes(out[o..o + 4].try_into().unwrap());
    assert_eq!((u32_at(24), u32_at(32), u32_at(36)), (0, 0, 0));
    assert_eq!(u32_at(28), 0x5000 + 40);
    let symbols: Vec<String> = d.symbols("x.dll").into_iter().map(|s| s.0).collect();
    assert_eq!(symbols, [".edata", "rgpv", "szName"]);
}

#[test]
fn directory() {
    let mut a = Export::parse("b_func").unwrap();
    a.ordinal = Some(2);
    let mut b = Export::parse("a_func").unwrap();
    b.ordinal = Some(4);
    let c = Export::parse("hidden,@3,NONAME").unwrap();
    let mut f = Export::parse("fwd=other.Real").unwrap();
    f.ordinal = Some(5);
    let forwarders = [None, None, None, Some("other.Real".to_owned())];
    let d = plan(vec![a, b, c, f], "x.dll", &forwarders, &[]);
    assert_eq!((d.base, d.functions), (2, 4));
    assert_eq!(
        d.names.iter().map(|n| n.0.as_str()).collect::<Vec<_>>(),
        ["a_func", "b_func", "fwd"]
    );
    let mut out = vec![0u8; d.size as usize];
    d.write(&mut out, Rva::new(0x5000), "x.dll", 7, |i| {
        Rva::new(0x1000) + crate::n32(i)
    });
    let u32_at = |o: usize| u32::from_le_bytes(out[o..o + 4].try_into().unwrap());
    assert_eq!(u32_at(4), 7);
    assert_eq!(u32_at(16), 2); // base
    assert_eq!(u32_at(20), 4); // functions
    assert_eq!(u32_at(24), 3); // names
    // The address table, by ordinal - base: b_func(2), hidden(3), a_func(4).
    assert_eq!(u32_at(40), 0x1000);
    assert_eq!(u32_at(44), 0x1002);
    assert_eq!(u32_at(48), 0x1001);
    // The forwarder's entry is its string's address.
    let fwd = u32_at(52) - 0x5000;
    assert_eq!(&out[fwd as usize..fwd as usize + 10], b"other.Real");
    // Name ordinals: a_func -> 2, b_func -> 0, fwd -> 3.
    let ords = 40 + 16 + 12;
    let u16_at = |o: usize| u16::from_le_bytes(out[o..o + 2].try_into().unwrap());
    assert_eq!(
        (u16_at(ords), u16_at(ords + 2), u16_at(ords + 4)),
        (2, 0, 3)
    );
    let name0 = u32_at(56) - 0x5000;
    assert_eq!(&out[name0 as usize..name0 as usize + 6], b"a_func");
    assert_eq!(out.len(), d.size as usize);
}

/// What the command line says of the stack and the heap, the `.def` says
/// nothing more of: not the reserve, nor a commit it left out.
#[test]
fn the_command_lines_sizes_win() {
    let (d, _) = def("STACKSIZE 0x300000,0x3000\nHEAPSIZE 0x500000,0x5000\n");
    let sizes = |words: &[&str]| {
        let words = words.iter().map(|w| (*w).to_owned());
        let args = crate::args::command_line(words, None, None, &|p| std::fs::read(p)).unwrap();
        let mut c = crate::config::parse(&args, &mut Vec::new());
        apply_def(&mut c, &d);
        (c.stack, c.heap)
    };
    let (stack, heap) = ((0x30_0000, Some(0x3000)), (0x50_0000, Some(0x5000)));
    assert_eq!(sizes(&[]), (stack, heap));
    assert_eq!(sizes(&["/STACK:0x200000"]), ((0x20_0000, None), heap));
    // (The default, given.)
    assert_eq!(sizes(&["/STACK:0x100000"]), ((0x10_0000, None), heap));
    assert_eq!(
        sizes(&["/HEAP:0x200000,0x2000"]),
        (stack, (0x20_0000, Some(0x2000)))
    );
}

#[test]
fn more_exports_than_ordinals_are_too_many() {
    let exports = |n: usize| -> Vec<Export> {
        (0..n)
            .map(|i| Export::parse(&format!("e{i}")).unwrap())
            .collect()
    };
    assert_eq!(finish(&exports(65_535), &[]).unwrap().len(), 65_535);
    assert_eq!(finish(&exports(65_536), &[]).unwrap_err().number(), 1189);
}

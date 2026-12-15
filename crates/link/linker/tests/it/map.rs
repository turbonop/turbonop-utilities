//! `/MAP`.

use crate::common::{
    Sym, Symbol, archive, code, coff, defining, import, input, object, optional_header, run,
    run_with_warnings, scratch, u32_at,
};

/// `/MAP` writes link.exe's map (CRLF lines): the image's name, its time
/// stamp, its preferred load address, the groups (an empty `.edata` among
/// them), the publics by address (link.exe's 29 absolutes first, each
/// function marked `f`, each with its object), `__volatile_metadata`, the
/// entry point, and the statics.
#[test]
fn the_map_is_link_exes() {
    let dir = scratch("map");
    std::fs::write(dir.join("main.obj"), defining("main")).unwrap();
    std::fs::write(dir.join("other.obj"), defining("other")).unwrap();
    let map = dir.join("out.map");
    run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            &format!("/MAP:{}", input(&dir, "out.map")),
            "main.obj",
            "other.obj",
        ],
    )
    .expect("links");
    let text = String::from_utf8(std::fs::read(&map).unwrap()).unwrap();
    assert!(
        text.ends_with("\r\n") && !text.replace("\r\n", "").contains('\n'),
        "CRLF lines"
    );
    let lines: Vec<&str> = text.split("\r\n").collect();
    assert_eq!(lines[0], " out");
    assert!(lines[2].starts_with(" Timestamp is "), "{}", lines[2]);
    assert_eq!(lines[4], " Preferred load address is 0000000140000000");
    assert_eq!(
        lines[6],
        " Start         Length     Name                   Class"
    );
    assert_eq!(
        lines[7],
        " 0001:00000000 00000011H .text                   CODE"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with(" 0002:") && l.contains(" 00000000H .edata ")),
        "the empty .edata group"
    );
    let publics = lines
        .iter()
        .position(|l| l.contains("Publics by Value"))
        .expect("the publics");
    assert_eq!(
        lines[publics],
        "  Address         Publics by Value              Rva+Base               Lib:Object"
    );
    assert_eq!(
        lines[publics + 2],
        " 0000:00000000       __AbsoluteZero             0000000000000000     <absolute>"
    );
    let absolutes = lines.iter().filter(|l| l.ends_with("<absolute>")).count();
    assert_eq!(absolutes, 29);
    assert!(lines.contains(
        &" 0001:00000000       main                       0000000140001000 f   main.obj"
    ));
    assert!(lines.contains(
        &" 0001:00000010       other                      0000000140001010 f   other.obj"
    ));
    assert!(
        lines
            .iter()
            .any(|l| l.contains(" __volatile_metadata ") && l.ends_with("<linker-defined>")),
        "__volatile_metadata"
    );
    let entry = lines
        .iter()
        .position(|l| l.starts_with(" entry point at"))
        .expect("the entry point");
    assert_eq!(lines[entry], " entry point at        0001:00000000");
    assert_eq!(lines[entry + 2], " Static symbols");
    // And hexcavator reads it.
    let parsed = turbonop_linkmap::parse(&text);
    assert_eq!(parsed.module, "out");
    assert_eq!(parsed.load_address, Some(0x1_4000_0000));
    assert_eq!(parsed.entry_point, Some((1, 0)));
    assert!(
        parsed
            .groups
            .iter()
            .any(|g| g.name == ".text" && g.length == 0x11)
    );
    let main = parsed
        .symbols
        .iter()
        .find(|s| s.name == "main")
        .expect("main");
    assert_eq!(
        (main.va, main.function, main.is_static),
        (0x1_4000_1000, true, false)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The map's publics of other kinds (common data, an absolute symbol, an
/// alternate name's, an import's thunk and address and its DLL's tables'),
/// and `/MAPINFO:EXPORTS`' exports, by ordinal, with the names they're
/// exported by: link.exe 14.52's lines for these objects.
#[test]
fn the_map_lists_every_kind_of_symbol_and_the_exports() {
    let dir = scratch("map-kinds");
    // (`call f`; `call [__imp_g]`; `lea rax, other`; `lea rax, room`.)
    let text = [
        0xE8, 0, 0, 0, 0, 0xFF, 0x15, 0, 0, 0, 0, 0x48, 0x8D, 0x05, 0, 0, 0, 0, 0x48, 0x8D, 0x05,
        0, 0, 0, 0, 0xC3,
    ];
    let main = coff(
        &[code(
            &text,
            &[(1, 3, 4), (7, 4, 4), (14, 5, 4), (21, 6, 4)],
            false,
        )],
        &[
            Symbol("main", 0, 1, 0x20, 2),
            Symbol("f", 0, 0, 0x20, 2),
            Symbol("__imp_g", 0, 0, 0, 2),
            Symbol("other", 0, 0, 0x20, 2),
            Symbol("room", 24, 0, 0, 2),
            Symbol("fixed", 0x1234, -1, 0, 2),
        ],
    );
    std::fs::write(dir.join("main.obj"), main).unwrap();
    // (The import library of a DLL of `f` and `g`, the linker's own: its
    // descriptors too.)
    let functions = [code(&[0xC3], &[], false), code(&[0x90, 0xC3], &[], false)];
    let exported = [Symbol("f", 0, 1, 0x20, 2), Symbol("g", 0, 2, 0x20, 2)];
    std::fs::write(dir.join("x.obj"), coff(&functions, &exported)).unwrap();
    let library = format!("/IMPLIB:{}", input(&dir, "x.lib"));
    let words = [
        "/NODEFAULTLIB",
        "/DLL",
        "/NOENTRY",
        "/EXPORT:f",
        "/EXPORT:g",
    ];
    run(&dir, &[&words[..], &[&library, "x.obj"]].concat()).expect("links");
    run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/DLL",
            "/NOENTRY",
            "/OPT:NOREF",
            "/NOIMPLIB",
            "/ALTERNATENAME:other=main",
            "/EXPORT:main,@7",
            "/EXPORT:public=main",
            "/EXPORT:room,@3,NONAME,DATA",
            "/MAPINFO:EXPORTS",
            "/MAP",
            "main.obj",
            "x.lib",
        ],
    )
    .expect("links");
    let map = std::fs::read_to_string(dir.join("out.map")).unwrap();
    let absolute = map.find(" 0000:00001234 ").expect("the absolute symbol");
    let listed: Vec<&str> = map[absolute..].lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(
        listed,
        [
            " 0000:00001234       fixed                      0000000000001234     <absolute>",
            " 0001:00000000       main                       0000000180001000 f   main.obj",
            " 0001:00000000       other                      0000000180001000 f   main.obj",
            " 0001:0000001a       f                          000000018000101a f   x:out.img",
            " 0001:00000020       g                          0000000180001020 f   x:out.img",
            " 0002:00000000       __imp_g                    0000000180002000     x:out.img",
            " 0002:00000008       __imp_f                    0000000180002008     x:out.img",
            " 0002:00000010       \\177out_NULL_THUNK_DATA    0000000180002010     x:out.img",
            " 0002:0000009c       __volatile_metadata        000000018000209c     <linker-defined>",
            " 0002:00000190       __IMPORT_DESCRIPTOR_out    0000000180002190     x:out.img",
            " 0002:000001a4       __NULL_IMPORT_DESCRIPTOR   00000001800021a4     x:out.img",
            " 0003:00000000       room                       0000000180003000     <common>",
            " entry point at        0000:00000000",
            " Static symbols",
            " 0000:00000000       .debug$S                   0000000180000000     out.exp",
            " 0000:00000000       .debug$S                   0000000180000000     x:out.img",
            " 0000:00000000       .debug$S                   0000000180000000     x:out.img",
            " 0002:00000040       .edata                     0000000180002040     out.exp",
            " 0002:00000068       rgpv                       0000000180002068     out.exp",
            " 0002:0000007c       rgszName                   000000018000207c     out.exp",
            " 0002:00000084       rgwOrd                     0000000180002084     out.exp",
            " 0002:00000088       szName                     0000000180002088     out.exp",
            " 0002:00000090       $N00007                    0000000180002090     out.exp",
            " 0002:00000095       $N00004                    0000000180002095     out.exp",
            " 0002:000001d8       .idata$6                   00000001800021d8     x:out.img",
            " Exports",
            "  ordinal    name",
            "        3    room",
            "        4    main",
            "               exported name: public",
            "        7    main",
        ]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// With /DEBUG, an import's `.debug$S` static is back from where link.exe
/// would put the debug sections: after the room it keeps for the base
/// relocations while laying out, which counts the addresses of absolute
/// symbols too (they need none). Here 3,000 of them, 8 bytes apart (with
/// base relocations, 6 pages of blocks: 0x17b0 bytes), and one address
/// that moves: the image's `.reloc` is one page, link.exe's room two
/// (link.exe 14.52's map: 0000:ffff5000 for this 0xa000-byte image).
#[test]
fn the_map_counts_absolute_addresses_in_the_base_relocations_room() {
    let dir = scratch("map-absolute-room");
    let count = 3000u32;
    let mut relocations: Vec<(u32, u32, u16)> = (0..count).map(|k| (8 * k, 8, 1)).collect();
    relocations.push((8 * count, 6, 1));
    let main = coff(
        &[
            code(&[0xC3], &[], false),
            crate::common::Section {
                name: ".data",
                characteristics: 0xC030_0040,
                data: vec![0; 8 * count as usize + 8],
                relocations,
                comdat: None,
            },
            crate::common::Section {
                name: ".rdata",
                characteristics: 0x4030_0040,
                data: vec![0; 8],
                relocations: vec![(0, 7, 1)],
                comdat: None,
            },
        ],
        // (Symbols: two per section, then main (6), __imp_f, absolute.)
        &[
            Symbol("main", 0, 1, 0x20, 2),
            Symbol("__imp_f", 0, 0, 0, 2),
            Symbol("absolute", 0x1234, -1, 0, 2),
        ],
    );
    std::fs::write(dir.join("main.obj"), main).unwrap();
    let x = archive(&[("x.dll", import("x.dll", "f", 7), &["f", "__imp_f"])]);
    std::fs::write(dir.join("x.lib"), x).unwrap();
    let image = run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/DEBUG",
            &format!("/MAP:{}", input(&dir, "out.map")),
            "main.obj",
            "x.lib",
        ],
    )
    .expect("links");
    let size = u32_at(&image, optional_header(&image) + 56);
    assert_eq!(size, 0xA000);
    let text = String::from_utf8(std::fs::read(dir.join("out.map")).unwrap()).unwrap();
    let expected = " 0000:ffff5000       .debug$S                   0000000140000000     x:x.dll";
    assert!(text.lines().any(|l| l == expected), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The map's statics: each import member loaded has a `.debug$S` static
/// (link.exe makes one for the member it expands), listed at the image's
/// base in section 0 (with /DEBUG at minus the image's size, else at 0);
/// with /DEBUG or /OPT:NOREF (under /OPT:REF without /DEBUG, none).
#[test]
fn the_map_lists_each_imports_debug_s() {
    let dir = scratch("map-imports");
    let main = object(
        &[0xFF, 0x15, 0, 0, 0, 0, 0xFF, 0x15, 0, 0, 0, 0, 0xC3],
        &[(2, 1, 4), (8, 2, 4)], // REL32 to __imp_f, __imp_g
        &[Sym("main", 1), Sym("__imp_f", 0), Sym("__imp_g", 0)],
    );
    std::fs::write(dir.join("main.obj"), main).unwrap();
    let x = archive(&[
        ("x.dll", import("x.dll", "f", 7), &["f", "__imp_f"]),
        ("x.dll", import("x.dll", "g", 9), &["g", "__imp_g"]),
    ]);
    std::fs::write(dir.join("x.lib"), x).unwrap();
    // (Listed with /OPT:NOREF or /DEBUG; not under /OPT:REF without it.)
    let lines = |opt: &str| {
        let image = run(
            &dir,
            &[
                "/NODEFAULTLIB",
                "/ENTRY:main",
                "/SUBSYSTEM:CONSOLE",
                opt,
                &format!("/MAP:{}", input(&dir, "out.map")),
                "main.obj",
                "x.lib",
            ],
        )
        .expect("links");
        let size = u32_at(&image, optional_header(&image) + 56);
        let text = String::from_utf8(std::fs::read(dir.join("out.map")).unwrap()).unwrap();
        // (Without /DEBUG, at 0; with it, back from the image's end.)
        let offset = if opt == "/DEBUG" {
            0u32.wrapping_sub(size)
        } else {
            0
        };
        let expected = format!(
            " 0000:{offset:08x}       .debug$S                   0000000140000000     x:x.dll"
        );
        let statics = text.split("Static symbols").nth(1).unwrap().to_owned();
        statics.lines().filter(|l| *l == expected).count()
    };
    assert_eq!(lines("/OPT:NOREF"), 2);
    assert_eq!(lines("/DEBUG"), 2);
    assert_eq!(lines("/OPT:REF"), 0);
    // A DLL's export object has one too, as an object of the command
    // line's: first at the base. With /NOEXP link.exe's is a temporary file
    // (`lnk{GUID}.tmp`) whose statics it doesn't list but that one.
    let statics = |extra: &str| {
        let mut words = vec![
            "/NODEFAULTLIB",
            "/NOENTRY",
            "/DLL",
            "/DEBUG",
            "/EXPORT:main",
            "main.obj",
            "x.lib",
        ];
        let map = format!("/MAP:{}", input(&dir, "out.map"));
        words.push(&map);
        if !extra.is_empty() {
            words.push(extra);
        }
        let image = run(&dir, &words).expect("links");
        let size = u32_at(&image, optional_header(&image) + 56);
        let text = String::from_utf8(std::fs::read(dir.join("out.map")).unwrap()).unwrap();
        let statics: Vec<String> = text
            .split("Static symbols")
            .nth(1)
            .unwrap()
            .lines()
            .filter(|l| !l.is_empty())
            .map(str::to_owned)
            .collect();
        (statics, 0u32.wrapping_sub(size))
    };
    let (lines, offset) = statics("");
    assert_eq!(
        lines[0],
        format!(" 0000:{offset:08x}       .debug$S                   0000000180000000     out.exp")
    );
    assert!(lines[1].ends_with("x:x.dll"), "{lines:?}");
    assert!(
        lines
            .iter()
            .any(|l| l.contains(" rgpv ") && l.ends_with("out.exp"))
    );
    let (lines, _) = statics("/NOEXP");
    assert!(!lines.iter().any(|l| l.ends_with(".exp")), "{lines:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The map's `__guard_flags`: 0 unless the image is instrumented (an object
/// compiled with `/guard:cf`, or exports); with `/GUARD:CF` and no function
/// table, a stride of 0 less 4 in the top nibble.
#[test]
fn the_maps_guard_flags_are_link_exes() {
    let dir = scratch("map-guard-flags");
    // (cl's @feat.00.)
    let object = coff(
        &[code(&[0xC3], &[], false)],
        &[
            Symbol("f", 0, 1, 0x20, 2),
            Symbol("@feat.00", 0x8001_0090, -1, 0, 3),
        ],
    );
    std::fs::write(dir.join("f.obj"), object).unwrap();
    let flags = |words: &[&str]| {
        let base = ["/NODEFAULTLIB", "/DLL", "/NOENTRY", "/MAP", "f.obj"];
        let (image, _) = run_with_warnings(&dir, &[&base[..], words].concat());
        assert!(image.is_ok(), "{words:?}");
        let map = std::fs::read_to_string(dir.join("out.map")).unwrap();
        let line = map.lines().find(|l| l.contains(" __guard_flags ")).unwrap();
        line.split_whitespace().next().unwrap().to_owned()
    };
    assert_eq!(flags(&[]), "0000:00000000");
    assert_eq!(flags(&["/EXPORT:f"]), "0000:00000100");
    assert_eq!(flags(&["/GUARD:CF"]), "0000:c0017400");
    let _ = std::fs::remove_dir_all(&dir);
}

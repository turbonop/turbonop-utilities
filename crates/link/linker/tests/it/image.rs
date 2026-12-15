//! The image's headers and the data directories the linker makes itself.

use std::path::Path;
use turbonop_linker::diagnostic::Code;
use turbonop_linker::{args, config, link};

use crate::common::{
    Section, Sym, Symbol, Typed, archive, arm64_code, at_rva, code, coff, coff_for, coff_groups,
    debug_link, debug_stream, defining, directory, feat, input, link_outcome, link_to,
    main_returning, n32, object, object_typed, optional_header, output_lines, run, run_warning,
    run_with_warnings, said, scratch, sections, sections_object, started, u16_at, u32_at,
    with_directives, write_all, x86_data,
};

/// `main` calls `y_$fo$` (and names `x_$fo$` and `plain`, unreferenced).
fn function_override_inputs(dir: &Path) {
    let main = object(
        &[0xE8, 0, 0, 0, 0, 0xC3],
        &[(1, 3, 4)], // REL32 to y_$fo$
        &[
            Sym("main", 1),
            Sym("plain", 0),
            Sym("x_$fo$", 0),
            Sym("y_$fo$", 0),
        ],
    );
    std::fs::write(dir.join("main.obj"), main).unwrap();
    let lib = archive(&[
        ("plain.obj", defining("plain"), &["plain"]),
        ("x.obj", defining("x_$fo$"), &["x_$fo$"]),
        ("y.obj", defining("y_$fo$"), &["y_$fo$"]),
    ]);
    std::fs::write(dir.join("t.lib"), lib).unwrap();
}

/// A name ending in `_$fo$` is never searched for, and undefined it is the
/// image base, not an error: `main`'s call reaches RVA 0, and only
/// plain.obj is loaded (its `ret` after `main`'s code, at 0x1010).
#[test]
fn a_function_overrides_name_is_the_image_base() {
    let dir = scratch("fo");
    function_override_inputs(&dir);
    let image = run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "main.obj",
            "t.lib",
        ],
    )
    .expect("links");
    let text = &sections(&image)[0];
    assert_eq!(text.0, ".text");
    assert_eq!(text.1, 0x11, "main and plain.obj's ret only");
    let call = at_rva(&image, 0x1000, 0x11);
    let target = 0x1005i64 + i64::from(i32::from_le_bytes(call[1..5].try_into().unwrap()));
    assert_eq!(target, 0, "the call reaches the image base");
    assert_eq!(call[0x10], 0xC3);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Even with an /ALTERNATENAME, a `_$fo$` name stays the image base.
#[test]
fn a_function_overrides_name_ignores_its_alternate_name() {
    let dir = scratch("fo-alternate");
    function_override_inputs(&dir);
    let image = run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/ALTERNATENAME:y_$fo$=plain",
            "main.obj",
            "t.lib",
        ],
    )
    .expect("links");
    let call = at_rva(&image, 0x1000, 5);
    let target = 0x1005i64 + i64::from(i32::from_le_bytes(call[1..5].try_into().unwrap()));
    assert_eq!(target, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

/// An ADDR64 to an undefined `_$fo$` name is the image base, with a base
/// relocation; an ADDR32NB is 0.
#[test]
fn a_function_overrides_address_is_the_base() {
    let dir = scratch("fo-addr64");
    let mut text = vec![0xC3];
    text.resize(20, 0);
    let main = object(
        &text,
        &[(8, 1, 1), (16, 1, 3)], // ADDR64, ADDR32NB
        &[Sym("main", 1), Sym("y_$fo$", 0)],
    );
    std::fs::write(dir.join("main.obj"), main).unwrap();
    let image = run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "main.obj",
        ],
    )
    .expect("links");
    let words = at_rva(&image, 0x1008, 12);
    assert_eq!(
        u64::from_le_bytes(words[..8].try_into().unwrap()),
        0x1_4000_0000
    );
    assert_eq!(u32_at(words, 8), 0);
    assert!(sections(&image).iter().any(|s| s.0 == ".reloc"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Other names with `$fo` in them are ordinary: searched for and loaded.
#[test]
fn only_the_suffix_makes_a_function_override() {
    let dir = scratch("fo-others");
    let names = ["z$fo$", "w_$fo$q", "v$FO$", "u_$fo_bdd$", "t$fo"];
    let mut text = Vec::new();
    let mut relocations = Vec::new();
    for i in 0..names.len() {
        relocations.push((1 + 5 * n32(i), 1 + n32(i), 4));
        text.extend_from_slice(&[0xE8, 0, 0, 0, 0]);
    }
    text.push(0xC3);
    let mut syms = vec![Sym("main", 1)];
    syms.extend(names.iter().map(|n| Sym(n, 0)));
    std::fs::write(dir.join("main.obj"), object(&text, &relocations, &syms)).unwrap();
    let members: Vec<(String, Vec<u8>, [&str; 1])> = names
        .iter()
        .enumerate()
        .map(|(i, n)| (format!("n{i}.obj"), defining(n), [*n]))
        .collect();
    let members: Vec<(&str, Vec<u8>, &[&str])> = members
        .iter()
        .map(|(m, d, n)| (m.as_str(), d.clone(), &n[..]))
        .collect();
    std::fs::write(dir.join("t.lib"), archive(&members)).unwrap();
    let image = run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "main.obj",
            "t.lib",
        ],
    )
    .expect("links");
    // main's 26 bytes, then each member's ret on 16 bytes.
    assert_eq!(sections(&image)[0].1, 0x20 + 0x10 * 4 + 1);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Without /SUBSYSTEM: main is the console's, WinMain Windows', a DLL is
/// Windows' whatever it defines (but main), and an EXE defining none of
/// them is LNK1221.
#[test]
fn the_subsystem_is_inferred_from_what_is_defined() {
    let dir = scratch("subsystem");
    for (file, names) in [
        ("main.obj", &["main"][..]),
        ("winmain.obj", &["WinMain", "foo"][..]),
        ("dllmain.obj", &["DllMain"][..]),
        ("foo.obj", &["foo"][..]),
    ] {
        let syms: Vec<Sym> = names.iter().map(|n| Sym(n, 1)).collect();
        std::fs::write(dir.join(file), object(&[0xC3], &[], &syms)).unwrap();
    }
    let subsystem = |image: Vec<u8>| u16_at(&image, optional_header(&image) + 68);
    let link = |words: &[&str]| run(&dir, words);
    assert_eq!(
        subsystem(link(&["/NODEFAULTLIB", "/ENTRY:main", "main.obj"]).unwrap()),
        3
    );
    assert_eq!(
        subsystem(link(&["/NODEFAULTLIB", "/ENTRY:foo", "winmain.obj"]).unwrap()),
        2
    );
    assert_eq!(
        subsystem(link(&["/NODEFAULTLIB", "/DLL", "/NOENTRY", "dllmain.obj"]).unwrap()),
        2
    );
    assert_eq!(
        subsystem(link(&["/NODEFAULTLIB", "/DLL", "/NOENTRY", "foo.obj"]).unwrap()),
        2
    );
    assert_eq!(
        subsystem(link(&["/NODEFAULTLIB", "/DLL", "/NOENTRY", "main.obj"]).unwrap()),
        3
    );
    assert_eq!(
        link(&["/NODEFAULTLIB", "/ENTRY:foo", "foo.obj"]),
        Err(vec![1221])
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// An image without base relocations has no .reloc, and its headers no
/// room for one (0x200 bytes: the Rich header unpadded); x64's volatile
/// metadata is there without a load configuration; an object without a
/// `@comp.id` is the Rich header's 0.
#[test]
fn a_minimal_image_is_link_exes_shape() {
    let dir = scratch("minimal");
    std::fs::write(dir.join("main.obj"), defining("main")).unwrap();
    std::fs::write(dir.join("other.obj"), defining("other")).unwrap();
    let image = run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "main.obj",
            "other.obj",
        ],
    )
    .expect("links");
    let names: Vec<String> = sections(&image).into_iter().map(|s| s.0).collect();
    assert_eq!(names, [".text", ".rdata"]);
    assert_eq!(
        u32_at(&image, optional_header(&image) + 60),
        0x200,
        "SizeOfHeaders"
    );
    assert_eq!(u32_at(&image, 0x3C), 0xA8, "two Rich entries, no padding");
    // The Rich header's entries, unmasked: (0, 2 objects), then link.exe's.
    let key = u32_at(&image, 0x84);
    let entry = |i: usize| {
        (
            u32_at(&image, 0x90 + 8 * i) ^ key,
            u32_at(&image, 0x94 + 8 * i) ^ key,
        )
    };
    assert_eq!(entry(0), (0, 2));
    assert_eq!(entry(1), (0x0102_90A5, 1));
    // The volatile metadata: 24 bytes, 0x18 then version 0x80008000.
    let rdata = &sections(&image)[1];
    let bytes = at_rva(&image, rdata.2, rdata.1 as usize);
    assert!(
        bytes
            .windows(8)
            .any(|w| w == [0x18, 0, 0, 0, 0, 0x80, 0, 0x80]),
        "no volatile metadata"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// /Brepro, as link.exe's IMAGE::Normalize computes it: the SHA-256 of the
/// image with every time stamp (the file header's, each debug directory
/// entry's) all ones and the repro entry's length and hash zero; the hash
/// in the repro entry, its last 4 bytes the time stamps.
#[test]
fn brepro_is_link_exes_hash() {
    use sha2::Digest;
    let dir = scratch("brepro");
    std::fs::write(dir.join("main.obj"), defining("main")).unwrap();
    let image = run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/Brepro",
            "main.obj",
        ],
    )
    .expect("links");
    let pe = u32_at(&image, 0x3C) as usize;
    let (debug, size) = directory(&image, 6);
    let entries = at_rva(&image, debug, size as usize).to_vec();
    let file_of = |rva: u32| {
        let s = sections(&image)
            .into_iter()
            .find(|s| s.2 <= rva && rva < s.2 + s.1)
            .unwrap();
        (s.4 + rva - s.2) as usize
    };
    let mut normal = image.clone();
    normal[pe + 8..pe + 12].fill(0xFF);
    let mut repro = None;
    for (i, e) in entries.chunks(28).enumerate() {
        let at = file_of(debug) + 28 * i + 4;
        normal[at..at + 4].fill(0xFF);
        if u32_at(e, 12) == 16 {
            repro = Some(u32_at(e, 24) as usize);
        }
    }
    let repro = repro.expect("a repro entry");
    assert_eq!(u32_at(&image, repro), 32);
    normal[repro..repro + 36].fill(0);
    let hash: [u8; 32] = sha2::Sha256::digest(&normal).into();
    assert_eq!(&image[repro + 4..repro + 36], &hash);
    assert_eq!(&image[pe + 8..pe + 12], &hash[28..]);
    for i in 0..entries.len() / 28 {
        let at = file_of(debug) + 28 * i + 4;
        assert_eq!(&image[at..at + 4], &hash[28..], "entry {i}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The Rich header lists the command line's objects' tools as link.exe
/// walks them, from the last object to the first, each tool new to it put
/// at the front (so a tool used first and last is listed after one used
/// only between); then the linker.
#[test]
fn the_rich_header_lists_the_command_lines_tools_in_order() {
    let dir = scratch("rich-order");
    let made_by = |name: &'static str, comp_id: u32| {
        let syms = [
            Typed {
                name: "@comp.id",
                section: -1,
                value: comp_id,
                ty: 0,
                class: 3,
            },
            Typed {
                name,
                section: 1,
                value: 0,
                ty: 0x20,
                class: 2,
            },
        ];
        object_typed(&[0xC3], &[], &syms)
    };
    std::fs::write(dir.join("a.obj"), made_by("main", 0x0104_0001)).unwrap();
    std::fs::write(dir.join("b.obj"), made_by("b", 0x0105_0002)).unwrap();
    std::fs::write(dir.join("c.obj"), made_by("c", 0x0104_0001)).unwrap();
    for (order, expected) in [
        (
            ["a.obj", "b.obj", "c.obj"],
            [(0x0105_0002, 1), (0x0104_0001, 2)],
        ),
        (
            ["a.obj", "c.obj", "b.obj"],
            [(0x0104_0001, 2), (0x0105_0002, 1)],
        ),
    ] {
        let mut words = vec!["/NODEFAULTLIB", "/ENTRY:main", "/SUBSYSTEM:CONSOLE"];
        words.extend(order);
        let image = run(&dir, &words).expect("links");
        let key = u32_at(&image, 0x84);
        let entry = |i: usize| {
            (
                u32_at(&image, 0x90 + 8 * i) ^ key,
                u32_at(&image, 0x94 + 8 * i) ^ key,
            )
        };
        assert_eq!([entry(0), entry(1)], expected, "{order:?}");
        assert_eq!(entry(2), (0x0102_90A5, 1));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/BASE:@file,key` as link.exe 14.52 reads it: the first line of the key
/// (any case; `;` a comment; numbers as `strtoul` reads them) gives the
/// base and the largest size (LNK4013 past it); a key the file hasn't is
/// LNK4198 and the default base. A 64-bit image below 4 GB is LNK4281; a
/// base not on 64 KB, LNK1224. A link of no object is LNK4001 (and
/// LNK4068 without `/MACHINE`).
#[test]
fn bases_as_link_exe_reads_them() {
    let dir = scratch("bases");
    std::fs::write(dir.join("one.obj"), defining("f")).unwrap();
    std::fs::write(
        dir.join("bases.txt"),
        "; bases
alpha 0x10000000 0x100000
Beta 0x180000000 0x1000 ; small
alpha 0x50000000
odd 0x180001000
",
    )
    .unwrap();
    let base_of = |image: &[u8]| {
        let pe = u32_at(image, 0x3C) as usize;
        u64::from_le_bytes(image[pe + 48..pe + 56].try_into().unwrap())
    };
    let bases = input(&dir, "bases.txt");
    let link = |key: &str| {
        run_with_warnings(
            &dir,
            &[
                "/NODEFAULTLIB",
                "/DLL",
                "/NOENTRY",
                &format!("/BASE:@{bases},{key}"),
                "one.obj",
            ],
        )
    };
    let (image, warnings) = link("ALPHA");
    assert_eq!(base_of(&image.unwrap()), 0x1000_0000);
    assert_eq!(warnings, [4281]);
    let (image, warnings) = link("beta");
    assert_eq!(base_of(&image.unwrap()), 0x1_8000_0000);
    assert_eq!(warnings, [4013]);
    let (image, warnings) = link("nothere");
    assert_eq!(base_of(&image.unwrap()), 0x1_8000_0000);
    assert_eq!(warnings, [4198]);
    let (image, _) = link("odd");
    assert_eq!(image.unwrap_err(), [1224]);
    // No object: LNK4001, LNK4068; a DLL is still made.
    let (image, warnings) = run_with_warnings(&dir, &["/NODEFAULTLIB", "/DLL", "/NOENTRY"]);
    assert!(image.is_ok());
    assert_eq!(warnings, [4001, 4068]);
    // Its machine is the linker's own, as link.exe's is.
    let image = image.unwrap();
    let at = u32::from_le_bytes(image[0x3C..0x40].try_into().unwrap()) as usize + 4;
    let own = if cfg!(all(windows, target_arch = "aarch64")) {
        0xAA64
    } else {
        0x8664
    };
    assert_eq!(u16::from_le_bytes([image[at], image[at + 1]]), own);
    // (Not where /WHOLEARCHIVE takes a library's objects.)
    let library = archive(&[("f.obj", defining("f"), &["f"])]);
    std::fs::write(dir.join("whole.lib"), library).unwrap();
    for option in ["/WHOLEARCHIVE", "/WHOLEARCHIVE:whole.lib"] {
        let words = [option, "/NODEFAULTLIB", "/DLL", "/NOENTRY", "whole.lib"];
        let (image, warnings) = run_with_warnings(&dir, &words);
        assert!(
            image.is_ok() && warnings.is_empty(),
            "{option}: {warnings:?}"
        );
    }
}

/// The CET options, as link.exe 14.52 writes them: a debug directory entry
/// of type 20 (`EX_DLLCHARACTERISTICS`), last, its 4 bytes after the other
/// debug data: `/CETCOMPAT` 1, `/CETCOMPATSTRICT` 2,
/// `/CETIPVALIDATIONRELAXED` 4, `/CETDYNAMICAPISINPROC` 8 (`:NO` clears
/// one); no entry when none is set. `/HOTPATCHCOMPATIBLE`'s is 0x80.
#[test]
fn cet_options_are_extended_dll_characteristics() {
    let dir = scratch("cet");
    std::fs::write(dir.join("one.obj"), defining("f")).unwrap();
    let entries = |more: &[&str]| -> Vec<(u32, u32)> {
        let mut words = vec!["/NODEFAULTLIB", "/DLL", "/NOENTRY", "/Brepro"];
        words.extend_from_slice(more);
        words.push("one.obj");
        let image = run(&dir, &words).expect("links");
        let (rva, size) = directory(&image, 6);
        let d = at_rva(&image, rva, size as usize).to_vec();
        d.chunks(28)
            .map(|e| {
                let (ty, len, at) = (u32_at(e, 12), u32_at(e, 16), u32_at(e, 20));
                let value = if ty == 20 {
                    assert_eq!(len, 4);
                    u32_at(at_rva(&image, at, 4), 0)
                } else {
                    0
                };
                (ty, value)
            })
            .collect()
    };
    assert_eq!(entries(&[]), [(13, 0), (16, 0)]);
    assert_eq!(entries(&["/CETCOMPAT"]), [(13, 0), (16, 0), (20, 1)]);
    assert_eq!(
        entries(&[
            "/CETCOMPAT",
            "/CETCOMPATSTRICT",
            "/CETIPVALIDATIONRELAXED",
            "/CETDYNAMICAPISINPROC",
        ]),
        [(13, 0), (16, 0), (20, 0xF)]
    );
    assert_eq!(
        entries(&["/CETCOMPATSTRICT", "/CETCOMPAT:NO"]),
        [(13, 0), (16, 0), (20, 2)]
    );
    assert_eq!(entries(&["/CETDYNAMICAPISINPROC:NO"]), [(13, 0), (16, 0)]);
    assert_eq!(
        entries(&["/CETCOMPAT", "/HOTPATCHCOMPATIBLE", "/FUNCTIONPADMIN"]),
        [(13, 0), (16, 0), (20, 0x81)]
    );
    // (Without room for a patch: refused, before what is unresolved is
    // said; an object's directive asks for it, too.)
    let directive = with_directives("g", " /hotpatchcompatible");
    std::fs::write(dir.join("two.obj"), directive).unwrap();
    for more in [&["/HOTPATCHCOMPATIBLE", "/INCLUDE:nope"][..], &["two.obj"]] {
        let base = ["/NODEFAULTLIB", "/DLL", "/NOENTRY", "one.obj"];
        let words = [&base[..], more].concat();
        let words: Vec<String> = words.into_iter().map(str::to_owned).collect();
        let outcome = link_outcome(&dir, &words);
        let codes: Vec<u32> = outcome
            .diagnostics
            .iter()
            .map(turbonop_linker::diagnostic::Diagnostic::number)
            .collect();
        assert_eq!((codes, outcome.written), (vec![1367], false));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/EXPORTPADMIN[:n]`: padding (int3) before each exported function's code
/// (6 bytes on x64 without a number, as `/FUNCTIONPADMIN`'s; the larger
/// of the two with both), then its alignment. `/EMITVOLATILEMETADATA:NO`:
/// no volatile metadata (the map lists no `__volatile_metadata`).
/// (link.exe 14.52's.)
#[test]
fn export_padding_and_volatile_metadata() {
    let dir = scratch("exportpad");
    std::fs::write(dir.join("one.obj"), defining("f")).unwrap();
    let base = ["/NODEFAULTLIB", "/DLL", "/NOENTRY", "/EXPORT:f"];
    let start = |more: &[&str]| -> u32 {
        let words: Vec<&str> = base
            .iter()
            .chain(more)
            .chain(&["one.obj"])
            .copied()
            .collect();
        let image = run(&dir, &words).expect("links");
        let (edata, _) = directory(&image, 0);
        let functions = u32_at(at_rva(&image, edata, 40), 28);
        u32_at(at_rva(&image, functions, 4), 0) - sections(&image)[0].2
    };
    assert_eq!(start(&[]), 0);
    // (6, then the object's 16-byte alignment.)
    assert_eq!(start(&["/EXPORTPADMIN"]), 16);
    assert_eq!(start(&["/EXPORTPADMIN:32"]), 32);
    assert_eq!(start(&["/EXPORTPADMIN:32", "/FUNCTIONPADMIN:48"]), 48);
    let map_of = |more: &[&str]| -> String {
        let map = format!("/MAP:{}", input(&dir, "out.map"));
        let words: Vec<&str> = base
            .iter()
            .chain(more)
            .chain(&[map.as_str(), "one.obj"])
            .copied()
            .collect();
        run(&dir, &words).expect("links");
        String::from_utf8(std::fs::read(dir.join("out.map")).unwrap()).unwrap()
    };
    assert!(map_of(&[]).contains(" __volatile_metadata "));
    assert!(!map_of(&["/EMITVOLATILEMETADATA:NO"]).contains(" __volatile_metadata "));
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/FIXED`, `/DYNAMICBASE` and `/HIGHENTROPYVA`, as link.exe 14.52 takes
/// them (each given, given `:NO`, or not; an EXE and a DLL): the image's
/// DllCharacteristics and Characteristics, or `None` for LNK1295.
/// - x64's `HIGH_ENTROPY_VA` is on unless `/HIGHENTROPYVA:NO`, with
///   `/DYNAMICBASE:NO` or `/FIXED` too.
/// - An EXE's `/DYNAMICBASE:NO` is `/FIXED`, unless `/FIXED:NO`.
/// - `/FIXED` and `/DYNAMICBASE`, both given, are LNK1295.
#[test]
fn fixed_and_dynamic_base_are_link_exes() {
    let dir = scratch("fixed");
    std::fs::write(dir.join("main.obj"), defining("main")).unwrap();
    // (What parsing the command line says: link.exe's LNK1295 and LNK4075
    // come before the link.)
    let said = |words: &[&str]| {
        let words = args::command_line(words.iter().map(|w| (*w).to_owned()), None, None, &|p| {
            std::fs::read(p)
        })
        .unwrap();
        let mut diags = Vec::new();
        config::parse(&words, &mut diags);
        diags
    };
    let lnk1295 = config::OptionProblem::error(
        Code::OPTIONS_CONFLICT,
        "'/FIXED' can't be combined with '/DYNAMICBASE'; remove '/FIXED'",
    );
    // (The options; the DllCharacteristics and Characteristics, or None.)
    type Case = (&'static [&'static str], Option<(u16, u16)>);
    let cases: &[Case] = &[
        (&[], Some((0x8160, 0x0022))),
        (&["/HIGHENTROPYVA"], Some((0x8160, 0x0022))),
        (&["/HIGHENTROPYVA:NO"], Some((0x8140, 0x0022))),
        (&["/DYNAMICBASE"], Some((0x8160, 0x0022))),
        (&["/DYNAMICBASE", "/HIGHENTROPYVA"], Some((0x8160, 0x0022))),
        (
            &["/DYNAMICBASE", "/HIGHENTROPYVA:NO"],
            Some((0x8140, 0x0022)),
        ),
        (&["/DYNAMICBASE:NO"], Some((0x8120, 0x0023))),
        (
            &["/DYNAMICBASE:NO", "/HIGHENTROPYVA"],
            Some((0x8120, 0x0023)),
        ),
        (
            &["/DYNAMICBASE:NO", "/HIGHENTROPYVA:NO"],
            Some((0x8100, 0x0023)),
        ),
        (&["/FIXED"], Some((0x8120, 0x0023))),
        (&["/FIXED", "/HIGHENTROPYVA"], Some((0x8120, 0x0023))),
        (&["/FIXED", "/HIGHENTROPYVA:NO"], Some((0x8100, 0x0023))),
        (&["/FIXED", "/DYNAMICBASE"], None),
        (&["/FIXED", "/DYNAMICBASE", "/HIGHENTROPYVA"], None),
        (&["/FIXED", "/DYNAMICBASE", "/HIGHENTROPYVA:NO"], None),
        (&["/FIXED", "/DYNAMICBASE:NO"], Some((0x8120, 0x0023))),
        (
            &["/FIXED", "/DYNAMICBASE:NO", "/HIGHENTROPYVA"],
            Some((0x8120, 0x0023)),
        ),
        (
            &["/FIXED", "/DYNAMICBASE:NO", "/HIGHENTROPYVA:NO"],
            Some((0x8100, 0x0023)),
        ),
        (&["/FIXED:NO"], Some((0x8160, 0x0022))),
        (&["/FIXED:NO", "/HIGHENTROPYVA"], Some((0x8160, 0x0022))),
        (&["/FIXED:NO", "/HIGHENTROPYVA:NO"], Some((0x8140, 0x0022))),
        (&["/FIXED:NO", "/DYNAMICBASE"], Some((0x8160, 0x0022))),
        (
            &["/FIXED:NO", "/DYNAMICBASE", "/HIGHENTROPYVA"],
            Some((0x8160, 0x0022)),
        ),
        (
            &["/FIXED:NO", "/DYNAMICBASE", "/HIGHENTROPYVA:NO"],
            Some((0x8140, 0x0022)),
        ),
        (&["/FIXED:NO", "/DYNAMICBASE:NO"], Some((0x8120, 0x0022))),
        (
            &["/FIXED:NO", "/DYNAMICBASE:NO", "/HIGHENTROPYVA"],
            Some((0x8120, 0x0022)),
        ),
        (
            &["/FIXED:NO", "/DYNAMICBASE:NO", "/HIGHENTROPYVA:NO"],
            Some((0x8100, 0x0022)),
        ),
        (&["/DLL"], Some((0x0160, 0x2022))),
        (&["/DLL", "/HIGHENTROPYVA"], Some((0x0160, 0x2022))),
        (&["/DLL", "/HIGHENTROPYVA:NO"], Some((0x0140, 0x2022))),
        (&["/DLL", "/DYNAMICBASE"], Some((0x0160, 0x2022))),
        (
            &["/DLL", "/DYNAMICBASE", "/HIGHENTROPYVA"],
            Some((0x0160, 0x2022)),
        ),
        (
            &["/DLL", "/DYNAMICBASE", "/HIGHENTROPYVA:NO"],
            Some((0x0140, 0x2022)),
        ),
        (&["/DLL", "/DYNAMICBASE:NO"], Some((0x0120, 0x2022))),
        (
            &["/DLL", "/DYNAMICBASE:NO", "/HIGHENTROPYVA"],
            Some((0x0120, 0x2022)),
        ),
        (
            &["/DLL", "/DYNAMICBASE:NO", "/HIGHENTROPYVA:NO"],
            Some((0x0100, 0x2022)),
        ),
        (&["/DLL", "/FIXED"], Some((0x0120, 0x2023))),
        (
            &["/DLL", "/FIXED", "/HIGHENTROPYVA"],
            Some((0x0120, 0x2023)),
        ),
        (
            &["/DLL", "/FIXED", "/HIGHENTROPYVA:NO"],
            Some((0x0100, 0x2023)),
        ),
        (&["/DLL", "/FIXED", "/DYNAMICBASE"], None),
        (&["/DLL", "/FIXED", "/DYNAMICBASE", "/HIGHENTROPYVA"], None),
        (
            &["/DLL", "/FIXED", "/DYNAMICBASE", "/HIGHENTROPYVA:NO"],
            None,
        ),
        (
            &["/DLL", "/FIXED", "/DYNAMICBASE:NO"],
            Some((0x0120, 0x2023)),
        ),
        (
            &["/DLL", "/FIXED", "/DYNAMICBASE:NO", "/HIGHENTROPYVA"],
            Some((0x0120, 0x2023)),
        ),
        (
            &["/DLL", "/FIXED", "/DYNAMICBASE:NO", "/HIGHENTROPYVA:NO"],
            Some((0x0100, 0x2023)),
        ),
        (&["/DLL", "/FIXED:NO"], Some((0x0160, 0x2022))),
        (
            &["/DLL", "/FIXED:NO", "/HIGHENTROPYVA"],
            Some((0x0160, 0x2022)),
        ),
        (
            &["/DLL", "/FIXED:NO", "/HIGHENTROPYVA:NO"],
            Some((0x0140, 0x2022)),
        ),
        (
            &["/DLL", "/FIXED:NO", "/DYNAMICBASE"],
            Some((0x0160, 0x2022)),
        ),
        (
            &["/DLL", "/FIXED:NO", "/DYNAMICBASE", "/HIGHENTROPYVA"],
            Some((0x0160, 0x2022)),
        ),
        (
            &["/DLL", "/FIXED:NO", "/DYNAMICBASE", "/HIGHENTROPYVA:NO"],
            Some((0x0140, 0x2022)),
        ),
        (
            &["/DLL", "/FIXED:NO", "/DYNAMICBASE:NO"],
            Some((0x0120, 0x2022)),
        ),
        (
            &["/DLL", "/FIXED:NO", "/DYNAMICBASE:NO", "/HIGHENTROPYVA"],
            Some((0x0120, 0x2022)),
        ),
        (
            &["/DLL", "/FIXED:NO", "/DYNAMICBASE:NO", "/HIGHENTROPYVA:NO"],
            Some((0x0100, 0x2022)),
        ),
    ];
    for (options, want) in cases {
        let mut words = vec![
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "main.obj",
        ];
        words.extend_from_slice(options);
        let got = run_warning(&[4075], &dir, &words).map(|image| {
            let pe = u32_at(&image, 0x3C) as usize;
            (
                u16_at(&image, optional_header(&image) + 70),
                u16_at(&image, pe + 22),
            )
        });
        match want {
            Some(want) => assert_eq!(got, Ok(*want), "{options:?}"),
            None => assert_eq!(said(&words), std::slice::from_ref(&lnk1295), "{options:?}"),
        }
    }
    // `/PROFILE` keeps the relocations, `/FIXED` or not (LNK4075).
    let base = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "main.obj",
        "/DEBUG:NONE",
    ];
    let with = |more: &[&'static str]| {
        base.iter()
            .copied()
            .chain(more.iter().copied())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        said(&with(&["/FIXED", "/PROFILE"])),
        [config::OptionProblem::warning(
            Code::OPTION_WITHOUT_EFFECT,
            "'/FIXED' has no effect together with '/PROFILE'"
        )]
    );
    for (more, want) in [
        (&["/FIXED", "/PROFILE"][..], (0x8160, 0x0022)),
        (&["/DYNAMICBASE:NO", "/PROFILE"][..], (0x8120, 0x0022)),
    ] {
        let image = run_warning(&[4075], &dir, &with(more)).expect("links");
        let pe = u32_at(&image, 0x3C) as usize;
        assert_eq!(
            (
                u16_at(&image, optional_header(&image) + 70),
                u16_at(&image, pe + 22)
            ),
            want,
            "{more:?}"
        );
    }
    assert_eq!(
        said(&with(&["/DYNAMICBASE", "/PROFILE", "/FIXED"])),
        [lnk1295]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// LNK1223, as link.exe's on ARM64 and x64: an object's `.pdata` entries
/// whose functions are not in strictly increasing order (a function given
/// twice too) are a fatal error; separate `.pdata` sections are each
/// checked alone. A function given as its section's symbol and an offset
/// (clang's in a named section) is at that offset.
#[test]
fn unordered_function_tables_are_link_exes_lnk1223() {
    let dir = scratch("lnk1223");
    // `main` and `f1` at 0, `f2` at 0x10; one `.pdata` section per order
    // given, its entries for those functions (symbols main, f1, f2, xd;
    // 10 and 11: `.text` and 0, `.text` and 0x10).
    let object = |machine: u16, orders: &[&[u32]]| -> Vec<u8> {
        let arm64 = machine == 0xAA64;
        let (code, xdata) = if arm64 {
            let words = [0xD65F_03C0u32, 0, 0, 0, 0xD65F_03C0, 0, 0, 0];
            (arm64_code(&words, &[]), None)
        } else {
            let mut data = vec![0u8; 0x20];
            data[0] = 0xC3;
            data[0x10] = 0xC3;
            let xdata = Section {
                name: ".xdata",
                characteristics: 0x4030_0040,
                data: vec![1, 0, 0, 0],
                relocations: Vec::new(),
                comdat: None,
            };
            (code(&data, &[], false), Some(xdata))
        };
        let mut sections = vec![code];
        sections.extend(xdata);
        let first = n32(2 * (sections.len() + orders.len()));
        for order in orders {
            let mut data = Vec::new();
            let mut relocations = Vec::new();
            for &f in *order {
                let at = n32(data.len());
                let (symbol, offset) = if f >= 10 {
                    (0, (f - 10) * 0x10)
                } else {
                    (first + f, 0)
                };
                if arm64 {
                    // Begin (ADDR32NB), packed unwind data (one instruction).
                    data.extend_from_slice(&offset.to_le_bytes());
                    data.extend_from_slice(&0x0020_0005u32.to_le_bytes());
                    relocations.push((at, symbol, 2));
                } else {
                    // Begin, end, unwind data (ADDR32NB).
                    data.extend_from_slice(&offset.to_le_bytes());
                    data.extend_from_slice(&(offset + 1).to_le_bytes());
                    data.extend_from_slice(&[0, 0, 0, 0]);
                    relocations.push((at, symbol, 3));
                    relocations.push((at + 4, symbol, 3));
                    relocations.push((at + 8, first + 3, 3));
                }
            }
            sections.push(Section {
                name: ".pdata",
                characteristics: 0x4030_0040,
                data,
                relocations,
                comdat: None,
            });
        }
        let symbols = [
            Symbol("main", 0, 1, 0x20, 2),
            Symbol("f1", 0, 1, 0x20, 2),
            Symbol("f2", 0x10, 1, 0x20, 2),
            Symbol("xd", 0, 2, 0, 3),
        ];
        coff_for(machine, &sections, &symbols)
    };
    for machine in [0xAA64u16, 0x8664] {
        for (k, (orders, fails)) in [
            (&[&[1u32, 2][..]][..], false),
            (&[&[2, 1][..]][..], true),
            (&[&[1, 1][..]][..], true),
            (&[&[2][..], &[1][..]][..], false),
            (&[&[10, 11][..]][..], false),
        ]
        .into_iter()
        .enumerate()
        {
            let name = format!("p{machine:x}_{k}.obj");
            std::fs::write(dir.join(&name), object(machine, orders)).unwrap();
            let words: Vec<String> = [
                "/NODEFAULTLIB",
                "/ENTRY:main",
                "/SUBSYSTEM:CONSOLE",
                &format!(
                    "/OUT:{}",
                    dir.join(format!("p{machine:x}_{k}.exe")).display()
                ),
                &name,
            ]
            .map(str::to_owned)
            .to_vec();
            let outcome = link_outcome(&dir, &words);
            let found: Vec<_> = outcome
                .diagnostics
                .iter()
                .filter(|d| d.is_error())
                .map(|d| {
                    let source = d.source.as_deref().map(|s| Path::new(s).file_name());
                    (d.number(), d.message.as_str(), source.flatten())
                })
                .collect();
            if fails {
                assert_eq!(
                    found,
                    [(
                        1223,
                        "the object's function table (.pdata) is damaged or out of order",
                        Some(std::ffi::OsStr::new(&name))
                    )],
                    "{machine:x} {orders:?}"
                );
                assert!(!outcome.written);
            } else {
                assert_eq!(found, [], "{machine:x} {orders:?}");
                assert!(outcome.written);
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/KERNEL` as link.exe 14.52 has it: LNK4257 of each object whose
/// `@feat.00` says it was compiled without `/kernel` (not of one that says
/// nothing), and no volatile metadata unless `/EMITVOLATILEMETADATA` asks.
#[test]
fn a_kernel_image() {
    let dir = scratch("kernel");
    let with = |name, flags: &[u32]| {
        let symbols: Vec<Symbol> = [Symbol(name, 0, 1, 0x20, 2)]
            .into_iter()
            .chain(flags.iter().map(|&f| feat(f)))
            .collect();
        coff(&[code(&[0xC3], &[], false)], &symbols)
    };
    write_all(
        &dir,
        &[
            ("user.obj", with("start", &[0x8001_0090])),
            ("kernel.obj", with("start", &[0xC001_0090])),
            ("old.obj", with("start", &[0x1])),
            ("none.obj", with("start", &[])),
        ],
    );
    let links = |words: &[&str]| {
        let (codes, image) = started(&dir, words);
        let groups = coff_groups(&image.expect("links"));
        let metadata = groups.iter().any(|g| g.2 == ".rdata$voltmd");
        (codes, metadata)
    };
    assert_eq!(links(&["user.obj"]), (vec![], true));
    assert_eq!(links(&["user.obj", "/KERNEL"]), (vec![4257], false));
    for quiet in ["kernel.obj", "old.obj", "none.obj"] {
        assert_eq!(links(&[quiet, "/KERNEL"]), (vec![], false), "{quiet}");
    }
    assert_eq!(
        links(&["kernel.obj", "/EMITVOLATILEMETADATA", "/KERNEL"]),
        (vec![], true)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// An executable without `/DYNAMICBASE` is `/FIXED` (no base relocations,
/// `RELOCS_STRIPPED`) unless `/FIXED:NO`; a DLL keeps its relocations.
/// x64's `HIGH_ENTROPY_VA` stays with `/FIXED` or without `/DYNAMICBASE`,
/// not without `/LARGEADDRESSAWARE`, whose EXE is based at 0x400000.
/// x86's `/HIGHENTROPYVA`, even `:NO`, is LNK1246. (As link.exe 14.52.)
#[test]
fn an_executable_without_dynamicbase_is_fixed() {
    let dir = scratch("dynamicbase-no");
    for (machine, main) in [(0x14Cu16, "_main"), (0x8664, "main")] {
        let o = coff_for(
            machine,
            &[
                code(&[0xC3], &[], false),
                x86_data(&[0; 8], 8, &[(0, 5, if machine == 0x14C { 6 } else { 1 })]),
            ],
            &[feat(1), Symbol(main, 0, 1, 0x20, 2)],
        );
        let name = format!("a{machine:x}.obj");
        std::fs::write(dir.join(&name), o).unwrap();
        let link = |options: &[&str]| -> (u16, u16, u64, bool) {
            let words = [
                &["/BREPRO", "/ENTRY:main", "/SUBSYSTEM:CONSOLE"][..],
                options,
                &[name.as_str()],
            ]
            .concat();
            let image = run_warning(&[4086], &dir, &words)
                .unwrap_or_else(|_| panic!("{:?}", output_lines(&dir, &words)));
            let pe = u32_at(&image, 0x3C) as usize;
            let opt = optional_header(&image);
            let base = if machine == 0x14C {
                u64::from(u32_at(&image, opt + 28))
            } else {
                u64::from(u32_at(&image, opt + 24)) | u64::from(u32_at(&image, opt + 28)) << 32
            };
            let reloc = sections(&image).iter().any(|s| s.0 == ".reloc");
            (
                u16_at(&image, pe + 22),
                u16_at(&image, opt + 70),
                base,
                reloc,
            )
        };
        if machine == 0x14C {
            assert_eq!(
                link(&["/DYNAMICBASE:NO"]),
                (0x103, 0x8500, 0x40_0000, false)
            );
            assert_eq!(
                link(&["/DYNAMICBASE:NO", "/FIXED:NO"]),
                (0x102, 0x8500, 0x40_0000, true)
            );
            assert!(link(&["/DYNAMICBASE:NO", "/DLL"]).3);
            for heva in ["/HIGHENTROPYVA", "/HIGHENTROPYVA:NO"] {
                assert_eq!(
                    run_warning(&[4086], &dir, &["/ENTRY:main", heva, name.as_str()]),
                    Err(vec![1246])
                );
            }
        } else {
            assert_eq!(
                link(&["/DYNAMICBASE:NO"]),
                (0x23, 0x8120, 0x1_4000_0000, false)
            );
            assert_eq!(link(&["/FIXED"]), (0x23, 0x8120, 0x1_4000_0000, false));
            assert_eq!(
                link(&["/FIXED", "/HIGHENTROPYVA:NO"]),
                (0x23, 0x8100, 0x1_4000_0000, false)
            );
            assert_eq!(
                link(&["/LARGEADDRESSAWARE:NO"]),
                (0x2, 0x8140, 0x40_0000, true)
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/STUB`: the file's bytes (padded to 8) before the Rich header, its
/// `e_lfanew` set; at least 64 bytes and "MZ" (else LNK1132); relocations
/// starting before 0x40 are LNK4060's "missing full MS-DOS header"; each
/// about the file as given. (As link.exe 14.52's, byte for byte.)
#[test]
fn a_stub_is_link_exes() {
    let dir = scratch("stub");
    std::fs::write(dir.join("e.obj"), defining("e")).unwrap();
    let stub = |size: usize, relocations: u16| {
        let mut b = vec![0u8; size];
        b[..2].copy_from_slice(b"MZ");
        if size >= 0x1A {
            b[0x18..0x1A].copy_from_slice(&relocations.to_le_bytes());
        }
        for (i, x) in b.iter_mut().enumerate().skip(0x40) {
            *x = u8::try_from(i & 0xFF).unwrap();
        }
        b
    };
    std::fs::write(dir.join("odd.bin"), stub(0x45, 0x40)).unwrap();
    std::fs::write(dir.join("short.bin"), stub(0x3F, 0x40)).unwrap();
    std::fs::write(dir.join("old.bin"), stub(0x80, 0)).unwrap();
    let base = ["/NODEFAULTLIB", "/DLL", "/NOENTRY", "/Brepro", "e.obj"];
    let with = |file: &str| {
        let word = format!("/STUB:{}", input(&dir, file));
        let mut words: Vec<&str> = base.to_vec();
        words.push(&word);
        (output_lines(&dir, &words), input(&dir, file))
    };
    // The image: the stub, padded; the Rich header after it.
    let (lines, _) = with("odd.bin");
    assert_eq!(lines, Vec::<String>::new());
    let image = std::fs::read(dir.join("out.dll")).unwrap();
    let mut given = stub(0x45, 0x40);
    given.resize(0x48, 0);
    let pe = u32_at(&image, 0x3C) as usize;
    assert_eq!(image[..0x3C], given[..0x3C]);
    assert_eq!(image[0x40..0x48], given[0x40..]);
    let key = u32_at(&image, 0x4C);
    assert_eq!(u32_at(&image, 0x48) ^ key, 0x536E_6144); // "DanS"
    assert_eq!(&image[pe..pe + 4], b"PE\0\0");
    // The checksum: the padded stub's length and bytes (as given), and
    // each entry's ID rotated by its count.
    let rich = (0x48..pe)
        .step_by(4)
        .find(|&at| &image[at..at + 4] == b"Rich")
        .unwrap();
    let mut sum = 0x48u32;
    for (i, &b) in given.iter().enumerate() {
        sum = sum.wrapping_add(u32::from(b).rotate_left(n32(i)));
    }
    for at in (0x48 + 16..rich).step_by(8) {
        let (id, count) = (u32_at(&image, at) ^ key, u32_at(&image, at + 4) ^ key);
        sum = sum.wrapping_add(id.rotate_left(count & 0xFF));
    }
    assert_eq!(sum, key);
    let (lines, shown) = with("short.bin");
    assert_eq!(
        lines,
        [format!(
            "{shown} : fatal error LNK1132: not an MS-DOS program that can be the stub: '{shown}'"
        )]
    );
    let (lines, shown) = with("old.bin");
    assert_eq!(
        lines,
        [format!(
            "{shown} : warning LNK4060: the stub program's MS-DOS header is shorter than 64 bytes"
        )]
    );
    let (lines, shown) = with("none.bin");
    assert_eq!(
        lines,
        [format!(
            "{shown} : fatal error LNK1104: cannot open file '{shown}'"
        )]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A DLL ignores `/TSAWARE` and `/LARGEADDRESSAWARE:NO` (LNK4075 each,
/// once the link is resolved): an x64 DLL stays large-address aware. (As
/// link.exe 14.52's.)
#[test]
fn a_dll_ignores_tsaware_and_largeaddressaware_no() {
    let dir = scratch("dll-ignores");
    std::fs::write(dir.join("e.obj"), defining("e")).unwrap();
    let words = [
        "/NODEFAULTLIB",
        "/DLL",
        "/NOENTRY",
        "/LARGEADDRESSAWARE:NO",
        "/TSAWARE",
        "e.obj",
    ];
    assert_eq!(
        output_lines(&dir, &words),
        [
            "LINK : warning LNK4075: '/TSAWARE' has no effect together with '/DLL'",
            "LINK : warning LNK4075: '/LARGEADDRESSAWARE:NO' has no effect together with '/DLL'",
        ]
    );
    let image = std::fs::read(dir.join("out.dll")).unwrap();
    let pe = u32_at(&image, 0x3C) as usize;
    // (Characteristics: LARGE_ADDRESS_AWARE; DllCharacteristics: no
    // TERMINAL_SERVER_AWARE.)
    assert_eq!(u16_at(&image, pe + 22) & 0x20, 0x20);
    assert_eq!(u16_at(&image, pe + 24 + 70) & 0x8000, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/DRIVER[:WDM][,UPONLY]` and the native subsystem, as link.exe 14.52
/// makes them (x64):
/// - Every section is `NOT_PAGED` but those named `PAGE...`, discardable
///   ones and `.reloc`; `INIT` is discardable. The sections go non-paged,
///   then paged, then discardable, then `.reloc`.
/// - No `TSAWARE`; the checksum written (`/RELEASE` too); `UPONLY` is
///   `UP_SYSTEM_ONLY`; `WDM` is `WDM_DRIVER`, its OS and subsystem versions
///   1.10.
/// - `/DYNAMICBASE:NO` is LNK1295, about the image; `/NOENTRY` without
///   `/DLL` LNK1325.
#[test]
fn a_driver_is_link_exes() {
    let dir = scratch("driver");
    let section = |name: &'static str, characteristics: u32| Section {
        name,
        characteristics,
        data: vec![0xC3; 16],
        relocations: Vec::new(),
        comdat: None,
    };
    let obj = coff(
        &[
            section(".text", 0x6050_0020),
            section("PAGE", 0x6050_0020),
            section("INIT", 0x6050_0020),
            section(".data", 0xC050_0040),
        ],
        &[Symbol("f", 0, 1, 0x20, 2)],
    );
    std::fs::write(dir.join("d.obj"), obj).unwrap();
    let link = |options: &[&str]| {
        let mut words = vec!["/NODEFAULTLIB", "/Brepro", "/ENTRY:f", "d.obj"];
        words.extend_from_slice(options);
        run(&dir, &words)
    };
    let characteristics = |image: &[u8]| -> Vec<(String, u32)> {
        let pe = u32_at(image, 0x3C) as usize;
        let at = pe + 24 + u16_at(image, pe + 20) as usize;
        sections(image)
            .into_iter()
            .enumerate()
            .map(|(i, s)| (s.0, u32_at(image, at + 40 * i + 36)))
            .collect()
    };
    // (CheckSumMappedFile's: 16-bit words summed with their carries, the
    // field as 0, plus the length.)
    let checksum = |image: &[u8]| {
        let field = optional_header(image) + 64;
        let mut sum = 0u32;
        for (i, w) in image.chunks(2).enumerate() {
            if i * 2 == field || i * 2 == field + 2 {
                continue;
            }
            let w = u32::from(w[0]) | u32::from(*w.get(1).unwrap_or(&0)) << 8;
            sum += w;
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        sum + n32(image.len())
    };
    let named = |v: &[(&str, u32)]| -> Vec<(String, u32)> {
        v.iter().map(|&(n, c)| (n.to_owned(), c)).collect()
    };

    let image = link(&["/DRIVER", "/SUBSYSTEM:NATIVE"]).unwrap();
    let o = optional_header(&image);
    assert_eq!(
        characteristics(&image),
        named(&[
            (".text", 0x6800_0020),
            (".rdata", 0x4800_0040),
            (".data", 0xC800_0040),
            ("PAGE", 0x6000_0020),
            ("INIT", 0x6200_0020),
        ])
    );
    assert_eq!(u16_at(&image, o + 70), 0x0160);
    assert_eq!(u32_at(&image, o + 64), checksum(&image));
    let pe = u32_at(&image, 0x3C) as usize;
    assert_eq!(u16_at(&image, pe + 22) & 0x4000, 0);
    // `/SECTION`'s `!P` pins a section; `!D` keeps `INIT` discardable.
    let image = link(&["/DRIVER", "/SUBSYSTEM:NATIVE", "/SECTION:PAGE,!P"]).unwrap();
    assert!(characteristics(&image).contains(&("PAGE".to_owned(), 0x6800_0020)));
    let image = link(&["/DRIVER", "/SUBSYSTEM:NATIVE", "/SECTION:INIT,!D"]).unwrap();
    assert!(characteristics(&image).contains(&("INIT".to_owned(), 0x6200_0020)));

    // WDM and UPONLY.
    let image = link(&["/DRIVER:WDM,UPONLY", "/SUBSYSTEM:NATIVE"]).unwrap();
    let o = optional_header(&image);
    let pe = u32_at(&image, 0x3C) as usize;
    assert_eq!(u16_at(&image, pe + 22) & 0x4000, 0x4000);
    assert_eq!(u16_at(&image, o + 70), 0x2160);
    assert_eq!(
        (u16_at(&image, o + 40), u16_at(&image, o + 42)),
        (1, 10),
        "OS version"
    );
    assert_eq!((u16_at(&image, o + 48), u16_at(&image, o + 50)), (1, 10));
    let image = link(&["/DRIVER:WDM", "/SUBSYSTEM:NATIVE,10.0"]).unwrap();
    let o = optional_header(&image);
    assert_eq!((u16_at(&image, o + 40), u16_at(&image, o + 48)), (10, 10));

    // A native image without /DRIVER: checksummed, no TSAWARE; a console
    // one with /DRIVER isn't checksummed.
    let image = link(&["/SUBSYSTEM:NATIVE"]).unwrap();
    let o = optional_header(&image);
    assert_eq!(u16_at(&image, o + 70) & 0x8000, 0);
    assert_eq!(u32_at(&image, o + 64), checksum(&image));
    let image = link(&["/DRIVER", "/SUBSYSTEM:CONSOLE"]).unwrap();
    assert_eq!(u32_at(&image, optional_header(&image) + 64), 0);
    let image = link(&["/RELEASE", "/SUBSYSTEM:CONSOLE"]).unwrap();
    assert_eq!(
        u32_at(&image, optional_header(&image) + 64),
        checksum(&image)
    );

    // The diagnostics.
    let lines = output_lines(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:f",
            "/DRIVER",
            "/SUBSYSTEM:NATIVE",
            "/DYNAMICBASE:NO",
            "d.obj",
        ],
    );
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].ends_with(
        " : fatal error LNK1295: '/DYNAMICBASE:NO' can't be combined with '/DRIVER'; remove '/DYNAMICBASE:NO'"
    ));
    let parsed = |line: &str| {
        let words = args::command_line(line.split(' ').map(str::to_owned), None, None, &|p| {
            std::fs::read(p)
        })
        .unwrap();
        let mut diags = Vec::new();
        let c = config::parse(&words, &mut diags);
        (c, diags)
    };
    let (_, diags) = parsed("/NOENTRY");
    assert_eq!(
        diags,
        [config::OptionProblem::error(
            Code::NO_ENTRY_IS_FOR_DLLS,
            "/NOENTRY is for DLLs; remove it, or add /DLL"
        )]
    );
    let (c, diags) = parsed("/DRIVER:wdm,uponly");
    assert!(diags.is_empty(), "{diags:?}");
    let d = c.driver.unwrap();
    assert!(d.wdm && d.up_only);
    assert_eq!(
        turbonop_linker::output_paths::output_path(&parsed("/DRIVER x.obj").0)
            .map(|p| p.display().to_string()),
        Some("x.sys".to_owned())
    );
}

/// `/SUBSYSTEM`'s version, as link.exe 14.52 takes it (x64): a console,
/// GUI or native image's at least 5.02, the OS version the same unless
/// given; the others' (EFI's, a boot application's, POSIX's) a major
/// version of at least 1, their OS version 0.0, their default 1.0
/// (POSIX's 19.90). One too low is LNK4010 and the default.
#[test]
fn the_subsystem_version_is_link_exes() {
    let dir = scratch("subsystem-version");
    std::fs::write(dir.join("f.obj"), defining("f")).unwrap();
    let link = |subsystem: &str| {
        let s = format!("/SUBSYSTEM:{subsystem}");
        let words = ["/NODEFAULTLIB", "/Brepro", "/ENTRY:f", s.as_str(), "f.obj"];
        let lines = output_lines(&dir, &words);
        // (An EFI image is a DLL.)
        let is_efi = subsystem.starts_with("EFI");
        let name = if is_efi { "out.dll" } else { "out.img" };
        let image = std::fs::read(dir.join(name)).unwrap();
        let o = optional_header(&image);
        let v = |at: usize| format!("{}.{}", u16_at(&image, o + at), u16_at(&image, o + at + 2));
        (lines, v(40), v(48))
    };
    let warned = |shown: &str| {
        vec![format!(
            "LINK : warning LNK4010: {shown} isn't a possible subsystem version, so the default one is used"
        )]
    };
    let none = Vec::<String>::new();
    assert_eq!(link("CONSOLE"), (none.clone(), "6.0".into(), "6.0".into()));
    assert_eq!(
        link("CONSOLE,10.0"),
        (none.clone(), "10.0".into(), "10.0".into())
    );
    assert_eq!(
        link("WINDOWS,5.02"),
        (none.clone(), "5.2".into(), "5.2".into())
    );
    assert_eq!(
        link("CONSOLE,4.0"),
        (warned("4.0"), "6.0".into(), "6.0".into())
    );
    assert_eq!(
        link("CONSOLE,5.1"),
        (warned("5.01"), "6.0".into(), "6.0".into())
    );
    assert_eq!(
        link("NATIVE,4.0"),
        (warned("4.00"), "6.0".into(), "6.0".into())
    );
    assert_eq!(
        link("NATIVE,0.0"),
        (warned("0.0"), "6.0".into(), "6.0".into())
    );
    assert_eq!(link("EFI_APPLICATION,4.0").1, "0.0");
    assert_eq!(link("EFI_APPLICATION,4.0").2, "4.0");
    assert_eq!(
        link("EFI_APPLICATION,0.0"),
        (warned("0.0"), "0.0".into(), "1.0".into())
    );
    assert_eq!(link("POSIX"), (none.clone(), "0.0".into(), "19.90".into()));
    assert_eq!(link("BOOT_APPLICATION"), (none, "0.0".into(), "1.0".into()));
}

/// `/DEPENDENTLOADFLAG` with a load configuration `/FORCE` let be
/// undefined changes nothing: its flags went into the DOS stub.
#[test]
fn an_undefined_load_configuration_takes_no_flags() {
    let dir = scratch("forced-load-config");
    let object = coff(
        &[code(&[0xE8, 0, 0, 0, 0, 0xC3], &[(1, 3, 4)], false)],
        &[
            Symbol("main", 0, 1, 0x20, 2),
            Symbol("_load_config_used", 0, 0, 0, 2),
        ],
    );
    std::fs::write(dir.join("a.obj"), object).unwrap();
    let image = |more: &[&'static str]| {
        let words = [
            &[
                "/NODEFAULTLIB",
                "/ENTRY:main",
                "/SUBSYSTEM:CONSOLE",
                "/FORCE",
                "/BREPRO",
                "a.obj",
            ][..],
            more,
        ]
        .concat();
        run_warning(&[2019, 4088, 4266], &dir, &words).expect("forced")
    };
    let flagged = image(&["/DEPENDENTLOADFLAG:0x800"]);
    assert_eq!(flagged[..0x80], image(&[])[..0x80]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// An EFI ROM image's alignments (link.exe 14.52): 16 bytes in the file,
/// and 64 in memory on x86, a page on the others, `/ALIGN` or not; and
/// sections' addresses are multiples of the file's alignment too, in any
/// image.
#[test]
fn an_efi_rom_image_is_aligned_to_less() {
    let dir = scratch("efi-rom");
    for (machine, entry, align) in [(0x8664u16, "f", 0x1000u32), (0x14C, "_f", 0x40)] {
        let data = Section {
            name: ".data",
            characteristics: 0xC030_0040,
            data: vec![1; 24],
            relocations: Vec::new(),
            comdat: None,
        };
        let f = coff_for(
            machine,
            &[code(&[0xC3; 20], &[], false), data],
            &[Symbol(entry, 0, 1, 0x20, 2)],
        );
        let object = format!("{machine:x}.obj");
        std::fs::write(dir.join(&object), f).unwrap();
        // (The alignments, and each section's address, size and place in
        // the file but for the headers'.)
        let link = |words: &[&str]| {
            let words = [&["/NODEFAULTLIB", "/ENTRY:f", &object], words].concat();
            let image = run_warning(&[4075, 4108], &dir, &words).expect("links");
            let o = optional_header(&image);
            let placed: Vec<(u32, u32)> = sections(&image)
                .iter()
                .filter(|s| s.0 == ".text" || s.0 == ".data")
                .map(|s| (s.2, s.3))
                .collect();
            (u32_at(&image, o + 32), u32_at(&image, o + 36), placed)
        };
        let rom = "/SUBSYSTEM:EFI_ROM";
        let (memory, file, placed) = link(&[rom]);
        assert_eq!((memory, file), (align, 0x10));
        assert!(placed.iter().all(|s| s.0 % align == 0 && s.1 == 0x20));
        assert_eq!(link(&[rom, "/ALIGN:8192"]), (memory, file, placed));
        let (memory, file, placed) = link(&[rom, "/FILEALIGN:512"]);
        assert_eq!((memory, file), (align, 0x200));
        let step = align.max(0x200);
        assert!(placed.iter().all(|s| s.0 % step == 0 && s.1 == 0x200));
        let (memory, file, placed) = link(&["/SUBSYSTEM:CONSOLE", "/FILEALIGN:8192"]);
        assert_eq!((memory, file), (0x1000, 0x2000));
        assert!(placed.iter().all(|s| s.0 % 0x2000 == 0 && s.1 == 0x2000));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `__guard_flags` without `/GUARD:CF` says "instrumented" (0x100) of an
/// image with exports, though no object was compiled for it: link.exe's
/// own object of them, the `.exp`, says it was.
#[test]
fn an_image_with_exports_is_instrumented() {
    let dir = scratch("exports-instrumented");
    let data = Section {
        name: ".data",
        characteristics: 0xC030_0040,
        data: vec![0; 8],
        relocations: vec![(0, 5, 1)],
        comdat: None,
    };
    std::fs::write(
        dir.join("main.obj"),
        coff(
            &[code(&[0xC3], &[], false), data],
            &[
                Symbol("main", 0, 1, 0x20, 2),
                Symbol("__guard_flags", 0, 0, 0, 2),
            ],
        ),
    )
    .unwrap();
    for (option, flags) in [("/EXPORT:main", 0x100), ("/OPT:REF", 0)] {
        let image = run_warning(
            &[4216],
            &dir,
            &[
                "/NODEFAULTLIB",
                "/ENTRY:main",
                "/SUBSYSTEM:CONSOLE",
                "main.obj",
                option,
            ],
        )
        .expect("links");
        let data = sections(&image).into_iter().find(|s| s.0 == ".data");
        let at = data.expect(".data").2;
        assert_eq!(u32_at(at_rva(&image, at, 4), 0), flags, "{option}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/DEBUGTYPE:PDATA` of an image without a function table: the PDB has
/// both copies all the same, each a header alone.
#[test]
fn an_image_without_unwind_data_has_empty_copies() {
    let dir = scratch("no-pdata");
    std::fs::write(dir.join("main.obj"), main_returning(0x90)).unwrap();
    let words = debug_link(&["/DEBUGTYPE:CV,PDATA", "main.obj"]);
    run(&dir, &words).expect("links");
    for slot in [7, 8] {
        let copy = debug_stream(&dir.join("out.pdb"), slot).expect("the copy");
        assert_eq!(copy.len(), 32, "slot {slot}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// What objects' directives give that the link needs after they are read:
/// the image's name (and its import library's; the PDB's is the first
/// object's), `/DLL`, a base of a file's key, and whole libraries, also
/// those read before.
#[test]
fn directives_name_and_shape_the_image() {
    let dir = scratch("directives");
    let path = |n: &str| dir.join(n).display().to_string();
    std::fs::write(dir.join("bases.txt"), "key 0x1A0000000 0x100000\n").unwrap();
    let options = format!(
        "/out:{} /dll /export:f /base:@{},key /wholearchive",
        path("named.dll"),
        path("bases.txt")
    );
    std::fs::write(dir.join("f.obj"), with_directives("f", &options)).unwrap();
    let member = [("g.obj", defining("g"), &["g"][..])];
    std::fs::write(dir.join("g.lib"), archive(&member)).unwrap();
    for inputs in [["f.obj", "g.lib"], ["g.lib", "f.obj"]] {
        let given = ["/NODEFAULTLIB", "/ENTRY:f", "/OPT:NOREF", "/DEBUG", "/MAP"];
        let argv = given
            .iter()
            .map(|w| (*w).to_owned())
            .chain(inputs.iter().map(|w| input(&dir, w)));
        let words = args::command_line(argv, None, None, &|p| std::fs::read(p)).unwrap();
        let mut config = config::parse(&words, &mut Vec::new());
        // (Else in the current directory.)
        config.pdb = Some(dir.join("f.pdb"));
        let outcome = link::link(config);
        assert!(outcome.written, "{:?}", outcome.diagnostics);
        let image = std::fs::read(dir.join("named.dll")).unwrap();
        let opt = optional_header(&image);
        assert_eq!(u32_at(&image, opt + 24 + 4), 1, "the base: above 4 GB");
        assert_eq!(u32_at(&image, opt + 24), 0xA000_0000);
        let pe = u32_at(&image, 0x3C) as usize;
        assert_eq!(u16_at(&image, pe + 22) & 0x2000, 0x2000, "a DLL");
        assert!(dir.join("named.lib").exists());
        let map = std::fs::read_to_string(dir.join("named.map")).unwrap();
        assert!(map.lines().any(|l| l.contains(" g ")), "{inputs:?}: {map}");
        std::fs::remove_file(dir.join("named.dll")).unwrap();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Below a page, `/ALIGN` is the file's alignment too, whatever
/// `/FILEALIGN`, and uninitialized data merged into a section of data is in
/// the file: Windows maps such an image whole. (A section of nothing else
/// isn't, as link.exe 14.52 has it.)
#[test]
fn an_image_mapped_whole_is_laid_out_as_memory_is() {
    let dir = scratch("mapped-whole");
    std::fs::write(dir.join("a.obj"), sections_object()).unwrap();
    let laid_out = |options: &[&str]| {
        let base = ["/NODEFAULTLIB", "/ENTRY:main", "/SUBSYSTEM:CONSOLE"];
        let words = [&base[..], options, &["/MERGE:.u=.w", "a.obj"]].concat();
        let image = run_warning(&[4108, 4254], &dir, &words).expect("links");
        let file_align = u32_at(&image, optional_header(&image) + 36);
        (file_align, sections(&image))
    };
    for options in [&["/ALIGN:64"][..], &["/ALIGN:64", "/FILEALIGN:512"]] {
        let (file_align, sections) = laid_out(options);
        assert_eq!(file_align, 64, "{options:?}");
        for (name, size, rva, raw, offset) in sections {
            let expected = (rva, size.next_multiple_of(64));
            assert_eq!((offset, raw), expected, "{name} {options:?}");
        }
    }
    let (file_align, _) = laid_out(&["/ALIGN:4096", "/FILEALIGN:64"]);
    assert_eq!(file_align, 64);
    let _ = std::fs::remove_dir_all(&dir);
}

/// What says where a program starts, without `/ENTRY` and `/SUBSYSTEM`:
/// nothing, LNK1561, but `/DRIVER:WDM` makes a native image. One for an app
/// container needs Windows 8.
#[test]
fn a_programs_subsystem_follows_its_options() {
    let dir = scratch("subsystem-options");
    std::fs::write(dir.join("nt.obj"), defining("NtProcessStartup")).unwrap();
    let link = |options: &[&str]| {
        let (codes, image) = said(&dir, &[&["/NODEFAULTLIB"], options, &["nt.obj"]].concat());
        let found = image.map(|d| {
            let o = optional_header(&d);
            let version = (u16_at(&d, o + 48), u16_at(&d, o + 50));
            // (Subsystem; whether it has a checksum.)
            (version, u16_at(&d, o + 68), u32_at(&d, o + 64) != 0)
        });
        (codes, found)
    };
    const START: &str = "/ENTRY:NtProcessStartup";
    assert_eq!(link(&[]), (vec![1561], None));
    assert_eq!(link(&[START]), (vec![1221], None));
    assert_eq!(link(&["/DRIVER:WDM"]), (vec![], Some(((1, 10), 1, false))));
    assert_eq!(
        link(&["/SUBSYSTEM:NATIVE"]),
        (vec![], Some(((6, 0), 1, true)))
    );
    assert_eq!(
        link(&["/SUBSYSTEM:CONSOLE,6.01", START, "/APPCONTAINER"]),
        (vec![4010], Some(((6, 2), 3, false)))
    );
    assert_eq!(
        link(&["/SUBSYSTEM:EFI_APPLICATION", "/EXPORT:f"]),
        (vec![1294], None)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The debug directory's entries follow the options: the COFF groups (13)
/// left out by `/NOCOFFGRPINFO` and `/EMITPOGOPHASEINFO`, the VC feature
/// entry (12) by `/NOVCFEATURE` and `/PROFILE`; a value, which none of them
/// takes, is ignored, the option taken. With no entries, there is no
/// directory.
#[test]
fn options_leave_out_debug_directory_entries() {
    let dir = scratch("debug-entries");
    std::fs::write(dir.join("one.obj"), defining("f")).unwrap();
    for (options, wanted) in [
        (&["/DEBUG"][..], &[2u32, 12, 13][..]),
        (&["/DEBUG", "/NOCOFFGRPINFO"], &[2, 12]),
        (&["/DEBUG", "/EMITPOGOPHASEINFO"], &[2, 12]),
        (&["/DEBUG", "/NOVCFEATURE"], &[2, 13]),
        (&["/DEBUG", "/PROFILE"], &[2, 13]),
        (&["/DEBUG", "/NOVCFEATURE:NO"], &[2, 13]),
        (&["/NOCOFFGRPINFO:NO"], &[]),
        (&[], &[13]),
        (&["/NOCOFFGRPINFO", "/Brepro"], &[16]),
        (&["/NOCOFFGRPINFO"], &[]),
    ] {
        let mut words = vec!["/NODEFAULTLIB", "/DLL", "/NOENTRY", "one.obj"];
        words.extend_from_slice(options);
        let image = run_warning(&[4056], &dir, &words).expect("links");
        let (rva, size) = directory(&image, 6);
        assert_eq!(rva == 0, wanted.is_empty(), "{options:?}");
        let found: Vec<u32> = if rva == 0 {
            Vec::new()
        } else {
            let entries = at_rva(&image, rva, size as usize);
            entries.chunks(28).map(|e| u32_at(e, 12)).collect()
        };
        assert_eq!(found, wanted, "{options:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/EMITTOOLVERSIONINFO:NO` leaves out the Rich header: the PE header is
/// right after the stub.
#[test]
fn without_tool_versions_there_is_no_rich_header() {
    let dir = scratch("no-rich");
    std::fs::write(dir.join("one.obj"), defining("f")).unwrap();
    for (option, there) in [
        ("/EMITTOOLVERSIONINFO", true),
        ("/EMITTOOLVERSIONINFO:NO", false),
    ] {
        let words = ["/NODEFAULTLIB", "/DLL", "/NOENTRY", "one.obj", option];
        let image = run(&dir, &words).expect("links");
        let pe = u32_at(&image, 0x3C) as usize;
        assert_eq!(&image[pe..pe + 4], b"PE\0\0");
        assert_eq!(pe == 0x80, !there, "{option}");
        let rich = image[..pe].windows(4).any(|w| w == b"Rich");
        assert_eq!(rich, there, "{option}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A load configuration must have the fields the options are about, and a
/// `Size` of data that is there (x86's only from Windows 8): else LNK1329
/// and no image, as link.exe 14.52 has it. `/DEPENDENTLOADFLAG`'s flags are
/// written whatever the `Size`.
#[test]
fn a_load_configuration_has_what_the_options_need() {
    let dir = scratch("load-config-size");
    let write = |x86: bool, data: usize, size: u32| {
        let configuration = Section {
            name: ".rdata",
            characteristics: 0x4040_0040,
            data: [&size.to_le_bytes()[..], &vec![0; data - 4]].concat(),
            relocations: Vec::new(),
            comdat: None,
        };
        let (machine, main, name) = if x86 {
            (0x14C, "_main", "__load_config_used")
        } else {
            (0x8664, "main", "_load_config_used")
        };
        let symbols = [Symbol(main, 0, 1, 0x20, 2), Symbol(name, 0, 2, 0, 2)];
        let object = coff_for(
            machine,
            &[code(&[0xC3], &[], false), configuration],
            &symbols,
        );
        // (A file of its own for each, written once: it stays mapped.)
        let name = format!("{x86}-{data}-{size}.obj");
        if !dir.join(&name).exists() {
            std::fs::write(dir.join(&name), object).unwrap();
        }
        name
    };
    let link = |object: &str, options: &str| {
        let words: Vec<&str> = ["/NODEFAULTLIB", "/ENTRY:main", "/OPT:NOREF"]
            .into_iter()
            .chain(options.split_whitespace())
            .chain([object])
            .collect();
        run(&dir, &words)
    };
    const CONSOLE: &str = "/SUBSYSTEM:CONSOLE";
    const WINDOWS_8: &str = "/SUBSYSTEM:CONSOLE,6.02";
    // (The least data each option takes.)
    for (x86, option, least) in [
        (false, "/DEPENDENTLOADFLAG:0x800", 0x50),
        (false, "/GUARD:MEMCPY", 0x94),
        (false, "/GUARD:CF,NOLONGJMP", 0xB0),
        (false, "/GUARD:CF", 0xC0),
        (false, "/GUARD:EHCONT", 0x118),
        (true, "/DEPENDENTLOADFLAG:0x800", 0x38),
        (true, "/GUARD:CF,NOLONGJMP", 0x70),
        (true, "/GUARD:CF", 0x78),
    ] {
        let options = format!("{CONSOLE} {option}");
        let enough = link(&write(x86, least, 4), &options);
        assert!(enough.is_ok(), "{x86} {option}: {enough:?}");
        let short = link(&write(x86, least - 4, 4), &options);
        assert_eq!(short.unwrap_err(), [1329], "{x86} {option}");
    }
    for (x86, options, size, taken) in [
        (false, CONSOLE, 0, false),
        (false, CONSOLE, 3, false),
        (false, CONSOLE, 4, true),
        (false, CONSOLE, 0x40, true),
        (false, CONSOLE, 0x41, false),
        (true, CONSOLE, 0, true),
        (true, CONSOLE, 0x41, true),
        (true, WINDOWS_8, 3, false),
        (true, WINDOWS_8, 0x40, true),
        (true, WINDOWS_8, 0x41, false),
    ] {
        let image = link(&write(x86, 0x40, size), options);
        assert_eq!(
            image.map(|_| ()),
            if taken { Ok(()) } else { Err(vec![1329]) },
            "{x86} {options} {size}"
        );
    }
    let options = format!("{CONSOLE} /DEPENDENTLOADFLAG:0x800");
    let image = link(&write(false, 0x60, 4), &options).unwrap();
    let (configuration, _) = directory(&image, 10);
    assert_eq!(at_rva(&image, configuration + 0x4E, 2), [0x00, 0x08]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// An image is 2 GB at most, on every machine (LNK1248; the size rounded to
/// its sections' alignment): one past that has no addresses for its end, and
/// past 4 GB they would begin again at its start.
#[test]
fn images_are_2_gb_at_most() {
    let dir = scratch("largest");
    let uninitialized = |size: u32| {
        let characteristics = 0xC030_0080;
        let bss = Section {
            name: ".bss",
            characteristics,
            data: Vec::new(),
            relocations: Vec::new(),
            comdat: None,
        };
        let mut object = coff(&[bss], &[]);
        // (Its size, in its header, after the file's and its name and two
        // addresses.)
        object[20 + 16..20 + 20].copy_from_slice(&size.to_le_bytes());
        object
    };
    let base = ["/NODEFAULTLIB", "/DLL", "/NOENTRY", "/FIXED"];
    let made = std::cell::Cell::new(0);
    let link = |sizes: &[u32], more: &[&str]| {
        // (Names of their own: the last link's inputs are still mapped.)
        let first = made.get();
        made.set(first + sizes.len());
        let names: Vec<String> = (first..made.get()).map(|i| format!("{i}.obj")).collect();
        for (name, &size) in names.iter().zip(sizes) {
            std::fs::write(dir.join(name), uninitialized(size)).unwrap();
        }
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        run(&dir, &[&base, &names[..], more].concat())
    };
    // (The headers' page, the volatile metadata's, and the section.)
    let image = link(&[0x7FFF_E000], &[]).unwrap();
    assert_eq!(u32_at(&image, optional_header(&image) + 56), 0x8000_0000);
    for sizes in [&[0x7FFF_E001][..], &[0xFFFF_FFFF], &[0xC000_0000; 3]] {
        for more in [&[][..], &["/DEBUG", "/MAP"], &["/DRIVER"]] {
            let refused = link(sizes, more).map(|image| image.len());
            assert_eq!(refused, Err(vec![1248]), "{sizes:x?} {more:?}");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// LNK4072, about the image, for more than 96 sections; more than have a
/// number are refused.
#[test]
fn sections_are_65534_at_most() {
    let dir = scratch("many-sections");
    // (The volatile metadata's section too, and the test's `.text`.)
    let name = |i: usize| -> &'static str { format!("s{i}").leak() };
    let section = |i| Section {
        name: name(i),
        characteristics: 0x4010_0040,
        data: vec![1],
        relocations: Vec::new(),
        comdat: None,
    };
    let object = |from: usize, count: usize| {
        let sections: Vec<Section> = (from..from + count).map(section).collect();
        coff(&sections, &[])
    };
    let link = |inputs: &[&str]| {
        let base = ["/NODEFAULTLIB", "/DLL", "/NOENTRY", "/FIXED"];
        link_to(&dir, &[&base, inputs].concat(), "out.img")
    };
    std::fs::write(dir.join("few.obj"), object(0, 94)).unwrap();
    std::fs::write(dir.join("one.obj"), object(94, 1)).unwrap();
    std::fs::write(dir.join("two.obj"), object(95, 1)).unwrap();
    let count = |image: &[u8]| u16_at(image, u32_at(image, 0x3C) as usize + 6);
    let few = link(&["few.obj", "one.obj"]);
    assert_eq!((few.codes(true), count(&few.image.unwrap())), (vec![], 96));
    let more = link(&["few.obj", "one.obj", "two.obj"]);
    assert_eq!(
        more.messages[0].line().split(": the").next(),
        Some("out.img : warning LNK4072")
    );
    assert_eq!(count(&more.image.unwrap()), 97);
    // (Three objects, as these have no numbers for so many.)
    for (i, name) in ["a.obj", "b.obj", "c.obj"].iter().enumerate() {
        std::fs::write(dir.join(name), object(i * 22_000, 22_000)).unwrap();
    }
    let most = link(&["a.obj", "b.obj", "c.obj", "/DEBUG", "/MAP"]);
    assert!(most.image.is_none());
    let said = most.messages[0].line();
    assert!(said.contains("sections: 65534 is the most"), "{said}");
    let _ = std::fs::remove_dir_all(&dir);
}

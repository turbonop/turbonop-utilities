//! What x86 images alone have.

use crate::common::{
    Section, Symbol, archive, archive_members, at_rva, code, coff_for, coff_groups, debug_link,
    debug_s, debug_stream, feat, import, n32, optional_header, output_lines, patched_apart, rel32,
    run, run_warning, run_with_warnings, scratch, sections, u16_at, u32_at, x86_data,
};

/// An x86 image's base relocations: (site, type).
fn base_relocations(d: &[u8], directories_at: usize) -> Vec<(u32, u16)> {
    let (rva, size) = (
        u32_at(d, directories_at + 8 * 5),
        u32_at(d, directories_at + 8 * 5 + 4),
    );
    let mut out = Vec::new();
    if size == 0 {
        return out;
    }
    let blocks = at_rva(d, rva, size as usize);
    let mut o = 0;
    while o + 8 <= blocks.len() {
        let page = u32_at(blocks, o);
        let n = u32_at(blocks, o + 4) as usize;
        for k in (8..n).step_by(2) {
            let e = u16_at(blocks, o + k);
            if e >> 12 != 0 {
                out.push((page + u32::from(e & 0xFFF), e >> 12));
            }
        }
        o += n;
    }
    out
}

/// An x86 image (its first object's machine, I386) as link.exe 14.52
/// writes it: PE32 (magic 0x10B, a 0xE0-byte optional header with
/// `BaseOfData`, the RVA of the section after the code), image base
/// 0x400000 (a DLL's 0x10000000), `32BIT_MACHINE` and no
/// `LARGE_ADDRESS_AWARE`, `NO_SEH` for a SafeSEH image with no handlers;
/// `/ENTRY:main` is `_main` (a C name decorated), LNK4086 for a DLL (not
/// `__stdcall` with 12 bytes of arguments).
/// Its relocations: `DIR32` the address (with what the field held added),
/// a `HIGHLOW` base relocation; `DIR32NB` the RVA; `REL32` from the
/// field's end; `SECTION` the section's number; `SECREL` the offset in
/// it.
#[test]
fn an_x86_image_is_link_exes_pe32() {
    let dir = scratch("x86-pe32");
    let (main, f, d) = (5, 6, 7);
    let text = code(
        &[
            0xA1, 4, 0, 0, 0, // mov eax, [d + 4]
            0xE8, 0, 0, 0, 0,    // call f
            0xC3, // ret
            0xC3, // f: ret
        ],
        &[(1, d, 0x06), (6, f, 0x14)],
        false,
    );
    let data = x86_data(
        &[0; 12],
        4,
        &[(0, main, 0x07), (4, main, 0x0A), (8, f, 0x0B)],
    );
    let o = coff_for(
        0x14C,
        &[text, data],
        &[
            feat(1),
            Symbol("_main", 0, 1, 0x20, 2),
            Symbol("_f", 0xB, 1, 0x20, 2),
            Symbol("_d", 0, 2, 0, 2),
        ],
    );
    std::fs::write(dir.join("a.obj"), o).unwrap();
    let image = run(
        &dir,
        &["/BREPRO", "/ENTRY:main", "/SUBSYSTEM:CONSOLE", "a.obj"],
    )
    .expect("links");
    let pe = u32_at(&image, 0x3C) as usize;
    assert_eq!(u16_at(&image, pe + 4), 0x14C);
    assert_eq!(u16_at(&image, pe + 20), 0xE0, "the optional header's size");
    assert_eq!(u16_at(&image, pe + 22), 0x0102, "executable, 32-bit");
    let opt = optional_header(&image);
    assert_eq!(u16_at(&image, opt), 0x10B);
    let secs = sections(&image);
    let names: Vec<&str> = secs.iter().map(|s| s.0.as_str()).collect();
    assert_eq!(names, [".text", ".rdata", ".data", ".reloc"]);
    let (text_rva, rdata_rva, data_rva) = (secs[0].2, secs[1].2, secs[2].2);
    assert_eq!(u32_at(&image, opt + 16), text_rva, "the entry point: _main");
    assert_eq!(u32_at(&image, opt + 20), text_rva, "BaseOfCode");
    assert_eq!(u32_at(&image, opt + 24), rdata_rva, "BaseOfData");
    assert_eq!(u32_at(&image, opt + 28), 0x40_0000, "ImageBase");
    // (Dynamic base, NX compatible, no SEH (every object SafeSEH's, with
    // no handlers), terminal server aware.)
    assert_eq!(u16_at(&image, opt + 70), 0x8540);
    let code = at_rva(&image, text_rva, 12);
    assert_eq!(u32_at(code, 1), 0x40_0000 + data_rva + 4);
    assert_eq!(rel32(code, text_rva, 6), text_rva + 0xB);
    let data = at_rva(&image, data_rva, 12);
    assert_eq!(u32_at(data, 0), text_rva, "DIR32NB");
    assert_eq!(u16_at(data, 4), 1, "SECTION: .text");
    assert_eq!(u32_at(data, 8), 0xB, "SECREL");
    assert_eq!(base_relocations(&image, opt + 96), [(text_rva + 1, 3)]);
    // A DLL's base.
    let dll = run(&dir, &["/BREPRO", "/DLL", "/NOENTRY", "a.obj"]).expect("links");
    let opt = optional_header(&dll);
    assert_eq!(u32_at(&dll, opt + 28), 0x1000_0000);
    assert_eq!(u16_at(&dll, u32_at(&dll, 0x3C) as usize + 22), 0x2102);
    // An entry point not `__stdcall` of 12 bytes of arguments: LNK4086.
    let (dll, warnings) = run_with_warnings(&dir, &["/BREPRO", "/DLL", "/ENTRY:main", "a.obj"]);
    assert!(dll.is_ok());
    assert_eq!(warnings, [4086]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// An address a base relocation patches never crosses a page, on any
/// machine: link.exe moves its section's piece on by its alignment until
/// it doesn't (x86's `DIR32`, x64's `ADDR64`); not with `/FIXED` (no base
/// relocations) or `/DYNAMICBASE:NO` (a DLL's base relocations still
/// cross), and not for a `REL32` or an `ADDR32NB`. Here `pad` fills
/// a page but for 2 bytes (x86) or 4 (x64), and `p` (1-aligned) holds an
/// address.
#[test]
fn a_relocated_address_never_crosses_a_page() {
    let dir = scratch("page-crossing");
    let ret = |relocations: &[(u32, u32, u16)]| code(&[0xC3], relocations, false);
    for (machine, pad, addr, rel32, addr32nb, width) in [
        (0x14Cu16, 0xFFEusize, 0x06u16, 0x14u16, 0x07u16, 4u32),
        (0x8664, 0xFFC, 0x01, 0x04, 0x03, 8),
    ] {
        let directories = if machine == 0x14C { 96 } else { 112 };
        let (main, pad_sym) = (5, 6);
        let pad_obj = coff_for(
            machine,
            &[ret(&[]), x86_data(&vec![0; pad], 1, &[])],
            &[
                feat(1),
                Symbol(
                    if machine == 0x14C { "_main" } else { "main" },
                    0,
                    1,
                    0x20,
                    2,
                ),
                Symbol("pad", 0, 2, 0, 2),
            ],
        );
        let pad_name = format!("pad{machine:x}.obj");
        std::fs::write(dir.join(&pad_name), pad_obj).unwrap();
        for (kind, fixed, moved) in [
            (addr, false, true),
            (addr, true, false),
            (rel32, false, false),
            (addr32nb, false, false),
        ] {
            let fixed_option = if fixed { "/FIXED" } else { "/FIXED:NO" };
            let p = coff_for(
                machine,
                &[
                    ret(&[]),
                    x86_data(&vec![0; width as usize], 1, &[(0, 4 + 2, kind)]),
                ],
                &[feat(1), Symbol("p", 0, 2, 0, 2), Symbol("pad", 0, 0, 0, 2)],
            );
            let _ = pad_sym;
            let p_name = format!("p{machine:x}-{kind}-{fixed}.obj");
            std::fs::write(dir.join(&p_name), p).unwrap();
            let words = [
                "/BREPRO",
                "/ENTRY:main",
                "/SUBSYSTEM:CONSOLE",
                fixed_option,
                pad_name.as_str(),
                p_name.as_str(),
            ];
            let image = run_warning(&[4086], &dir, &words).expect("links");
            if kind == addr && !fixed {
                // A DLL without /DYNAMICBASE: not moved.
                let dll = run_warning(
                    &[4086],
                    &dir,
                    &[&["/DLL", "/NOENTRY", "/DYNAMICBASE:NO"][..], &words].concat(),
                )
                .expect("links");
                let data = sections(&dll).into_iter().find(|s| s.0 == ".data");
                assert_eq!(data.unwrap().1, n32(pad) + width, "{machine:x} DLL");
            }
            let data = sections(&image)
                .into_iter()
                .find(|s| s.0 == ".data")
                .unwrap();
            let at = if moved { 0x1000 } else { n32(pad) };
            assert_eq!(data.1, at + width, "{machine:x} {kind} fixed {fixed}");
            if kind == addr && !fixed {
                let sites = base_relocations(&image, optional_header(&image) + directories);
                assert!(
                    sites.iter().any(|&(s, _)| s == data.2 + at),
                    "{machine:x}: {sites:x?}"
                );
            }
            let _ = main;
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/SAFESEH` (x86): each object not compatible with it (no `@feat.00`
/// with bit 0) is LNK2026, then LNK1281 ends the link; without it such
/// objects make an image without a SafeSEH table, as link.exe 14.52 does.
#[test]
fn safeseh_wants_every_object_compatible() {
    let dir = scratch("x86-safeseh");
    let main = coff_for(
        0x14C,
        &[code(&[0xC3], &[], false)],
        &[feat(1), Symbol("_main", 0, 1, 0x20, 2)],
    );
    let old = coff_for(
        0x14C,
        &[code(&[0xC3], &[], false)],
        &[Symbol("_old", 0, 1, 0x20, 2)],
    );
    let old2 = coff_for(
        0x14C,
        &[code(&[0xC3], &[], false)],
        &[feat(0), Symbol("_old2", 0, 1, 0x20, 2)],
    );
    std::fs::write(dir.join("main.obj"), main).unwrap();
    std::fs::write(dir.join("old.obj"), old).unwrap();
    std::fs::write(dir.join("old2.obj"), old2).unwrap();
    let words = [
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "main.obj",
        "old.obj",
        "old2.obj",
    ];
    let lines = output_lines(&dir, &[&["/SAFESEH"][..], &words].concat());
    assert_eq!(
        lines
            .iter()
            .map(|l| l.split_once(" : ").map_or(l.as_str(), |(_, m)| m))
            .collect::<Vec<_>>(),
        [
            "error LNK2026: has no list of safe exception handlers, which /SAFESEH needs",
            "error LNK2026: has no list of safe exception handlers, which /SAFESEH needs",
            "fatal error LNK1281: no image made: /SAFESEH can't be honored",
        ]
    );
    // (Each object by its file's name, as link.exe names it.)
    assert!(lines[0].starts_with("old.obj : "), "{lines:?}");
    assert!(lines[1].starts_with("old2.obj : "), "{lines:?}");
    assert!(run(&dir, &words).is_ok());
    assert!(
        run(
            &dir,
            &["/SAFESEH", "/ENTRY:main", "/SUBSYSTEM:CONSOLE", "main.obj"]
        )
        .is_ok()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// With SafeSEH handlers, a load configuration must refer to the linker's
/// table of them and their count: one that doesn't makes an image without
/// the table (LNK4239), or with `/SAFESEH` none (LNK1280), as link.exe
/// 14.52 has it. With no handlers it's no matter.
#[test]
fn a_load_configuration_without_the_handlers_is_not_safeseh() {
    let text = [vec![0xC3; 1], vec![0xCC; 0x0F], vec![0xC3; 1]].concat();
    let object = |handlers: Option<u32>, fields: &[(u32, u32, u16)]| {
        // (Symbols: two per section, then _main, _h, the configuration,
        // the linker's two.)
        let at = if handlers.is_some() { 6 } else { 4 };
        let mut sections = vec![
            code(&text, &[], false),
            Section {
                name: ".rdata",
                characteristics: 0x4030_0040,
                data: [&0x48u32.to_le_bytes()[..], &[0; 0x44]].concat(),
                relocations: fields.iter().map(|&(o, s, t)| (o, at + s, t)).collect(),
                comdat: None,
            },
        ];
        if let Some(characteristics) = handlers {
            sections.push(Section {
                name: ".sxdata",
                characteristics,
                data: (at + 1).to_le_bytes().to_vec(),
                relocations: Vec::new(),
                comdat: None,
            });
        }
        let symbols = [
            Symbol("_main", 0, 1, 0x20, 2),
            Symbol("_h", 0x10, 1, 0x20, 2),
            Symbol("__load_config_used", 0, 2, 0, 2),
            Symbol("___safe_se_handler_table", 0, 0, 0, 2),
            Symbol("___safe_se_handler_count", 0, 0, 0, 2),
            Symbol("___security_cookie", 0, 1, 0, 2),
            feat(1),
        ];
        coff_for(0x14C, &sections, &symbols)
    };
    const DIR32: u16 = 6;
    const LNK_INFO: u32 = 0x200;
    let both = [(0x40, 3, DIR32), (0x44, 4, DIR32)];
    let swapped = [(0x40, 4, DIR32), (0x44, 3, DIR32)];
    for (k, (handlers, fields, right)) in [
        (Some(LNK_INFO), &both[..], true),
        (Some(LNK_INFO), &swapped[..], false),
        (Some(LNK_INFO), &both[..1], false),
        (Some(LNK_INFO), &[][..], false),
        (None, &[][..], true),
        // (A section of data named as the handlers' is isn't it.)
        (Some(0x4000_0040), &[][..], true),
    ]
    .into_iter()
    .enumerate()
    {
        let dir = scratch(&format!("safeseh-config-{k}"));
        std::fs::write(dir.join("a.obj"), object(handlers, fields)).unwrap();
        let link = |options: &[&str]| {
            let base = ["/NODEFAULTLIB", "/ENTRY:main", "/SUBSYSTEM:CONSOLE"];
            run_with_warnings(&dir, &[&base[..], options, &["a.obj"]].concat())
        };
        let has_table = |image: &[u8]| coff_groups(image).iter().any(|g| g.2 == ".rdata$sxdata");
        let (image, said) = link(&[]);
        assert_eq!(said.contains(&4239), !right, "{k}: {said:?}");
        let expected = handlers == Some(LNK_INFO) && right;
        assert_eq!(has_table(&image.unwrap()), expected, "{k}");
        let (image, _) = link(&["/SAFESEH"]);
        assert_eq!(
            image.map(|_| ()),
            if right { Ok(()) } else { Err(vec![1280]) },
            "{k}"
        );
        let (image, said) = link(&["/SAFESEH:NO"]);
        assert!(image.is_ok() && !said.contains(&4239), "{k}: {said:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// x86 exports as link.exe 14.52 resolves them: a name without an `@` is
/// looked up as a C name (`_g`); not defined, as any symbol whose name
/// undecorated (one leading `_`, `@` or `?` off, then cut at the next
/// `@`) it is (`_f@8`, `@h@4`). The import library's symbols are the
/// definition's, with the name between its prefix and suffix; its name
/// type `UNDECORATE` (3) with a suffix or a prefix `@` or `?`, `NO_PREFIX`
/// (2) for a `_` alone; the exported name the name. And their objects
/// (the import library's and the export object's) are `32BIT_MACHINE`.
#[test]
fn x86_exports_find_their_decorated_definitions() {
    let dir = scratch("x86-exports");
    let o = coff_for(
        0x14C,
        &[code(&[0xC3, 0xC3, 0xC3], &[], false)],
        &[
            feat(1),
            Symbol("_f@8", 0, 1, 0x20, 2),
            Symbol("_g", 1, 1, 0x20, 2),
            Symbol("@h@4", 2, 1, 0x20, 2),
        ],
    );
    std::fs::write(dir.join("a.obj"), o).unwrap();
    let image = run(
        &dir,
        &[
            "/BREPRO",
            "/DLL",
            "/NOENTRY",
            "/EXPORT:h",
            "/EXPORT:g",
            "/EXPORT:f",
            "a.obj",
        ],
    )
    .expect("links");
    let opt = optional_header(&image);
    let (edata, _) = (u32_at(&image, opt + 96), u32_at(&image, opt + 100));
    let header = at_rva(&image, edata, 40);
    let (functions, names_at, ordinals_at) =
        (u32_at(header, 28), u32_at(header, 32), u32_at(header, 36));
    let text = sections(&image)[0].2;
    let mut exported = Vec::new();
    for k in 0..u32_at(header, 24) {
        let rva = u32_at(at_rva(&image, names_at + 4 * k, 4), 0);
        let name = at_rva(&image, rva, 2).split(|&b| b == 0).next().unwrap();
        let ordinal = u32::from(u16_at(at_rva(&image, ordinals_at + 2 * k, 2), 0));
        let address = u32_at(at_rva(&image, functions + 4 * ordinal, 4), 0);
        exported.push((String::from_utf8_lossy(name).into_owned(), address - text));
    }
    let want: Vec<(String, u32)> = [("f", 0), ("g", 1), ("h", 2)]
        .iter()
        .map(|&(n, a)| (n.to_owned(), a))
        .collect();
    assert_eq!(exported, want);
    let lib = std::fs::read(dir.join("out.lib")).expect("the import library");
    let mut imports = Vec::new();
    for (h, o) in archive_members(&lib) {
        if h.starts_with(b"/") {
            continue;
        }
        if u16_at(o, 0) == 0 && u16_at(o, 2) == 0xFFFF {
            assert_eq!(u16_at(o, 6), 0x14C);
            let symbol = o[20..].split(|&b| b == 0).next().unwrap();
            let name_type = (u16_at(o, 18) >> 2) & 7;
            imports.push((String::from_utf8_lossy(symbol).into_owned(), name_type));
        } else {
            assert_eq!(u16_at(o, 0), 0x14C);
            assert_eq!(u16_at(o, 18), 0x100, "32BIT_MACHINE");
        }
    }
    let want: Vec<(String, u16)> = [("@h@4", 3), ("_f@8", 3), ("_g", 2)]
        .iter()
        .map(|&(n, t)| (n.to_owned(), t))
        .collect();
    assert_eq!(imports, want);
    let exp = std::fs::read(dir.join("out.exp")).expect("the export object");
    assert_eq!((u16_at(&exp, 0), u16_at(&exp, 18)), (0x14C, 0x100));
    let _ = std::fs::remove_dir_all(&dir);
}

/// An x86 export given `_f` that nothing is (no `__f`) is the export given
/// `f`, found as `_f`, as link.exe 14.52 takes it: dropped without a word,
/// its ordinal counted in the range, an empty place in the import
/// library's index where it was. Alone, or beside an `f` found otherwise,
/// it is undefined.
#[test]
fn an_x86_export_given_with_an_underscore_is_the_one_without() {
    let dir = scratch("x86-export-underscore");
    let o = coff_for(
        0x14C,
        &[code(&[0xC3, 0xC3], &[], false)],
        &[
            feat(1),
            Symbol("_f", 0, 1, 0x20, 2),
            Symbol("_g", 1, 1, 0x20, 2),
        ],
    );
    std::fs::write(dir.join("a.obj"), o).unwrap();
    let base = ["/BREPRO", "/DLL", "/NOENTRY", "a.obj"];
    let words = ["/EXPORT:g", "/EXPORT:_f,@5", "/EXPORT:f"];
    let image = run(&dir, &[&base[..], &words].concat()).expect("links");
    let opt = optional_header(&image);
    let header = at_rva(&image, u32_at(&image, opt + 96), 40);
    // (Base 5, f and g numbered 5 and 6: two functions, two names.)
    assert_eq!(
        (u32_at(header, 16), u32_at(header, 20), u32_at(header, 24)),
        (5, 2, 2)
    );
    let lib = std::fs::read(dir.join("out.lib")).expect("the import library");
    let (_, second) = archive_members(&lib)[1];
    let count = usize::try_from(u32_at(second, 0)).unwrap();
    let list: Vec<u32> = (0..count).map(|k| u32_at(second, 4 + 4 * k)).collect();
    assert_eq!(list.len(), 6);
    assert_eq!(list[4], 0, "{list:?}");
    assert!(
        list.iter()
            .enumerate()
            .all(|(k, &at)| (k == 4) == (at == 0))
    );
    for alone in [&["/EXPORT:_f"][..], &["/EXPORT:_f", "/EXPORT:h=f"]] {
        let lines = output_lines(&dir, &[&base[..], alone].concat());
        assert!(lines.iter().any(|l| l.contains("LNK2001")), "{lines:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// An x86 export given `f` is `_f` only if no other symbol but a C++ one
/// is `f` undecorated: with `@f@4` too, it is ambiguous (LNK4022, an
/// LNK4002 for each, then LNK2001 and LNK1120, and no files), as link.exe
/// 14.52 finds it; one C++ name beside one C name doesn't count.
#[test]
fn an_x86_export_is_its_one_c_symbol() {
    let dir = scratch("x86-export-ambiguous");
    let o = coff_for(
        0x14C,
        &[code(&[0xC3, 0xC3, 0xC3], &[], false)],
        &[
            feat(1),
            Symbol("_f", 0, 1, 0x20, 2),
            Symbol("@f@4", 1, 1, 0x20, 2),
            Symbol("?g@@YAHH@Z", 2, 1, 0x20, 2),
            Symbol("@g@4", 2, 1, 0x20, 2),
        ],
    );
    std::fs::write(dir.join("a.obj"), o).unwrap();
    let base = ["/BREPRO", "/DLL", "/NOENTRY", "a.obj"];
    let lines = output_lines(&dir, &[&base[..], &["/EXPORT:f"]].concat());
    let codes: Vec<&str> = lines
        .iter()
        .filter_map(|l| l.split_whitespace().find(|w| w.starts_with("LNK")))
        .collect();
    assert_eq!(
        codes,
        ["LNK4022:", "LNK4002:", "LNK4002:", "LNK2001:", "LNK1120:"],
        "{lines:?}"
    );
    assert!(
        lines[1].contains("@f@4") && lines[2].contains("_f"),
        "{lines:?}"
    );
    assert!(!dir.join("out.dll").exists() && !dir.join("out.lib").exists());
    // `@g@4` beside `?g@@YAHH@Z`: `@g@4`.
    assert!(run(&dir, &[&base[..], &["/EXPORT:g"]].concat()).is_ok());
    let lib = std::fs::read(dir.join("out.lib")).expect("the import library");
    assert!(lib.windows(5).any(|w| w == b"@g@4\0"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// An x86 forwarder's name takes the decoration its target was found with:
/// `/EXPORT:z=other.f`, `_f@8` defined, is `_z@8` in the import library,
/// the export object and the map, and among the exports' ordinals. One
/// given decorated isn't looked up, and is as named. (link.exe 14.52's.)
#[test]
fn x86_forwarders_are_decorated_as_their_targets() {
    let dir = scratch("x86-forwarders");
    let object = coff_for(
        0x14C,
        &[code(&[0xC3; 3], &[], false)],
        &[
            feat(1),
            Symbol("_f@8", 0, 1, 0x20, 2),
            Symbol("_g", 1, 1, 0x20, 2),
            Symbol("@h@4", 2, 1, 0x20, 2),
        ],
    );
    std::fs::write(dir.join("a.obj"), object).unwrap();
    let map = dir.join("out.map");
    run(
        &dir,
        &[
            "/DLL",
            "/NOENTRY",
            "/EXPORT:g",
            "/EXPORT:z=other.f",
            "/EXPORT:y=other.g",
            "/EXPORT:x=other.h",
            "/EXPORT:w=other._f@8",
            &format!("/MAP:{}", map.display()),
            "a.obj",
        ],
    )
    .expect("links");
    let library = std::fs::read(dir.join("out.lib")).expect("the import library");
    let mut imports: Vec<(u16, String)> = archive_members(&library)
        .into_iter()
        .filter(|(name, o)| !name.starts_with(b"/") && u16_at(o, 2) == 0xFFFF)
        .map(|(_, o)| {
            let symbol = o[20..].split(|&b| b == 0).next().unwrap();
            let hint = u16_at(o, 16);
            (hint, String::from_utf8_lossy(symbol).into_owned())
        })
        .collect();
    imports.sort();
    let names = ["@x@4", "_g", "_y", "_z@8", "w"];
    // (The hints are by the names exported: g, w, x, y, z.)
    let hints = [2, 0, 3, 4, 1];
    let mut want: Vec<(u16, String)> = hints.into_iter().zip(names.map(str::to_owned)).collect();
    want.sort();
    assert_eq!(imports, want);
    let export_object: &[u8] = std::fs::read(dir.join("out.exp")).unwrap().leak();
    let symbols = turbonop_linker::object::Object::parse(export_object).unwrap();
    let shown: Vec<String> = symbols
        .symbols
        .iter()
        .map(|s| String::from_utf8_lossy(s.name(&symbols)).into_owned())
        .filter(|name| name.contains(['x', 'y', 'z', 'w']) && !name.starts_with("rg"))
        .filter(|name| name != "szName")
        .collect();
    assert_eq!(shown, ["@x@4", "_y", "_z@8", "w"]);
    // (Its S_EXPORT record: an ordinal, its flags, forwarder 0x20, the name.)
    let record = b"\x20\0_z@8\0";
    assert!(export_object.windows(record.len()).any(|w| w == record));
    let map = std::fs::read_to_string(&map).unwrap();
    for name in names.into_iter().filter(|name| *name != "_g") {
        let listed = map
            .lines()
            .any(|l| l.split_whitespace().nth(1) == Some(name));
        assert!(listed, "{name} in the map");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// x86's `.debug$F` (FPO records, 16 bytes each: the function's start, a
/// `DIR32NB`, then its size...) go to the PDB's FPO stream (the DBI's
/// debug stream 0), relocated, by address; a COMDAT's only if it is kept.
#[test]
fn x86_fpo_records_go_to_the_pdbs_fpo_stream() {
    let dir = scratch("x86-fpo");
    let fpo = |size: u32, flags: u16| {
        let mut r = vec![0; 16];
        r[4..8].copy_from_slice(&size.to_le_bytes());
        r[14..16].copy_from_slice(&flags.to_le_bytes());
        r
    };
    let debug_f = |data: Vec<u8>, relocations: &[(u32, u32, u16)], with: Option<u16>| Section {
        name: ".debug$F",
        characteristics: 0x4210_0040,
        data,
        relocations: relocations.to_vec(),
        comdat: with.map(|w| (5, w)),
    };
    // main (2 bytes), then g; the records in the other order.
    let (main, g) = (5, 6);
    let mut both = fpo(1, 0x800);
    both.extend(fpo(2, 0));
    let o = coff_for(
        0x14C,
        &[
            code(&[0x90, 0xC3, 0xC3], &[], false),
            debug_f(both, &[(0, g, 0x07), (16, main, 0x07)], None),
        ],
        &[
            feat(1),
            Symbol("_main", 0, 1, 0x20, 2),
            Symbol("_g", 2, 1, 0x20, 2),
        ],
    );
    // A COMDAT not kept (nothing refers to it), and its record.
    let dead = coff_for(
        0x14C,
        &[
            code(&[0xC3], &[], true),
            debug_f(fpo(1, 0), &[(0, 5, 0x07)], Some(1)),
        ],
        &[feat(1), Symbol("_dead", 0, 1, 0x20, 2)],
    );
    std::fs::write(dir.join("a.obj"), o).unwrap();
    std::fs::write(dir.join("dead.obj"), dead).unwrap();
    let image = run(
        &dir,
        &[
            "/BREPRO",
            "/DEBUG",
            "/OPT:REF",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "a.obj",
            "dead.obj",
        ],
    )
    .expect("links");
    let text = sections(&image)[0].2;
    let stream = debug_stream(&dir.join("out.pdb"), 0).expect("an FPO stream");
    let mut want = Vec::new();
    for (start, size, flags) in [(text, 2, 0u16), (text + 2, 1, 0x800)] {
        let mut r = fpo(size, flags);
        r[0..4].copy_from_slice(&start.to_le_bytes());
        want.extend(r);
    }
    assert_eq!(stream, want);
    let _ = std::fs::remove_dir_all(&dir);
}

/// x86's own code that holds an address moves on as an object's piece
/// does (see [`a_relocated_address_never_crosses_a_page`]): an import's
/// thunk (`jmp [slot]`, the address at 2) that would end a page with its
/// address's first 3 bytes starts a byte later, after `int3`s, as
/// link.exe places it.
#[test]
fn an_x86_import_thunk_never_crosses_a_page() {
    let dir = scratch("x86-thunk-page");
    let mut text = vec![0xCC; 0xFFB];
    text[..5].copy_from_slice(&[0xE8, 0, 0, 0, 0]);
    let o = coff_for(
        0x14C,
        &[code(&text, &[(1, 3, 0x14)], false)],
        &[
            feat(1),
            Symbol("_f", 0, 0, 0x20, 2),
            Symbol("_main", 0, 1, 0x20, 2),
        ],
    );
    std::fs::write(dir.join("main.obj"), o).unwrap();
    let mut imp = import("x.dll", "_f", 0);
    imp[6..8].copy_from_slice(&0x14Cu16.to_le_bytes());
    std::fs::write(
        dir.join("x.lib"),
        archive(&[("x.dll", imp, &["_f", "__imp__f"])]),
    )
    .unwrap();
    let image = run(
        &dir,
        &[
            "/BREPRO",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "main.obj",
            "x.lib",
        ],
    )
    .expect("links");
    let text_rva = sections(&image)[0].2;
    let code = at_rva(&image, text_rva, 0x1004);
    let thunk = rel32(code, text_rva, 1);
    assert_eq!(thunk, text_rva + 0xFFE);
    assert_eq!(&code[0xFFB..0x1000], [0xCC, 0xCC, 0xCC, 0xFF, 0x25]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// x86's frames (`FRAMEDATA`) in the PDB, by address, each naming its
/// program among the PDB's names, in the stripped PDB too; and kept when
/// one of the objects changes, whose relink isn't a patch.
#[test]
fn x86_frames_name_their_programs_in_the_pdb() {
    let dir = scratch("x86-frames");
    // A function, and its frame: 32 bytes, its program 20 bytes in, after
    // the address the frames are relative to.
    let object = |function: &'static str, code_byte: u8, program: &str| {
        let mut frames = vec![0u8; 4 + 32];
        frames[4 + 4] = 2; // the code's size
        frames[4 + 20] = 1; // the program's name, after the empty one
        let strings = format!("\0{program}\0").into_bytes();
        let symbol = 4;
        coff_for(
            0x14C,
            &[
                code(&[code_byte, 0xC3], &[], true),
                debug_s(&[(0xF5, frames), (0xF3, strings)], 1, &[(12, symbol, 0x07)]),
            ],
            &[Symbol(function, 0, 1, 0x20, 2), feat(1)],
        )
    };
    let frames_of = |name: &str| -> Vec<(u32, String)> {
        let path = dir.join(name);
        let data = std::fs::read(&path).unwrap();
        let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
        let names = pdb.names().unwrap();
        debug_stream(&path, 9)
            .expect("the frames")
            .chunks(32)
            .map(|f| {
                let program = names.get(u32_at(f, 20)).unwrap();
                (u32_at(f, 0), String::from_utf8(program.to_vec()).unwrap())
            })
            .collect()
    };
    std::fs::write(dir.join("f.obj"), object("_f", 0x90, "$T0 .raSearch =")).unwrap();
    let words = debug_link(&[
        "/TURBONOP:incremental",
        "/OPT:NOREF",
        "/OPT:NOICF",
        "/PDBSTRIPPED",
        "main.obj",
        "f.obj",
    ]);
    for code_byte in [0x90, 0xCC] {
        let main = object("_main", code_byte, "$eip $T0 ^ =");
        std::fs::write(dir.join("main.obj"), main).unwrap();
        assert!(!patched_apart(&dir, &words), "a full relink");
        let frames = frames_of("out.pdb");
        let programs: Vec<&str> = frames.iter().map(|f| f.1.as_str()).collect();
        assert_eq!(programs, ["$eip $T0 ^ =", "$T0 .raSearch ="]);
        assert!(frames.is_sorted_by_key(|f| f.0));
        assert_eq!(frames_of("out.stripped.pdb"), frames);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// x86's `/ENTRY`: a C++ function's decorated name is taken as it is (a C
/// name gets its `_`); a `__fastcall` function's matches without its `@`,
/// a `__vectorcall` one's whole; a C name already decorated doesn't.
#[test]
fn an_x86_entry_is_the_function_link_exe_finds() {
    let dir = scratch("x86-entry");
    let functions = ["?go@@YAHXZ", "_c", "@fast@8", "vector@@8"];
    let mut symbols: Vec<Symbol> = (0..4u32)
        .zip(functions)
        .map(|(i, name)| Symbol(name, i, 1, 0x20, 2))
        .collect();
    symbols.push(feat(1));
    let object = coff_for(0x14C, &[code(&[0xC3; 4], &[], false)], &symbols);
    std::fs::write(dir.join("a.obj"), object).unwrap();
    for (given, at) in [
        ("?go@@YAHXZ", Some(0)),
        ("c", Some(1)),
        ("fast", Some(2)),
        ("fast@8", Some(2)),
        ("vector", Some(3)),
        ("vector@@8", Some(3)),
        ("_c", None),
        ("@fast@8", None),
    ] {
        let entry = format!("/ENTRY:{given}");
        let words = ["/NODEFAULTLIB", "/SUBSYSTEM:CONSOLE", &entry, "a.obj"];
        let found = run(&dir, &words).map(|image| {
            let text = sections(&image)[0].2;
            u32_at(&image, optional_header(&image) + 16) - text
        });
        assert_eq!(found.ok(), at, "{entry}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// An x86 image for Windows 8 or later gives its load configuration's own
/// size; an earlier one 0x40, all that Windows read of it then.
#[test]
fn an_x86_load_configurations_size_follows_the_version() {
    let dir = scratch("x86-load-config");
    let configuration = Section {
        name: ".rdata",
        characteristics: 0x4030_0040,
        data: [&0xC0u32.to_le_bytes()[..], &[0; 0xBC]].concat(),
        relocations: Vec::new(),
        comdat: None,
    };
    let symbols = [
        Symbol("_main", 0, 1, 0x20, 2),
        Symbol("__load_config_used", 0, 2, 0, 2),
        // (What finds it: the linker asks for it by no option here.)
        Symbol("@feat.00", 1, -1, 0, 3),
    ];
    let object = coff_for(0x14C, &[code(&[0xC3], &[], false), configuration], &symbols);
    std::fs::write(dir.join("a.obj"), object).unwrap();
    let size = |options: &[&str]| {
        let base = ["/NODEFAULTLIB", "/ENTRY:main", "/OPT:NOREF"];
        let image = run(&dir, &[&base[..], options, &["a.obj"]].concat()).expect("links");
        let directories = optional_header(&image) + 96;
        u32_at(&image, directories + 10 * 8 + 4)
    };
    assert_eq!(size(&["/SUBSYSTEM:CONSOLE"]), 0x40);
    assert_eq!(size(&["/SUBSYSTEM:CONSOLE,6.01"]), 0x40);
    assert_eq!(size(&["/SUBSYSTEM:CONSOLE,6.02"]), 0xC0);
    assert_eq!(size(&["/SUBSYSTEM:CONSOLE", "/APPCONTAINER"]), 0xC0);
    let _ = std::fs::remove_dir_all(&dir);
}

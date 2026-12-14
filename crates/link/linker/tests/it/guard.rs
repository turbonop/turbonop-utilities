//! `/GUARD`'s tables and metadata.

use crate::common::{
    Section, Sym, Symbol, Typed, archive, at_rva, code, coff, delay_inputs, feat, import,
    import_for, input, n32, object, object_typed, optional_header, rel32, run_warning,
    run_with_warnings, scratch, sections, u16_at, u32_at, with_directives, write_all,
};

/// `/GUARD:CF` with an object not compiled with `/guard:cf` (no
/// `@feat.00`): its functions that a `REL32` or `ADDR64` relocation refers
/// to are targets, calls included, an import's thunk too, as their
/// definitions are typed; not those `ADDR32NB` or `REL32_1` refer to, nor
/// one defined untyped. In an object compiled with it (`@feat.00` 0x800),
/// a call makes no target (a call to it from one compiled without does).
/// (As link.exe 14.52 builds the table.)
#[test]
fn guard_cf_takes_the_targets_of_objects_compiled_without_it() {
    let dir = scratch("guard-nocf");
    let t = |name, value, ty| Typed {
        name,
        section: 1,
        value,
        ty,
        class: 2,
    };
    let syms = [
        t("main", 0, 0x20),
        t("fA", 0x40, 0x20),
        t("fB", 0x50, 0),
        t("fC", 0x60, 0x20),
        t("fD", 0x70, 0x20),
        t("fE", 0x80, 0x20),
        Typed {
            class: 3,
            ..t("fF", 0x90, 0x20)
        },
        Typed {
            section: 0,
            ..t("puts", 0, 0)
        },
        Typed {
            section: 0,
            ..t("__guard_fids_table", 0, 0)
        },
        Typed {
            section: 0,
            ..t("__guard_fids_count", 0, 0)
        },
        Typed {
            section: 0,
            ..t("gcaller", 0, 0x20)
        },
    ];
    // main calls fA, fB, puts, fF, gcaller, and fD (REL32_1); then data:
    // fC's ADDR32NB, the table's address and count, fE's address.
    let mut text = vec![0; 0xA0];
    for at in [0, 5, 10, 15, 20, 26] {
        text[at] = 0xE8;
    }
    text[25] = 0x90;
    text[31] = 0xC3;
    for at in [0x40, 0x50, 0x60, 0x70, 0x80, 0x90] {
        text[at] = 0xC3;
    }
    let (r32, r32_1, nb32, a64) = (4, 5, 3, 1);
    let relocations = [
        (1, 1, r32),
        (6, 2, r32),
        (11, 7, r32),
        (16, 6, r32),
        (21, 4, r32_1),
        (27, 10, r32),
        (0x20, 3, nb32),
        (0x28, 8, a64),
        (0x30, 9, a64),
        (0x38, 5, a64),
    ];
    std::fs::write(
        dir.join("main.obj"),
        object_typed(&text, &relocations, &syms),
    )
    .unwrap();
    // g.obj, compiled with /guard:cf: gcaller calls gx.
    let g = [
        Typed {
            name: "@feat.00",
            section: -1,
            value: 0x800,
            ty: 0,
            class: 3,
        },
        t("gx", 0, 0x20),
        t("gcaller", 0x10, 0x20),
    ];
    let mut gtext = vec![0; 0x20];
    gtext[0] = 0xC3;
    gtext[0x10] = 0xE8;
    gtext[0x15] = 0xC3;
    std::fs::write(
        dir.join("g.obj"),
        object_typed(&gtext, &[(0x11, 1, r32)], &g),
    )
    .unwrap();
    std::fs::write(
        dir.join("x.lib"),
        archive(&[("x.dll", import("x.dll", "puts", 0), &["puts", "__imp_puts"])]),
    )
    .unwrap();
    let image = run_warning(
        &[4266],
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/GUARD:CF",
            "main.obj",
            "g.obj",
            "x.lib",
        ],
    )
    .expect("links");
    let text_section = &sections(&image)[0];
    assert_eq!(text_section.0, ".text");
    let base = 0x1_4000_0000u64;
    let code = at_rva(&image, text_section.2, 0xA0).to_vec();
    let rva = text_section.2;
    let at = |o: usize| u64::from_le_bytes(code[o..o + 8].try_into().unwrap());
    let table = u32::try_from(at(0x28) - base).unwrap();
    let count = usize::try_from(at(0x30)).unwrap();
    let entries: Vec<u32> = (0..count)
        .map(|i| u32_at(at_rva(&image, table + n32(4 * i), 4), 0))
        .collect();
    let target = |o| rel32(&code, rva, o);
    let g_text = target(27) - 0x10;
    let gx = rel32(at_rva(&image, g_text, 0x20), g_text, 0x11);
    let mut expected = vec![
        rva,        // main, the entry point
        target(1),  // fA
        target(11), // puts's thunk
        target(16), // fF, static
        rva + 0x80, // fE, by its address
        target(27), // gcaller, in a /guard:cf object, called from main
    ];
    expected.sort_unstable();
    assert_eq!(entries, expected);
    for (what, not) in [
        ("fB, untyped", target(6)),
        ("fC, by ADDR32NB", rva + 0x60),
        ("fD, by REL32_1", rva + 0x70),
        ("gx, called from a /guard:cf object", gx),
    ] {
        assert!(!entries.contains(&not), "{what}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// An object whose section `.facts` holds what the linker gives a load
/// configuration of `/GUARD`: `__guard_flags`, and the function and EH
/// continuation tables' addresses and counts ([`guard_facts`]).
fn asks_for_guard_facts() -> Vec<u8> {
    let names = [
        "__guard_flags",
        "__guard_fids_table",
        "__guard_fids_count",
        "__guard_eh_cont_table",
        "__guard_eh_cont_count",
    ];
    let facts = Section {
        name: ".facts",
        characteristics: 0x4040_0040,
        data: vec![0; 8 * names.len()],
        relocations: (0..n32(names.len())).map(|k| (8 * k, 2 + k, 1)).collect(),
        comdat: None,
    };
    coff(&[facts], &names.map(|name| Symbol(name, 0, 0, 0, 2)))
}

/// What an image [`asks_for_guard_facts`] is in has: the flags, and the two
/// tables' entries (of 4 bytes).
fn guard_facts(image: &[u8]) -> (u64, Vec<u32>, Vec<u32>) {
    let facts = sections(image).into_iter().find(|s| s.0 == ".facts");
    let facts = at_rva(image, facts.expect(".facts").2, 40).to_vec();
    let fact = |i: usize| u64::from_le_bytes(facts[8 * i..8 * i + 8].try_into().unwrap());
    let table = |at: u64, count: u64| -> Vec<u32> {
        if count == 0 {
            assert_eq!(at, 0, "an empty table's address");
            return Vec::new();
        }
        let at = u32::try_from(at - 0x1_4000_0000).unwrap();
        let bytes = at_rva(image, at, 4 * usize::try_from(count).unwrap());
        bytes.chunks(4).map(|e| u32_at(e, 0)).collect()
    };
    (fact(0), table(fact(1), fact(2)), table(fact(3), fact(4)))
}

/// Each of `/GUARD`'s kinds is taken, with another or alone, as link.exe
/// 14.52 takes it: any marks the image guarded, and `__guard_flags` says
/// which; all but `MEMCPY` give the function table. `CF` gives `LONGJMP`
/// too; `NO` takes back them all.
#[test]
fn each_kind_of_guard_is_its_own() {
    let dir = scratch("guard-kinds");
    let main = coff(
        &[code(&[0xC3; 16], &[], false)],
        &[Symbol("main", 0, 1, 0x20, 2)],
    );
    std::fs::write(dir.join("main.obj"), main).unwrap();
    std::fs::write(dir.join("facts.obj"), asks_for_guard_facts()).unwrap();
    for (kinds, flags) in [
        ("CF", 0x0001_7400),
        ("CF,NOLONGJMP", 0x0000_7400),
        ("NOLONGJMP,CF", 0x0001_7400),
        ("LONGJMP", 0x0001_3400),
        ("LONGJMP,NOLONGJMP", 0),
        ("EHCONT", 0x0040_3400),
        ("EHCONT,LONGJMP", 0x0041_3400),
        ("CF,EHCONT", 0x0041_7400),
        ("CF,EHCONT,NOEHCONT", 0x0001_7400),
        ("MEMCPY", 0x0200_0000),
        ("MEMCPY,EHCONT", 0x0240_3400),
        ("CF,EHCONT,MEMCPY,NO", 0),
    ] {
        let guard = format!("/GUARD:{kinds}");
        let words = [
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            &guard,
            "main.obj",
            "facts.obj",
        ];
        let image = run_warning(&[4266], &dir, &words).expect("links");
        let (found, functions, _) = guard_facts(&image);
        assert_eq!(found, flags, "{kinds}");
        let marked = u16_at(&image, optional_header(&image) + 70) & 0x4000 != 0;
        assert_eq!(marked, flags != 0, "{kinds}");
        assert_eq!(functions.is_empty(), flags & 0x400 == 0, "{kinds}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/GUARD:EHCONT` and an object not compiled for it, as link.exe 14.52
/// takes it: an `__except` block's function in a section of its own has
/// every address in its scope table allowed (LNK4291); `__finally` needs
/// none. Where the linker can't tell (several functions' unwind information
/// in one section, C++ exception handling), it makes no image (LNK2047,
/// LNK1386), or with `/FORCE:GUARDEHCONT` one without them (LNK4088).
#[test]
fn continuations_of_objects_not_compiled_for_them() {
    /// What the function's unwind information is.
    struct Case {
        handler: &'static str,
        own_section: bool,
        except: bool,
        features: u32,
    }
    let object = |case: &Case| {
        // After the unwind codes: the handler, the count of scopes, and one:
        // its beginning, end, handler (a filter, always 1, or the `__finally`
        // block), and target (the `__except` block).
        let mut unwind = vec![0; 0x20];
        let fields = [(0, 0x19), (12, 1), (16, 4), (20, 0x10)];
        let last = if case.except {
            [(24, 1), (28, 0x20)]
        } else {
            [(24, 0x28), (28, 0)]
        };
        for (at, value) in fields.into_iter().chain(last) {
            unwind[at] = value;
        }
        let (handler, main) = (5, 4);
        let block = if case.except { 28 } else { 24 };
        let nb32 = 3;
        let unwind = Section {
            name: ".xdata",
            characteristics: 0x4030_0040,
            data: unwind,
            relocations: vec![
                (8, handler, nb32),
                (16, main, nb32),
                (20, main, nb32),
                (block, main, nb32),
            ],
            comdat: case.own_section.then_some((5, 1)),
        };
        coff(
            &[code(&[0xC3; 0x30], &[], case.own_section), unwind],
            &[
                Symbol("main", 0, 1, 0x20, 2),
                Symbol(case.handler, 0, 0, 0x20, 2),
                Symbol("@feat.00", case.features, -1, 0, 3),
            ],
        )
    };
    let c = |except| Case {
        handler: "__C_specific_handler",
        own_section: true,
        except,
        features: 0,
    };
    let refused = (&[][..], &[2047, 1386][..]);
    for (what, case, (warnings, errors), listed) in [
        (
            "__except",
            c(true),
            (&[4291][..], &[][..]),
            &[4, 0x10, 0x20][..],
        ),
        ("__finally", c(false), (&[], &[]), &[]),
        (
            "compiled for it",
            Case {
                features: 0x4000,
                ..c(true)
            },
            (&[], &[]),
            &[],
        ),
        (
            "with the stack's check",
            Case {
                handler: "__GSHandlerCheck_SEH",
                ..c(true)
            },
            (&[4291], &[]),
            &[4, 0x10, 0x20],
        ),
        (
            "in one section",
            Case {
                own_section: false,
                ..c(true)
            },
            refused,
            &[],
        ),
        (
            "__finally in one section",
            Case {
                own_section: false,
                ..c(false)
            },
            refused,
            &[],
        ),
        (
            "C++",
            Case {
                handler: "__CxxFrameHandler3",
                ..c(true)
            },
            refused,
            &[],
        ),
    ] {
        let dir = scratch(&format!(
            "guard-continuations-{}",
            what.replace([' ', '+'], "-")
        ));
        std::fs::write(dir.join("main.obj"), object(&case)).unwrap();
        std::fs::write(dir.join("facts.obj"), asks_for_guard_facts()).unwrap();
        let handler = coff(
            &[code(&[0xC3; 16], &[], false)],
            &[Symbol(case.handler, 0, 1, 0x20, 2)],
        );
        std::fs::write(dir.join("handler.obj"), handler).unwrap();
        let link = |more: &[&str]| {
            let mut words = vec![
                "/NODEFAULTLIB",
                "/ENTRY:main",
                "/SUBSYSTEM:CONSOLE",
                "/GUARD:EHCONT",
                "main.obj",
                "handler.obj",
                "facts.obj",
            ];
            words.extend_from_slice(more);
            run_with_warnings(&dir, &words)
        };
        let (image, said) = link(&[]);
        // (Nothing here defines a load configuration: LNK4266.)
        let said: Vec<u32> = said.into_iter().filter(|&code| code != 4266).collect();
        assert_eq!(said, warnings, "{what}");
        match image {
            Ok(image) => {
                assert!(errors.is_empty(), "{what}");
                let (_, _, continuations) = guard_facts(&image);
                let main = u32_at(&image, optional_header(&image) + 16);
                let listed: Vec<u32> = listed.iter().map(|at| main + at).collect();
                assert_eq!(continuations, listed, "{what}");
            }
            Err(found) => {
                assert_eq!(found, errors, "{what}");
                let (image, said) = link(&["/FORCE:GUARDEHCONT"]);
                let (_, _, continuations) = guard_facts(&image.expect("forced"));
                assert!(continuations.is_empty(), "{what}");
                assert!(said.ends_with(&[2047, 4088]), "{what}: {said:?}");
                // (Not for a plain /FORCE.)
                assert_eq!(link(&["/FORCE"]).0.unwrap_err(), errors, "{what}");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// `/GUARD:EHCONT` and an object not compiled for it whose only unwind
/// addresses are the bounds of a function's parts, chained: link.exe 14.52
/// lists them too (LNK4291).
#[test]
fn the_bounds_of_chained_parts_are_continuations() {
    let dir = scratch("guard-chained");
    // Sections 1 to 3; main is symbol 6, the function's own information 7.
    let unwind = |data: &[u8], relocations: &[(u32, u32, u16)]| Section {
        name: ".xdata",
        characteristics: 0x4030_0040,
        data: data.to_vec(),
        relocations: relocations.to_vec(),
        comdat: Some((5, 1)),
    };
    // One unwind code (and one to fill 4 bytes), then the part's bounds.
    let chained = [
        [0x21, 5, 1, 0, 5, 0x32, 0, 0],
        [0x1A, 0, 0, 0, 0x24, 0, 0, 0],
        [0; 8],
    ]
    .concat();
    let object = coff(
        &[
            code(&[0xC3; 0x30], &[], true),
            unwind(&[1, 4, 1, 0, 4, 0x42, 0, 0], &[]),
            unwind(&chained, &[(8, 6, 3), (12, 6, 3), (16, 7, 3)]),
        ],
        &[Symbol("main", 0, 1, 0x20, 2), Symbol("$unwind", 0, 2, 0, 3)],
    );
    std::fs::write(dir.join("main.obj"), object).unwrap();
    std::fs::write(dir.join("facts.obj"), asks_for_guard_facts()).unwrap();
    let words = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/GUARD:EHCONT",
        "main.obj",
        "facts.obj",
    ];
    let (image, said) = run_with_warnings(&dir, &words);
    let image = image.expect("links");
    assert!(said.contains(&4291), "{said:?}");
    let main = u32_at(&image, optional_header(&image) + 16);
    assert_eq!(guard_facts(&image).2, [main + 0x1A, main + 0x24]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The target a reference to a function in a COMDAT makes is the COMDAT's
/// start, wherever the function is in it, as link.exe 14.52 has it (x86's
/// C++ funclets, several in one COMDAT); in another section, the function.
#[test]
fn a_guard_target_in_a_comdat_is_its_start() {
    for comdat in [true, false] {
        let dir = scratch(&format!("guard-comdat-{comdat}"));
        // `first` and, 0x20 after it, `inner`, whose address `.data` takes.
        let object = coff(
            &[
                code(&[0xC3; 0x10], &[], false),
                code(&[0xC3; 0x30], &[], comdat),
                Section {
                    name: ".data",
                    characteristics: 0xC040_0040,
                    data: vec![0; 8],
                    relocations: vec![(0, 8, 1)],
                    comdat: None,
                },
            ],
            &[
                Symbol("main", 0, 1, 0x20, 2),
                Symbol("first", 0, 2, 0x20, 2),
                Symbol("inner", 0x20, 2, 0x20, 3),
            ],
        );
        std::fs::write(dir.join("main.obj"), object).unwrap();
        std::fs::write(dir.join("facts.obj"), asks_for_guard_facts()).unwrap();
        let words = [
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/GUARD:CF",
            "main.obj",
            "facts.obj",
        ];
        let image = run_warning(&[4266], &dir, &words).expect("links");
        let main = u32_at(&image, optional_header(&image) + 16);
        let target = main + if comdat { 0x10 } else { 0x30 };
        assert_eq!(guard_facts(&image).1, [main, target], "{comdat}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// A section with guard targets is put where all of them are on 16 bytes, if
/// one place does that and its alignment allows it, as link.exe 14.52 puts
/// it; else it stays where its alignment has it.
#[test]
fn guard_targets_are_aligned_in_their_section() {
    const ON_1: u32 = 0x6010_0020;
    const ON_4: u32 = 0x6030_0020;
    const ON_8: u32 = 0x6040_0020;
    let function = |characteristics, size| Section {
        name: ".text$mn",
        characteristics,
        data: vec![0xC3; size],
        relocations: Vec::new(),
        comdat: None,
    };
    // `before` is at 0x1000 to 0x1014.
    for (alignment, entry, another, at) in [
        (ON_4, 0, None, 0x1020),
        (ON_4, 4, None, 0x1020),
        (ON_4, 8, None, 0x1020),
        (ON_8, 8, None, 0x1020),
        // (Both 8 past 16 bytes.)
        (ON_4, 8, Some(0x18), 0x1020),
        // (One place for each, or none its alignment allows.)
        (ON_4, 8, Some(0x10), 0x101C),
        (ON_4, 0, Some(8), 0x1014),
        (ON_8, 4, None, 0x101C),
        (ON_4, 1, None, 0x1015),
        (ON_1, 1, None, 0x1020),
    ] {
        let dir = scratch(
            &format!("guard-alignment-{alignment:X}-{entry}-{another:?}").replace(['(', ')'], ""),
        );
        let before = coff(&[function(ON_4, 0x14)], &[Symbol("before", 0, 1, 0x20, 2)]);
        std::fs::write(dir.join("before.obj"), before).unwrap();
        // (What takes `another`'s address.)
        let pointer = Section {
            name: ".data",
            characteristics: 0xC040_0040,
            data: vec![0; 8],
            relocations: another.map(|_| (0, 5, 1)).into_iter().collect(),
            comdat: None,
        };
        let object = coff(
            &[function(alignment, 0x20), pointer],
            &[
                Symbol("main", entry, 1, 0x20, 2),
                Symbol("another", another.unwrap_or(0), 1, 0x20, 2),
            ],
        );
        std::fs::write(dir.join("main.obj"), object).unwrap();
        let words = [
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/GUARD:CF",
            "before.obj",
            "main.obj",
        ];
        let image = run_warning(&[4266], &dir, &words).expect("links");
        let found = u32_at(&image, optional_header(&image) + 16);
        assert_eq!(found, at, "{alignment:X} {entry:X} {another:X?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// With `/GUARD:MEMCPY` alone, nothing reads the objects' guard tables, and
/// link.exe 14.52 leaves them in the image: those of functions nothing
/// refers to, too.
#[test]
fn guard_memcpy_alone_leaves_the_objects_tables() {
    let dir = scratch("guard-memcpy-alone");
    let table = |of: u16, index: [u8; 4]| Section {
        name: ".gfids$y",
        characteristics: 0x4030_0040,
        data: index.to_vec(),
        relocations: Vec::new(),
        comdat: Some((5, of)),
    };
    let (used, unused) = ([0xA1, 0xB2, 0xC3, 0x74], [0xA5, 0xB6, 0xC7, 0x78]);
    let object = coff(
        &[
            code(&[0xC3; 16], &[], true),
            code(&[0xC3; 16], &[], true),
            table(1, used),
            table(2, unused),
        ],
        &[
            Symbol("main", 0, 1, 0x20, 2),
            Symbol("nothing_calls_it", 0, 2, 0x20, 2),
        ],
    );
    std::fs::write(dir.join("main.obj"), object).unwrap();
    for (guard, left) in [("MEMCPY", true), ("MEMCPY,CF", false), ("NO", false)] {
        let guard = format!("/GUARD:{guard}");
        let words = [
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/OPT:REF",
            &guard,
            "main.obj",
        ];
        let image = run_warning(&[4266], &dir, &words).expect("links");
        for index in [used, unused] {
            let there = image.windows(4).any(|w| w == index);
            assert_eq!(there, left, "{guard} {index:X?}");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/GUARDSYM:name,S` (a directive: the CRT's riscchandler.obj names
/// `__C_specific_handler` so) marks a function "suppressed" (metadata 1):
/// the function table gets a metadata byte per entry (`__guard_flags`'
/// stride nibble 1) whether or not the function is in the table, as
/// link.exe 14.52's; naming a function nothing defines does nothing.
#[test]
fn guardsym_suppresses_a_function() {
    let dir = scratch("guardsym");
    let sym = |name, section, ty| Typed {
        name,
        section,
        value: 0,
        ty,
        class: 2,
    };
    // main: ret; then the table's address and count, the flags, and (if
    // taken) fs's address.
    let main = |taken: bool| {
        let mut text = vec![0u8; 0x28];
        text[0] = 0xC3;
        let mut relocations = vec![(0x08, 1, 1), (0x10, 2, 1), (0x18, 3, 1)];
        if taken {
            relocations.push((0x20, 4, 1));
        }
        object_typed(
            &text,
            &relocations,
            &[
                sym("main", 1, 0x20),
                sym("__guard_fids_table", 0, 0),
                sym("__guard_fids_count", 0, 0),
                sym("__guard_flags", 0, 0),
                sym("fs", 0, 0x20),
            ],
        )
    };
    // (Each link's inputs named apart: a link keeps its inputs mapped.)
    let link = |n: u32, taken: bool, directive: &str| {
        let (m, f) = (format!("main{n}.obj"), format!("fs{n}.obj"));
        std::fs::write(dir.join(&m), main(taken)).unwrap();
        std::fs::write(dir.join(&f), with_directives("fs", directive)).unwrap();
        let image = run_warning(
            &[4266],
            &dir,
            &[
                "/NODEFAULTLIB",
                "/ENTRY:main",
                "/SUBSYSTEM:CONSOLE",
                "/GUARD:CF",
                "/INCLUDE:fs",
                &m,
                &f,
            ],
        )
        .expect("links");
        let text = sections(&image)[0].2;
        let code = at_rva(&image, text, 0x28).to_vec();
        let at = |o: usize| u64::from_le_bytes(code[o..o + 8].try_into().unwrap());
        let table = u32::try_from(at(0x08) - 0x1_4000_0000).unwrap();
        let (count, flags) = (at(0x10), at(0x18));
        let stride = 4 + (flags >> 28);
        let entries: Vec<(u32, Option<u8>)> = (0..count)
            .map(|i| {
                let e = at_rva(&image, table + n32(usize::try_from(i * stride).unwrap()), 5);
                (u32_at(e, 0), (stride == 5).then(|| e[4]))
            })
            .collect();
        let fs = taken.then(|| u32::try_from(at(0x20) - 0x1_4000_0000).unwrap());
        (entries, text, fs)
    };
    // Taken: in the table, suppressed.
    let (entries, main_rva, fs) = link(1, true, " /GUARDSYM:fs,S ");
    let fs = fs.unwrap();
    let mut expected = vec![(main_rva, Some(0)), (fs, Some(1))];
    expected.sort_unstable();
    assert_eq!(entries, expected);
    // Not taken: not in the table, but the metadata byte is there.
    let (entries, main_rva, _) = link(2, false, " /GUARDSYM:fs,S ");
    assert_eq!(entries, [(main_rva, Some(0))]);
    // A name nothing defines: no metadata.
    let (entries, main_rva, _) = link(3, false, " /GUARDSYM:nothere,S ");
    assert_eq!(entries, [(main_rva, None)]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/GUARD:CF,MEMCPY`: `__guard_flags` 0x02000000 more (guarded memcpy
/// present). With `/GUARD:CF` the delay-load address tables are a section
/// of their own, `.didat`, which link.exe 14.52 places as the first
/// delay-loaded import loads: before a section a later file brings (the
/// CRT's `.fptable`). `/GUARD:DELAYLOADSIGNRET` changes nothing there.
#[test]
fn guard_memcpy_and_the_delay_load_section() {
    let dir = scratch("guardmemcpy");
    delay_inputs(&dir);
    // A later file's section of its own name.
    let later = coff(
        &[Section {
            name: ".zlater",
            characteristics: 0xC030_0040,
            data: vec![0; 8],
            relocations: Vec::new(),
            comdat: None,
        }],
        &[Symbol("later", 0, 1, 0, 2)],
    );
    // (In a library searched after x.lib: its member loads after the
    // delay-loaded imports, as the CRT's .fptable does.)
    std::fs::write(
        dir.join("later.lib"),
        archive(&[("later.obj", later, &["later"])]),
    )
    .unwrap();
    // `__guard_flags`, read (an ADDR64 at 0).
    std::fs::write(
        dir.join("flags.obj"),
        object(
            &[0; 8],
            &[(0, 1, 1)],
            &[Sym("flagsref", 1), Sym("__guard_flags", 0)],
        ),
    )
    .unwrap();
    // Each link: its sections' names, and the flags (read where flagsref
    // is, the map says).
    let link = |guard: &str| -> (Vec<String>, u64) {
        let map = format!("/MAP:{}", input(&dir, "out.map"));
        let image = run_warning(
            &[4266],
            &dir,
            &[
                "/NODEFAULTLIB",
                "/ENTRY:main",
                "/SUBSYSTEM:CONSOLE",
                "/DELAYLOAD:X.DLL",
                "/INCLUDE:later",
                "/INCLUDE:flagsref",
                &map,
                "flags.obj",
                guard,
                "main.obj",
                "x.lib",
                "delay.lib",
                "later.lib",
            ],
        )
        .expect("links");
        let text = String::from_utf8(std::fs::read(dir.join("out.map")).unwrap()).unwrap();
        let va = text
            .lines()
            .find(|l| l.split_whitespace().nth(1) == Some("flagsref"))
            .and_then(|l| l.split_whitespace().nth(2))
            .map(|v| u64::from_str_radix(v, 16).unwrap())
            .expect("flagsref in the map");
        let rva = u32::try_from(va - 0x1_4000_0000).unwrap();
        let flags = u64::from_le_bytes(at_rva(&image, rva, 8).try_into().unwrap());
        (sections(&image).into_iter().map(|s| s.0).collect(), flags)
    };
    let (names, cf) = link("/GUARD:CF");
    let didat = names.iter().position(|s| s == ".didat").expect(".didat");
    let zlater = names.iter().position(|s| s == ".zlater").expect(".zlater");
    assert!(didat < zlater, "{names:?}");
    assert_eq!(link("/GUARD:CF,DELAYLOADSIGNRET"), (names.clone(), cf));
    assert_eq!(link("/GUARD:CF,MEMCPY").1, cf | 0x0200_0000);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/GUARD:CF`'s long-jump table, as link.exe 14.52 builds it: each target
/// once, ascending, but its count (`__guard_longjmp_count`) and its room
/// the targets as often as the objects list them (the room after the
/// targets zeros). A function with metadata (`/GUARDSYM`, as the CRT's riscchandler.obj
/// gives `__C_specific_handler`) gives every table's entries a byte of it
/// (0 but the functions'): 5 bytes each.
#[test]
fn guard_long_jump_room_and_metadata_are_link_exes() {
    let dir = scratch("guard-longjmp");
    let mut text = vec![0u8; 0x21];
    for at in [0, 0x10, 0x20] {
        text[at] = 0xC3;
    }
    let listing = |name| Section {
        name,
        characteristics: 0x4030_0040,
        // l1, l1, l2 (symbols 7, 7, 8: two per section, three sections,
        // then main, l1, l2).
        data: [7u32, 7, 8].iter().flat_map(|k| k.to_le_bytes()).collect(),
        relocations: Vec::new(),
        comdat: None,
    };
    let lines = |guardsym: bool| -> (Vec<u8>, u64) {
        let mut sections = vec![
            Section {
                name: ".text$mn",
                characteristics: 0x6050_0020,
                data: text.clone(),
                relocations: Vec::new(),
                comdat: None,
            },
            listing(".gljmp$y"),
        ];
        sections.push(Section {
            name: ".drectve",
            characteristics: 0x0010_0A00,
            data: if guardsym {
                b" /GUARDSYM:main,S ".to_vec()
            } else {
                b" ".to_vec()
            },
            relocations: Vec::new(),
            comdat: None,
        });
        let object = coff(
            &sections,
            &[
                Symbol("main", 0, 1, 0x20, 2),
                Symbol("l1", 0x10, 1, 0, 3),
                Symbol("l2", 0x20, 1, 0, 3),
                Symbol("@feat.00", 0x800, -1, 0, 3),
            ],
        );
        // (A file each: the first link's may still be mapped.)
        let name = if guardsym { "sym.obj" } else { "main.obj" };
        std::fs::write(dir.join(name), object).unwrap();
        let map = format!("/MAP:{}", input(&dir, "out.map"));
        let image = run_warning(
            &[4266],
            &dir,
            &[
                "/NODEFAULTLIB",
                "/ENTRY:main",
                "/SUBSYSTEM:CONSOLE",
                "/GUARD:CF",
                &map,
                name,
            ],
        )
        .expect("links");
        let map = std::fs::read_to_string(dir.join("out.map")).unwrap();
        let value = |name: &str| {
            map.lines()
                .find(|l| l.split_whitespace().nth(1) == Some(name))
                .and_then(|l| l.split_whitespace().nth(2))
                .map_or_else(
                    || panic!("{name} in the map"),
                    |v| u64::from_str_radix(v, 16).unwrap(),
                )
        };
        let table = |name: &str, n: usize| {
            let rva = u32::try_from(value(name) - 0x1_4000_0000).unwrap();
            at_rva(&image, rva, n).to_vec()
        };
        let entry = if guardsym { 5 } else { 4 };
        (
            table("__guard_longjmp_table", 3 * entry),
            value("__guard_longjmp_count"),
        )
    };
    let text_rva = 0x1000u32;
    let (l1, l2) = (
        (text_rva + 0x10).to_le_bytes(),
        (text_rva + 0x20).to_le_bytes(),
    );
    assert_eq!(lines(false), ([&l1[..], &l2, &[0; 4]].concat(), 3));
    assert_eq!(
        lines(true),
        ([&l1[..], &[0], &l2, &[0], &[0; 5]].concat(), 3)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/GUARD:CF`'s functions take in the exports that are functions by their
/// symbols' types, found by a decorated name too and whatever `DATA` says;
/// not a label without a type, nor data. (As link.exe 14.52's tables.)
#[test]
fn guard_cf_takes_the_exports_that_are_functions() {
    let dir = scratch("guard-exports");
    let t = |name, section, value, ty| Typed {
        name,
        section,
        value,
        ty,
        class: 2,
    };
    // At 0x40, the table's address and count.
    let mut text = vec![0xC3; 0x50];
    text[0x40..].fill(0);
    let o = object_typed(
        &text,
        &[(0x40, 4, 1), (0x48, 5, 1)],
        &[
            t("?f@@YAXXZ", 1, 0x10, 0x20),
            t("label", 1, 0x20, 0),
            t("g", 1, 0x30, 0x20),
            t("h", 1, 0x38, 0x20),
            t("__guard_fids_table", 0, 0, 0),
            t("__guard_fids_count", 0, 0, 0),
            Typed {
                class: 3,
                ..t("@feat.00", -1, 0x800, 0)
            },
        ],
    );
    std::fs::write(dir.join("a.obj"), o).unwrap();
    let words = [
        "/NODEFAULTLIB",
        "/DLL",
        "/NOENTRY",
        "/GUARD:CF",
        "/EXPORT:f",
        "/EXPORT:label",
        "/EXPORT:g,DATA",
        "a.obj",
    ];
    let image = run_warning(&[4266], &dir, &words).expect("links");
    let rva = sections(&image)[0].2;
    let field = |at: u32| {
        let b = at_rva(&image, rva + at, 8);
        u64::from_le_bytes(b.try_into().unwrap())
    };
    let table = u32::try_from(field(0x40) - 0x1_8000_0000).unwrap();
    // (Each with a byte of flags: 2, its export suppressed.)
    let entries: Vec<(u32, u8)> = (0..u32::try_from(field(0x48)).unwrap())
        .map(|i| at_rva(&image, table + 5 * i, 5))
        .map(|e| (u32_at(e, 0), e[4]))
        .collect();
    assert_eq!(entries, [(rva + 0x10, 2), (rva + 0x30, 2)], "f and g");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A function this image defines, its address taken through `__imp_`
/// (`.giats$y` names the pointer, LNK4217), is a valid target of CF
/// guard's, aligned to 16 bytes as any other.
#[test]
fn a_local_imports_function_is_a_guard_target() {
    let dir = scratch("guard-local-import");
    let table = Section {
        name: ".giats$y",
        characteristics: 0x4030_0040,
        // (The symbol `__imp_f`: after two sections' symbols, and `main`.)
        data: 5u32.to_le_bytes().to_vec(),
        relocations: Vec::new(),
        comdat: None,
    };
    // main: mov rax, [__imp_f]; ret
    let main = coff(
        &[
            code(&[0x48, 0x8B, 0x05, 0, 0, 0, 0, 0xC3], &[(3, 5, 4)], false),
            table,
        ],
        &[Symbol("main", 0, 1, 0x20, 2), Symbol("__imp_f", 0, 0, 0, 2)],
    );
    let mut function = code(&[0xC3], &[], false);
    function.characteristics = 0x6010_0020;
    let f = coff(&[function], &[Symbol("f", 0, 1, 0x20, 2)]);
    write_all(
        &dir,
        &[
            ("main.obj", main),
            ("f.obj", f),
            ("facts.obj", asks_for_guard_facts()),
        ],
    );
    let (image, warnings) = run_with_warnings(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/GUARD:CF",
            "main.obj",
            "f.obj",
            "facts.obj",
        ],
    );
    let image = image.expect("links");
    assert_eq!(warnings, [4217, 4266]);
    let (_, functions, _) = guard_facts(&image);
    assert_eq!(functions, [0x1000, 0x1010]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The load configuration's guard pointers (`.00cfg`) go to `.rdata` with
/// the imports (link.exe 14.52): with `/GUARD`'s tables, only if an import
/// is loaded, in the image or not. And `__guard_flags` says delay loading
/// is protected (0x3000) only of a console or GUI image.
#[test]
fn guard_pointers_go_where_the_imports_do() {
    let dir = scratch("guard-pointers");
    let pointers = Section {
        name: ".00cfg",
        characteristics: 0x4040_0040,
        data: vec![0; 8],
        relocations: vec![(0, 4, 1)],
        comdat: None,
    };
    let main = coff(
        &[code(&[0xC3], &[], false), pointers],
        &[Symbol("main", 0, 1, 0x20, 2)],
    );
    let calls = coff(
        &[code(&[0xFF, 0x15, 0, 0, 0, 0, 0xC3], &[(2, 2, 4)], false)],
        &[Symbol("__imp_g", 0, 0, 0, 2)],
    );
    let g = archive(&[(
        "x.dll",
        import_for(0x8664, "x.dll", "g", 0),
        &["g", "__imp_g"],
    )]);
    write_all(
        &dir,
        &[
            ("main.obj", main),
            ("calls.obj", calls),
            ("x.lib", g),
            ("facts.obj", asks_for_guard_facts()),
        ],
    );
    let link = |words: &[&str]| {
        let options = ["/NODEFAULTLIB", "/ENTRY:main", "main.obj", "facts.obj"];
        let image = run_warning(&[4266], &dir, &[&options[..], words].concat()).expect("links");
        let apart = sections(&image).iter().any(|s| s.0 == ".00cfg");
        (apart, guard_facts(&image).0)
    };
    let console = "/SUBSYSTEM:CONSOLE";
    assert!(!link(&[console]).0);
    assert_eq!(link(&[console, "/GUARD:CF"]), (true, 0x1_7500 & !0x100));
    let imports = ["calls.obj", "x.lib", "/OPT:NOREF", console];
    assert!(!link(&[&imports[..], &["/GUARD:CF"]].concat()).0);
    // (LNK4274: the import addresses writable.)
    for (words, codes) in [
        (&["/GUARD:CF"][..], &[4266][..]),
        (&["/GUARD:CF", "/SECTION:.rdata,RW"], &[4266, 4274]),
        (&["/SECTION:.rdata,RW"], &[]),
    ] {
        let options = ["/NODEFAULTLIB", "/ENTRY:main", "main.obj"];
        let words = [&options[..], &imports, words].concat();
        assert_eq!(run_with_warnings(&dir, &words).1, codes, "{words:?}");
    }
    assert_eq!(link(&["/SUBSYSTEM:NATIVE", "/GUARD:CF"]), (true, 0x1_4400));
    // (And with `.rdata` merged into code, where the imports don't go: in
    // a `.idata` with them, or with none loaded in `.rdata`'s place.)
    let names = |words: &[&str]| {
        let options = ["/NODEFAULTLIB", "/ENTRY:main", "main.obj", console];
        let into_code = ["/MERGE:.rdata=.text"];
        let image =
            run_warning(&[4266], &dir, &[&options[..], &into_code, words].concat()).expect("links");
        sections(&image)
            .into_iter()
            .map(|s| s.0)
            .collect::<Vec<_>>()
    };
    assert_eq!(names(&[]), [".text", ".reloc"]);
    let imports = ["calls.obj", "x.lib", "/OPT:NOREF"];
    assert_eq!(names(&imports), [".text", ".idata", ".reloc"]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/GUARD:CF`'s function table lists only the functions in sections the
/// image can execute (link.exe 14.52), by the attributes the section ends
/// with: the input's, the merge's destination's, or `/SECTION`'s. With none
/// left there is no table, and the flags' stride says so (0 less 4).
#[test]
fn guard_tables_list_only_what_executes() {
    let dir = scratch("guard-executed");
    let other = |name, characteristics, data: &[u8]| Section {
        name,
        characteristics,
        data: data.to_vec(),
        relocations: Vec::new(),
        comdat: None,
    };
    // (A function apart, its section executable or not.)
    let object = |characteristics| {
        coff(
            &[
                code(&[0xC3], &[], false),
                other("foo", characteristics, &[0xC3]),
                other(".gfids$y", 0x4030_0040, &9u32.to_le_bytes()),
                other("data", 0x4030_0040, &[1]),
            ],
            &[
                Symbol("main", 0, 1, 0x20, 2),
                Symbol("f", 0, 2, 0x20, 2),
                feat(0x800),
            ],
        )
    };
    write_all(
        &dir,
        &[
            ("main.obj", object(0x6030_0020)),
            ("read.obj", object(0x4030_0020)),
            ("facts.obj", asks_for_guard_facts()),
        ],
    );
    let listed = |words: &[&str]| {
        let options = [
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/GUARD:CF",
            "facts.obj",
        ];
        let image =
            run_warning(&[4254, 4266], &dir, &[&options[..], words].concat()).expect("links");
        let (flags, functions, _) = guard_facts(&image);
        let sections = sections(&image);
        let name = |rva: &u32| {
            let of = sections.iter().rfind(|s| s.2 <= *rva);
            of.expect("a section").0.clone()
        };
        (flags >> 28, functions.iter().map(name).collect::<Vec<_>>())
    };
    let both = (0, vec![".text".to_owned(), "foo".to_owned()]);
    let main_only = (0, vec![".text".to_owned()]);
    assert_eq!(listed(&["main.obj"]), both);
    assert_eq!(listed(&["main.obj", "/SECTION:foo,ERW"]), both);
    assert_eq!(listed(&["main.obj", "/SECTION:foo,R"]), main_only);
    assert_eq!(listed(&["main.obj", "/SECTION:foo,!E"]), main_only);
    assert_eq!(listed(&["main.obj", "/MERGE:foo=data"]), main_only);
    assert_eq!(listed(&["read.obj"]), main_only);
    let none = ["main.obj", "/SECTION:foo,R", "/SECTION:.text,R"];
    assert_eq!(listed(&none), (0xC, Vec::new()));
    let _ = std::fs::remove_dir_all(&dir);
}

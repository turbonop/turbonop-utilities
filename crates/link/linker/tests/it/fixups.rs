//! `/DEBUGTYPE`'s tables.

use std::path::Path;

use crate::common::{
    Section, Symbol, archive, arm64_code, at_rva, branch_target, code, coff, coff_for,
    debug_stream, delay_inputs, directory, feat, import_for, optional_header, rel32,
    run_with_warnings, scratch, sections, u16_at, u32_at, words_at,
};

/// `/DEBUGTYPE:PDATA` and `FIXUP`, as link.exe's: the PDB keeps a copy of
/// the function table (`.pdata`, sorted) and of the unwind data (the
/// `.xdata` group), each after a header (version 1, its size 32, the
/// bytes' size and RVA, the image base); and the image's relocations, 12
/// bytes each (type, flags: 0x8000 for a function; site, target: the
/// symbol's address), the delay-load tables' and thunks' among them.
#[test]
fn debug_types_pdata_and_fixup_are_link_exes() {
    let dir = scratch("debugtype");
    delay_inputs(&dir);
    let (image, warnings) = run_with_warnings(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/DELAYLOAD:X.DLL",
            "/DEBUG",
            "/DEBUGTYPE:CV,PDATA,FIXUP",
            "main.obj",
            "x.lib",
            "delay.lib",
        ],
    );
    let image = image.expect("links");
    assert!(warnings.is_empty(), "{warnings:?}");
    let pdb = dir.join("out.pdb");
    let header = |s: &[u8]| {
        (
            u32_at(s, 0),
            u32_at(s, 4),
            u32_at(s, 8),
            u32_at(s, 12),
            u64::from_le_bytes(s[16..24].try_into().unwrap()),
            u64::from_le_bytes(s[24..32].try_into().unwrap()),
        )
    };
    let base = 0x1_4000_0000u64;
    // The function table: the image's .pdata.
    let pdata = sections(&image)
        .into_iter()
        .find(|s| s.0 == ".pdata")
        .expect(".pdata");
    let copy = debug_stream(&pdb, 8).expect("the function table's copy");
    assert_eq!(header(&copy), (1, 32, pdata.1, pdata.2, base, 0));
    assert_eq!(&copy[32..], at_rva(&image, pdata.2, pdata.1 as usize));
    // The unwind data: the tail merge's (the .xdata group's).
    let unwind = u32_at(at_rva(&image, pdata.2, 12), 8);
    let copy = debug_stream(&pdb, 7).expect("the unwind data's copy");
    let (_, _, size, rva, _, _) = header(&copy);
    assert_eq!((rva, size), (unwind, 8));
    assert_eq!(&copy[32..], at_rva(&image, unwind, 8));
    // The relocations.
    let fixups = debug_stream(&pdb, 2).expect("the fixups");
    assert_eq!(fixups.len() % 12, 0);
    let list: Vec<(u16, u16, u32, u32)> = fixups
        .chunks(12)
        .map(|e| (u16_at(e, 0), u16_at(e, 2), u32_at(e, 4), u32_at(e, 8)))
        .collect();
    let (desc, _) = directory(&image, 13);
    let d = at_rva(&image, desc, 32);
    let (iat, int) = (u32_at(d, 12), u32_at(d, 16));
    // main's calls through the slots (f's second, g's first).
    assert!(list.contains(&(4, 0, 0x1002, iat + 8)), "{list:x?}");
    assert!(list.contains(&(4, 0, 0x1008, iat)), "{list:x?}");
    // The descriptor's: the DLL's name, handle, address, name and bound
    // tables.
    for (o, field) in [(4, 1), (8, 2), (12, 3), (16, 4), (20, 5)] {
        let entry = (3, 0, desc + o, u32_at(d, 4 * field));
        assert!(list.contains(&entry), "descriptor +{o}: {list:x?}");
    }
    for k in 0..2u32 {
        // Each slot to its thunk (a function); the name table's entry to
        // its hint/name.
        let slot = iat + 8 * k;
        let thunk = u64::from_le_bytes(at_rva(&image, slot, 8).try_into().unwrap()) - base;
        let thunk = u32::try_from(thunk).unwrap();
        assert!(list.contains(&(1, 0x8000, slot, thunk)), "{list:x?}");
        let name = u32_at(at_rva(&image, int + 8 * k, 4), 0);
        assert!(list.contains(&(3, 0, int + 8 * k, name)), "{list:x?}");
        // The thunk's to its slot and to the tail merge.
        assert!(list.contains(&(4, 0, thunk + 3, slot)), "{list:x?}");
        let tail = rel32(at_rva(&image, thunk, 12), thunk, 8);
        assert!(list.contains(&(4, 0, thunk + 8, tail)), "{list:x?}");
    }
    // The function table's entries, by address; then, last, the debug
    // directory's CodeView entry's.
    let table: Vec<_> = list
        .iter()
        .copied()
        .filter(|e| (pdata.2..pdata.2 + pdata.1).contains(&e.2))
        .collect();
    assert_eq!(table.len(), 3);
    let (cv, end) = list.split_last().unwrap();
    assert!(end.ends_with(&table), "{list:x?}");
    let (debug, _) = directory(&image, 6);
    let codeview = u32_at(at_rva(&image, debug, 28), 20);
    assert_eq!(*cv, (3, 0, debug + 20, codeview));
    // Without /DEBUGTYPE:PDATA and FIXUP, none of them.
    let (image, _) = run_with_warnings(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/DELAYLOAD:X.DLL",
            "/DEBUG",
            "main.obj",
            "x.lib",
            "delay.lib",
        ],
    );
    image.expect("links");
    for slot in [2, 7, 8] {
        assert!(debug_stream(&pdb, slot).is_none(), "slot {slot}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/DEBUGTYPE:FIXUP`'s entries for what the linker makes have the image's
/// machine's relocation types, sites and order, as link.exe's. ARM64: a
/// pointer is `ADDR64` (14), an RVA `ADDR32NB` (2); a thunk's `adrp` and
/// `ldr` are `PAGEBASE_REL21` (4) and `PAGEOFFSET_12L` (7); the tail
/// merge's and `__imp_load_` thunk's `adrp`, `add` and branch
/// `PAGEBASE_REL21`, `PAGEOFFSET_12A` (6) and `BRANCH26` (3). x86: a
/// pointer is `DIR32` (6), an RVA `DIR32NB` (7), a call or jump `REL32`
/// (20); a delay-loaded DLL's descriptor's come first, then each import's
/// address table entry, name table entry, `__imp_load_` thunk (`mov eax`,
/// `jmp`) and thunk, then the tail merge's (`push`, `call`). The files
/// are walked as link.exe walks them: the command line's objects from the
/// last, then each library's members from the last; a call to an import's
/// thunk is a function's.
#[test]
fn debug_type_fixup_has_the_machines_relocation_types() {
    for machine in [0xAA64u16, 0x14C] {
        fixups_for_machine(machine);
    }
}

/// [`debug_type_fixup_has_the_machines_relocation_types`] for `machine`:
/// `main` calls `f` through its slot (delay-loaded from x.dll), `g` (from
/// x.dll too) and `h` (from y.dll) through their thunks, and its own `l`
/// through `__imp_l` (a local import).
fn fixups_for_machine(machine: u16) {
    let x86 = machine == 0x14C;
    let dir = scratch(&format!("fixup-{machine:x}"));
    // (x86's names decorated.)
    let c = |decorated: &'static str, plain: &'static str| if x86 { decorated } else { plain };
    // (Symbols 2 to 8: @feat.00, main, l, __imp_f, g, h, __imp_l.)
    let (text, l_at) = if x86 {
        // call [__imp_f]; call g; call h; call [__imp_l]; ret; l: ret
        let relocations = [(2, 5, 6), (7, 6, 20), (12, 7, 20), (18, 8, 6)];
        let mut bytes = vec![0xFF, 0x15, 0, 0, 0, 0, 0xE8, 0, 0, 0, 0, 0xE8, 0, 0, 0, 0];
        bytes.extend_from_slice(&[0xFF, 0x15, 0, 0, 0, 0, 0xC3, 0xC3]);
        (code(&bytes, &relocations, false), 23)
    } else {
        // adrp, ldr, blr (__imp_f); bl g; bl h; adrp, ldr, blr (__imp_l);
        // ret; l: ret
        let relocations = [
            (0, 5, 4),
            (4, 5, 7),
            (12, 6, 3),
            (16, 7, 3),
            (20, 8, 4),
            (24, 8, 7),
        ];
        let (adrp, ldr, blr, bl, ret) = (
            0x9000_0010,
            0xF940_0210,
            0xD63F_0200,
            0x9400_0000,
            0xD65F_03C0,
        );
        let words = [adrp, ldr, blr, bl, bl, adrp, ldr, blr, ret, ret];
        (arm64_code(&words, &relocations), 36)
    };
    let symbols = [
        feat(1),
        Symbol(c("_main", "main"), 0, 1, 0x20, 2),
        Symbol(c("_l", "l"), l_at, 1, 0x20, 2),
        Symbol(c("__imp__f", "__imp_f"), 0, 0, 0, 2),
        Symbol(c("_g", "g"), 0, 0, 0x20, 2),
        Symbol(c("_h", "h"), 0, 0, 0x20, 2),
        Symbol(c("__imp__l", "__imp_l"), 0, 0, 0, 2),
    ];
    std::fs::write(dir.join("main.obj"), coff_for(machine, &[text], &symbols)).unwrap();
    let x = archive(&[
        (
            "x.dll",
            import_for(machine, "x.dll", c("_f", "f"), 7),
            &[c("_f", "f"), c("__imp__f", "__imp_f")],
        ),
        (
            "x.dll",
            import_for(machine, "x.dll", c("_g", "g"), 9),
            &[c("_g", "g"), c("__imp__g", "__imp_g")],
        ),
    ]);
    std::fs::write(dir.join("x.lib"), x).unwrap();
    let y = archive(&[(
        "y.dll",
        import_for(machine, "y.dll", c("_h", "h"), 3),
        &[c("_h", "h"), c("__imp__h", "__imp_h")],
    )]);
    std::fs::write(dir.join("y.lib"), y).unwrap();
    let helper_name = if x86 {
        "___delayLoadHelper2@8"
    } else {
        "__delayLoadHelper2"
    };
    let ret = if x86 {
        code(&[0xC3], &[], false)
    } else {
        arm64_code(&[0xD65F_03C0], &[])
    };
    let helper = coff_for(
        machine,
        &[ret],
        &[feat(1), Symbol(helper_name, 0, 1, 0x20, 2)],
    );
    std::fs::write(
        dir.join("delay.lib"),
        archive(&[("helper.obj", helper, &[helper_name])]),
    )
    .unwrap();
    let (image, warnings) = run_with_warnings(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/DELAYLOAD:X.DLL",
            "/DEBUG",
            "/DEBUGTYPE:CV,FIXUP",
            "main.obj",
            "x.lib",
            "y.lib",
            "delay.lib",
        ],
    );
    let image = image.expect("links");
    // (LNK4217: main imports its own l.)
    assert!(warnings.iter().all(|&w| w == 4217), "{warnings:?}");
    let fixups = debug_stream(&dir.join("out.pdb"), 2).expect("the fixups");
    let list: Vec<(u16, u16, u32, u32)> = fixups
        .chunks(12)
        .map(|e| (u16_at(e, 0), u16_at(e, 2), u32_at(e, 4), u32_at(e, 8)))
        .collect();
    // What the image has where.
    let (pointer, base) = if x86 {
        (4u32, 0x40_0000u64)
    } else {
        (8, 0x1_4000_0000)
    };
    let directory = |i: usize| {
        let at = optional_header(&image) + if x86 { 96 } else { 112 } + 8 * i;
        (u32_at(&image, at), u32_at(&image, at + 4))
    };
    let read_pointer = |rva: u32| {
        let p = at_rva(&image, rva, pointer as usize);
        let v = if x86 {
            u64::from(u32_at(p, 0))
        } else {
            u64::from_le_bytes(p.try_into().unwrap())
        };
        u32::try_from(v - base).unwrap()
    };
    let main = sections(&image)
        .into_iter()
        .find(|s| s.0 == ".text")
        .expect(".text")
        .2;
    // (Where a call or branch at `at` goes.)
    let call = |at: u32| {
        if x86 {
            rel32(at_rva(&image, at, 4), at, 0)
        } else {
            branch_target(&image, at)
        }
    };
    // (What `adrp` and `ldr` at `at` load from.)
    let loaded = |at: u32| {
        let w = words_at(&image, at, 2);
        let pages = ((w[0] >> 5) & 0x7FFFF) << 2 | ((w[0] >> 29) & 3);
        (at & !0xFFF) + (pages << 12) + 8 * ((w[1] >> 10) & 0xFFF)
    };
    let (desc, _) = directory(13);
    let d = at_rva(&image, desc, 32).to_vec();
    let iat = u32_at(&d, 12);
    let int = u32_at(&d, 16);
    let hint = |entry: u32| u16_at(at_rva(&image, u32_at(at_rva(&image, entry, 4), 0), 2), 0);
    // (Each of x.dll's imports: its slot, name table entry and
    // `__imp_load_` thunk.)
    let delayed = |h: u16| {
        let k = (0..2).find(|&k| hint(int + pointer * k) == h).unwrap();
        let slot = iat + pointer * k;
        (slot, int + pointer * k, read_pointer(slot))
    };
    let (f_slot, f_name, f_load) = delayed(7);
    let (g_slot, g_name, g_load) = delayed(9);
    let name_of = |entry: u32| u32_at(at_rva(&image, entry, 4), 0);
    let (g_thunk, h_thunk) = if x86 {
        (call(main + 7), call(main + 12))
    } else {
        (call(main + 12), call(main + 16))
    };
    // (f's thunk, which nothing calls: the one that jumps through its
    // slot.)
    let text = sections(&image)
        .into_iter()
        .find(|s| s.0 == ".text")
        .expect(".text");
    let f_thunk = (text.2..text.2 + text.1 - 8)
        .find(|&at| {
            if x86 {
                at_rva(&image, at, 6)[..2] == [0xFF, 0x25]
                    && u64::from(u32_at(at_rva(&image, at + 2, 4), 0)) == base + u64::from(f_slot)
            } else {
                at % 4 == 0
                    && at != main
                    && words_at(&image, at, 1)[0] & 0x9F00_001F == 0x9000_0010
                    && loaded(at) == f_slot
            }
        })
        .expect("f's thunk");
    let tail = if x86 {
        call(f_load + 6)
    } else {
        call(f_load + 8)
    };
    let helper = if x86 {
        call(tail + 9)
    } else {
        call(tail + 0x38)
    };
    let (imports, _) = directory(1);
    let y = at_rva(&image, imports, 20).to_vec();
    let (h_name, h_slot) = (u32_at(&y, 0), u32_at(&y, 16));
    let l_pointer = if x86 {
        u32_at(at_rva(&image, main + 18, 4), 0) - u32::try_from(base).unwrap()
    } else {
        loaded(main + 20)
    };
    let (debug, _) = directory(6);
    let codeview = u32_at(at_rva(&image, debug, 28), 20);
    // The list link.exe makes of them.
    let mut expected: Vec<(u16, u16, u32, u32)> = Vec::new();
    let descriptor = [(4, 1), (8, 2), (12, 3), (16, 4), (20, 5)]
        .map(|(o, field)| (if x86 { 7 } else { 2 }, 0, desc + o, u32_at(&d, 4 * field)));
    if x86 {
        // main's.
        expected.extend([
            (6, 0, main + 2, f_slot),
            (20, 0x8000, main + 7, g_thunk),
            (20, 0x8000, main + 12, h_thunk),
            (6, 0, main + 18, l_pointer),
        ]);
        // x.lib's, its last member first: g's (f's DLL's descriptor first,
        // its tail merge's last).
        for (slot, name, load, thunk, leads) in [
            (g_slot, g_name, g_load, Some(g_thunk), false),
            (f_slot, f_name, f_load, Some(f_thunk), true),
        ] {
            if leads {
                expected.extend(descriptor);
            }
            expected.extend([
                (6, 0x8000, slot, load),
                (7, 0, name, name_of(name)),
                (6, 0, load + 1, slot),
                (20, 0, load + 6, tail),
            ]);
            if let Some(t) = thunk {
                expected.push((6, 0, t + 2, slot));
            }
            if leads {
                expected.extend([(6, 0, tail + 4, desc), (20, 0x8000, tail + 9, helper)]);
            }
        }
        // y.lib's h: its slot, thunk and name table entry.
        expected.extend([
            (7, 0, h_slot, name_of(h_name)),
            (6, 0, h_thunk + 2, h_slot),
            (7, 0, h_name, name_of(h_name)),
        ]);
        // The local import's pointer; the debug directory's.
        expected.extend([
            (6, 0x8000, l_pointer, main + l_at),
            (7, 0, debug + 20, codeview),
        ]);
    } else {
        expected.extend([
            (4, 0, main, f_slot),
            (7, 0, main + 4, f_slot),
            (3, 0x8000, main + 12, g_thunk),
            (3, 0x8000, main + 16, h_thunk),
            (4, 0, main + 20, l_pointer),
            (7, 0, main + 24, l_pointer),
        ]);
        for (slot, name, load, thunk, leads) in [
            (g_slot, g_name, g_load, Some(g_thunk), false),
            (f_slot, f_name, f_load, Some(f_thunk), true),
        ] {
            expected.push((14, 0x8000, slot, load));
            if let Some(t) = thunk {
                expected.extend([(4, 0, t, slot), (7, 0, t + 4, slot)]);
            }
            if leads {
                expected.extend([
                    (4, 0, tail + 0x30, desc),
                    (6, 0, tail + 0x34, desc),
                    (3, 0x8000, tail + 0x38, helper),
                ]);
            }
            expected.push((2, 0, name, name_of(name)));
            if leads {
                expected.extend(descriptor);
            }
            expected.extend([
                (4, 0, load, slot),
                (6, 0, load + 4, slot),
                (3, 0, load + 8, tail),
            ]);
        }
        expected.extend([
            (2, 0, h_slot, name_of(h_name)),
            (4, 0, h_thunk, h_slot),
            (7, 0, h_thunk + 4, h_slot),
            (2, 0, h_name, name_of(h_name)),
        ]);
        // The function table's (the tail merge's entry: its start; its
        // unwind data packed); the local import's; the debug directory's.
        let (pdata, _) = directory(3);
        expected.extend([
            (2, 0, pdata, tail),
            (14, 0x8000, l_pointer, main + l_at),
            (2, 0, debug + 20, codeview),
        ]);
    }
    assert_eq!(list, expected, "{machine:x}: {list:x?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/DEBUGTYPE:FIXUP` names each entry of the tables the linker makes of
/// addresses, as link.exe 14.52's: an RVA's type (x64's `ADDR32NB`, x86's
/// `DIR32NB`), flags 0x8000 (a function's, whatever the entry is), the
/// entry's address (5 bytes apart with `/GUARDSYM`'s metadata) and its
/// target. They come after the local imports' pointers and before the
/// debug directory's CodeView entry: x86's SafeSEH table's, then the
/// guard tables' (the functions', the address-taken imports', the long
/// jumps' (none for the room after the targets), the EH continuations'),
/// each by address.
#[test]
fn debug_type_fixup_names_the_guard_tables_entries() {
    // x64: main (`mov rax, [__imp_x]`, the entry point) at 0, long-jump
    // targets l1 and l2 at 0x10 and 0x20, f (address taken) at 0x30, an EH
    // continuation e at 0x40; with and without /GUARDSYM's metadata.
    for guardsym in [false, true] {
        let dir = scratch(&format!("fixup-guard-{guardsym}"));
        let mut text = vec![0xCC; 0x41];
        text[..8].copy_from_slice(&[0x48, 0x8B, 0x05, 0, 0, 0, 0, 0xC3]);
        for at in [0x10, 0x20, 0x30, 0x40] {
            text[at] = 0xC3;
        }
        // (Symbols: two per section, six sections, then main (12), l1,
        // l2, f, e, __imp_x (17).)
        let listing = |name, symbols: &[u32]| Section {
            name,
            characteristics: 0x4030_0040,
            data: symbols.iter().flat_map(|k| k.to_le_bytes()).collect(),
            relocations: Vec::new(),
            comdat: None,
        };
        let sections = [
            code(&text, &[(3, 17, 4)], false),
            listing(".gfids$y", &[15]),
            listing(".giats$y", &[17]),
            listing(".gljmp$y", &[13, 13, 14]),
            listing(".gehcont$y", &[16]),
            Section {
                name: ".drectve",
                characteristics: 0x0010_0A00,
                data: if guardsym {
                    b" /GUARDSYM:main,S ".to_vec()
                } else {
                    b" ".to_vec()
                },
                relocations: Vec::new(),
                comdat: None,
            },
        ];
        let symbols = [
            Symbol("main", 0, 1, 0x20, 2),
            Symbol("l1", 0x10, 1, 0, 3),
            Symbol("l2", 0x20, 1, 0, 3),
            Symbol("f", 0x30, 1, 0x20, 2),
            Symbol("e", 0x40, 1, 0, 3),
            Symbol("__imp_x", 0, 0, 0, 2),
            feat(0x4800),
        ];
        std::fs::write(dir.join("main.obj"), coff(&sections, &symbols)).unwrap();
        let x = archive(&[(
            "x.dll",
            import_for(0x8664, "x.dll", "x", 0),
            &["x", "__imp_x"],
        )]);
        std::fs::write(dir.join("x.lib"), x).unwrap();
        let (image, warnings) = run_with_warnings(
            &dir,
            &[
                "/NODEFAULTLIB",
                "/ENTRY:main",
                "/SUBSYSTEM:CONSOLE",
                "/GUARD:CF",
                "/GUARD:EHCONT",
                "/DEBUG",
                "/DEBUGTYPE:CV,FIXUP",
                "main.obj",
                "x.lib",
            ],
        );
        let image = image.expect("links");
        // (LNK4266: no load configuration.)
        assert_eq!(warnings, [4266]);
        let list = fixup_list(&dir.join("out.pdb"));
        let text = 0x1000;
        let (iat, _) = directory(&image, 12);
        let targets = [
            text,
            text + 0x30,
            iat,
            text + 0x10,
            text + 0x20,
            text + 0x40,
        ];
        // The tables' entries: the last but the CodeView entry's.
        let (cv, rest) = list.split_last().unwrap();
        let (debug, _) = directory(&image, 6);
        assert_eq!(cv.2, debug + 20);
        let entries = &rest[rest.len() - targets.len()..];
        let size = if guardsym { 5 } else { 4 };
        for (k, (&entry, &to)) in entries.iter().zip(&targets).enumerate() {
            let (kind, flags, at, target) = entry;
            assert_eq!((kind, flags, target), (3, 0x8000, to), "{k}: {list:x?}");
            // (Each where its table holds its target.)
            assert_eq!(u32_at(at_rva(&image, at, 4), 0), to, "{k}: {list:x?}");
        }
        // (The functions' a table, the long jumps' another: each entry
        // `size` bytes after the one before.)
        assert_eq!(entries[1].2, entries[0].2 + size, "{list:x?}");
        assert_eq!(entries[4].2, entries[3].2 + size, "{list:x?}");
        // Nothing else of them.
        assert!(
            !rest[..rest.len() - targets.len()]
                .iter()
                .any(|e| e.1 == 0x8000 && e.0 == 3),
            "{list:x?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
    // x86: _main (the entry point) at 0, a SafeSEH handler _h at 0x10, _f
    // (address taken) at 0x20.
    let dir = scratch("fixup-guard-x86");
    let mut text = vec![0xCC; 0x21];
    for at in [0, 0x10, 0x20] {
        text[at] = 0xC3;
    }
    // (Symbols: two per section, three sections, then _main (6), _h, _f.)
    // (`.sxdata` information for the linker, as the compiler's.)
    let listing = |name, characteristics, symbol: u32| Section {
        name,
        characteristics,
        data: symbol.to_le_bytes().to_vec(),
        relocations: Vec::new(),
        comdat: None,
    };
    let sections = [
        code(&text, &[], false),
        listing(".sxdata", 0x200, 7),
        listing(".gfids$y", 0x4030_0040, 8),
    ];
    let symbols = [
        Symbol("_main", 0, 1, 0x20, 2),
        Symbol("_h", 0x10, 1, 0x20, 2),
        Symbol("_f", 0x20, 1, 0x20, 2),
        feat(0x801),
    ];
    std::fs::write(dir.join("main.obj"), coff_for(0x14C, &sections, &symbols)).unwrap();
    let (image, warnings) = run_with_warnings(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/GUARD:CF",
            "/DEBUG",
            "/DEBUGTYPE:CV,FIXUP",
            "main.obj",
        ],
    );
    let image = image.expect("links");
    assert_eq!(warnings, [4266]);
    let list = fixup_list(&dir.join("out.pdb"));
    let text = 0x1000;
    let (cv, rest) = list.split_last().unwrap();
    assert_eq!(cv.0, 7);
    let targets = [text + 0x10, text, text + 0x20];
    assert_eq!(rest.len(), targets.len(), "{list:x?}");
    for (k, (&(kind, flags, at, target), &to)) in rest.iter().zip(&targets).enumerate() {
        assert_eq!((kind, flags, target), (7, 0x8000, to), "{k}: {list:x?}");
        assert_eq!(u32_at(at_rva(&image, at, 4), 0), to, "{k}: {list:x?}");
    }
    assert_eq!(rest[2].2, rest[1].2 + 4, "{list:x?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The `/DEBUGTYPE:FIXUP` stream of the PDB at `path`: each entry's type,
/// flags, address and target.
fn fixup_list(path: &Path) -> Vec<(u16, u16, u32, u32)> {
    let fixups = debug_stream(path, 2).expect("the fixups");
    assert_eq!(fixups.len() % 12, 0);
    fixups
        .chunks(12)
        .map(|e| (u16_at(e, 0), u16_at(e, 2), u32_at(e, 4), u32_at(e, 8)))
        .collect()
}

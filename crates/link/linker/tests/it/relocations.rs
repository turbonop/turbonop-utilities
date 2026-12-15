//! Relocations applied, refused, and left to the loader.

use crate::common::{
    Section, Sym, Symbol, Typed, arm64_code, at_rva, code, coff, coff_for, debug_link, defining,
    directory, feat, input, linked_apart, object, object_typed, output_lines,
    procedures_with_types, run, run_warning, scratch, sections, u16_at, u32_at,
};

/// `SECREL7`: the byte (signed) plus the target's offset in its section,
/// which must fit in 7 bits (LNK2014, the link failing); `SREL32`: left as
/// it is. (As link.exe 14.52 applies them.)
#[test]
fn secrel7_and_srel32_are_link_exes() {
    let dir = scratch("secrel7");
    // main's .text: ret, then the fields; f (another object's) lands at
    // offset 0x10 of .text.
    let (secrel7, srel32) = (0xC, 0xE);
    let text = [0xC3, 0xF0, 0x10, 0x00, 0x11, 0x22, 0x33, 0x44];
    let syms = [Sym("main", 1), Sym("f", 0)];
    let main = object(
        &text,
        &[(1, 1, secrel7), (2, 1, secrel7), (4, 1, srel32)],
        &syms,
    );
    std::fs::write(dir.join("main.obj"), main).unwrap();
    std::fs::write(dir.join("f.obj"), defining("f")).unwrap();
    let words = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "main.obj",
        "f.obj",
    ];
    let image = run(&dir, &words).expect("links");
    let t = &sections(&image)[0];
    assert_eq!(
        at_rva(&image, t.2, 8),
        [0xC3, 0x00, 0x20, 0x00, 0x11, 0x22, 0x33, 0x44],
        "-16 + 0x10, 0x10 + 0x10, and SREL32's bytes as they were"
    );
    // 0x75 + 0x10 doesn't fit in 7 bits.
    let text = [0xC3, 0x75, 0, 0, 0, 0, 0, 0];
    let main = object(&text, &[(1, 1, secrel7)], &syms);
    // (Another file: the first link keeps its inputs mapped.)
    std::fs::write(dir.join("over.obj"), main).unwrap();
    let words = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "over.obj",
        "f.obj",
    ];
    assert!(run(&dir, &words).is_err(), "an overflow");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A relocation link.exe refuses fails the link (LNK2016, LNK2017, then
/// LNK1165), each one said, the last object's first; with `/FORCE` they
/// are said and the image made. At a fixed base the distance to an
/// absolute symbol is known, its value taken as an RVA. (link.exe 14.52;
/// which relocations: `write.rs`'s table.)
#[test]
fn refused_relocations_are_link_exes() {
    let dir = scratch("refused");
    let (addr32, rel32, rel32_4) = (2, 4, 8);
    let typed = |name, section, value, ty| Typed {
        name,
        section,
        value,
        ty,
        class: 2,
    };
    let text = [0xC3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let first = object_typed(
        &text,
        &[(2, 1, addr32)],
        &[typed("main", 1, 0, 0x20), typed("other", 0, 0, 0)],
    );
    let second = object_typed(
        &text,
        &[(1, 1, rel32), (6, 1, rel32_4)],
        &[typed("other", 1, 0, 0x20), typed("fixed", -1, 0x2000, 0)],
    );
    std::fs::write(dir.join("first.obj"), first).unwrap();
    std::fs::write(dir.join("second.obj"), second).unwrap();
    let words = |more: &[&'static str]| -> Vec<&'static str> {
        [
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "first.obj",
            "second.obj",
        ]
        .iter()
        .chain(more)
        .copied()
        .collect()
    };
    let absolute = format!(
        "{} : error LNK2016: 'fixed' has a fixed address, which a REL32 relocation can't use, in section 0x1",
        input(&dir, "second.obj")
    );
    let large = format!(
        "{} : error LNK2017: 'ADDR32' relocation to 'other' needs an image below 2 GB (/LARGEADDRESSAWARE:NO)",
        input(&dir, "first.obj")
    );
    let failed =
        "LINK : fatal error LNK1165: no image made, because of the relocation errors above";
    assert_eq!(
        output_lines(&dir, &words(&[])),
        [&absolute, &absolute, &large, failed]
    );
    assert!(!dir.join("out.img").exists(), "no image");
    assert_eq!(
        run(&dir, &words(&["/LARGEADDRESSAWARE:NO"])).unwrap_err(),
        [2016, 2016, 1165]
    );
    let forced = run_warning(&[2016, 2017, 4088], &dir, &words(&["/FORCE"]));
    assert!(forced.is_ok(), "forced");
    // (A low fixed base takes all: here 0x2000, from each field's end and
    // the bytes after it.)
    let image = run_warning(&[4281], &dir, &words(&["/FIXED", "/BASE:0x10000"])).expect("links");
    let second = sections(&image)[0].2 + 0x10;
    let field = |at: u32| u32_at(at_rva(&image, second + at, 4), 0);
    assert_eq!(field(1), 0x2000 - (second + 1 + 4));
    assert_eq!(field(6), 0x2000 - (second + 6 + 4 + 4));
    let _ = std::fs::remove_dir_all(&dir);
}

/// An ARM64 branch to what isn't on 4 bytes is refused, as link.exe 14.52
/// refuses it (LNK2008); the low bits were dropped.
#[test]
fn a_misaligned_branch_is_refused() {
    let dir = scratch("misaligned-branch");
    let object = coff_for(
        0xAA64,
        &[code(
            &[0, 0, 0, 0x94, 0xC0, 0x03, 0x5F, 0xD6, 0, 0, 0, 0],
            &[(0, 3, 3)],
            false,
        )],
        &[Symbol("main", 0, 1, 0x20, 2), Symbol("odd", 10, 1, 0x20, 2)],
    );
    std::fs::write(dir.join("a.obj"), object).unwrap();
    let words = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "a.obj",
    ];
    assert_eq!(run(&dir, &words).unwrap_err(), [2008, 1165]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Debug information whose relocations aren't in their places' order is
/// relocated as any.
#[test]
fn relocations_out_of_order_are_applied() {
    let dir = scratch("relocations-out-of-order");
    let object = procedures_with_types();
    let mut swapped = object.clone();
    for symbol in [10u32, 11] {
        let record = |at: u32, kind: u16| {
            let mut r = at.to_le_bytes().to_vec();
            r.extend_from_slice(&symbol.to_le_bytes());
            r.extend_from_slice(&kind.to_le_bytes());
            r
        };
        let (first, second) = (record(44, 0x0B), record(48, 0x0A));
        let pair = [&first[..], &second].concat();
        let at = swapped.windows(20).position(|w| w == pair).unwrap();
        swapped[at..at + 20].copy_from_slice(&[&second[..], &first].concat());
    }
    let pdb = |object: &[u8]| {
        std::fs::write(dir.join("a.obj"), object).unwrap();
        linked_apart(&dir, &debug_link(&["/OPT:NOREF", "a.obj"]));
        std::fs::read(dir.join("out.pdb")).unwrap()
    };
    let functions = |data: &[u8]| -> Vec<(u32, u16)> {
        let pdb = turbonop_pdb::Pdb::parse(data).unwrap();
        let mut found = Vec::new();
        for module in pdb.dbi().unwrap().modules() {
            let Some(stream) = pdb.module_stream(module).unwrap() else {
                continue;
            };
            let mut rest = stream.symbol_bytes();
            while rest.len() >= 4 {
                let (record, next) = rest.split_at(2 + usize::from(u16_at(rest, 0)));
                if u16_at(record, 2) == 0x1110 {
                    found.push((u32_at(record, 32), u16_at(record, 36)));
                }
                rest = next;
            }
        }
        found
    };
    let expected = functions(&pdb(&object));
    assert!(expected.iter().all(|&(_, section)| section == 1));
    assert_eq!(expected.len(), 2);
    assert_eq!(functions(&pdb(&swapped)), expected);
    let _ = std::fs::remove_dir_all(&dir);
}

/// An absolute symbol's address needs no base relocation, but an image
/// with only such addresses has a `.reloc`: one block, with none.
#[test]
fn an_absolute_address_alone_makes_an_empty_relocation_block() {
    let dir = scratch("absolute-address");
    let pointers = |name: &'static str, to: &'static str| {
        coff(
            &[Section {
                name: ".rdata",
                characteristics: 0x4040_0040,
                data: vec![0; 8],
                relocations: vec![(0, 3, 1)],
                comdat: None,
            }],
            &[Symbol(name, 0, 1, 0, 2), Symbol(to, 0, 0, 0, 2)],
        )
    };
    let absolute = coff(
        &[code(&[0xC3], &[], false)],
        &[
            Symbol("main", 0, 1, 0x20, 2),
            Symbol("absolute", 0x1234, -1, 0, 2),
        ],
    );
    std::fs::write(dir.join("main.obj"), absolute).unwrap();
    std::fs::write(dir.join("a.obj"), pointers("a", "absolute")).unwrap();
    std::fs::write(dir.join("b.obj"), pointers("b", "main")).unwrap();
    let base = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "main.obj",
    ];
    let relocations = |objects: &[&str]| {
        let image = run(&dir, &[&base[..], objects].concat()).unwrap();
        let (rva, size) = directory(&image, 5);
        let block = (size > 0).then(|| at_rva(&image, rva, size as usize).to_vec());
        block.map(|b| (u32_at(&b, 0), u32_at(&b, 4), b.len()))
    };
    assert_eq!(relocations(&[]), None);
    assert_eq!(relocations(&["a.obj"]), Some((0, 8, 8)));
    assert_eq!(relocations(&["a.obj", "b.obj"]), Some((0x2000, 12, 12)));
    let _ = std::fs::remove_dir_all(&dir);
}

/// An EH continuation table (`/GUARD:EHCONT`'s, its object's `.gehcont$y`
/// listing a target) in an image with no base relocations gives it a
/// `.reloc` of one block with none, on x64 and ARM64 (link.exe 14.52's);
/// an empty table, `/GUARD:CF` alone, or a fixed image (x64's
/// `/DYNAMICBASE:NO` too), none. With base
/// relocations, only theirs.
#[test]
fn an_eh_continuation_table_alone_makes_an_empty_relocation_block() {
    for machine in [0x8664u16, 0xAA64] {
        let dir = scratch(&format!("eh-continuation-reloc-{machine:x}"));
        // main at 0, a continuation target e at 0x10.
        let text = || {
            if machine == 0x8664 {
                let mut text = vec![0xCC; 0x11];
                text[0] = 0xC3;
                text[0x10] = 0xC3;
                code(&text, &[], false)
            } else {
                arm64_code(&[0xD65F_03C0; 5], &[])
            }
        };
        let listing = |symbols: &[u32]| Section {
            name: ".gehcont$y",
            characteristics: 0x4030_0040,
            data: symbols.iter().flat_map(|k| k.to_le_bytes()).collect(),
            relocations: Vec::new(),
            comdat: None,
        };
        // (Symbols: two per section, then main, e: with two sections 4
        // and 5, with three 6 and 7.)
        let pointer = Section {
            name: ".data",
            characteristics: 0xC030_0040,
            data: vec![0; 8],
            relocations: vec![(0, 6, if machine == 0x8664 { 1 } else { 0xE })],
            comdat: None,
        };
        let object = |sections: &[Section]| {
            let symbols = [
                Symbol("main", 0, 1, 0x20, 2),
                Symbol("e", 0x10, 1, 0, 3),
                feat(0x4800),
            ];
            coff_for(machine, sections, &symbols)
        };
        let one = object(&[text(), listing(&[5])]);
        std::fs::write(dir.join("one.obj"), one).unwrap();
        std::fs::write(dir.join("none.obj"), object(&[text(), listing(&[])])).unwrap();
        let pointed = object(&[text(), listing(&[7]), pointer]);
        std::fs::write(dir.join("pointed.obj"), pointed).unwrap();
        let relocations = |words: &[&str]| {
            let base = ["/NODEFAULTLIB", "/ENTRY:main", "/SUBSYSTEM:CONSOLE"];
            // (LNK4266: no load configuration.)
            let image = run_warning(&[4266], &dir, &[&base[..], words].concat()).unwrap();
            let (rva, size) = directory(&image, 5);
            let block = (size > 0).then(|| at_rva(&image, rva, size as usize).to_vec());
            block.map(|b| (u32_at(&b, 0), u32_at(&b, 4), b.len()))
        };
        let empty = Some((0, 8, 8));
        assert_eq!(relocations(&["/GUARD:EHCONT", "one.obj"]), empty);
        assert_eq!(
            relocations(&["/GUARD:CF", "/GUARD:EHCONT", "one.obj"]),
            empty
        );
        assert_eq!(relocations(&["/GUARD:CF", "one.obj"]), None);
        assert_eq!(relocations(&["/GUARD:EHCONT", "none.obj"]), None);
        // (ARM64 refuses /FIXED and /DYNAMICBASE:NO.)
        if machine == 0x8664 {
            assert_eq!(relocations(&["/GUARD:EHCONT", "/FIXED", "one.obj"]), None);
            let not_dynamic = ["/GUARD:EHCONT", "/DYNAMICBASE:NO", "one.obj"];
            assert_eq!(relocations(&not_dynamic), None);
        }
        // (main's address in .data: its page's block, one entry and its
        // padding.)
        let (page, size, _) = relocations(&["/GUARD:EHCONT", "pointed.obj"]).unwrap();
        assert_ne!(page, 0);
        assert_eq!(size, 12);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// What a relocation can't be applied to, as link.exe says it: errors, then
/// LNK1165; or the first fatal one, alone.
#[test]
fn relocations_that_cannot_be_applied_are_link_exes_errors() {
    let dir = scratch("bad-fixups");
    let link = |name: &str, object: Vec<u8>| {
        std::fs::write(dir.join(name), object).unwrap();
        let lines = output_lines(
            &dir,
            &["/NODEFAULTLIB", "/DLL", "/NOENTRY", "/OPT:NOREF", name],
        );
        let said = |l: &String| l.split_once(" : ").unwrap().1.to_owned();
        lines.iter().map(said).collect::<Vec<_>>()
    };
    let x64 = |relocations: &[(u32, u32, u16)]| {
        coff(
            &[code(&[0xC3; 8], relocations, false)],
            &[Symbol("f", 0, 1, 0x20, 2)],
        )
    };
    let arm64 = |instruction: u32, kind| {
        coff_for(
            0xAA64,
            &[arm64_code(&[0xD503_201F, instruction], &[(4, 2, kind)])],
            &[Symbol("f", 0, 1, 0x20, 2)],
        )
    };
    let failed = "fatal error LNK1165: no image made, because of the relocation errors above";
    assert_eq!(
        link("type.obj", x64(&[(0, 2, 0x77), (4, 2, 0x78)])),
        ["fatal error LNK1190: unknown relocation type 0x0077"]
    );
    assert_eq!(
        link("past.obj", x64(&[(0, 2, 4), (5, 2, 4)])),
        ["fatal error LNK1430: a relocation reaches past the end of section 0x1, at offset 0x5"]
    );
    assert_eq!(
        link("symbol.obj", x64(&[(0, 9, 4)])),
        ["fatal error LNK1235: the object's symbol table is damaged"]
    );
    // (An `add`'s relocation on a load, an `adrp`'s on a `nop`, and as they
    // should be.)
    for (name, instruction, kind, of) in [
        ("add.obj", 0xB940_0100, 6, "PAGEOFFSET_12A"),
        ("adrp.obj", 0xD503_201F, 4, "PAGEBASE_REL21"),
    ] {
        assert_eq!(
            link(name, arm64(instruction, kind)),
            [
                format!(
                    "error LNK2040: relocation {of} to 'f' (00001000) doesn't suit the instruction it is on ({instruction:08X}), in section 0x1 at offset 0x4"
                ),
                failed.to_owned()
            ]
        );
    }
    assert!(link("good.obj", arm64(0x9000_0008, 4)).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

//! What ARM64 images alone have.

use crate::common::{
    Section, Symbol, archive, arm64_code, at_rva, branch_target, coff_for, directory, input, n32,
    optional_header, output_lines, run, run_warning, scratch, sections, u16_at, u32_at, words_at,
};

/// ARM64's relocations, applied as link.exe applies them (each field's
/// result is link.exe's, from the same object): a branch's displacement
/// ORed into what the instruction held; `adrp`'s and `adr`'s immediates
/// (signed, in bytes) and `add`'s and loads' (scaled by the access's
/// size) added to the target; `SECREL_HIGH12A`'s immediate signed; the
/// data relocations as x64's (`REL32` from the field's end). `ADDR64` is
/// a `DIR64` base relocation, `ADDR32` a `HIGHLOW` one. The image is
/// ARM64's because its first object is (no `/MACHINE`).
#[test]
fn arm64_relocations_are_link_exes() {
    let dir = scratch("arm64-relocations");
    let (main, f1, d1) = (4, 5, 6);
    let code = arm64_code(
        &[
            0x1400_0040,                              // b f1, the field 0x40
            0x97FF_FFFF,                              // bl f1, the field all ones
            0x9000_0000 | (0x370 << 5),               // adrp x0, d1 + 0xDC0
            0x9000_0000 | (0x7FFFF << 5) | (3 << 29), // adrp x0, d1 - 1
            0x9100_0000,                              // add x0, x0, #0
            0x9100_1000,                              // add x0, x0, #4
            0xF940_0000,                              // ldr x0, [x0]
            0xF940_0400,                              // ldr x0, [x0, #8]
            0xB940_0400,                              // ldr w0, [x0, #4]
            0x3940_0C00,                              // ldrb w0, [x0, #3]
            0x3DC0_0400,                              // ldr q0, [x0, #16]
            0x1000_0000,                              // adr x0, d1
            0x3000_0020,                              // adr x0, d1 + 5
            0xB400_0800,                              // cbz x0, f1, the field 0x40
            0xB4FF_FFE0,                              // cbz x0, f1, the field all ones
            0x3608_0000,                              // tbz w0, #1, f1
            0x3608_0060,                              // tbz w0, #1, f1, the field 3
            0x9100_0000,                              // add x0, x0, #0 (SECREL_LOW12A)
            0x9140_0000,                              // add x0, x0, #0, lsl #12 (SECREL_HIGH12A)
            0xF940_0000,                              // ldr x0, [x0] (SECREL_LOW12L)
            0xD65F_03C0,                              // ret
            0,
            0,
            0,
            0xD65F_03C0, // f1: ret
        ],
        &[
            (0x00, f1, 0x03),
            (0x04, f1, 0x03),
            (0x08, d1, 0x04),
            (0x0C, d1, 0x04),
            (0x10, d1, 0x06),
            (0x14, d1, 0x06),
            (0x18, d1, 0x07),
            (0x1C, d1, 0x07),
            (0x20, d1, 0x07),
            (0x24, d1, 0x07),
            (0x28, d1, 0x07),
            (0x2C, d1, 0x05),
            (0x30, d1, 0x05),
            (0x34, f1, 0x0F),
            (0x38, f1, 0x0F),
            (0x3C, f1, 0x10),
            (0x40, f1, 0x10),
            (0x44, d1, 0x09),
            (0x48, d1, 0x0A),
            (0x4C, d1, 0x0B),
        ],
    );
    let mut data = vec![0u8; 0x1400];
    data[0..8].copy_from_slice(&0x10u64.to_le_bytes());
    data[8..12].copy_from_slice(&4u32.to_le_bytes());
    data[12..16].copy_from_slice(&4u32.to_le_bytes());
    data[0x14..0x18].copy_from_slice(&0x10u32.to_le_bytes());
    data[0x20..0x24].copy_from_slice(&3u32.to_le_bytes());
    let data = Section {
        name: ".data",
        characteristics: 0xC040_0040,
        data,
        relocations: vec![
            (0x00, f1, 0x0E), // ADDR64
            (0x08, d1, 0x01), // ADDR32
            (0x0C, d1, 0x02), // ADDR32NB
            (0x10, d1, 0x11), // REL32
            (0x14, d1, 0x11),
            (0x18, d1, 0x08), // SECREL
            (0x1C, d1, 0x0D), // SECTION
            (0x20, d1, 0x08),
            (0x24, f1, 0x0D),
        ],
        comdat: None,
    };
    let _ = main;
    let object = coff_for(
        0xAA64,
        &[code, data],
        &[
            Symbol("main", 0, 1, 0x20, 2),
            Symbol("f1", 0x60, 1, 0x20, 2),
            Symbol("d1", 0x1240, 2, 0, 2),
        ],
    );
    std::fs::write(dir.join("main.obj"), object).unwrap();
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
    let pe = u32_at(&image, 0x3C) as usize;
    assert_eq!(u16_at(&image, pe + 4), 0xAA64, "the first object's machine");
    let names: Vec<(String, u32)> = sections(&image).into_iter().map(|s| (s.0, s.2)).collect();
    assert_eq!(
        names,
        [
            (".text".to_owned(), 0x1000),
            (".rdata".to_owned(), 0x2000),
            (".data".to_owned(), 0x3000),
            (".reloc".to_owned(), 0x5000),
        ]
    );
    assert_eq!(
        words_at(&image, 0x1000, 21),
        [
            0x1400_0058,
            0x97FF_FFFF,
            0x9000_0020,
            0xF000_0000,
            0x9109_0000,
            0x9109_1000,
            0xF941_2000,
            0xF941_2400,
            0xB942_4400,
            0x3949_0C00,
            0x3DC0_9400,
            0x1001_90A0,
            0x3001_90A0,
            0xB400_0960,
            0xB4FF_FFE0,
            0x3608_0120,
            0x3608_0160,
            0x9109_0000,
            0x9140_0400,
            0xF941_2000,
            0xD65F_03C0,
        ]
    );
    assert_eq!(
        at_rva(&image, 0x3000, 0x28),
        [
            0x70, 0x10, 0x00, 0x40, 0x01, 0x00, 0x00, 0x00, // f1 + 0x10
            0x44, 0x42, 0x00, 0x40, // d1 + 4, its low 32 bits
            0x44, 0x42, 0x00, 0x00, // d1 + 4, an RVA
            0x2C, 0x12, 0x00, 0x00, // d1 - (the field's end)
            0x38, 0x12, 0x00, 0x00, // ... + 0x10
            0x40, 0x12, 0x00, 0x00, // d1's offset in .data
            0x03, 0x00, 0x00, 0x00, // its section
            0x43, 0x12, 0x00, 0x00, // its offset + 3
            0x01, 0x00, 0x00, 0x00, // f1's section
        ]
    );
    // Windows 8's version (6.2), ARM64's least; no volatile metadata.
    let opt = optional_header(&image);
    assert_eq!(
        [u16_at(&image, opt + 40), u16_at(&image, opt + 42)],
        [6, 2],
        "OperatingSystemVersion"
    );
    assert_eq!(
        [u16_at(&image, opt + 48), u16_at(&image, opt + 50)],
        [6, 2],
        "SubsystemVersion"
    );
    let (reloc, size) = directory(&image, 5);
    assert_eq!(
        at_rva(&image, reloc, size as usize),
        [0x00, 0x30, 0, 0, 0x0C, 0, 0, 0, 0x00, 0xA0, 0x08, 0x30],
        "DIR64 at .data, HIGHLOW at .data + 8"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// An ARM64 load whose offset (the target's, plus its immediate) isn't a
/// multiple of its access's size is an error (link.exe's LNK2048).
#[test]
fn an_arm64_load_at_a_misaligned_offset_is_an_error() {
    let dir = scratch("arm64-misaligned");
    let code = arm64_code(&[0xF940_0000, 0xD65F_03C0], &[(0, 5, 0x07)]);
    let data = Section {
        name: ".data",
        characteristics: 0xC040_0040,
        data: vec![0; 0x10],
        relocations: Vec::new(),
        comdat: None,
    };
    let object = coff_for(
        0xAA64,
        &[code, data],
        &[Symbol("main", 0, 1, 0x20, 2), Symbol("d", 4, 2, 0, 2)],
    );
    std::fs::write(dir.join("main.obj"), object).unwrap();
    let words = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "main.obj",
    ];
    // (ldr x0 of an address 4 bytes in.)
    let lines = output_lines(&dir, &words);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(
        lines[0].ends_with(
            "main.obj : error LNK2048: relocation PAGEOFFSET_12L to 'd' (00003004) can't be encoded in the instruction F9400000 (RVA 00001000), in section 0x1 at offset 0x0: the target's low bits are 4, and it must be on a multiple of 8 bytes"
        ),
        "{lines:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// ARM64's import thunk (12 bytes, 4-aligned: `adrp x16`, `ldr x16`, `br
/// x16`, through the import's address table slot), its code's padding
/// (zeros, not x64's `int3`), and its function table: 8-byte entries,
/// sorted by function. (link.exe insists each object's `.pdata` be in
/// order already, LNK1223; across objects it sorts.)
#[test]
fn arm64_thunks_padding_and_function_table_are_link_exes() {
    let dir = scratch("arm64-thunks");
    // f.dll exports f; its import library is f.lib.
    let f = coff_for(
        0xAA64,
        &[arm64_code(&[0xD65F_03C0], &[])],
        &[Symbol("f", 0, 1, 0x20, 2)],
    );
    std::fs::write(dir.join("f.obj"), f).unwrap();
    run(
        &dir,
        &["/DLL", "/NOENTRY", "/NODEFAULTLIB", "/EXPORT:f", "f.obj"],
    )
    .expect("the DLL links");
    std::fs::rename(dir.join("out.lib"), dir.join("f.lib")).unwrap();
    // main calls f (an import) and g, another object's, in .text$a: before
    // main (12 bytes of padding after it), its .pdata entry after main's.
    let pdata = |rva_of: u32, packed: u32| Section {
        name: ".pdata",
        characteristics: 0x4030_0040,
        data: [0u32.to_le_bytes(), packed.to_le_bytes()].concat(),
        relocations: vec![(0, rva_of, 0x02)],
        comdat: None,
    };
    let main = coff_for(
        0xAA64,
        &[
            arm64_code(
                &[
                    0x9400_0000,
                    0x9400_0000,
                    0xD503_201F,
                    0xD503_201F,
                    0xD65F_03C0,
                ],
                &[(0, 6, 0x03), (4, 5, 0x03)],
            ),
            // (Packed unwind data: a function of 5 instructions.)
            pdata(4, 0x15),
        ],
        &[
            Symbol("main", 0, 1, 0x20, 2),
            Symbol("g", 0, 0, 0x20, 2),
            Symbol("f", 0, 0, 0x20, 2),
        ],
    );
    let mut g_code = arm64_code(&[0xD65F_03C0], &[]);
    g_code.name = ".text$a";
    let g = coff_for(
        0xAA64,
        &[g_code, pdata(4, 0x05)],
        &[Symbol("g", 0, 1, 0x20, 2)],
    );
    std::fs::write(dir.join("main.obj"), main).unwrap();
    std::fs::write(dir.join("g.obj"), g).unwrap();
    let image = run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "main.obj",
            "g.obj",
            "f.lib",
        ],
    )
    .expect("links");
    let text = &sections(&image)[0];
    assert_eq!(text.0, ".text");
    let g_at = branch_target(&image, text.2 + 0x10 + 4);
    assert_eq!(g_at, text.2, "g first (.text$a)");
    let main_at = text.2 + 0x10;
    assert_eq!(at_rva(&image, g_at + 4, 12), [0; 12], "zeros after g");
    let thunk = branch_target(&image, main_at);
    assert_eq!(thunk, main_at + 0x14, "the thunk right after main");
    let (iat, _) = directory(&image, 12);
    let [adrp, ldr, br] = words_at(&image, thunk, 3)[..] else {
        unreachable!()
    };
    let page = ((adrp >> 29) & 3) | (((adrp >> 5) & 0x7FFFF) << 2);
    assert_eq!(adrp & 0x9F00_001F, 0x9000_0010, "adrp x16");
    assert_eq!((thunk >> 12) + page, iat >> 12);
    assert_eq!(ldr, 0xF940_0210 | (((iat & 0xFFF) / 8) << 10), "ldr x16");
    assert_eq!(br, 0xD61F_0200, "br x16");
    // The function table: two 8-byte entries, sorted (g before main).
    let (table, size) = directory(&image, 3);
    assert_eq!(size, 16);
    assert_eq!(words_at(&image, table, 4), [g_at, 0x05, main_at, 0x15]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// ARM64 images with `/OPT:NOLBR` whose code is 32 KB or more: after each
/// piece of code, 12 bytes of zeros for each symbol outside it that it
/// branches to, two of one address too (link.exe's room for range-extension thunks). Less code, or
/// `/OPT:LBR`, has none. (The default is `/OPT:REF`'s, so `/DEBUG` has it
/// and `/DEBUG /OPT:REF` doesn't.)
#[test]
fn arm64_images_without_lbr_leave_room_for_thunks() {
    let dir = scratch("arm64-islands");
    let first_after_main = |filler: usize, options: &[&str]| -> u32 {
        // main calls f0..f3 (each its own section); filler makes the code
        // as large as wanted.
        let mut pieces = vec![arm64_code(
            &[
                0x9400_0000,
                0x9400_0000,
                0x9400_0000,
                0x9400_0000,
                0xD65F_03C0,
            ],
            &[(0, 13, 3), (4, 14, 3), (8, 15, 3), (12, 18, 3)],
        )];
        for size in [0x2C, 0x14, 0x2C, 0x28] {
            let mut body = vec![0xD503_201F; size / 4 - 1];
            body.push(0xD65F_03C0);
            pieces.push(arm64_code(&body, &[]));
        }
        pieces.push(arm64_code(&vec![0xD503_201F; filler / 4], &[]));
        let names = ["f0", "f1", "f2", "f3", "filler"];
        let mut symbols = vec![Symbol("main", 0, 1, 0x20, 2)];
        for (k, name) in names.iter().enumerate() {
            symbols.push(Symbol(name, 0, i16::try_from(k).unwrap() + 2, 0x20, 2));
        }
        // (f2's other name, which the last call is to.)
        symbols.push(Symbol("f2also", 0, 4, 0x20, 2));
        let object = coff_for(0xAA64, &pieces, &symbols);
        let name = format!(
            "main{filler:x}{}.obj",
            options.concat().replace(['/', ':'], "")
        );
        std::fs::write(dir.join(&name), object).unwrap();
        let mut words = vec![
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/INCLUDE:filler",
            "/INCREMENTAL:NO",
            name.as_str(),
        ];
        words.extend(options);
        let image = run(&dir, &words).expect("links");
        let text = &sections(&image)[0];
        branch_target(&image, text.2) - text.2
    };
    // main (0x14 bytes), then 4 thunks' room (0x30), then f0 on 16 bytes.
    for (options, room) in [
        (&["/DEBUG"][..], true),
        (&[], false),
        (&["/OPT:NOREF"], true),
        (&["/DEBUG", "/OPT:REF"], false),
        (&["/DEBUG", "/OPT:LBR"], false),
        (&["/OPT:LBR", "/OPT:NOREF"], false),
        (&["/OPT:NOLBR"], true),
        (&["/OPT:NOLBR", "/OPT:REF"], true),
        (&["/DEBUG", "/PROFILE"], false),
    ] {
        let large = if room { 0x50 } else { 0x20 };
        assert_eq!(
            first_after_main(0x7F30, options),
            large,
            "{options:?}, 0x8000 bytes of code"
        );
        assert_eq!(
            first_after_main(0x7F20, options),
            0x20,
            "{options:?}, 0x7FF0 bytes"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// ARM64's delay loading, as link.exe lays it out: the DLL's
/// `__tailMerge_` (0x6C bytes on 4: the argument registers saved, the
/// helper called with the DLL's descriptor through `adrp x0; add x0`, `br
/// x16` to what it returns), its `.pdata` entry's unwind data packed (no
/// `.xdata`); each import's `__imp_load_` (`adrp x17; add x17` to its slot,
/// `b` to the tail merge, 12 bytes on 4).
#[test]
fn arm64_delay_loading_is_link_exes() {
    let dir = scratch("arm64-delay");
    let f = coff_for(
        0xAA64,
        &[arm64_code(&[0xD65F_03C0], &[])],
        &[Symbol("f", 0, 1, 0x20, 2)],
    );
    std::fs::write(dir.join("f.obj"), f).unwrap();
    run(
        &dir,
        &["/DLL", "/NOENTRY", "/NODEFAULTLIB", "/EXPORT:f", "f.obj"],
    )
    .expect("the DLL links");
    std::fs::rename(dir.join("out.lib"), dir.join("f.lib")).unwrap();
    // main: ldr through __imp_f (adrp; ldr), then calls the helper's
    // stand-in so that it is kept.
    let main = coff_for(
        0xAA64,
        &[
            arm64_code(
                &[0x9000_0010, 0xF940_0210, 0xD63F_0200, 0xD65F_03C0],
                &[(0, 5, 0x04), (4, 5, 0x07)],
            ),
            arm64_code(&[0xD65F_03C0], &[]),
        ],
        &[
            Symbol("main", 0, 1, 0x20, 2),
            Symbol("__imp_f", 0, 0, 0, 2),
            Symbol("__delayLoadHelper2", 0, 2, 0x20, 2),
        ],
    );
    std::fs::write(dir.join("main.obj"), main).unwrap();
    let image = run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            // (The DLL's name is its output's.)
            "/DELAYLOAD:out.img",
            "main.obj",
            "f.lib",
        ],
    )
    .expect("links");
    let text = &sections(&image)[0];
    // main (0x10), the helper (on 16), the tail merge, the import's thunk.
    let (helper, tail) = (text.2 + 0x10, text.2 + 0x14);
    let words = words_at(&image, tail, 27 + 3);
    let mut expected = vec![
        0xA9B2_7BFD,
        0x9100_03FD,
        0xA901_07E0,
        0xA902_0FE2,
        0xA903_17E4,
        0xA904_1FE6,
        0xF900_2BE8,
        0xAD03_07E0,
        0xAD04_0FE2,
        0xAD05_17E4,
        0xAD06_1FE6,
        0xAA11_03E1,
    ];
    assert_eq!(words[..12], expected[..], "the registers saved");
    let (desc, _) = directory(&image, 13);
    let page = |adrp: u32| ((adrp >> 29) & 3) | (((adrp >> 5) & 0x7FFFF) << 2);
    assert_eq!(words[12] & 0x9F00_001F, 0x9000_0000, "adrp x0");
    assert_eq!(((tail + 0x30) >> 12) + page(words[12]), desc >> 12);
    assert_eq!(words[13], 0x9100_0000 | ((desc & 0xFFF) << 10), "add x0");
    assert_eq!(branch_target(&image, tail + 0x38), helper, "bl helper");
    expected = vec![
        0xAA00_03F0,
        0xAD46_1FE6,
        0xAD45_17E4,
        0xAD44_0FE2,
        0xAD43_07E0,
        0xF940_2BE8,
        0xA944_1FE6,
        0xA943_17E4,
        0xA942_0FE2,
        0xA941_07E0,
        0xA8CE_7BFD,
        0xD61F_0200,
    ];
    assert_eq!(words[15..27], expected[..], "restored; br x16");
    // __imp_load_f: to the address table's slot, then the tail merge.
    let thunk = tail + 0x6C;
    let iat = u32_at(at_rva(&image, desc, 32), 12);
    assert_eq!(words[27] & 0x9F00_001F, 0x9000_0011, "adrp x17");
    assert_eq!((thunk >> 12) + page(words[27]), iat >> 12);
    assert_eq!(words[28], 0x9100_0231 | ((iat & 0xFFF) << 10), "add x17");
    assert_eq!(branch_target(&image, thunk + 8), tail, "b tail merge");
    // The slot holds the thunk's address; main loads it.
    let slot = u64::from_le_bytes(at_rva(&image, iat, 8).try_into().unwrap());
    assert_eq!(slot, 0x1_4000_0000 + u64::from(thunk));
    // The tail merge's .pdata entry, packed.
    let (pdata, size) = directory(&image, 3);
    assert_eq!(size, 8);
    assert_eq!(words_at(&image, pdata, 2), [tail, 0x0760_006D]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// ARM64's room after the bound delay-load tables (`.didat$7`, here what
/// ends `.rdata`): 0x100 bytes and a tenth of the tables' size, as x64's,
/// but with `/OPT:REF` to 4 bytes (link.exe 14.52: 0x104 for one import,
/// 0x101 without).
#[test]
fn arm64_bound_tables_room_is_aligned_with_opt_ref() {
    let dir = scratch("arm64-delay-room");
    let f = coff_for(
        0xAA64,
        &[arm64_code(&[0xD65F_03C0], &[])],
        &[Symbol("f", 0, 1, 0x20, 2)],
    );
    std::fs::write(dir.join("f.obj"), f).unwrap();
    run(
        &dir,
        &["/DLL", "/NOENTRY", "/NODEFAULTLIB", "/EXPORT:f", "f.obj"],
    )
    .expect("the DLL links");
    std::fs::rename(dir.join("out.lib"), dir.join("f.lib")).unwrap();
    // main: ldr through __imp_f (adrp; ldr), then calls the helper's
    // stand-in so that it is kept.
    let main = coff_for(
        0xAA64,
        &[
            arm64_code(
                &[0x9000_0010, 0xF940_0210, 0xD63F_0200, 0xD65F_03C0],
                &[(0, 5, 0x04), (4, 5, 0x07)],
            ),
            arm64_code(&[0xD65F_03C0], &[]),
        ],
        &[
            Symbol("main", 0, 1, 0x20, 2),
            Symbol("__imp_f", 0, 0, 0, 2),
            Symbol("__delayLoadHelper2", 0, 2, 0x20, 2),
        ],
    );
    std::fs::write(dir.join("main.obj"), main).unwrap();
    for (option, room) in [("/OPT:REF", 0x104), ("/OPT:NOREF", 0x101)] {
        let image = run(
            &dir,
            &[
                "/NODEFAULTLIB",
                "/ENTRY:main",
                "/SUBSYSTEM:CONSOLE",
                "/DELAYLOAD:out.img",
                option,
                "main.obj",
                "f.lib",
            ],
        )
        .expect("links");
        let (descriptors, _) = directory(&image, 13);
        let bound = u32_at(at_rva(&image, descriptors, 32), 20);
        let rdata = sections(&image)
            .into_iter()
            .find(|s| s.0 == ".rdata")
            .expect(".rdata");
        // (One import and the table's end, 8 bytes each, then the room.)
        assert_eq!(rdata.2 + rdata.1, bound + 0x10 + room, "{option}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The toolset's ARM64 libraries are hybrid (ARM64X): their first members
/// ARM64EC's. An ARM64 image searches them all the same: no LNK4272
/// (link.exe 14.52's, as for one of ARM64EC members only), its members
/// for ARM64 found, the image linked.
#[test]
fn an_arm64_image_searches_a_library_led_by_arm64ec_members() {
    let dir = scratch("arm64-hybrid-library");
    let defining_for = |machine: u16, name: &'static str| {
        coff_for(
            machine,
            &[arm64_code(&[0xD65F_03C0], &[])],
            &[Symbol(name, 0, 1, 0x20, 2)],
        )
    };
    std::fs::write(
        dir.join("hybrid.lib"),
        archive(&[
            ("ec.obj", defining_for(0xA641, "h"), &["h"]),
            ("g.obj", defining_for(0xAA64, "g"), &["g"]),
        ]),
    )
    .unwrap();
    // main: `bl g`, `ret`.
    let main = coff_for(
        0xAA64,
        &[arm64_code(&[0x9400_0000, 0xD65F_03C0], &[(0, 3, 0x03)])],
        &[Symbol("main", 0, 1, 0x20, 2), Symbol("g", 0, 0, 0x20, 2)],
    );
    std::fs::write(dir.join("main.obj"), main).unwrap();
    let words = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "main.obj",
        "hybrid.lib",
    ];
    assert_eq!(output_lines(&dir, &words), Vec::<String>::new());
    let image = run(&dir, &words).expect("the image links");
    let text = 0x1000;
    assert_eq!(branch_target(&image, text), text + 0x10);
    let _ = std::fs::remove_dir_all(&dir);
}

/// ARM64 `/GUARD:CF` with an object not compiled with `/guard:cf`: the
/// functions it makes an address of (`adrp`, `adr`, `add`:
/// `PAGEBASE_REL21`, `REL21`, `PAGEOFFSET_12A`) or stores (`ADDR64`) are
/// targets; not those it branches to (calls included, unlike x64's) or
/// loads from (`PAGEOFFSET_12L`), nor `ADDR32`'s. No object compiled with
/// `/guard:cf`: `__guard_flags` without "instrumented" (0x100). No load
/// configuration: the map lists `_load_config_used` at the image's base.
/// (As link.exe 14.52 does.)
#[test]
fn arm64_guard_cf_takes_addresses_not_branches() {
    let dir = scratch("arm64-guard");
    let names = [
        "f_b26", "f_adrp", "f_adr", "f_add", "f_ldr", "f_b19", "f_b14", "f_addr64", "f_addr32",
    ];
    // main: a reference of each kind, then `ret`; each f_ a `ret`, on 16.
    let mut words = vec![
        0x9400_0000, // bl f_b26
        0x9000_0000, // adrp x0, f_adrp
        0x1000_0000, // adr x0, f_adr
        0x9100_0000, // add x0, x0, f_add
        0xF940_0000, // ldr x0, [x0, f_ldr]
        0xB400_0000, // cbz x0, f_b19
        0x3608_0000, // tbz w0, #1, f_b14
        0xD65F_03C0, // ret
    ];
    let first = n32(4 * words.len());
    for _ in names {
        words.extend([0xD65F_03C0, 0, 0, 0]);
    }
    // (Symbols: two per section, then main (4), the f_ (5...), the
    // tables' and flags' names.)
    let f = |i: u32| 5 + i;
    let code = arm64_code(
        &words,
        &[
            (0x00, f(0), 0x03),
            (0x04, f(1), 0x04),
            (0x08, f(2), 0x05),
            (0x0C, f(3), 0x06),
            (0x10, f(4), 0x07),
            (0x14, f(5), 0x0F),
            (0x18, f(6), 0x10),
        ],
    );
    let (table, count, flags) = (f(9), f(10), f(11));
    let data = Section {
        name: ".data",
        characteristics: 0xC040_0040,
        data: vec![0; 0x28],
        relocations: vec![
            (0x00, f(7), 0x0E), // ADDR64
            (0x08, f(8), 0x01), // ADDR32
            (0x10, table, 0x0E),
            (0x18, count, 0x0E),
            (0x20, flags, 0x0E),
        ],
        comdat: None,
    };
    let mut symbols = vec![Symbol("main", 0, 1, 0x20, 2)];
    for (i, name) in names.iter().enumerate() {
        symbols.push(Symbol(name, first + 16 * n32(i), 1, 0x20, 2));
    }
    symbols.extend([
        Symbol("__guard_fids_table", 0, 0, 0, 2),
        Symbol("__guard_fids_count", 0, 0, 0, 2),
        Symbol("__guard_flags", 0, 0, 0, 2),
    ]);
    std::fs::write(
        dir.join("main.obj"),
        coff_for(0xAA64, &[code, data], &symbols),
    )
    .unwrap();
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
            "main.obj",
        ],
    )
    .expect("links");
    let text = 0x1000;
    let data = sections(&image)
        .into_iter()
        .find(|s| s.0 == ".data")
        .expect(".data")
        .2;
    let at = |o: u32| u64::from_le_bytes(at_rva(&image, data + o, 8).try_into().unwrap());
    let base = 0x1_4000_0000u64;
    let table = u32::try_from(at(0x10) - base).unwrap();
    let entries = words_at(&image, table, usize::try_from(at(0x18)).unwrap());
    let f = |i: u32| text + first + 16 * i;
    assert_eq!(entries, [text, f(1), f(2), f(3), f(7)]);
    assert_eq!(at(0x20), 0x0001_7400);
    let map = std::fs::read_to_string(dir.join("out.map")).unwrap();
    assert!(
        map.lines().any(|l| l.split_whitespace().collect::<Vec<_>>()
            == [
                "0000:00000000",
                "_load_config_used",
                "0000000140000000",
                "<linker-defined>"
            ]),
        "{map}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// ARM64 range-extension thunks (`adrp x16`; `add x16`; `br x16`), as
/// link.exe 14.52 places them, here for test-and-branches (32 KB of reach;
/// `BRANCH26`'s and `BRANCH19`'s are the same but for their reach): the
/// branches out of reach wait for an island after the last piece of code
/// it can follow with its end still in the first one's reach (forward
/// only), a thunk in it for each target once, the latest piece's first.
/// With `/DEBUG`, each piece's thunks go in its own room after it (12 bytes
/// for each place it branches to, the thunks first).
#[test]
fn arm64_range_extension_thunks_are_link_exes() {
    let dir = scratch("arm64-range");
    let ret = 0xD65F_03C0u32;
    // A piece of code: `name`, `size` bytes of `ret`s, the test-and-branches
    // (`tbz w0, #1`) at 0, 4, ... to `targets`.
    let piece = |file: &str, name: &'static str, size: usize, targets: &[&'static str]| {
        let mut words = vec![ret; size / 4];
        let mut symbols = vec![Symbol(name, 0, 1, 0x20, 2)];
        let mut relocations = Vec::new();
        for (i, &t) in targets.iter().enumerate() {
            words[i] = 0x3608_0000;
            let k = match symbols.iter().position(|s| s.0 == t) {
                Some(k) => k,
                None => {
                    symbols.push(Symbol(t, 0, 0, 0x20, 2));
                    symbols.len() - 1
                }
            };
            relocations.push((n32(4 * i), n32(2 + k), 0x10));
        }
        std::fs::write(
            dir.join(file),
            coff_for(0xAA64, &[arm64_code(&words, &relocations)], &symbols),
        )
        .unwrap();
    };
    // main and bb branch out of reach (x1 at 0x8230); the island goes
    // after b2 (after b3 it would end past 0x7FFC).
    piece("main.obj", "main", 0x100, &["x1", "x2", "x1"]);
    piece("bb.obj", "bb", 0x100, &["x3", "x1"]);
    piece("b2.obj", "b2", 0x2000, &[]);
    piece("b3.obj", "b3", 0x6000, &[]);
    for x in ["x1", "x2", "x3"] {
        piece(&format!("{x}.obj"), x, 0x10, &[]);
    }
    let words = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "main.obj",
        "bb.obj",
        "b2.obj",
        "b3.obj",
        "x1.obj",
        "x2.obj",
        "x3.obj",
    ];
    let thunk_target = |image: &[u8], at: u32| -> u32 {
        let [adrp, add, br] = words_at(image, at, 3)[..] else {
            unreachable!()
        };
        assert_eq!(
            (adrp & 0x9F00_001F, add & 0xFFC0_03FF, br),
            (0x9000_0010, 0x9100_0210, 0xD61F_0200)
        );
        let pages = ((adrp >> 29) & 3) | (((adrp >> 5) & 0x7_FFFF) << 2);
        ((at >> 12) + pages) << 12 | ((add >> 10) & 0xFFF)
    };
    let tbz_target = |image: &[u8], at: u32| -> u32 {
        let imm = (words_at(image, at, 1)[0] >> 5) & 0x3FFF;
        let imm = if imm & 0x2000 != 0 {
            imm | !0x3FFF
        } else {
            imm
        };
        at.wrapping_add(imm << 2)
    };
    let text = 0x1000;
    let image = run(&dir, &words).expect("links");
    // (main 0, bb 0x100, b2 0x200, the island 0x2200, b3 0x2230, x1 0x8230.)
    let island = text + 0x2200;
    let (x1, x2, x3) = (text + 0x8230, text + 0x8240, text + 0x8250);
    assert_eq!(
        (0..3)
            .map(|i| thunk_target(&image, island + 12 * i))
            .collect::<Vec<_>>(),
        [x3, x1, x2]
    );
    assert_eq!(tbz_target(&image, text), island + 12);
    assert_eq!(tbz_target(&image, text + 4), island + 24);
    assert_eq!(tbz_target(&image, text + 0x100), island);
    // With /DEBUG: main's room (x1, x2) and bb's (x3, x1).
    let debug: Vec<&str> = words
        .iter()
        .copied()
        .chain(["/DEBUG", "/INCREMENTAL:NO"])
        .collect();
    let image = run(&dir, &debug).expect("links");
    let (x1, x2, x3) = (text + 0x8240, text + 0x8250, text + 0x8260);
    assert_eq!(thunk_target(&image, text + 0x100), x1);
    assert_eq!(thunk_target(&image, text + 0x10C), x2);
    assert_eq!(thunk_target(&image, text + 0x220), x3);
    assert_eq!(thunk_target(&image, text + 0x22C), x1);
    assert_eq!(tbz_target(&image, text), text + 0x100);
    assert_eq!(tbz_target(&image, text + 0x120), text + 0x220);
    let _ = std::fs::remove_dir_all(&dir);
}

//! Imports, delay-loaded or not.

use std::path::Path;
use turbonop_linker::diagnostic::Code;
use turbonop_linker::{args, config};

use crate::common::{
    Section, Sym, Symbol, archive, at_rva, calling, code, coff, coff_groups, debug_link, defining,
    delay_inputs, directory, import, import_for, import_names, lines_but_merges, link_to, n32,
    object, optional_header, rel32, run, run_warning, run_with_warnings, scratch,
    section_characteristics, sections, u16_at, u32_at, write_all, x86_data,
};

/// The base relocations' sites (RVAs).
fn base_relocation_sites(d: &[u8]) -> Vec<u32> {
    let (rva, size) = directory(d, 5);
    let mut sites = Vec::new();
    if size == 0 {
        return sites;
    }
    let blocks = at_rva(d, rva, size as usize);
    let mut o = 0;
    while o + 8 <= blocks.len() {
        let page = u32_at(blocks, o);
        let n = u32_at(blocks, o + 4) as usize;
        for k in (8..n).step_by(2) {
            let e = u16_at(blocks, o + k);
            if e >> 12 != 0 {
                sites.push(page + u32::from(e & 0xFFF));
            }
        }
        o += n;
    }
    sites
}

/// A delay-loaded DLL whose first import loaded isn't kept: its thunk for
/// a direct call to a later import comes after the DLL's tail merge (clang's
/// SHGetKnownFolderPath after `__tailMerge_shell32_dll`). Here `dead` (a
/// COMDAT nothing calls) loads f's import first; `main` calls `g` itself.
#[test]
fn a_delay_thunk_follows_the_tail_merge_when_the_first_import_is_dropped() {
    let dir = scratch("delay-first-dead");
    // (Symbols 4 to 7: main, dead, __imp_f, g.)
    let made = [
        code(&[0xE8, 0, 0, 0, 0, 0xC3], &[(1, 7, 4)], false),
        code(&[0xFF, 0x15, 0, 0, 0, 0, 0xC3], &[(2, 6, 4)], true),
    ];
    let symbols = [
        Symbol("main", 0, 1, 0x20, 2),
        Symbol("dead", 0, 2, 0x20, 2),
        Symbol("__imp_f", 0, 0, 0, 2),
        Symbol("g", 0, 0, 0x20, 2),
    ];
    std::fs::write(dir.join("main.obj"), coff(&made, &symbols)).unwrap();
    let x = archive(&[
        ("x.dll", import("x.dll", "f", 7), &["f", "__imp_f"]),
        ("x.dll", import("x.dll", "g", 9), &["g", "__imp_g"]),
    ]);
    std::fs::write(dir.join("x.lib"), x).unwrap();
    let helper = archive(&[(
        "helper.obj",
        defining("__delayLoadHelper2"),
        &["__delayLoadHelper2"],
    )]);
    std::fs::write(dir.join("delay.lib"), helper).unwrap();
    let image = run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/OPT:REF",
            "/DELAYLOAD:x.dll",
            "main.obj",
            "x.lib",
            "delay.lib",
        ],
    )
    .expect("links");
    let text = sections(&image)
        .into_iter()
        .find(|s| s.0 == ".text")
        .expect(".text");
    let code = at_rva(&image, text.2, text.1 as usize).to_vec();
    // (main: the call, after the stand-in helper's `.text`.)
    let call = code.iter().position(|&b| b == 0xE8).expect("main's call");
    let thunk = rel32(&code, text.2, call + 1);
    let tail_merge = text.2
        + n32(code
            .windows(5)
            .position(|w| w == [0x48, 0x89, 0x4C, 0x24, 0x08])
            .expect("a tail merge"));
    assert_eq!(at_rva(&image, thunk, 2), [0xFF, 0x25], "g's thunk");
    assert!(
        thunk > tail_merge,
        "g's thunk ({thunk:#x}) after the tail merge ({tail_merge:#x})"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Delay loading as link.exe lays it out (x64): a descriptor per DLL and a
/// null one (`.didat$2`, `$3`); the name table (`$4`) and hint/names
/// (`$6`); the bound table (`$7`, zeros, then room: 0x100 bytes and a tenth
/// of the bound tables' size, 0x102 for these 24 bytes); the address table
/// in `.data`, each slot the address of its import's
/// `__imp_load_` thunk (with a base relocation); the tail merge and the
/// thunks in `.text`, the tail merge's `.pdata` entry and unwind data.
#[test]
fn delay_loading_is_link_exes() {
    let dir = scratch("delay");
    delay_inputs(&dir);
    let (image, warnings) = run_with_warnings(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/DELAYLOAD:X.DLL",
            "main.obj",
            "x.lib",
            "delay.lib",
        ],
    );
    let image = image.expect("links");
    assert!(warnings.is_empty(), "{warnings:?}");
    let base = 0x1_4000_0000u64;
    let (desc, size) = directory(&image, 13);
    assert_eq!(size, 64, "one descriptor and the null one");
    assert_eq!(directory(&image, 1), (0, 0), "no ordinary imports");
    let d = at_rva(&image, desc, 64);
    let field = |i: usize| u32_at(d, 4 * i);
    assert_eq!(field(0), 1, "RVAs");
    assert_eq!(at_rva(&image, field(1), 6), b"x.dll\0");
    assert!(d[32..].iter().all(|&b| b == 0), "the null descriptor");
    let (handle, iat, int, bound) = (field(2), field(3), field(4), field(5));
    assert_eq!((field(6), field(7)), (0, 0), "no unload table, not bound");
    let data = sections(&image)
        .into_iter()
        .find(|s| s.0 == ".data")
        .expect(".data");
    assert!(
        data.2 <= iat && iat < data.2 + data.1,
        "the address table is in .data"
    );
    assert!(
        data.2 <= handle && handle < data.2 + data.1,
        "so is the module handle"
    );
    // The name table: hint/names, then 0; in link.exe's sort (`qsort`'s
    // order of the two imports and the table's end: g, then f).
    let names = at_rva(&image, int, 24);
    for (k, (hint, name)) in [(9u16, &b"g\0"[..]), (7, b"f\0")].into_iter().enumerate() {
        let entry = u32_at(names, 8 * k);
        assert_eq!(u32_at(names, 8 * k + 4), 0);
        let hn = at_rva(&image, entry, 4);
        assert_eq!(u16_at(hn, 0), hint);
        assert_eq!(&hn[2..4], name);
    }
    assert_eq!(&names[16..24], &[0; 8]);
    // The bound table: zeros, and the room after it, which ends .rdata.
    assert!(at_rva(&image, bound, 24 + 0x102).iter().all(|&b| b == 0));
    let rdata = sections(&image)
        .into_iter()
        .find(|s| s.0 == ".rdata")
        .expect(".rdata");
    assert_eq!(rdata.2 + rdata.1, bound + 24 + 0x102, "the room's end");
    // The address table: each slot the address of its thunk, relocated.
    let slots = at_rva(&image, iat, 24);
    let relocations = base_relocation_sites(&image);
    let mut tail_merge = None;
    for k in 0..2 {
        let at = 8 * k;
        let thunk = u64::from_le_bytes(slots[at..at + 8].try_into().unwrap()) - base;
        let thunk = u32::try_from(thunk).unwrap();
        let t = at_rva(&image, thunk, 12);
        assert_eq!(&t[..3], &[0x48, 0x8D, 0x05], "lea rax, [rip + slot]");
        assert_eq!(
            rel32(t, thunk, 3),
            iat + n32(at),
            "the thunk names its slot"
        );
        assert_eq!(t[7], 0xE9, "jmp");
        let to = rel32(t, thunk, 8);
        assert_eq!(
            *tail_merge.get_or_insert(to),
            to,
            "one tail merge for the DLL"
        );
        assert!(relocations.contains(&(iat + n32(at))), "slot {k} relocated");
    }
    assert_eq!(&slots[16..24], &[0; 8]);
    // The tail merge: link.exe's code, its descriptor and the helper.
    let tail_merge = tail_merge.unwrap();
    let code = at_rva(&image, tail_merge, 0x79);
    // (mov [rsp+8], rcx; mov [rsp+10h], rdx; mov [rsp+18h], r8; mov
    // [rsp+20h], r9; sub rsp, 68h; ... mov rdx, rax; lea rcx, [descriptor].)
    let saves = [
        0x48, 0x89, 0x4C, 0x24, 0x08, 0x48, 0x89, 0x54, 0x24, 0x10, 0x4C, 0x89, 0x44, 0x24, 0x18,
        0x4C, 0x89, 0x4C, 0x24, 0x20, 0x48, 0x83, 0xEC, 0x68,
    ];
    assert_eq!(code[..24], saves);
    assert_eq!(code[0x30..0x36], [0x48, 0x8B, 0xD0, 0x48, 0x8D, 0x0D]);
    assert_eq!(rel32(code, tail_merge, 0x36), desc, "the descriptor");
    let text = &sections(&image)[0];
    let helper = rel32(code, tail_merge, 0x3B);
    assert!(text.2 <= helper && helper < text.2 + text.1, "the helper");
    assert_eq!(&code[0x75..], &[0xEB, 0x00, 0xFF, 0xE0]);
    // Its .pdata entry and unwind data.
    let (pdata, psize) = directory(&image, 3);
    let entries = at_rva(&image, pdata, psize as usize);
    let entry = entries
        .chunks(12)
        .find(|e| u32_at(e, 0) == tail_merge)
        .expect("the tail merge's .pdata entry");
    assert_eq!(u32_at(entry, 4), tail_merge + 0x77);
    assert_eq!(
        at_rva(&image, u32_at(entry, 8), 8),
        &[0x01, 0x18, 0x01, 0x00, 0x18, 0xC2, 0x00, 0x00]
    );
    // main's calls reach the slots (f's second, g's first).
    let call = at_rva(&image, 0x1000, 12);
    assert_eq!(rel32(call, 0x1000, 2), iat + 8);
    assert_eq!(rel32(call, 0x1000, 8), iat);
    let _ = std::fs::remove_dir_all(&dir);
}

/// /DELAY:UNLOAD adds an unload table (a copy of the address table,
/// relocated); /DELAY:NOBIND drops the bound table and its room.
#[test]
fn delay_unload_and_nobind() {
    let dir = scratch("delay-options");
    delay_inputs(&dir);
    let link = |extra: &str| {
        run_with_warnings(
            &dir,
            &[
                "/NODEFAULTLIB",
                "/ENTRY:main",
                "/SUBSYSTEM:CONSOLE",
                "/DELAYLOAD:x.dll",
                extra,
                "main.obj",
                "x.lib",
                "delay.lib",
            ],
        )
        .0
        .expect("links")
    };
    let unload = link("/DELAY:UNLOAD");
    let (desc, _) = directory(&unload, 13);
    let d = at_rva(&unload, desc, 32);
    let (iat, table) = (u32_at(d, 12), u32_at(d, 24));
    assert_ne!(table, 0);
    assert_eq!(at_rva(&unload, iat, 24), at_rva(&unload, table, 24));
    let relocations = base_relocation_sites(&unload);
    assert!(relocations.contains(&table) && relocations.contains(&(table + 8)));
    let nobind = link("/DELAY:NOBIND");
    let (desc, _) = directory(&nobind, 13);
    assert_eq!(u32_at(at_rva(&nobind, desc, 32), 20), 0, "no bound table");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Each delay-loaded DLL (in the directory's order): its name, its name
/// table's RVA, and the names in it, in order. Each address table slot
/// must lead to its own import's thunk, which names the slot.
fn delay_tables(image: &[u8]) -> Vec<(String, u32, Vec<String>)> {
    let (desc, size) = directory(image, 13);
    let name = |rva: u32| {
        let s = at_rva(image, rva, 64);
        String::from_utf8_lossy(&s[..s.iter().position(|&b| b == 0).unwrap()]).into_owned()
    };
    let mut out = Vec::new();
    for d in at_rva(image, desc, size as usize).chunks(32) {
        if u32_at(d, 4) == 0 {
            break;
        }
        let (iat, int) = (u32_at(d, 12), u32_at(d, 16));
        let mut names = Vec::new();
        for k in 0.. {
            let entry = u32_at(at_rva(image, int + 8 * k, 8), 0);
            if entry == 0 {
                break;
            }
            names.push(name(entry + 2));
            let slot = u64::from_le_bytes(at_rva(image, iat + 8 * k, 8).try_into().unwrap());
            let thunk = u32::try_from(slot - 0x1_4000_0000).unwrap();
            assert_eq!(rel32(at_rva(image, thunk, 12), thunk, 3), iat + 8 * k);
        }
        out.push((name(u32_at(d, 4)), int, names));
    }
    out
}

/// A delay-loaded DLL's name, address and unload tables are in link.exe's
/// sort of them, not the order the imports loaded: link.exe `qsort`s each
/// of those sections' pieces (every delay-loaded import that loaded, and
/// each DLL's table end, made right after its first import) by the name of
/// the archive member each came from (without its extension, compared
/// case-sensitively), a DLL's end after its imports. `qsort` isn't stable,
/// so a DLL's imports come out as it leaves them: loads A, B, C give C, B,
/// A; more than 8 pieces, it partitions (A to H: A, G, B, C, D, E, F, H);
/// and a DLL's order depends on the other DLLs' pieces too. The DLLs'
/// tables are in their names' order, their descriptors (and bound tables
/// and hint/names) in the order they loaded. (Each case's order is
/// link.exe 14.52's for the same inputs.)
#[test]
fn delay_tables_are_in_link_exes_sort() {
    let dir = scratch("delay-sort");
    let helper = archive(&[(
        "helper.obj",
        defining("__delayLoadHelper2"),
        &["__delayLoadHelper2"],
    )]);
    std::fs::write(dir.join("delay.lib"), helper).unwrap();
    // A library for DLL `dll` (its members named so), importing `names`.
    let library = |file: &str, dll: &str, names: &[String]| {
        let symbols: Vec<[String; 2]> = names
            .iter()
            .map(|n| [n.clone(), format!("__imp_{n}")])
            .collect();
        let symbols: Vec<Vec<&str>> = symbols
            .iter()
            .map(|s| s.iter().map(String::as_str).collect())
            .collect();
        let members: Vec<(&str, Vec<u8>, &[&str])> = names
            .iter()
            .zip(&symbols)
            .enumerate()
            .map(|(i, (n, s))| (dll, import(dll, n, u16::try_from(i).unwrap()), s.as_slice()))
            .collect();
        std::fs::write(dir.join(file), archive(&members)).unwrap();
    };
    let words = |s: &str| -> Vec<String> { s.split(' ').map(str::to_owned).collect() };
    // (Each link's inputs are new files: turbonop-link maps its inputs for good.)
    let links = std::cell::Cell::new(0);
    let link = |calls: &[String], libs: &[&str], extra: &[&str]| {
        let main = format!("main{}.obj", links.replace(links.get() + 1));
        std::fs::write(dir.join(&main), calling(calls)).unwrap();
        let mut w = vec!["/NODEFAULTLIB", "/ENTRY:main", "/SUBSYSTEM:CONSOLE"];
        w.extend_from_slice(extra);
        w.push(&main);
        w.extend_from_slice(libs);
        w.push("delay.lib");
        delay_tables(&run(&dir, &w).expect("links"))
    };
    // One DLL: the five orders of docs/link-exe/imports.md, then 7, 8 and 20
    // imports.
    for (i, (loads, want)) in [
        ("C D", "D C"),
        ("C D S", "S D C"),
        ("C D X S", "S D X C"),
        ("C Q F X E G", "G Q F X E C"),
        ("C Q F A X E B I M G", "C M Q F A X E B I G"),
        ("A B C D E F G", "G B C D E F A"),
        ("A B C D E F G H", "A G B C D E F H"),
        (
            "A B C D E F G H I J K L M N O P Q R S T",
            "A S B C D E F G H I J K L M N O P Q R T",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let loads = words(loads);
        let lib = format!("x{i}.lib");
        library(&lib, "x.dll", &loads);
        let got = link(&loads, &[&lib], &["/DELAYLOAD:x.dll"]);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].2, words(want), "{loads:?}");
        let unload = link(&loads, &[&lib], &["/DELAYLOAD:x.dll", "/DELAY:UNLOAD"]);
        assert_eq!(unload[0].2, words(want), "{loads:?}, /DELAY:UNLOAD");
    }
    // Two DLLs: x's 9 imports and y's 3 sort together (13 pieces: x's
    // partition isn't what it is alone); x's tables first, by name.
    let xs = words("q0 q1 q2 q3 q4 q5 q6 q7 q8");
    let ys = words("r0 r1 r2");
    library("x.lib", "x.dll", &xs);
    library("y.lib", "y.dll", &ys);
    let both = [xs.clone(), ys.clone()].concat();
    let got = link(
        &both,
        &["x.lib", "y.lib"],
        &["/DELAYLOAD:x.dll", "/DELAYLOAD:y.dll"],
    );
    assert_eq!(got[0].2, words("q0 q8 q1 q2 q3 q4 q5 q6 q7"));
    assert_eq!(got[1].2, words("r2 r1 r0"));
    assert!(got[0].1 < got[1].1);
    // y loaded first: its descriptor first, but x's tables still before
    // y's; and names compare case-sensitively (`B` before `a`).
    let a = words("a0 a1 a2");
    let b = words("b0 b1");
    library("a.lib", "a.dll", &a);
    library("b.lib", "B.dll", &b);
    let calls = [ys.clone(), xs.clone(), a, b].concat();
    let got = link(
        &calls,
        &["y.lib", "x.lib", "a.lib", "b.lib"],
        &[
            "/DELAYLOAD:x.dll",
            "/DELAYLOAD:y.dll",
            "/DELAYLOAD:a.dll",
            "/DELAYLOAD:B.dll",
        ],
    );
    let dlls: Vec<&str> = got.iter().map(|g| g.0.as_str()).collect();
    assert_eq!(dlls, ["y.dll", "x.dll", "a.dll", "B.dll"], "the load order");
    let orders: Vec<String> = got.iter().map(|g| g.2.join(" ")).collect();
    assert_eq!(
        orders,
        [
            "r1 r0 r2",
            "q2 q1 q4 q5 q6 q7 q8 q0 q3",
            "a0 a1 a2",
            "b0 b1"
        ]
    );
    let mut by_table = got.clone();
    by_table.sort_by_key(|g| g.1);
    let dlls: Vec<&str> = by_table.iter().map(|g| g.0.as_str()).collect();
    assert_eq!(
        dlls,
        ["B.dll", "a.dll", "x.dll", "y.dll"],
        "the names' order"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A /DELAYLOAD DLL nothing imports from is LNK4199 (a warning); without
/// `__delayLoadHelper2` (delayimp.lib) the link fails.
#[test]
fn delay_loading_diagnostics() {
    let dir = scratch("delay-diagnostics");
    delay_inputs(&dir);
    let base = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/DELAYLOAD:x.dll",
    ];
    let (image, warnings) = run_with_warnings(
        &dir,
        &[
            &base[..],
            &["/DELAYLOAD:y.dll", "main.obj", "x.lib", "delay.lib"],
        ]
        .concat(),
    );
    assert!(image.is_ok());
    assert_eq!(warnings, [4199]);
    let (image, _) = run_with_warnings(&dir, &[&base[..], &["main.obj", "x.lib"]].concat());
    // (Then link.exe's summary, LNK1120.)
    assert_eq!(image, Err(vec![2001, 1120]));
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/DELAYLOAD` names an import's archive member, not the DLL in the
/// import object: x.dll's imports in members named `z.dll` are delay-loaded
/// by `/DELAYLOAD:z.dll` (case aside), and `/DELAYLOAD:x.dll` loads none of
/// them (LNK4199). (As link.exe 14.52 does.)
#[test]
fn delay_loading_names_the_archive_member() {
    let dir = scratch("delay-member");
    delay_inputs(&dir);
    let z = archive(&[
        ("z.dll", import("x.dll", "f", 7), &["f", "__imp_f"]),
        ("z.dll", import("x.dll", "g", 9), &["g", "__imp_g"]),
    ]);
    std::fs::write(dir.join("z.lib"), z).unwrap();
    let link = |delay: &str| {
        run_with_warnings(
            &dir,
            &[
                "/NODEFAULTLIB",
                "/ENTRY:main",
                "/SUBSYSTEM:CONSOLE",
                delay,
                "main.obj",
                "z.lib",
                "delay.lib",
            ],
        )
    };
    let (image, warnings) = link("/DELAYLOAD:Z.DLL");
    let image = image.expect("links");
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(directory(&image, 13).1, 64, "x.dll delay-loaded");
    assert_eq!(directory(&image, 1), (0, 0), "no ordinary imports");
    let (image, warnings) = link("/DELAYLOAD:x.dll");
    let image = image.expect("links");
    assert_eq!(warnings, [4199]);
    assert_eq!(directory(&image, 13), (0, 0), "nothing delay-loaded");
    assert_ne!(directory(&image, 1), (0, 0), "x.dll imported");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Links `words` in `dir` to `dir/name` (its import library, with exports,
/// `dir/` the name's stem `.lib`): the image's bytes, or the errors' codes.
/// It mustn't warn.
fn run_as(dir: &Path, words: &[&str], name: &str) -> Result<Vec<u8>, Vec<u32>> {
    let linked = link_to(dir, words, name);
    linked.warning_only(&[]).image_or_errors()
}

/// An x64 object: `main` (a non-COMDAT `.text$mn`) calls each of `live`
/// through its `__imp_` slot; `dead` (a COMDAT, any, that nothing calls)
/// calls each of `dead`. The names are 2 bytes (`__imp_xy`: 8).
fn live_and_dead(live: &[&str], dead: &[&str]) -> Vec<u8> {
    let calls = |names: &[&str], first: u32| {
        let mut text = Vec::new();
        let mut relocations = Vec::new();
        for (i, _) in names.iter().enumerate() {
            text.extend_from_slice(&[0xFF, 0x15, 0, 0, 0, 0]);
            relocations.push((n32(6 * i + 2), first + n32(i)));
        }
        text.push(0xC3);
        (text, relocations)
    };
    // Symbols: the COMDAT's section symbol and its aux, main, dead, then
    // the live imports and the dead ones.
    let (text1, rel1) = calls(live, 4);
    let (text2, rel2) = calls(dead, 4 + n32(live.len()));
    let at1 = 20 + 80;
    let rel1_at = at1 + text1.len();
    let at2 = rel1_at + 10 * rel1.len();
    let rel2_at = at2 + text2.len();
    let symbols_at = rel2_at + 10 * rel2.len();
    let count = 4 + live.len() + dead.len();
    let mut o = Vec::new();
    for v in [0x8664u16, 2] {
        o.extend_from_slice(&v.to_le_bytes());
    }
    for v in [0u32, n32(symbols_at), n32(count)] {
        o.extend_from_slice(&v.to_le_bytes());
    }
    o.extend_from_slice(&[0; 4]);
    let header = |o: &mut Vec<u8>, size: usize, raw: usize, rel: usize, n: usize, chars: u32| {
        o.extend_from_slice(b".text$mn");
        for v in [0, 0, n32(size), n32(raw), n32(rel), 0] {
            o.extend_from_slice(&v.to_le_bytes());
        }
        o.extend_from_slice(&u16::try_from(n).unwrap().to_le_bytes());
        o.extend_from_slice(&0u16.to_le_bytes());
        o.extend_from_slice(&chars.to_le_bytes());
    };
    header(&mut o, text1.len(), at1, rel1_at, rel1.len(), 0x6050_0020);
    header(&mut o, text2.len(), at2, rel2_at, rel2.len(), 0x6050_1020);
    for (text, rel) in [(&text1, &rel1), (&text2, &rel2)] {
        o.extend_from_slice(text);
        for &(at, symbol) in rel {
            o.extend_from_slice(&at.to_le_bytes());
            o.extend_from_slice(&symbol.to_le_bytes());
            o.extend_from_slice(&4u16.to_le_bytes()); // REL32
        }
    }
    let symbol = |o: &mut Vec<u8>, name: &str, section: i16, ty: u16, class: u8, aux: u8| {
        let mut short = [0u8; 8];
        short[..name.len()].copy_from_slice(name.as_bytes());
        o.extend_from_slice(&short);
        o.extend_from_slice(&0u32.to_le_bytes());
        o.extend_from_slice(&section.to_le_bytes());
        o.extend_from_slice(&ty.to_le_bytes());
        o.push(class);
        o.push(aux);
    };
    symbol(&mut o, ".text$mn", 2, 0, 3, 1);
    o.extend_from_slice(&n32(text2.len()).to_le_bytes());
    o.extend_from_slice(&u16::try_from(rel2.len()).unwrap().to_le_bytes());
    o.extend_from_slice(&[0; 2 + 4 + 2]); // line numbers, checksum, number
    o.extend_from_slice(&[2, 0, 0, 0]); // selection: any
    symbol(&mut o, "main", 1, 0x20, 2, 0);
    symbol(&mut o, "dead", 2, 0x20, 2, 0);
    for n in live.iter().chain(dead) {
        symbol(&mut o, &format!("__imp_{n}"), 0, 0, 2, 0);
    }
    o.extend_from_slice(&4u32.to_le_bytes());
    o
}

/// The import lookup tables and the IAT are link.exe's `qsort` of every
/// import that loaded and each DLL's null thunk, by DLL name (each import
/// library's DLL's, without the extension). That includes a DLL none of
/// whose imports /OPT:REF keeps: its pieces are sorted too, then dropped
/// with it, and their places count. Here a.dll's three imports (only `dead`
/// calls them) and its null thunk come first, so b.dll's six come out of an
/// 11-piece partition (B0 to B5, in order), not the 7-piece selection sort
/// they'd get alone (B1, B2, B3, B4, B5, B0). (link.exe 14.52's orders for
/// the same inputs.)
#[test]
fn a_dll_with_nothing_live_counts_in_the_import_sort() {
    let dir = scratch("import-sort-dead");
    let exports = |dll: &str, names: &[&'static str]| {
        let syms: Vec<Sym> = names.iter().map(|&n| Sym(n, 1)).collect();
        let obj = format!("{dll}.obj");
        std::fs::write(dir.join(&obj), object(&[0xC3], &[], &syms)).unwrap();
        let mut w = vec!["/NODEFAULTLIB", "/NOENTRY", "/DLL"];
        let e: Vec<String> = names.iter().map(|n| format!("/EXPORT:{n}")).collect();
        w.extend(e.iter().map(String::as_str));
        w.push(&obj);
        run_as(&dir, &w, &format!("{dll}.dll")).expect("the DLL links");
    };
    let a = ["A0", "A1", "A2"];
    let b = ["B0", "B1", "B2", "B3", "B4", "B5"];
    exports("a", &a);
    exports("b", &b);
    std::fs::write(dir.join("main.obj"), live_and_dead(&b, &a)).unwrap();
    let link = |libs: &[&str], out: &str| {
        let mut w = vec![
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/OPT:REF",
            "main.obj",
        ];
        w.extend_from_slice(libs);
        import_names(&run_as(&dir, &w, out).expect("links"))
    };
    let both = link(&["a.lib", "b.lib"], "both.exe");
    assert_eq!(both.len(), 1, "a.dll has nothing live: {both:?}");
    assert_eq!(both[0].0, "b.dll");
    assert_eq!(both[0].1, b);
    // Without a.lib (and so without its pieces), b.dll's alone.
    std::fs::write(dir.join("live.obj"), live_and_dead(&b, &[])).unwrap();
    let w = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/OPT:REF",
        "live.obj",
        "b.lib",
    ];
    let alone = import_names(&run_as(&dir, &w, "alone.exe").expect("links"));
    assert_eq!(alone[0].1, ["B1", "B2", "B3", "B4", "B5", "B0"]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// rustc's raw-dylib import libraries (in rlibs) bring a null import
/// descriptor of their own for each DLL (`__NULL_IMPORT_DESCRIPTOR_x`,
/// 20 bytes of `.idata$3`, read-write). link.exe lays out every `.idata$3`
/// in one group, in the order the objects loaded: the import library's
/// `__NULL_IMPORT_DESCRIPTOR` after the raw-dylib ones from objects loaded
/// before it (every Rust program's std, before kernel32.lib). Here the
/// raw-dylib piece is marked (0x11s) to see its place. (link.exe 14.52's
/// group for the same inputs: 40 bytes, the marked piece first.)
#[test]
fn raw_dylib_null_descriptors_are_in_load_order() {
    let dir = scratch("raw-dylib-null");
    std::fs::write(dir.join("a.obj"), object(&[0xC3], &[], &[Sym("A0", 1)])).unwrap();
    run_as(
        &dir,
        &["/NODEFAULTLIB", "/NOENTRY", "/DLL", "/EXPORT:A0", "a.obj"],
        "a.dll",
    )
    .expect("the DLL links");
    let raw = coff(
        &[Section {
            name: ".idata$3",
            characteristics: 0xC030_0040,
            data: vec![0x11; 20],
            relocations: Vec::new(),
            comdat: None,
        }],
        &[Symbol("__NULL_IMPORT_DESCRIPTOR_raw", 0, 1, 0, 2)],
    );
    std::fs::write(dir.join("raw.obj"), raw).unwrap();
    // main: `call [__imp_A0]`, `ret`.
    let main = object(
        &[0xFF, 0x15, 0, 0, 0, 0, 0xC3],
        &[(2, 1, 4)],
        &[Sym("main", 1), Sym("__imp_A0", 0)],
    );
    std::fs::write(dir.join("main.obj"), main).unwrap();
    let image = run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "raw.obj",
            "main.obj",
            "a.lib",
        ],
    )
    .expect("links");
    let groups: Vec<(u32, u32, String)> = coff_groups(&image)
        .into_iter()
        .filter(|g| g.2 == ".idata$3")
        .collect();
    assert_eq!(groups.len(), 1, "one .idata$3 group: {groups:?}");
    assert_eq!(groups[0].1, 40);
    let bytes = at_rva(&image, groups[0].0, 40);
    assert_eq!(&bytes[..20], &[0x11; 20], "the raw-dylib piece first");
    assert_eq!(&bytes[20..], &[0; 20], "the import library's null last");
    let _ = std::fs::remove_dir_all(&dir);
}

/// An object's own `.idata$` section joins the import tables if it is
/// writable (rustc's raw-dylib null descriptors), wherever they are: with
/// `.rdata` merged into code, in the one `.idata`, which the header calls
/// read-only. A read-only one is a `.idata` of its own, after theirs, and
/// isn't placed in `.rdata` as they are. (link.exe 14.52's, the same.)
#[test]
fn objects_idata_joins_the_imports_if_writable() {
    let dir = scratch("own-idata");
    std::fs::write(dir.join("a.obj"), object(&[0xC3], &[], &[Sym("A0", 1)])).unwrap();
    run_as(
        &dir,
        &["/NODEFAULTLIB", "/NOENTRY", "/DLL", "/EXPORT:A0", "a.obj"],
        "a.dll",
    )
    .expect("the DLL links");
    let main = object(
        &[0xFF, 0x15, 0, 0, 0, 0, 0xC3],
        &[(2, 1, 4)],
        &[Sym("main", 1), Sym("__imp_A0", 0)],
    );
    std::fs::write(dir.join("main.obj"), main).unwrap();
    for (name, characteristics) in [("w.obj", 0xC030_0040), ("r.obj", 0x4030_0040)] {
        let own = Section {
            name: ".idata$7",
            characteristics,
            data: vec![0x11; 20],
            relocations: Vec::new(),
            comdat: None,
        };
        std::fs::write(dir.join(name), coff(&[own], &[Symbol("own", 0, 1, 0, 2)])).unwrap();
    }
    const MERGED: &str = "/MERGE:.rdata=.text";
    // (Whether each `.idata` of the image is the object's alone.)
    for (name, options, found) in [
        ("w.obj", &[][..], &[][..]),
        ("w.obj", &[MERGED][..], &[false][..]),
        ("r.obj", &[][..], &[true][..]),
        ("r.obj", &[MERGED][..], &[false, true][..]),
    ] {
        let base = [
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/OPT:NOREF",
            name,
            "main.obj",
            "a.lib",
        ];
        let image = run_warning(&[4078], &dir, &[options, &base[..]].concat()).expect("links");
        let headers = optional_header(&image) + 240;
        let idata: Vec<(bool, u32)> = sections(&image)
            .iter()
            .enumerate()
            .filter(|(_, s)| s.0 == ".idata")
            .map(|(i, s)| (s.1 == 20, u32_at(&image, headers + 40 * i + 36)))
            .collect();
        let want: Vec<(bool, u32)> = found.iter().map(|&alone| (alone, 0x4000_0040)).collect();
        assert_eq!(idata, want, "{name} {options:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Two DLLs of one name but for the extension: link.exe 14.52 imports what
/// both have from the first loaded.
#[test]
fn dlls_of_one_stem_are_the_first() {
    let dir = scratch("one-stem");
    let main = object(
        &[0xE8, 0, 0, 0, 0, 0xE8, 0, 0, 0, 0, 0xC3],
        &[(1, 1, 4), (6, 2, 4)],
        &[Sym("main", 1), Sym("fa", 0), Sym("fb", 0)],
    );
    std::fs::write(dir.join("main.obj"), main).unwrap();
    for (lib, dll, f, names) in [
        ("a.lib", "foo.dll", "fa", ["fa", "__imp_fa"]),
        ("b.lib", "foo.drv", "fb", ["fb", "__imp_fb"]),
    ] {
        std::fs::write(
            dir.join(lib),
            archive(&[(dll, import(dll, f, 0), names.as_slice())]),
        )
        .unwrap();
    }
    for (libs, first) in [
        (["a.lib", "b.lib"], "foo.dll"),
        (["b.lib", "a.lib"], "foo.drv"),
    ] {
        let words = [
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "main.obj",
            libs[0],
            libs[1],
        ];
        let image = run(&dir, &words).expect("links");
        let imports = import_names(&image);
        assert_eq!(imports.len(), 1, "{imports:?}");
        assert_eq!(imports[0].0, first);
        assert_eq!(imports[0].1.len(), 2);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Imports loaded but not in the image (link.exe 14.52): their tables'
/// groups stay, empty, at their alignments.
#[test]
fn discarded_imports_leave_their_groups() {
    let dir = scratch("imports-discarded");
    let constant = Section {
        name: ".rdata",
        characteristics: 0x4030_0040,
        data: vec![1; 4],
        relocations: Vec::new(),
        comdat: None,
    };
    // (A function nothing refers to calls the import.)
    let mut dead = code(&[0xFF, 0x15, 0, 0, 0, 0, 0xC3], &[(2, 7, 4)], true);
    dead.characteristics |= 0x1000;
    let main = coff(
        &[code(&[0xC3], &[], false), dead, constant],
        &[
            Symbol("main", 0, 1, 0x20, 2),
            Symbol("__imp_g", 0, 0, 0, 2),
            Symbol("dead", 0, 2, 0x20, 2),
        ],
    );
    let g = archive(&[(
        "x.dll",
        import_for(0x8664, "x.dll", "g", 0),
        &["g", "__imp_g"],
    )]);
    write_all(&dir, &[("main.obj", main), ("x.lib", g)]);
    let groups = |more: &[&str]| -> Vec<(String, u32)> {
        let map = dir.join("out.map");
        let option = format!("/MAP:{}", map.display());
        let mut words = vec![
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            &option,
            "main.obj",
            "x.lib",
        ];
        words.extend_from_slice(more);
        run(&dir, &words).expect("links");
        let map = std::fs::read_to_string(map).unwrap();
        map.lines()
            .filter_map(|line| {
                let words: Vec<&str> = line.split_whitespace().collect();
                let [_, size, name, "DATA"] = words[..] else {
                    return None;
                };
                let size = u32::from_str_radix(size.trim_end_matches('H'), 16).ok()?;
                name.starts_with(".idata").then(|| (name.to_owned(), size))
            })
            .collect()
    };
    let names = |names: &[&str]| -> Vec<(String, u32)> {
        names.iter().map(|&name| (name.to_owned(), 0)).collect()
    };
    assert_eq!(
        groups(&[]),
        names(&[".idata$5", ".idata$2", ".idata$3", ".idata$4", ".idata$6"])
    );
    assert_eq!(groups(&["/DRIVER"]), names(&[".idata$5"]));
    assert!(groups(&["/OPT:NOREF"]).iter().any(|g| g.1 > 0));
    let _ = std::fs::remove_dir_all(&dir);
}

/// An `Import:` module's thunks: as their library's members, the last
/// first, each named as undecorated; the module's first contribution
/// is its first thunk's, and a module without code has none.
#[test]
fn import_thunks_are_in_link_exes_order() {
    let dir = scratch("import-thunks");
    let names = ["b", "?get@N@@YAHXZ", "c"];
    let mut object = vec![0x90u8];
    let mut relocations = Vec::new();
    for k in 0..n32(names.len()) {
        object.push(0xE8);
        relocations.push((n32(object.len()), 3 + k, 0x04));
        object.extend_from_slice(&[0; 4]);
    }
    object.push(0xC3);
    let main = coff(
        &[code(&object, &relocations, false)],
        &[
            Symbol("main", 0, 1, 0x20, 2),
            Symbol(names[0], 0, 0, 0x20, 2),
            Symbol(names[1], 0, 0, 0x20, 2),
            Symbol(names[2], 0, 0, 0x20, 2),
        ],
    );
    std::fs::write(dir.join("main.obj"), main).unwrap();
    let data = [x86_data(&[1, 2, 3, 4], 4, &[])];
    std::fs::write(dir.join("data.obj"), coff(&data, &[])).unwrap();
    let library = archive(&[2, 0, 1].map(|k: usize| {
        let defines = std::slice::from_ref(&names[k]);
        ("x.dll", import("x.dll", names[k], 0), defines)
    }));
    std::fs::write(dir.join("x.lib"), library).unwrap();
    let words = debug_link(&["/OPT:NOREF", "main.obj", "data.obj", "x.lib"]);
    run(&dir, &words).expect("links");
    let data = std::fs::read(dir.join("out.pdb")).unwrap();
    let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
    let dbi = pdb.dbi().unwrap();
    let module = |name: &[u8]| {
        let mut modules = dbi.modules().iter();
        modules.find(|m| m.name.ends_with(name)).unwrap()
    };
    let imports = module(b"Import:x.dll");
    let stream = pdb.module_stream(imports).unwrap().unwrap();
    let thunks: Vec<(Vec<u8>, u32)> = turbonop_pdb_write::gsi::records(stream.symbol_bytes())
        .filter(|r| u16_at(r, 2) == 0x1102) // S_THUNK32
        .map(|r| {
            let name = r[25..].split(|&b| b == 0).next().unwrap();
            (name.to_vec(), u32_at(r, 16))
        })
        .collect();
    let in_order: Vec<&[u8]> = thunks.iter().map(|t| &t.0[..]).collect();
    assert_eq!(in_order, [&b"N::get"[..], b"b", b"c"]);
    let first = &imports.header.section_contrib;
    assert_eq!(first.section.get(), 1);
    assert_eq!(u32::try_from(first.offset.get()).unwrap(), thunks[0].1);
    let none = &module(b"data.obj").header.section_contrib;
    assert_eq!((none.section.get(), none.size.get()), (0xFFFF, -1));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A function `f` calling the import `g` (`x.lib`, of `dll`), and a
/// section `.fr` of read-only data: `a.obj`.
fn importing_inputs(dir: &Path, dll: &'static str) {
    let obj = coff(
        &[
            code(&[0xFF, 0x15, 0, 0, 0, 0, 0xC3], &[(2, 7, 4)], false),
            Section {
                name: ".fr",
                characteristics: 0x4040_0040,
                data: vec![1; 8],
                relocations: Vec::new(),
                comdat: None,
            },
            Section {
                name: ".data",
                characteristics: 0xC040_0040,
                data: vec![1; 8],
                relocations: Vec::new(),
                comdat: None,
            },
        ],
        &[Symbol("f", 0, 1, 0x20, 2), Symbol("__imp_g", 0, 0, 0, 2)],
    );
    std::fs::write(dir.join("a.obj"), obj).unwrap();
    // (A whole import library, its import descriptor's object too.)
    std::fs::write(dir.join("g.obj"), defining("g")).unwrap();
    std::fs::write(dir.join("g.def"), format!("LIBRARY {dll}\nEXPORTS\ng\n")).unwrap();
    let def = format!("/DEF:{}", dir.join("g.def").display());
    let words = ["/NODEFAULTLIB", "/DLL", "/NOENTRY", &def, "g.obj"];
    // (The .def file names another image.)
    run_warning(&[4070], dir, &words).expect("links");
    std::fs::rename(dir.join("out.lib"), dir.join("x.lib")).unwrap();
}

/// Where the imports and exports go, as link.exe places them: in `.rdata`,
/// but the imports apart when `.rdata` went into a writable or executable
/// section (that one alone counts, not where it went in turn), the exports
/// when `/SECTION` gave `.rdata` other attributes. A driver's exports are
/// always apart, and its import directory, lookup table and names in
/// `INIT`, the address table staying in `.rdata`.
#[test]
fn imports_and_exports_are_placed_as_link_exe_does() {
    let dir = scratch("placements");
    importing_inputs(&dir, "x.dll");
    let link = |options: &[&str]| {
        let base = [
            "/NODEFAULTLIB",
            "/ENTRY:f",
            "/SUBSYSTEM:CONSOLE",
            "/DLL",
            "/EXPORT:f",
            "a.obj",
            "x.lib",
        ];
        let image =
            run_warning(&[4216, 4254], &dir, &[&base[..], options].concat()).expect("links");
        let holding = |rva: u32| {
            let s = sections(&image);
            let s = s.into_iter().rfind(|s| s.2 <= rva).expect("a section");
            s.0
        };
        // (The exports, the import directory, the import address table.)
        let placed = [0, 1, 12].map(|d| holding(directory(&image, d).0));
        (placed.join(" "), image)
    };
    for (options, placed) in [
        (&[][..], ".rdata .rdata .rdata"),
        (&["/MERGE:.rdata=.data"], ".data .idata .idata"),
        (&["/MERGE:.rdata=.text"], ".text .idata .idata"),
        (&["/MERGE:.rdata=.fr"], ".fr .fr .fr"),
        (
            &["/MERGE:.rdata=.fr", "/MERGE:.fr=.text"],
            ".text .text .text",
        ),
        (&["/SECTION:.rdata,RW"], ".edata .rdata .rdata"),
        (&["/DRIVER"], ".edata INIT .rdata"),
        (&["/DRIVER", "/MERGE:.rdata=.text"], ".edata .idata .idata"),
    ] {
        assert_eq!(link(options).0, placed, "{options:?}");
    }
    let (_, image) = link(&["/DRIVER"]);
    let characteristics = section_characteristics(&image);
    for expected in [("INIT", 0xCA00_0040), (".edata", 0x4000_0040)] {
        assert!(
            characteristics.contains(&(expected.0.to_owned(), expected.1)),
            "{characteristics:X?}"
        );
    }
    // The export directory reaches to the group after it.
    let (_, image) = link(&["/MERGE:.edata=.data", "/MERGE:.fr=.data"]);
    let (at, size) = directory(&image, 0);
    let groups = coff_groups(&image);
    let next = groups.iter().find(|g| g.2 == ".fr").expect("the group").0;
    assert_eq!((size, at + size), (0x40, next));
    let _ = std::fs::remove_dir_all(&dir);
}

/// What link.exe says of a native image's options and imports, and of the
/// imports' section shared.
#[test]
fn native_and_shared_imports_are_said() {
    let dir = scratch("native-imports");
    importing_inputs(&dir, "kernel32.dll");
    let said = |options: &[&str]| {
        let base = ["/NODEFAULTLIB", "/ENTRY:f", "a.obj", "x.lib"];
        lines_but_merges(&dir, &[&base[..], options].concat())
    };
    let native = "x.lib(kernel32.dll) : warning LNK4237: a native image can't import from KERNEL32.DLL, which needs a Windows subsystem: give /SUBSYSTEM:CONSOLE or /SUBSYSTEM:WINDOWS";
    let shared = "LINK : warning LNK4238: /SECTION makes the imports' section shared and writable: processes would overwrite each other's import addresses";
    for (options, reason) in [
        (&["/SUBSYSTEM:NATIVE"][..], "/SUBSYSTEM:NATIVE"),
        (&["/SUBSYSTEM:NATIVE", "/DRIVER"], "/DRIVER"),
    ] {
        let words = [options, &["/DELAYLOAD:user32.dll"]].concat();
        let words = words.iter().map(|&w| w.to_owned());
        let words = args::command_line(words, None, None, &|p| std::fs::read(p)).unwrap();
        let mut diags = Vec::new();
        assert!(config::parse(&words, &mut diags).delay_load.is_empty());
        assert_eq!(
            diags,
            [config::OptionProblem::warning(
                Code::OPTION_WITHOUT_EFFECT,
                format!("'/DELAYLOAD' has no effect together with '{reason}'")
            )]
        );
    }
    assert_eq!(said(&["/SUBSYSTEM:NATIVE"]), [native]);
    assert!(said(&["/SUBSYSTEM:NATIVE", "/DRIVER"]).is_empty());
    assert_eq!(
        said(&[
            "/SUBSYSTEM:CONSOLE",
            "/SECTION:.idata,S",
            "/SECTION:.didat,R"
        ]),
        [shared]
    );
    assert_eq!(
        said(&["/SUBSYSTEM:CONSOLE", "/SECTION:.idata,RS"]),
        [
            "LINK : warning LNK4223: section '.idata' is to be shared (S) but not writable (W), so sharing it changes nothing"
        ]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

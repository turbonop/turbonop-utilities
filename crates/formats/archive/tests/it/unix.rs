//! The claims of docs/clean-room/ar-format.md (F1, F2, ...) about the
//! bytes each tool writes, and the symbols it indexes, checked against
//! `turbonop_archive::unix` with the bytes the specification states. The
//! objects are built here, as the experiments build theirs
//! (tools/clean-room/ar/format_experiments.py).

// The fixtures are small: their offsets, sizes, and counts fit in 32 bits.
#![allow(clippy::cast_possible_truncation)]

use std::borrow::Cow;

use turbonop_archive::Archive;
use turbonop_archive::unix::symbols::{
    Format, MemberSymbols, format_of, lists, llvm_default_dialect, member_symbols, object_symbols,
};
use turbonop_archive::unix::{
    Archiver, Contents, Dialect, Entry, NewMember, Options, layout, write,
};
use turbonop_archive::{Fields, IndexSymbol};
use turbonop_elf::Machine;
use turbonop_object::{Binding, Definition, ObjectFormat, ObjectSymbol, SectionNumber, SymbolKind};

const GNU: Archiver = Archiver::GnuAr;
const LLVM: Archiver = Archiver::LlvmAr;

/// The 60-byte header a writer produces for these field texts (the
/// experiments' `hdr`).
fn hdr(name: &str, date: &str, uid: &str, gid: &str, mode: &str, size: usize) -> Vec<u8> {
    format!("{name:<16}{date:<12}{uid:<6}{gid:<6}{mode:<8}{size:<10}`\n").into_bytes()
}

fn det() -> Fields {
    Fields::new(b"0", b"0", b"0", b"644").unwrap()
}

/// A symbol: name, binding, type, section index, visibility.
type Sym<'a> = (&'a str, u8, u8, u16, u8);

/// A section header: name, type, flags, offset, size, link, info,
/// alignment, entry size.
type SectionHeader = (u32, u32, u64, usize, usize, u32, u32, u64, u64);

/// An ELF relocatable object of `symbols` (locals moved first), as the
/// experiments' `elf_obj` writes it.
fn elf_obj(symbols: &[Sym<'_>], machine: Machine, wide: bool, little: bool) -> Vec<u8> {
    let mut sy: Vec<Sym<'_>> = symbols.iter().copied().filter(|s| s.1 == 0).collect();
    sy.extend(symbols.iter().copied().filter(|s| s.1 != 0));
    let mut strtab = vec![0u8];
    let mut name_off = std::collections::HashMap::new();
    for s in &sy {
        if !s.0.is_empty() && !name_off.contains_key(s.0) {
            name_off.insert(s.0, strtab.len() as u32);
            strtab.extend_from_slice(s.0.as_bytes());
            strtab.push(0);
        }
    }
    let u16b = |v: u16| {
        if little {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        }
    };
    let u32b = |v: u32| {
        if little {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        }
    };
    let u64b = |v: u64| {
        if little {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        }
    };
    let entsize = if wide { 24 } else { 16 };
    let mut symbin = vec![0u8; entsize];
    for s in &sy {
        let name = name_off.get(s.0).copied().unwrap_or(0);
        let info = (s.1 << 4) | s.2;
        let value: u64 = match s.3 {
            0xFFF1 => 0x1234,
            0xFFF2 => 16,
            _ => 0,
        };
        if wide {
            symbin.extend_from_slice(&u32b(name));
            symbin.push(info);
            symbin.push(s.4);
            symbin.extend_from_slice(&u16b(s.3));
            symbin.extend_from_slice(&u64b(value));
            symbin.extend_from_slice(&u64b(4));
        } else {
            symbin.extend_from_slice(&u32b(name));
            symbin.extend_from_slice(&u32b(value as u32));
            symbin.extend_from_slice(&u32b(4));
            symbin.push(info);
            symbin.push(s.4);
            symbin.extend_from_slice(&u16b(s.3));
        }
    }
    let first_global = 1 + sy.iter().filter(|s| s.1 == 0).count() as u32;
    let shstr = b"\0.text\0.data\0.bss\0.tbss\0.symtab\0.strtab\0.shstrtab\0";
    let sn = |s: &str| {
        let needle = format!("{s}\0");
        shstr
            .windows(needle.len())
            .position(|w| w == needle.as_bytes())
            .unwrap() as u32
    };
    let ehsize = if wide { 64 } else { 52 };
    let mut body = Vec::new();
    let mut off = ehsize;
    let text_off = off;
    body.extend_from_slice(&[0x90; 16]);
    off += 16;
    let data_off = off;
    body.extend_from_slice(&[0; 16]);
    off += 16;
    while off % 8 != 0 {
        body.push(0);
        off += 1;
    }
    let sym_off = off;
    body.extend_from_slice(&symbin);
    off += symbin.len();
    let str_off = off;
    body.extend_from_slice(&strtab);
    off += strtab.len();
    let shs_off = off;
    body.extend_from_slice(shstr);
    off += shstr.len();
    while off % 8 != 0 {
        body.push(0);
        off += 1;
    }
    let shoff = off;
    let secs: [SectionHeader; 8] = [
        (0, 0, 0, 0, 0, 0, 0, 0, 0),
        (sn(".text"), 1, 6, text_off, 16, 0, 0, 16, 0),
        (sn(".data"), 1, 3, data_off, 16, 0, 0, 8, 0),
        (sn(".bss"), 8, 3, data_off + 16, 16, 0, 0, 8, 0),
        (sn(".tbss"), 8, 0x403, data_off + 16, 16, 0, 0, 8, 0),
        (
            sn(".symtab"),
            2,
            0,
            sym_off,
            symbin.len(),
            6,
            first_global,
            8,
            entsize as u64,
        ),
        (sn(".strtab"), 3, 0, str_off, strtab.len(), 0, 0, 1, 0),
        (sn(".shstrtab"), 3, 0, shs_off, shstr.len(), 0, 0, 1, 0),
    ];
    let mut sh = Vec::new();
    for (name, kind, flags, o, size, link, info, align, es) in secs {
        sh.extend_from_slice(&u32b(name));
        sh.extend_from_slice(&u32b(kind));
        if wide {
            sh.extend_from_slice(&u64b(flags));
            sh.extend_from_slice(&u64b(0));
            sh.extend_from_slice(&u64b(o as u64));
            sh.extend_from_slice(&u64b(size as u64));
            sh.extend_from_slice(&u32b(link));
            sh.extend_from_slice(&u32b(info));
            sh.extend_from_slice(&u64b(align));
            sh.extend_from_slice(&u64b(es));
        } else {
            for v in [
                flags as u32,
                0,
                o as u32,
                size as u32,
                link,
                info,
                align as u32,
                es as u32,
            ] {
                sh.extend_from_slice(&u32b(v));
            }
        }
    }
    let mut eh = b"\x7fELF".to_vec();
    eh.extend_from_slice(&[if wide { 2 } else { 1 }, if little { 1 } else { 2 }, 1, 0]);
    eh.extend_from_slice(&[0; 8]);
    eh.extend_from_slice(&u16b(1));
    eh.extend_from_slice(&u16b(machine.0));
    eh.extend_from_slice(&u32b(1));
    if wide {
        eh.extend_from_slice(&u64b(0));
        eh.extend_from_slice(&u64b(0));
        eh.extend_from_slice(&u64b(shoff as u64));
    } else {
        eh.extend_from_slice(&u32b(0));
        eh.extend_from_slice(&u32b(0));
        eh.extend_from_slice(&u32b(shoff as u32));
    }
    eh.extend_from_slice(&u32b(0));
    eh.extend_from_slice(&u16b(ehsize as u16));
    eh.extend_from_slice(&u16b(0));
    eh.extend_from_slice(&u16b(0));
    eh.extend_from_slice(&u16b(if wide { 64 } else { 40 }));
    eh.extend_from_slice(&u16b(8));
    eh.extend_from_slice(&u16b(7));
    eh.extend_from_slice(&body);
    eh.extend_from_slice(&sh);
    eh
}

/// An x86-64 object defining global functions `names`.
fn simple(names: &[&str]) -> Vec<u8> {
    let s: Vec<Sym<'_>> = names.iter().map(|n| (*n, 1, 2, 1, 0)).collect();
    elf_obj(&s, Machine::X86_64, true, true)
}

/// A Mach-O object of `symbols` (name, `n_type`, `n_sect`, `n_desc`,
/// `n_value`), as the experiments' `macho_obj` writes it.
fn macho_obj(symbols: &[(&str, u8, u8, u16, u64)], wide: bool) -> Vec<u8> {
    let mut strtab = vec![0u8];
    let mut offs = Vec::new();
    for s in symbols {
        if s.0.is_empty() {
            offs.push(0u32);
            continue;
        }
        offs.push(strtab.len() as u32);
        strtab.extend_from_slice(s.0.as_bytes());
        strtab.push(0);
    }
    while strtab.len() % 8 != 0 {
        strtab.push(0);
    }
    let hdr_size = if wide { 32 } else { 28 };
    let seg_size = if wide { 72 + 80 } else { 56 + 68 };
    let sizeofcmds = seg_size + 24;
    let text_off = hdr_size + sizeofcmds;
    let sym_off = text_off + 16;
    let nl = if wide { 16 } else { 12 };
    let str_off = sym_off + nl * symbols.len();
    let mut out = Vec::new();
    let w32 = |o: &mut Vec<u8>, v: u32| o.extend_from_slice(&v.to_le_bytes());
    use turbonop_macho::{CpuSubtype, CpuType, FileType, magic};
    let cputype = if wide { CpuType::X86_64 } else { CpuType::X86 }.0;
    w32(
        &mut out,
        if wide {
            magic::MH_MAGIC_64
        } else {
            magic::MH_MAGIC
        },
    );
    w32(&mut out, cputype);
    w32(&mut out, CpuSubtype::X86_ALL.0);
    w32(&mut out, FileType::OBJECT.0);
    w32(&mut out, 2);
    w32(&mut out, sizeofcmds as u32);
    w32(&mut out, 0);
    if wide {
        w32(&mut out, 0);
    }
    // LC_SEGMENT(_64) with one section, then LC_SYMTAB.
    w32(&mut out, if wide { 0x19 } else { 0x1 });
    w32(&mut out, seg_size as u32);
    out.extend_from_slice(&[0; 16]);
    let word = |o: &mut Vec<u8>, v: u64| {
        if wide {
            o.extend_from_slice(&v.to_le_bytes());
        } else {
            o.extend_from_slice(&(v as u32).to_le_bytes());
        }
    };
    word(&mut out, 0);
    word(&mut out, 16);
    word(&mut out, text_off as u64);
    word(&mut out, 16);
    for v in [7u32, 7, 1, 0] {
        w32(&mut out, v);
    }
    let name16 = |o: &mut Vec<u8>, s: &[u8]| {
        let mut b = [0u8; 16];
        b[..s.len()].copy_from_slice(s);
        o.extend_from_slice(&b);
    };
    name16(&mut out, b"__text");
    name16(&mut out, b"__TEXT");
    word(&mut out, 0);
    word(&mut out, 16);
    for v in [text_off as u32, 4, 0, 0, 0x8000_0400, 0, 0] {
        w32(&mut out, v);
    }
    if wide {
        w32(&mut out, 0);
    }
    for v in [
        2u32,
        24,
        sym_off as u32,
        symbols.len() as u32,
        str_off as u32,
        strtab.len() as u32,
    ] {
        w32(&mut out, v);
    }
    out.extend_from_slice(&[0x90; 16]);
    for (s, &o) in symbols.iter().zip(&offs) {
        w32(&mut out, o);
        out.push(s.1);
        out.push(s.2);
        out.extend_from_slice(&s.3.to_le_bytes());
        word(&mut out, s.4);
    }
    out.extend_from_slice(&strtab);
    out
}

/// The symbols of `objects` (name, bytes) as `archiver` indexes them.
fn index_of<'a>(objects: &[(&[u8], &'a [u8])], archiver: Archiver) -> Option<Vec<IndexSymbol<'a>>> {
    let mut out = Vec::new();
    let mut any = false;
    for (i, (_, d)) in objects.iter().enumerate() {
        let s = member_symbols(d, archiver).unwrap();
        any |= s.object;
        out.extend(s.symbols.into_iter().map(|name| IndexSymbol {
            name,
            member: i as u32,
        }));
    }
    any.then_some(out)
}

/// An archive of `objects` written as `ar <rc> ` does: `fields`, the index
/// computed.
fn archive(objects: &[(&[u8], &[u8])], options: &Options) -> Vec<u8> {
    let members: Vec<NewMember<'_>> = objects
        .iter()
        .map(|(n, d)| NewMember {
            entry: Entry {
                name: n,
                origin: None,
                fields: det(),
                size: d.len() as u64,
            },
            data: d,
        })
        .collect();
    let symbols = index_of(objects, options.archiver);
    write(&members, symbols.as_deref(), options).unwrap()
}

fn gnu(objects: &[(&[u8], &[u8])], archiver: Archiver) -> Vec<u8> {
    archive(objects, &Options::new(archiver, Dialect::Gnu))
}

/// The members' header offsets, names, and data, by the crate's reader.
fn members(data: &[u8]) -> Vec<(u64, Vec<u8>, Vec<u8>)> {
    Archive::parse(data)
        .unwrap()
        .members()
        .map(|m| (m.header_offset, m.name.to_vec(), m.data.to_vec()))
        .collect()
}

#[test]
fn f1_f3_f15_f17_headers_names_and_order() {
    let a = simple(&["foo"]);
    let objects: [(&[u8], &[u8]); 5] = [
        (b"a.o", &a),
        (b"t.txt", b"hello"),
        (b"abcdefghijklmno", b"12345"),
        (b"abcdefghijklmnop", b"12345"),
        (b"x234567890123456789.o", b"12345"),
    ];
    let g = gnu(&objects, GNU);
    let l = gnu(&objects, LLVM);
    // F5: the same bytes.
    assert_eq!(g, l);
    assert!(g.starts_with(b"!<arch>\n"));
    let ms = members(&g);
    let names: Vec<&[u8]> = ms.iter().map(|m| m.1.as_slice()).collect();
    assert_eq!(
        names,
        [
            &b"/"[..],
            b"//",
            b"a.o",
            b"t.txt",
            b"abcdefghijklmno",
            b"abcdefghijklmnop",
            b"x234567890123456789.o"
        ]
    );
    let at = |i: usize| ms[i].0 as usize;
    assert_eq!(
        &g[at(2)..at(2) + 60],
        &hdr("a.o/", "0", "0", "0", "644", a.len())[..]
    );
    assert_eq!(&g[at(4)..at(4) + 16], b"abcdefghijklmno/");
    assert_eq!(&g[at(5)..at(5) + 16], b"/0              ");
    assert_eq!(&g[at(6)..at(6) + 16], b"/18             ");
    assert!(ms.iter().all(|m| m.0 % 2 == 0));
}

#[test]
fn f2_padding_and_f27_no_index_for_text() {
    let datas: Vec<Vec<u8>> = (0..5).map(|n| vec![b'x'; n]).collect();
    let names: Vec<String> = (0..5).map(|n| format!("s{n}")).collect();
    let objects: Vec<(&[u8], &[u8])> = names
        .iter()
        .zip(&datas)
        .map(|(n, d)| (n.as_bytes(), d.as_slice()))
        .collect();
    for archiver in [GNU, LLVM] {
        let a = gnu(&objects, archiver);
        assert_eq!(a.len(), 8 + 5 * 60 + 10 + 2);
        assert_eq!(&a[8 + 60 + 60..8 + 60 + 60 + 2], b"x\n");
    }
}

#[test]
fn f12_f16_f18_long_names() {
    let objects: [(&[u8], &[u8]); 4] = [
        (b"longname_abcdefgh.o", b"1"),
        (b"longname_abcdefgh.o", b"22"),
        (b"s.o", b"1"),
        (b"oddname_abcdefghi", b"1"),
    ];
    let g = gnu(&objects, GNU);
    let ms = members(&g);
    assert_eq!(ms[0].1, b"//");
    assert_eq!(
        ms[0].2,
        b"longname_abcdefgh.o/\nlongname_abcdefgh.o/\noddname_abcdefghi/\n\n"
    );
    assert_eq!(&g[8..8 + 60], &hdr("//", "", "", "", "", ms[0].2.len())[..]);
    let fields: Vec<&[u8]> = ms[1..]
        .iter()
        .map(|m| &g[m.0 as usize..m.0 as usize + 4])
        .collect();
    assert_eq!(fields, [&b"/0  "[..], b"/21 ", b"s.o/", b"/42 "]);
    let l = gnu(&objects, LLVM);
    let ms = members(&l);
    assert_eq!(ms[0].2, b"longname_abcdefgh.o/\noddname_abcdefghi/\n");
    let fields: Vec<&[u8]> = ms[1..]
        .iter()
        .map(|m| &l[m.0 as usize..m.0 as usize + 4])
        .collect();
    assert_eq!(fields, [&b"/0  "[..], b"/0  ", b"s.o/", b"/21 "]);
}

#[test]
fn f20_f21_index_layout() {
    let m1 = elf_obj(
        &[
            ("zeta", 1, 2, 1, 0),
            ("alpha", 2, 1, 2, 0),
            ("dup", 1, 2, 1, 0),
            ("dup", 1, 2, 1, 0),
        ],
        Machine::X86_64,
        true,
        true,
    );
    let m2 = elf_obj(
        &[("dup", 1, 2, 1, 0), ("b", 1, 1, 0xFFF2, 0)],
        Machine::X86_64,
        true,
        true,
    );
    let objects: [(&[u8], &[u8]); 3] = [
        (b"m1.o", &m1),
        (b"t.txt", b"abc"),
        (b"m2_with_long_name.o", &m2),
    ];
    let g = gnu(&objects, GNU);
    assert_eq!(g, gnu(&objects, LLVM));
    let ms = members(&g);
    let (o1, o2) = (ms[2].0 as u32, ms[4].0 as u32);
    let mut body = 6u32.to_be_bytes().to_vec();
    for o in [o1, o1, o1, o1, o2, o2] {
        body.extend_from_slice(&o.to_be_bytes());
    }
    body.extend_from_slice(b"zeta\0alpha\0dup\0dup\0dup\0b\0");
    if body.len() % 2 == 1 {
        body.push(0);
    }
    assert_eq!(ms[0].2, body);
    assert_eq!(&g[8..68], &hdr("/", "0", "0", "0", "0", body.len())[..]);
}

#[test]
fn f22_f28_empty_index() {
    let noglob = elf_obj(
        &[("l1", 0, 2, 1, 0), ("u", 1, 0, 0, 0)],
        Machine::X86_64,
        true,
        true,
    );
    let objects: [(&[u8], &[u8]); 2] = [(b"t.txt", b"x"), (b"noglob.o", &noglob)];
    assert_eq!(members(&gnu(&objects, GNU))[0].2, [0; 4]);
    assert_eq!(members(&gnu(&objects, LLVM))[0].2, [0; 8]);
    // F29: no members.
    for archiver in [GNU, LLVM] {
        assert_eq!(gnu(&[], archiver), b"!<arch>\n");
    }
    // F26: `S`.
    let a = simple(&["fa"]);
    let mut o = Options::new(GNU, Dialect::Gnu);
    o.index = false;
    assert_eq!(members(&archive(&[(b"a.o", &a)], &o)).len(), 1);
}

#[test]
fn f30_f31_elf_rules() {
    // E09's matrix: every binding, type, section, and visibility.
    let binds = [0u8, 1, 2, 10, 11, 12, 13, 15];
    let types = [0u8, 1, 2, 3, 4, 5, 6, 10, 11, 12, 13, 15];
    let sections = [0u16, 1, 2, 3, 4, 0xFFF1, 0xFFF2];
    let mut cases = 0;
    for &b in &binds {
        for &t in &types {
            for &s in &sections {
                for v in [0u8, 2] {
                    let name = format!("s{cases}");
                    let o = elf_obj(&[(&name, b, t, s, v)], Machine::X86_64, true, true);
                    let want_gnu = s == 0xFFF2 || (s != 0 && matches!(b, 1 | 2 | 10));
                    let want_llvm = b != 0 && t != 3 && t != 4 && s != 0;
                    for (archiver, want) in [(GNU, want_gnu), (LLVM, want_llvm)] {
                        let got = member_symbols(&o, archiver).unwrap();
                        assert!(got.object);
                        assert_eq!(
                            got.symbols.iter().any(|n| **n == *name.as_bytes()),
                            want,
                            "{archiver:?} bind {b} type {t} shndx {s:#x}"
                        );
                    }
                    cases += 1;
                }
            }
        }
    }
    assert_eq!(cases, 1344);
}

#[test]
fn f30_f32_f34_elf_edges() {
    let names = |d: &[u8], a| -> Vec<String> {
        member_symbols(d, a)
            .unwrap()
            .symbols
            .iter()
            .map(|n| String::from_utf8_lossy(n).into_owned())
            .collect()
    };
    for sh in [
        0xFF00u16, 0xFF1F, 0xFF20, 0xFF3F, 0xFFF0, 0xFFF3, 0xFFFE, 99,
    ] {
        let o = elf_obj(
            &[("l", 0, 1, sh, 0), ("g", 1, 1, sh, 0)],
            Machine::X86_64,
            true,
            true,
        );
        assert_eq!(names(&o, GNU), ["g"]);
        assert_eq!(names(&o, LLVM), ["g"]);
    }
    let o = elf_obj(
        &[("l", 0, 1, 0xFF02, 0), ("g", 1, 1, 0xFF02, 0)],
        Machine::X86_64,
        true,
        true,
    );
    assert_eq!(names(&o, GNU), ["l", "g"]);
    assert_eq!(names(&o, LLVM), ["g"]);
    let o = elf_obj(
        &[("l", 0, 1, 0xFF02, 0), ("g", 1, 1, 0xFF02, 0)],
        Machine::I386,
        false,
        true,
    );
    assert_eq!(names(&o, GNU), ["g"]);
    let o = elf_obj(
        &[
            ("zeta", 1, 2, 1, 0),
            ("alpha", 2, 1, 2, 0),
            ("mid", 1, 1, 0xFFF2, 0),
            ("loc", 0, 1, 0xFFF2, 0),
            ("u", 1, 0, 0, 0),
            ("beta", 1, 1, 0xFFF1, 0),
        ],
        Machine::X86_64,
        true,
        true,
    );
    assert_eq!(names(&o, GNU), ["loc", "zeta", "alpha", "mid", "beta"]);
    assert_eq!(names(&o, LLVM), ["zeta", "alpha", "mid", "beta"]);
    let o = elf_obj(
        &[("", 1, 2, 1, 0), ("x", 1, 2, 1, 0)],
        Machine::X86_64,
        true,
        true,
    );
    assert_eq!(names(&o, GNU), ["", "x"]);
    let o = elf_obj(
        &[("a", 1, 2, 1, 0), ("b", 2, 1, 2, 0)],
        Machine::PPC64,
        true,
        false,
    );
    assert_eq!(names(&o, GNU), ["a", "b"]);
    assert_eq!(names(&o, LLVM), ["a", "b"]);
}

#[test]
fn f31_mapping_symbols() {
    let names = [
        "$x", "$d", "$a", "$t", "$x.foo", "$d.1", "$a.b", "$t.c", ".L0 ", "$xyz", "$m", "", "plain",
    ];
    for (machine, wide) in [
        (Machine::X86_64, true),
        (Machine::AARCH64, true),
        (Machine::ARM, false),
        (Machine::RISCV, true),
    ] {
        let syms: Vec<Sym<'_>> = names.iter().map(|n| (*n, 1, 0, 1, 0)).collect();
        let o = elf_obj(&syms, machine, wide, true);
        let s = member_symbols(&o, LLVM).unwrap();
        let want: Vec<&str> = names
            .iter()
            .copied()
            .filter(|n| match machine {
                Machine::AARCH64 => !n.starts_with("$d") && !n.starts_with("$x"),
                Machine::ARM => {
                    !n.is_empty() && !["$d", "$t", "$a"].iter().any(|p| n.starts_with(p))
                }
                Machine::RISCV => *n != ".L0 " && !n.starts_with("$d") && !n.starts_with("$x"),
                _ => true,
            })
            .collect();
        let got: Vec<String> = s
            .symbols
            .iter()
            .map(|n| String::from_utf8_lossy(n).into_owned())
            .collect();
        assert_eq!(got, want, "machine {machine:?}");
        assert_eq!(member_symbols(&o, GNU).unwrap().symbols.len(), names.len());
    }
}

#[test]
fn the_rules_on_the_view() {
    let symbol = |name: &'static [u8], binding, definition| ObjectSymbol {
        index: 1,
        name,
        binding,
        definition,
        kind: SymbolKind::Data,
        value: 0,
        size: 8,
        hidden: false,
        weak_external: None,
        format_specific: false,
    };
    // A local common: GNU ar's, not llvm-ar's.
    let common = Definition::Common {
        size: 8,
        alignment: 8,
    };
    let local = symbol(b"x", Binding::Local, common);
    assert!(lists(GNU, ObjectFormat::Elf, &local));
    assert!(!lists(LLVM, ObjectFormat::Elf, &local));
    // A symbol in a section past the reserved indexes (an extended index):
    // in a section, to both.
    let extended = symbol(
        b"y",
        Binding::Global,
        Definition::Section(SectionNumber(0xFFF2)),
    );
    assert!(lists(GNU, ObjectFormat::Elf, &extended) && lists(LLVM, ObjectFormat::Elf, &extended));
    // An OS's or processor's binding: llvm-ar's, not GNU ar's.
    let other = symbol(
        b"z",
        Binding::Other(13),
        Definition::Section(SectionNumber(1)),
    );
    assert!(!lists(GNU, ObjectFormat::Elf, &other) && lists(LLVM, ObjectFormat::Elf, &other));
    // Mach-O isn't an object to GNU ar.
    assert!(
        !lists(GNU, ObjectFormat::MachO, &extended) && lists(LLVM, ObjectFormat::MachO, &extended)
    );
    // The same rules from the members' bytes and from their views.
    let o = elf_obj(
        &[("g", 1, 1, 1, 0), ("u", 1, 0, 0, 0)],
        Machine::X86_64,
        true,
        true,
    );
    let view = turbonop_object_any::AnyObject::parse(&o).unwrap();
    for archiver in [GNU, LLVM] {
        assert_eq!(
            object_symbols(archiver, &view).unwrap(),
            member_symbols(&o, archiver).unwrap()
        );
    }
    assert_eq!(
        member_symbols(&o, GNU).unwrap(),
        MemberSymbols {
            object: true,
            symbols: vec![Cow::Borrowed(&b"g"[..])]
        }
    );
}

use turbonop_macho::StabType;
use turbonop_macho::nlist::{N_EXT, N_PEXT, N_WEAK_DEF, N_WEAK_REF};

// (Mach-O's symbol types, as `n_type` holds them.)
const N_SECT: u8 = turbonop_macho::SymbolType::SECT.0;
const N_ABS: u8 = turbonop_macho::SymbolType::ABS.0;
const N_INDR: u8 = turbonop_macho::SymbolType::INDR.0;
const N_PBUD: u8 = turbonop_macho::SymbolType::PBUD.0;

#[test]
fn f39_f40_macho() {
    let syms = [
        ("_loc", N_SECT, 1, 0, 0),
        ("_glob", N_SECT | N_EXT, 1, 0, 0),
        ("_pext", N_SECT | N_EXT | N_PEXT, 1, 0, 4),
        ("_undef", N_EXT, 0, 0, 0),
        ("_comm", N_EXT, 0, 0, 8),
        ("_abs", N_ABS | N_EXT, 0, 0, 5),
        ("_indr", N_INDR | N_EXT, 0, 0, 1),
        ("_stab", StabType::FUN.0, 1, 0, 0),
        ("_wdef", N_SECT | N_EXT, 1, N_WEAK_DEF, 0),
        ("_wref", N_EXT, 0, N_WEAK_REF, 0),
        ("_pbud", N_PBUD | N_EXT, 0, 0, 0),
        ("_pextcomm", N_EXT | N_PEXT, 0, 0, 8),
        ("_pextonly", N_SECT | N_PEXT, 1, 0, 0),
        ("_abslocal", N_ABS, 0, 0, 1),
    ];
    for wide in [true, false] {
        let o = macho_obj(&syms, wide);
        assert_eq!(format_of(&o), Format::MachO);
        let s = member_symbols(&o, LLVM).unwrap();
        let got: Vec<&[u8]> = s.symbols.iter().map(|n| &**n).collect();
        assert_eq!(
            got,
            [
                &b"_glob"[..],
                b"_pext",
                b"_comm",
                b"_abs",
                b"_indr",
                b"_wdef",
                b"_pbud",
                b"_pextcomm"
            ]
        );
        let g = member_symbols(&o, GNU).unwrap();
        assert!(!g.object && g.symbols.is_empty());
        assert_eq!(llvm_default_dialect(&o), Some(Dialect::Darwin));
    }
}

/// E16/E17's archive: `a.o` (`fa`, `fb`), `odd.txt`, a long name, `a.o`.
fn bsd_archive(dialect: Dialect) -> (Vec<u8>, Vec<u8>) {
    let a = simple(&["fa", "fb"]);
    let objects: [(&[u8], &[u8]); 4] = [
        (b"a.o", &a),
        (b"odd.txt", b"abc"),
        (b"long_member_name_here.txt", b"abcd"),
        (b"a.o", &a),
    ];
    (archive(&objects, &Options::new(LLVM, dialect)), a)
}

#[test]
fn f43_f44_f46_bsd_and_darwin() {
    for dialect in [Dialect::Bsd, Dialect::Darwin] {
        let (data, _) = bsd_archive(dialect);
        let ms = members(&data);
        let names: Vec<&[u8]> = ms.iter().map(|m| m.1.as_slice()).collect();
        assert_eq!(
            names,
            [
                &b"__.SYMDEF"[..],
                b"a.o",
                b"odd.txt",
                b"long_member_name_here.txt",
                b"a.o"
            ]
        );
        for m in &ms {
            let at = m.0 as usize;
            let n = m.1.len();
            let pad = (8 - (at + 60 + n) % 8) % 8;
            assert_eq!(
                &data[at..at + 16],
                format!("{:<16}", format!("#1/{}", n + pad)).as_bytes()
            );
            assert_eq!(&data[at + 60..at + 60 + n], &m.1[..]);
            assert!(data[at + 60 + n..at + 60 + n + pad].iter().all(|&b| b == 0));
        }
        assert_eq!(
            &data[8..8 + 60],
            &hdr("#1/12", "0", "0", "0", "0", 12 + 56)[..]
        );
        let body = &ms[0].2;
        let a_offs: Vec<u32> = ms
            .iter()
            .filter(|m| m.1 == b"a.o")
            .map(|m| m.0 as u32)
            .collect();
        let mut want = 32u32.to_le_bytes().to_vec();
        for (x, o) in [
            (0, a_offs[0]),
            (3, a_offs[0]),
            (6, a_offs[1]),
            (9, a_offs[1]),
        ] {
            want.extend_from_slice(&u32::to_le_bytes(x));
            want.extend_from_slice(&u32::to_le_bytes(o));
        }
        want.extend_from_slice(&12u32.to_le_bytes());
        want.extend_from_slice(b"fa\0fb\0fa\0fb\0");
        want.resize(56, 0);
        assert_eq!(body, &want);
        let odd = &ms[2];
        let at = odd.0 as usize;
        if dialect == Dialect::Darwin {
            assert_eq!(odd.2, b"abc\n\n\n\n\n");
        } else {
            assert_eq!(odd.2, b"abc");
            let len = odd.1.len() + (8 - (at + 60 + odd.1.len()) % 8) % 8;
            assert_eq!(data[at + 60 + len + 3], b'\n');
        }
    }
}

#[test]
fn f14_f44_darwin_dates_and_empty_index() {
    let m1 = macho_obj(&[("_m1", N_SECT | N_EXT, 1, 0, 0)], true);
    let m2 = macho_obj(&[("_m2", N_SECT | N_EXT, 1, 0, 0)], true);
    let u = simple(&["fu"]);
    let objects: [(&[u8], &[u8]); 4] = [(b"m.o", &m1), (b"m.o", &m2), (b"m.o", &m1), (b"u.o", &u)];
    let data = archive(&objects, &Options::new(LLVM, Dialect::Darwin));
    let dates: Vec<u8> = Archive::parse(&data)
        .unwrap()
        .members()
        .map(|m| m.date[0])
        .collect();
    assert_eq!(dates, b"01230");
    // No members, and no objects: an empty __.SYMDEF.
    let empty = archive(&[], &Options::new(LLVM, Dialect::Darwin));
    let mut want = b"!<arch>\n".to_vec();
    want.extend_from_slice(&hdr("#1/12", "0", "0", "0", "0", 20));
    want.extend_from_slice(b"__.SYMDEF\0\0\0");
    want.extend_from_slice(&[0; 8]);
    assert_eq!(empty, want);
    let text = archive(&[(b"t.txt", b"x")], &Options::new(LLVM, Dialect::Darwin));
    let ms = members(&text);
    assert_eq!(ms[1].2, b"x\n\n\n\n\n\n\n");
    // BSD: no index without objects, and nothing at all without members.
    assert_eq!(
        archive(&[], &Options::new(LLVM, Dialect::Bsd)),
        b"!<arch>\n"
    );
    assert_eq!(
        members(&archive(
            &[(b"t.txt", b"x")],
            &Options::new(LLVM, Dialect::Bsd)
        ))
        .len(),
        1
    );
}

#[test]
fn f23_f24_f25_f45_64_bit_indexes() {
    let a = simple(&["fa"]);
    let objects: [(&[u8], &[u8]); 2] = [(b"a.o", &a), (b"t.txt", b"x")];
    let mut o = Options::new(LLVM, Dialect::Gnu);
    o.sym64_threshold = Some(100);
    let g = archive(&objects, &o);
    let ms = members(&g);
    assert_eq!(&g[8..68], &hdr("/SYM64/", "0", "0", "0", "0", 20)[..]);
    let mut want = 1u64.to_be_bytes().to_vec();
    want.extend_from_slice(&ms[1].0.to_be_bytes());
    want.extend_from_slice(b"fa\0\0");
    assert_eq!(ms[0].2, want);
    o.dialect = Dialect::Darwin;
    let d = archive(&objects, &o);
    let ms = members(&d);
    assert_eq!(&d[8..24], b"#1/12           ");
    assert_eq!(&d[68..80], b"__.SYMDEF_64");
    let mut want = Vec::new();
    for v in [16u64, 0, ms[1].0, 3] {
        want.extend_from_slice(&v.to_le_bytes());
    }
    want.extend_from_slice(b"fa\0\0\0\0\0\0");
    assert_eq!(ms[0].2, want);
    o.dialect = Dialect::Bsd;
    let b = archive(&objects, &o);
    assert_eq!(&b[8..15], b"/SYM64/");
    let ms = members(&b);
    assert_eq!(&b[ms[1].0 as usize..ms[1].0 as usize + 3], b"#1/");
    // GNU ar ignores the threshold.
    let mut o = Options::new(GNU, Dialect::Gnu);
    o.sym64_threshold = Some(100);
    assert_eq!(&archive(&objects, &o)[8..10], b"/ ");
}

#[test]
fn f54_f55_thin() {
    let a = simple(&["fa"]);
    let entries = [
        Entry {
            name: b"../a.o",
            origin: None,
            fields: det(),
            size: a.len() as u64,
        },
        Entry {
            name: b"../t.txt",
            origin: None,
            fields: det(),
            size: 3,
        },
    ];
    let symbols = [IndexSymbol {
        name: Cow::Borrowed(&b"fa"[..]),
        member: 0,
    }];
    let mut o = Options::new(GNU, Dialect::Gnu);
    o.thin = true;
    let g = layout(&entries, Some(&symbols), &o).unwrap();
    let bytes = g.to_vec(|_| &[]);
    o.archiver = LLVM;
    assert_eq!(
        bytes,
        layout(&entries, Some(&symbols), &o)
            .unwrap()
            .to_vec(|_| &[])
    );
    assert!(bytes.starts_with(b"!<thin>\n"));
    let ar = Archive::parse(&bytes).unwrap();
    let ms: Vec<_> = ar.members().collect();
    assert_eq!(&*ms[1].name, b"//");
    assert_eq!(ms[1].data, b"../a.o/\n../t.txt/\n");
    assert_eq!(ms[3].header_offset - ms[2].header_offset, 60);
    assert_eq!(
        &bytes[ms[2].header_offset as usize..][..16],
        b"/0              "
    );
    assert_eq!(ar.symbols()[0].member, ms[2].header_offset);
    // F54a: GNU ar writes a name the member before has once; llvm-ar each
    // time.
    let twice = [entries[0], entries[0]];
    o.archiver = GNU;
    let g = layout(&twice, None, &o).unwrap().to_vec(|_| &[]);
    assert_eq!(&g[8 + 60..8 + 60 + 8], b"../a.o/\n");
    assert_eq!(Archive::parse(&g).unwrap().members().count(), 3);
    o.archiver = LLVM;
    let l = layout(&twice, None, &o).unwrap().to_vec(|_| &[]);
    assert_eq!(l.len(), g.len() + 8);
    // F56: a regular archive's member.
    let nested = [Entry {
        name: b"r.a",
        origin: Some(80),
        fields: det(),
        size: 712,
    }];
    o.archiver = GNU;
    let t = layout(&nested, None, &o).unwrap().to_vec(|_| &[]);
    assert_eq!(&t[8 + 60 + 6..][..16], b"/0:80           ");
    assert!(o.dialect == Dialect::Gnu);
    o.dialect = Dialect::Bsd;
    o.archiver = LLVM;
    assert!(layout(&nested, None, &o).is_err());
}

#[test]
fn f50_f51_f52_coff() {
    // Two hand-made COFF objects: (name, value, section, class) symbols.
    fn coff(symbols: &[(&str, u32, i16, u8)]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0x8664u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&20u32.to_le_bytes());
        out.extend_from_slice(&(symbols.len() as u32).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        let mut strings = Vec::new();
        for (name, value, section, class) in symbols {
            let mut n = [0u8; 8];
            if name.len() <= 8 {
                n[..name.len()].copy_from_slice(name.as_bytes());
            } else {
                n[4..].copy_from_slice(&(4 + strings.len() as u32).to_le_bytes());
                strings.extend_from_slice(name.as_bytes());
                strings.push(0);
            }
            out.extend_from_slice(&n);
            out.extend_from_slice(&value.to_le_bytes());
            out.extend_from_slice(&section.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.push(*class);
            out.push(0);
        }
        out.extend_from_slice(&(4 + strings.len() as u32).to_le_bytes());
        out.extend_from_slice(&strings);
        out
    }
    let c1 = coff(&[("zfunc", 0, 1, 2), ("afunc", 1, 1, 2)]);
    let c2 = coff(&[("mfunc", 0, 1, 2), ("afunc2", 1, 1, 2), ("ccomm", 4, 0, 2)]);
    assert_eq!(format_of(&c1), Format::Coff);
    assert_eq!(llvm_default_dialect(&c1), Some(Dialect::Coff));
    let objects: [(&[u8], &[u8]); 2] = [(b"c1.o", &c1), (b"c2_long_name_member.o", &c2)];
    let data = archive(&objects, &Options::new(LLVM, Dialect::Coff));
    let ar = Archive::parse(&data).unwrap();
    let ms: Vec<_> = ar.members().collect();
    let names: Vec<&[u8]> = ms.iter().map(|m| &*m.name).collect();
    assert_eq!(
        names,
        [&b"/"[..], b"/", b"//", b"c1.o", b"c2_long_name_member.o"]
    );
    assert_eq!(ms[2].data, b"c2_long_name_member.o\0");
    let (o1, o2) = (ms[3].header_offset as u32, ms[4].header_offset as u32);
    let order = [
        ("zfunc", o1),
        ("afunc", o1),
        ("mfunc", o2),
        ("afunc2", o2),
        ("ccomm", o2),
    ];
    let mut first = 5u32.to_be_bytes().to_vec();
    for (_, o) in order {
        first.extend_from_slice(&o.to_be_bytes());
    }
    for (n, _) in order {
        first.extend_from_slice(n.as_bytes());
        first.push(0);
    }
    if first.len() % 2 == 1 {
        first.push(0);
    }
    assert_eq!(ms[0].data, first);
    let mut sorted = order;
    sorted.sort();
    let mut second = 2u32.to_le_bytes().to_vec();
    second.extend_from_slice(&o1.to_le_bytes());
    second.extend_from_slice(&o2.to_le_bytes());
    second.extend_from_slice(&5u32.to_le_bytes());
    for (_, o) in sorted {
        second.extend_from_slice(&(if o == o1 { 1u16 } else { 2 }).to_le_bytes());
    }
    for (n, _) in sorted {
        second.extend_from_slice(n.as_bytes());
        second.push(0);
    }
    if second.len() % 2 == 1 {
        second.push(0);
    }
    assert_eq!(ms[1].data, second);
    // GNU ar: the ordinary layout, external definitions and commons.
    let g = gnu(&objects, GNU);
    let names: Vec<Vec<u8>> = Archive::parse(&g)
        .unwrap()
        .symbols()
        .iter()
        .map(|s| s.name.to_vec())
        .collect();
    assert_eq!(
        names,
        [&b"zfunc"[..], b"afunc", b"mfunc", b"afunc2", b"ccomm"]
    );
    // S: llvm-ar writes the GNU dialect.
    let mut o = Options::new(LLVM, Dialect::Coff);
    o.index = false;
    let s = archive(&objects, &o);
    assert_eq!(&s[8..10], b"//");
}

#[test]
fn f62_libdep_member() {
    let a = simple(&["fa"]);
    let objects: [(&[u8], &[u8]); 2] = [(b"a.o", &a), (b"__.LIBDEP", b"-L/opt/x -lfoo\0")];
    let data = gnu(&objects, GNU);
    let ms = members(&data);
    let at = ms[2].0 as usize;
    assert_eq!(
        &data[at..at + 60],
        &hdr("__.LIBDEP/", "0", "0", "0", "644", 15)[..]
    );
    assert_eq!(data[at + 75], b'\n');
}

/// E28: a GCC LTO object's symbol table, as gcc 15 writes it for E14's
/// source (the section measured), in an object of its own.
#[test]
fn e28_gcc_lto_symbol_table() {
    let mut table = Vec::new();
    for (name, kind, size) in [
        ("lto_func", 0u8, 0u64),
        ("lto_weak", 1, 0),
        ("lto_hidden", 0, 0),
        ("lto_call", 0, 0),
        ("lto_common", 4, 4),
        ("lto_data", 0, 0),
        ("lto_ext", 2, 0),
    ] {
        table.extend_from_slice(name.as_bytes());
        table.extend_from_slice(&[0, 0, kind, 0]);
        table.extend_from_slice(&size.to_le_bytes());
        table.extend_from_slice(&0xC2u32.to_le_bytes());
    }
    // An object whose only section past the null one is the table.
    let names = b"\0.gnu.lto_.symtab.b1ccbfd4bb471452\0.shstrtab\0";
    let mut o = elf_obj(
        &[("__gnu_lto_slim", 1, 0, 0xFFF2, 0)],
        Machine::X86_64,
        true,
        true,
    );
    let shoff = u64::from_le_bytes(o[0x28..0x30].try_into().unwrap()) as usize;
    let table_at = o.len();
    o.extend_from_slice(&table);
    let names_at = o.len();
    o.extend_from_slice(names);
    // Section 1 becomes the table; the section-name table, 7, the names.
    let sec = |o: &mut Vec<u8>, i: usize, name: u32, off: usize, size: usize| {
        let at = shoff + i * 64;
        o[at..at + 4].copy_from_slice(&name.to_le_bytes());
        o[at + 4..at + 8].copy_from_slice(&1u32.to_le_bytes());
        o[at + 24..at + 32].copy_from_slice(&(off as u64).to_le_bytes());
        o[at + 32..at + 40].copy_from_slice(&(size as u64).to_le_bytes());
    };
    sec(&mut o, 1, 1, table_at, table.len());
    sec(&mut o, 7, 35, names_at, names.len());
    let g = member_symbols(&o, GNU).unwrap();
    let got: Vec<&[u8]> = g.symbols.iter().map(|n| &**n).collect();
    assert_eq!(
        got,
        [
            &b"lto_func"[..],
            b"lto_weak",
            b"lto_hidden",
            b"lto_call",
            b"lto_common",
            b"lto_data"
        ]
    );
    // llvm-ar: as ELF (its .symtab).
    let l = member_symbols(&o, LLVM).unwrap();
    assert_eq!(l.symbols, [Cow::Borrowed(&b"__gnu_lto_slim"[..])]);
}

#[test]
fn f42_text_is_not_an_object() {
    for archiver in [GNU, LLVM] {
        for d in [&b"hello"[..], b"", b"!<arch>\n"] {
            let s = member_symbols(d, archiver).unwrap();
            assert!(!s.object && s.symbols.is_empty());
        }
    }
    assert_eq!(llvm_default_dialect(b"text"), None);
}

#[test]
fn contents_write_back() {
    let a = simple(&["fa"]);
    let objects: [(&[u8], &[u8]); 3] = [
        (b"a.o", &a),
        (b"t.txt", b"abc"),
        (b"a_long_member_name.txt", b"hello"),
    ];
    for (archiver, dialect) in [
        (GNU, Dialect::Gnu),
        (LLVM, Dialect::Gnu),
        (LLVM, Dialect::Bsd),
        (LLVM, Dialect::Darwin),
    ] {
        let data = archive(&objects, &Options::new(archiver, dialect));
        let c = Contents::read(&Archive::parse(&data).unwrap()).unwrap();
        assert_eq!(c.options.dialect, dialect);
        assert_eq!(c.members.len(), 3);
        assert_eq!(c.write(archiver).unwrap(), data, "{archiver:?} {dialect:?}");
    }
    // Damage is an error, never a panic.
    let data = gnu(&objects, GNU);
    for cut in 0..data.len() {
        if let Ok(a) = Archive::parse(&data[..cut]) {
            let _ = Contents::read(&a);
        }
    }
    assert!(Contents::read(&Archive::parse(&data[..data.len() - 3]).unwrap()).is_err());
}

/// BSD's and Darwin's names that couldn't be read back as they were:
/// readers end a `#1/<L>` name at its first NUL (the padding's), and take
/// one that starts `__.SYMDEF` for the index. (archive-write's finding: a
/// GNU member named with a NUL, written as BSD's, read back cut short.)
#[test]
fn bsd_names_that_cant_be_stored() {
    for dialect in [Dialect::Bsd, Dialect::Darwin] {
        for name in [&b"a b"[..], b"#1  ", b"__.SYMDEF", b"__.SYMDEF_64 SORTED"] {
            let members = [
                NewMember {
                    entry: Entry {
                        name: b"ok.txt",
                        origin: None,
                        fields: det(),
                        size: 3,
                    },
                    data: b"abc",
                },
                NewMember {
                    entry: Entry {
                        name,
                        origin: None,
                        fields: det(),
                        size: 3,
                    },
                    data: b"abc",
                },
            ];
            assert_eq!(
                write(&members, None, &Options::new(LLVM, dialect)),
                Err(turbonop_archive::unix::WriteError::BadName { member: 1 }),
                "{dialect:?} {name:?}"
            );
        }
    }
    // A GNU archive whose member has such a name reads, and is written
    // again as GNU's, but not as BSD's.
    let gnu_member = [NewMember {
        entry: Entry {
            name: b"#1 x",
            origin: None,
            fields: det(),
            size: 3,
        },
        data: b"abc",
    }];
    let data = write(&gnu_member, None, &Options::new(LLVM, Dialect::Gnu)).unwrap();
    let mut c = Contents::read(&Archive::parse(&data).unwrap()).unwrap();
    assert_eq!(c.members[0].entry.name, b"#1 x");
    assert_eq!(c.write(LLVM).unwrap(), data);
    c.options.dialect = Dialect::Bsd;
    assert!(c.write(LLVM).is_err());
}

/// A member opened as a model, edited, written in its place, and the index
/// made again from the members.
#[test]
fn members_edited_as_models() {
    let a = simple(&["fa", "fb"]);
    let objects: [(&[u8], &[u8]); 2] = [(b"a.o", &a), (b"t.txt", b"abc")];
    for (archiver, dialect) in [
        (GNU, Dialect::Gnu),
        (LLVM, Dialect::Gnu),
        (LLVM, Dialect::Darwin),
    ] {
        let data = archive(&objects, &Options::new(archiver, dialect));
        let mut c = Contents::read(&Archive::parse(&data).unwrap()).unwrap();
        // Unchanged, the index made again is the archive's.
        c.reindex(archiver).unwrap();
        assert_eq!(c.write(archiver).unwrap(), data, "{archiver:?} {dialect:?}");
        // `fb` renamed in the model of `a.o`.
        let turbonop_object_any::AnyModel::Elf(mut model) =
            turbonop_object_any::AnyModel::parse(c.members[0].data).unwrap()
        else {
            panic!("not ELF");
        };
        for s in model.symbols_mut().unwrap() {
            if &*s.name == b"fb" {
                s.name = Cow::Borrowed(b"renamed");
            }
        }
        let edited = model.write().unwrap();
        c.members[0].data = &edited;
        c.members[0].entry.size = edited.len() as u64;
        c.reindex(archiver).unwrap();
        let written = c.write(archiver).unwrap();
        let back = Archive::parse(&written).unwrap();
        let names: Vec<&[u8]> = back.symbols().iter().map(|s| s.name).collect();
        assert_eq!(names, [&b"fa"[..], b"renamed"], "{archiver:?} {dialect:?}");
        assert_eq!(back.files().next().unwrap().data, &edited[..]);
    }
}

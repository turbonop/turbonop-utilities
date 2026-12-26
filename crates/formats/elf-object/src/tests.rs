extern crate std;

use alloc::borrow::Cow;
use alloc::vec;
use alloc::vec::Vec;
use turbonop_elf::{SectionType, section_flags, section_index};

use super::*;

fn section<'a>(name: &'a [u8], kind: SectionType, flags: u64, data: Data<'a>) -> Section<'a> {
    Section {
        name: Cow::Borrowed(name),
        name_offset: 0,
        kind,
        flags,
        addr: 0,
        link: 0,
        info: 0,
        addralign: 1,
        entsize: 0,
        nobits_size: 0,
        data,
    }
}

fn sym<'a>(name: &'a [u8], info: u8, shndx: u32, value: u64) -> Symbol<'a> {
    Symbol {
        name: Cow::Borrowed(name),
        name_offset: 0,
        value,
        size: 4,
        info,
        other: 0,
        shndx,
        xindex: false,
    }
}

/// A small object: two text sections in a COMDAT group, data, a BSS, a
/// symbol table with locals and globals, relocations, and the string
/// tables, in `class` and `endian`.
fn object(class: Class, endian: Endian, machine: u16) -> Object<'static> {
    let mut ident = [0u8; 16];
    ident[..4].copy_from_slice(b"\x7fELF");
    ident[4] = if class == Class::Elf32 { 1 } else { 2 };
    ident[5] = if endian == Endian::Little { 1 } else { 2 };
    ident[6] = 1;
    let (symsize, relasize) = if class == Class::Elf32 {
        (16, 12)
    } else {
        (24, 24)
    };
    let mut sections = vec![
        Section {
            data: Data::NoBits,
            ..section(b"", SectionType::NULL, 0, Data::NoBits)
        },
        section(
            b".text",
            SectionType::PROGBITS,
            section_flags::ALLOC | section_flags::EXECINSTR,
            Data::Bytes(Cow::Borrowed(b"\x90\x90\xc3")),
        ),
        section(
            b".group",
            SectionType::GROUP,
            0,
            Data::Group(Group {
                flags: 1,
                members: vec![SectionId(3), SectionId(4)],
            }),
        ),
        section(
            b".text._Z1fv",
            SectionType::PROGBITS,
            section_flags::ALLOC | section_flags::EXECINSTR | section_flags::GROUP,
            Data::Bytes(Cow::Borrowed(b"\xe8\0\0\0\0\xc3")),
        ),
        section(
            b".rela.text._Z1fv",
            SectionType::RELA,
            section_flags::INFO_LINK | section_flags::GROUP,
            Data::Relocations(vec![].into()),
        ),
        section(
            b".data",
            SectionType::PROGBITS,
            section_flags::ALLOC | section_flags::WRITE,
            Data::Bytes(Cow::Borrowed(b"\x01\x02\x03\x04\x05")),
        ),
        Section {
            nobits_size: 64,
            addralign: 16,
            ..section(
                b".bss",
                SectionType::NOBITS,
                section_flags::ALLOC | section_flags::WRITE,
                Data::NoBits,
            )
        },
        section(b".symtab", SectionType::SYMTAB, 0, Data::Symbols(vec![])),
        section(
            b".strtab",
            SectionType::STRTAB,
            0,
            Data::Bytes(Cow::Borrowed(b"\0")),
        ),
        section(
            b".shstrtab",
            SectionType::STRTAB,
            0,
            Data::Bytes(Cow::Borrowed(b"\0")),
        ),
    ];
    sections[2].link = 7;
    sections[2].info = 3;
    sections[2].addralign = 4;
    sections[2].entsize = 4;
    sections[3].addralign = 16;
    sections[4].link = 7;
    sections[4].info = 3;
    sections[4].addralign = 8;
    sections[4].entsize = relasize;
    sections[7].link = 8;
    sections[7].info = 3;
    sections[7].addralign = 8;
    sections[7].entsize = symsize;
    sections[7].data = Data::Symbols(vec![
        sym(b"", 0, 0, 0),
        sym(b"a.c", 4, section_index::ABS, 0),
        sym(b"", 3, 1, 0),
        sym(b"_Z1fv", (2 << 4) | 2, 3, 0),
        sym(b"global", (1 << 4) | 1, 5, 1),
        sym(b"common", (1 << 4) | 1, section_index::COMMON, 8),
        sym(b"undefined", 1 << 4, 0, 0),
    ]);
    let mut o = Object {
        header: Header {
            ident,
            kind: turbonop_elf::FileType::Relocatable,
            machine: turbonop_elf::Machine(machine),
            version: 1,
            entry: 0,
            flags: 0,
        },
        sections,
        shstrndx: 9,
        original: None,
    };
    let mut r = Relocation {
        offset: 1,
        info: 4,
        addend: -4,
    };
    o.set_relocation_symbol(&mut r, SymbolId(6));
    o.sections[4].data = Data::Relocations(vec![r].into());
    o
}

/// `write_parts`' parts, gathered: `write`'s bytes, and their size.
fn gathered(o: &Object<'_>) -> Vec<u8> {
    let p = o.write_parts().unwrap();
    let all: Vec<u8> = p.parts.iter().flat_map(|x| x.iter().copied()).collect();
    assert_eq!(all.len() as u64, p.size);
    assert_eq!(all, o.write().unwrap());
    all
}

fn round_trip(o: &Object<'_>) {
    gathered(o);
    let bytes = o.write().unwrap();
    let back = Object::parse(&bytes).unwrap();
    assert!(back.keeps_layout());
    // The model read back is the model written, names and all.
    assert_eq!(back.header, o.header);
    assert_eq!(back.sections.len(), o.sections.len());
    for (a, b) in back.sections.iter().zip(&o.sections) {
        assert_eq!(a.name, b.name);
        assert_eq!(
            (a.kind, a.flags, a.link, a.info, a.addralign, a.entsize),
            (b.kind, b.flags, b.link, b.info, b.addralign, b.entsize)
        );
        match (&a.data, &b.data) {
            (Data::Symbols(x), Data::Symbols(y)) => {
                assert_eq!(x.len(), y.len());
                for (p, q) in x.iter().zip(y) {
                    assert_eq!(
                        (&p.name, p.value, p.size, p.info, p.other, p.shndx, p.xindex),
                        (&q.name, q.value, q.size, q.info, q.other, q.shndx, q.xindex)
                    );
                }
            }
            (Data::Bytes(_), Data::Bytes(_)) if a.kind == SectionType::STRTAB => {}
            (x, y) => assert_eq!(x, y),
        }
    }
    // And written again, it is the same file.
    assert_eq!(back.write().unwrap(), bytes);
    assert_eq!(gathered(&back), bytes);
    // Laid out afresh, the same too (the writer's own layout).
    let mut fresh = back.clone();
    fresh.forget_layout();
    assert_eq!(fresh.write().unwrap(), bytes);
    assert_eq!(gathered(&fresh), bytes);
}

#[test]
fn parts_borrow_what_is_unchanged() {
    for (class, endian, machine) in [
        (Class::Elf64, Endian::Little, 62),
        (Class::Elf32, Endian::Big, 20),
    ] {
        let bytes = object(class, endian, machine).write().unwrap();
        let back = Object::parse(&bytes).unwrap();
        // Without a section (and its group's member), and a name changed:
        // laid out afresh, its tables rebuilt.
        let mut edited = back.clone();
        edited.remove_sections(|id, _| id == SectionId(6)).unwrap();
        edited.symbols_mut().unwrap()[4].name = Cow::Borrowed(b"renamed_global");
        assert!(!edited.keeps_layout());
        let again = gathered(&edited);
        let reread = Object::parse(&again).unwrap();
        assert_eq!(&*reread.symbols()[4].name, b"renamed_global");
        // A section's contents read and not changed are the file read's.
        let p = edited.write_parts().unwrap();
        let file = bytes.as_ptr_range();
        let text = match &edited.sections[3].data {
            Data::Bytes(b) => b.as_ptr(),
            _ => panic!("bytes"),
        };
        assert!(file.contains(&text));
        assert!(p.parts.iter().any(|x| x.as_ptr() == text));
        // And each section is at its offset.
        for (i, s) in edited.sections.iter().enumerate().skip(1) {
            if let Data::Bytes(b) = &s.data
                && !b.is_empty()
                && s.kind != SectionType::STRTAB
            {
                let at = p.offsets[i] as usize;
                assert_eq!(&again[at..at + b.len()], &b[..]);
            }
        }
    }
}

#[test]
fn every_class_and_byte_order() {
    for (class, endian, machine) in [
        (Class::Elf64, Endian::Little, 62),
        (Class::Elf64, Endian::Big, 43),
        (Class::Elf32, Endian::Little, 3),
        (Class::Elf32, Endian::Big, 20),
        (Class::Elf64, Endian::Little, 8),
        (Class::Elf64, Endian::Big, 8),
    ] {
        let o = object(class, endian, machine);
        round_trip(&o);
        let bytes = o.write().unwrap();
        let back = Object::parse(&bytes).unwrap();
        let Data::Relocations(rs) = &back.sections[4].data else {
            panic!("relocations");
        };
        assert_eq!(back.relocation_symbol(rs.get(0).unwrap()), SymbolId(6));
        assert_eq!(rs.get(0).unwrap().addend, -4);
    }
}

#[test]
fn reader_agrees_with_turbonop_elf() {
    let o = object(Class::Elf64, Endian::Little, 62);
    let bytes = o.write().unwrap();
    let elf = turbonop_elf::Elf::parse(&bytes).unwrap();
    let names: Vec<&[u8]> = elf.sections().iter().map(|s| s.name).collect();
    assert_eq!(names[3], b".text._Z1fv");
    let symbols = elf.symbols();
    assert_eq!(symbols[4].name, b"global");
    assert_eq!(symbols[4].shndx, 5);
    assert_eq!(symbols[5].shndx, 0xFFF2);
    let groups = elf.groups();
    assert_eq!(groups.len(), 1);
    let bss = elf.section(6).unwrap();
    assert_eq!((bss.size, bss.addralign, bss.offset % 16), (64, 16, 0));
}

#[test]
fn mips64_relocations() {
    for endian in [Endian::Little, Endian::Big] {
        let o = object(Class::Elf64, endian, 8);
        // r_type R_MIPS_GPREL16 (7), r_type2 R_MIPS_SUB (24), r_type3
        // R_MIPS_HI16 (5), symbol 6.
        let sym_bytes = match endian {
            Endian::Little => 6u32.to_le_bytes(),
            Endian::Big => 6u32.to_be_bytes(),
        };
        let raw = [
            sym_bytes[0],
            sym_bytes[1],
            sym_bytes[2],
            sym_bytes[3],
            0,
            5,
            24,
            7,
        ];
        let info = match endian {
            Endian::Little => u64::from_le_bytes(raw),
            Endian::Big => u64::from_be_bytes(raw),
        };
        let mut r = Relocation {
            offset: 0,
            info,
            addend: 0,
        };
        assert_eq!(o.relocation_symbol(r), SymbolId(6));
        assert_eq!(o.relocation_type(r), 7 | (24 << 8) | (5 << 16));
        o.set_relocation_symbol(&mut r, SymbolId(0x0102_0304));
        assert_eq!(o.relocation_symbol(r), SymbolId(0x0102_0304));
        assert_eq!(o.relocation_type(r), 7 | (24 << 8) | (5 << 16));
    }
}

#[test]
fn names_changed_rebuild_the_tables() {
    let o = object(Class::Elf64, Endian::Little, 62);
    let bytes = o.write().unwrap();
    let mut back = Object::parse(&bytes).unwrap();
    assert!(back.keeps_layout());
    back.symbols_mut().unwrap()[4].name = Cow::Borrowed(b"renamed_global");
    back.sections[5].name = Cow::Borrowed(b".data.renamed");
    assert!(!back.keeps_layout());
    let again = back.write().unwrap();
    let reread = Object::parse(&again).unwrap();
    assert_eq!(&*reread.symbols()[4].name, b"renamed_global");
    assert_eq!(&*reread.sections[5].name, b".data.renamed");
    assert_eq!(&*reread.symbols()[6].name, b"undefined");
}

#[test]
fn a_shared_string_table() {
    // LLVM's: section names and symbol names in one `.strtab`.
    let mut o = object(Class::Elf64, Endian::Little, 62);
    o.sections.pop();
    o.shstrndx = 8;
    round_trip(&o);
    let bytes = o.write().unwrap();
    let back = Object::parse(&bytes).unwrap();
    assert_eq!(&*back.sections[8].name, b".strtab");
    assert_eq!(&*back.symbols()[3].name, b"_Z1fv");
}

#[test]
fn extended_numbering() {
    // More than 0xFF00 sections: e_shnum 0, the count in section 0, the
    // string table's index through SHN_XINDEX, and symbols in sections
    // past it through SHT_SYMTAB_SHNDX.
    let mut o = object(Class::Elf64, Endian::Little, 62);
    let strtab = o.sections.remove(8);
    let shstrtab = o.sections.remove(8);
    let symtab = o.sections.remove(7);
    for i in 0..0xFF10u32 {
        let name: &'static [u8] =
            alloc::boxed::Box::leak(alloc::format!(".text.f{i}").into_bytes().into_boxed_slice());
        o.sections.push(section(
            name,
            SectionType::PROGBITS,
            section_flags::ALLOC | section_flags::EXECINSTR,
            Data::Bytes(Cow::Borrowed(b"\xc3")),
        ));
    }
    let base = o.sections.len() as u32;
    let mut symtab = symtab;
    symtab.link = base + 2;
    if let Data::Symbols(s) = &mut symtab.data {
        let mut last = sym(b"far", (1 << 4) | 2, 0, 0);
        last.set_section(SectionId(base - 1));
        assert!(last.xindex);
        s.push(last);
    }
    o.sections.push(symtab);
    let mut shndx = section(
        b".symtab_shndx",
        SectionType::SYMTAB_SHNDX,
        0,
        Data::SymtabShndx,
    );
    shndx.link = base;
    shndx.entsize = 4;
    shndx.addralign = 4;
    o.sections.push(shndx);
    o.sections.push(strtab);
    o.sections.push(shstrtab);
    o.shstrndx = base + 3;
    o.sections[2].link = base;
    o.sections[4].link = base;
    let bytes = o.write().unwrap();
    // e_shnum and e_shstrndx.
    assert_eq!(&bytes[60..64], &[0, 0, 0xFF, 0xFF]);
    let back = Object::parse(&bytes).unwrap();
    assert_eq!(back.sections.len(), o.sections.len());
    assert_eq!(back.shstrndx, base + 3);
    let far = back.symbols().last().unwrap();
    assert_eq!(
        (&*far.name, far.shndx, far.xindex),
        (&b"far"[..], base - 1, true)
    );
    assert_eq!(back.write().unwrap(), bytes);
    let elf = turbonop_elf::Elf::parse(&bytes).unwrap();
    assert_eq!(elf.symbols().last().unwrap().shndx, base - 1);
}

#[test]
fn names_in_no_section() {
    // (elf-model's finding: a reserved e_shstrndx, which a fresh layout wrote
    // as an extended number.)
    let o = object(Class::Elf64, Endian::Little, 62);
    let mut bytes = o.write().unwrap();
    bytes[62..64].copy_from_slice(&[0x01, 0xFF]);
    assert!(Object::parse(&bytes).is_err());
}

#[test]
fn section_0_has_no_contents_whatever_its_type() {
    // (elf-model's findings: section 0 typed, with a size and offset that
    // span the file, read as contents and written back with size 0.)
    let o = object(Class::Elf64, Endian::Little, 62);
    let mut bytes = o.write().unwrap();
    let shoff = usize::try_from(u64::from_le_bytes(bytes[40..48].try_into().unwrap())).unwrap();
    for kind in [
        SectionType::PROGBITS,
        SectionType::SYMTAB_SHNDX,
        SectionType(0x14),
    ] {
        bytes[shoff + 4..shoff + 8].copy_from_slice(&kind.0.to_le_bytes());
        // sh_size: e_shnum isn't 0, so it isn't the count.
        bytes[shoff + 32..shoff + 40].copy_from_slice(&0xf0u64.to_le_bytes());
        let read = Object::parse(&bytes).unwrap();
        let s0 = &read.sections[0];
        assert_eq!(
            (s0.kind, &s0.data, s0.nobits_size),
            (kind, &Data::NoBits, 0xf0)
        );
        assert!(read.keeps_layout());
        assert_eq!(read.write().unwrap(), bytes);
        let mut fresh = read.clone();
        fresh.forget_layout();
        let again = fresh.write().unwrap();
        let back = Object::parse(&again).unwrap();
        assert_eq!(back.sections[0], read.sections[0]);
        assert_eq!(back.write().unwrap(), again);
    }
}

#[test]
fn remove_sections_renumbers() {
    let o = object(Class::Elf64, Endian::Little, 62);
    let bytes = o.write().unwrap();
    let mut back = Object::parse(&bytes).unwrap();
    // The group and its members, and with them the symbol defined in them.
    let map = back
        .remove_sections(|id, _| (2..=3).contains(&id.0))
        .unwrap();
    // (Its relocation section went with its section.)
    assert_eq!(map.section(SectionId(4)), None);
    assert_eq!(map.section(SectionId(5)), Some(SectionId(2)));
    assert_eq!(map.section(SectionId(7)), Some(SectionId(4)));
    assert_eq!(map.symbol(SymbolId(3)), None);
    assert_eq!(map.symbol(SymbolId(4)), Some(SymbolId(3)));
    assert_eq!(back.shstrndx, 6);
    assert_eq!(back.sections[4].link, 5);
    // The first global, from the bindings.
    assert_eq!(back.sections[4].info, 3);
    let s = back.symbols();
    assert_eq!(s.len(), 6);
    assert_eq!(s[3].section(), Some(SectionId(2)));
    assert_eq!(s[2].section(), Some(SectionId(1)));
    assert_eq!(s[4].shndx, section_index::COMMON);
    let out = back.write().unwrap();
    let reread = Object::parse(&out).unwrap();
    assert_eq!(reread.symbols().len(), 6);
    assert_eq!(&*reread.symbols()[3].name, b"global");
}

/// Each edit `edit` makes of the test object is refused with `error`, and
/// the object is as it was.
fn refused(
    edit: impl Fn(&mut Object<'_>) -> core::result::Result<Renumbering, EditError>,
    error: EditError,
) {
    for (class, endian) in [(Class::Elf64, Endian::Little), (Class::Elf32, Endian::Big)] {
        let bytes = object(class, endian, 62).write().unwrap();
        let mut o = Object::parse(&bytes).unwrap();
        assert_eq!(edit(&mut o), Err(error));
        assert!(o.keeps_layout());
        assert_eq!(o.write().unwrap(), bytes);
    }
}

#[test]
fn what_stays_refers_to_nothing_removed() {
    // A symbol kept in a removed section.
    refused(
        |o| o.retain(|id, _| id != SectionId(3), |_, _| true),
        EditError::SymbolInRemovedSection {
            symbol: SymbolId(3),
            section: SectionId(3),
        },
    );
    // A relocation naming a removed symbol (after a relocation section's
    // entries renumbered: put back).
    refused(
        |o| o.remove_symbols(|id, _| id == SymbolId(6) || id == SymbolId(1)),
        EditError::SectionRefersToRemovedSymbol {
            section: SectionId(4),
            symbol: SymbolId(6),
        },
    );
    // A group's signature removed with its section.
    refused(
        |o| o.remove_sections(|id, _| id == SectionId(3)),
        EditError::SectionRefersToRemovedSymbol {
            section: SectionId(2),
            symbol: SymbolId(3),
        },
    );
    // A group removed, its members kept.
    refused(
        |o| o.remove_sections(|id, _| id == SectionId(2)),
        EditError::SectionInRemovedGroup {
            section: SectionId(3),
            group: SectionId(2),
        },
    );
    // A link to a removed section (the symbol table's strings).
    refused(
        |o| o.remove_sections(|id, _| id == SectionId(8)),
        EditError::SectionRefersToRemovedSection {
            section: SectionId(7),
            target: SectionId(8),
        },
    );
}

#[test]
fn relocations_renumbered_in_place() {
    for (class, endian) in [(Class::Elf64, Endian::Little), (Class::Elf32, Endian::Big)] {
        let bytes = object(class, endian, 62).write().unwrap();
        let mut o = Object::parse(&bytes).unwrap();
        let map = o.remove_symbols(|id, _| id == SymbolId(5)).unwrap();
        assert_eq!(map.symbol(SymbolId(6)), Some(SymbolId(5)));
        let Data::Relocations(rs) = &o.sections[4].data else {
            panic!("relocations");
        };
        assert_eq!(o.relocation_symbol(rs.get(0).unwrap()), SymbolId(5));
        let back = Object::parse(&o.write().unwrap()).unwrap().write().unwrap();
        assert_eq!(back, o.write().unwrap());
    }
}

#[test]
fn reorder_symbols_renumbers() {
    let bytes = object(Class::Elf64, Endian::Little, 62).write().unwrap();
    let mut o = Object::parse(&bytes).unwrap();
    let order: Vec<SymbolId> = [0, 1, 2, 6, 3, 4, 5].map(SymbolId).to_vec();
    let map = o.reorder_symbols(&order).unwrap();
    assert_eq!(map.symbol(SymbolId(6)), Some(SymbolId(3)));
    assert_eq!(map.symbol(SymbolId(3)), Some(SymbolId(4)));
    assert_eq!(&*o.symbols()[3].name, b"undefined");
    // The relocation follows its symbol, the group its signature.
    let Data::Relocations(rs) = &o.sections[4].data else {
        panic!("relocations");
    };
    assert_eq!(o.relocation_symbol(rs.get(0).unwrap()), SymbolId(3));
    assert_eq!(o.sections[2].info, 4);
    assert_eq!(o.sections[7].info, 3);
    // Not an order: refused.
    let bad: Vec<SymbolId> = [0, 1, 2, 2, 3, 4, 5].map(SymbolId).to_vec();
    assert_eq!(o.reorder_symbols(&bad), Err(EditError::NotAnOrder));
    assert_eq!(o.reorder_symbols(&order[..3]), Err(EditError::NotAnOrder));
}

#[test]
fn not_objects() {
    assert_eq!(
        Object::parse(b"!<arch>\n").unwrap_err().kind,
        turbonop_core::ErrorKind::BadMagic
    );
    assert_eq!(
        Object::parse(b"\x7fELF\x03\x01").unwrap_err().kind,
        turbonop_core::ErrorKind::BadMagic
    );
    let o = object(Class::Elf64, Endian::Little, 62);
    let mut bytes = o.write().unwrap();
    // A section past the file.
    let n = bytes.len();
    bytes.truncate(n - 64 * 10 + 64 * 5);
    assert!(Object::parse(&bytes).is_err());
}

/// Relocations kept as the file's bytes read, edit, and write back as
/// the values would: in both classes and byte orders, `REL` and `RELA`.
#[test]
fn encoded_relocations_behave_as_values() {
    for class in [Class::Elf32, Class::Elf64] {
        for endian in [Endian::Little, Endian::Big] {
            for rela in [false, true] {
                let form = RelocationForm {
                    class,
                    endian,
                    rela,
                };
                let w = if class == Class::Elf32 { 4 } else { 8 };
                let mut bytes = Vec::new();
                let mut want = Vec::new();
                for k in 0..5u64 {
                    let (offset, info, addend) = (k * 8, (k << 8) | 2, -(k as i64) - 1);
                    let put = |b: &mut Vec<u8>, v: u64| {
                        let v = match endian {
                            Endian::Little => v.to_le_bytes(),
                            Endian::Big => v.to_be_bytes(),
                        };
                        match (w, endian) {
                            (4, Endian::Little) => b.extend_from_slice(&v[..4]),
                            (4, Endian::Big) => b.extend_from_slice(&v[4..]),
                            _ => b.extend_from_slice(&v),
                        }
                    };
                    put(&mut bytes, offset);
                    put(&mut bytes, info);
                    if rela {
                        put(&mut bytes, addend as u64);
                    }
                    want.push(Relocation {
                        offset,
                        info,
                        addend: if rela { addend } else { 0 },
                    });
                }
                let mut rs = Relocations::encoded(Cow::Borrowed(&bytes[..]), form).unwrap();
                assert!(Relocations::encoded(Cow::Borrowed(&bytes[1..]), form).is_none());
                assert_eq!(rs.len(), 5);
                assert_eq!(rs.to_vec(), want);
                assert_eq!(rs.iter().rev().collect::<Vec<_>>(), {
                    let mut r = want.clone();
                    r.reverse();
                    r
                });
                assert_eq!(rs, Relocations::from(want.clone()));
                rs.map_info(|i| i + 0x100);
                rs.retain(|r| r.offset != 16);
                let mut v = want.clone();
                for r in &mut v {
                    r.info += 0x100;
                }
                v.retain(|r| r.offset != 16);
                assert_eq!(rs.to_vec(), v);
                assert_eq!(rs.get(2), Some(v[2]));
                assert_eq!(rs.get(4), None);
                assert!(rs.bytes_as(form).is_some());
                rs.values_mut().push(want[0]);
                assert!(rs.bytes_as(form).is_none());
                assert_eq!(rs.len(), 5);
            }
        }
    }
}

/// CREL entries encode as LLVM's `encodeCrel` does and decode back, in
/// both classes, with and without addends: offsets that fall back (the
/// delta wraps), large deltas, symbol and type changes both ways.
#[test]
fn crel_round_trips() {
    use crate::{CrelEntry, decode_crel, encode_crel};
    // Hand-checked: two entries at 0 and 8 (shift 3), symbol 1 then 2,
    // type 4 throughout, addends -4 then 0.
    let two = [
        CrelEntry {
            offset: 0,
            symbol: 1,
            kind: 4,
            addend: -4,
        },
        CrelEntry {
            offset: 8,
            symbol: 2,
            kind: 4,
            addend: 0,
        },
    ];
    let bytes = encode_crel(&two, Class::Elf64, true);
    // Header 2*8 + 4 + 3 = 23; entry 1: delta 0, all three flags (7), then
    // +1, +4, -4; entry 2: delta 1 (1 << 3 | 1 | 4 = 13), +1, +4.
    assert_eq!(bytes, [23, 7, 1, 4, 0x7C, 13, 1, 4]);
    assert_eq!(
        decode_crel(&bytes, Class::Elf64),
        Some((two.to_vec(), true))
    );
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for class in [Class::Elf32, Class::Elf64] {
        for addends in [false, true] {
            let mut entries = Vec::new();
            let mut offset = 0u64;
            for _ in 0..2000 {
                let r = next();
                offset = match r % 7 {
                    0 => offset.wrapping_sub(r >> 40),
                    1 => offset + (r >> 20),
                    _ => offset + (r >> 60) * 8,
                };
                if class == Class::Elf32 {
                    offset &= 0xFFFF_FFFF;
                }
                let addend = if addends {
                    match class {
                        Class::Elf32 => i64::from(next() as i32),
                        Class::Elf64 => next() as i64 >> (next() % 60),
                    }
                } else {
                    0
                };
                entries.push(CrelEntry {
                    offset,
                    symbol: (next() % 50_000) as u32,
                    kind: (next() % 40) as u32,
                    addend,
                });
            }
            let bytes = encode_crel(&entries, class, addends);
            assert_eq!(decode_crel(&bytes, class), Some((entries.clone(), addends)));
            // Trailing bytes, or too few, don't decode.
            let mut longer = bytes.clone();
            longer.push(0);
            assert_eq!(decode_crel(&longer, class), None);
            assert_eq!(decode_crel(&bytes[..bytes.len() - 1], class), None);
        }
    }
}

#[test]
fn object_files_are_laid_out_and_images_refused() {
    let mut o = object(Class::Elf64, Endian::Little, 62);
    let bytes = o.write().unwrap();
    let file = ObjectFile::parse(&bytes).unwrap();
    assert_eq!(file.machine(), turbonop_elf::Machine::X86_64);
    // Allocated sections from OBJECT_BASE in order, each at its
    // alignment; the others at 0.
    let addresses = file.section_addresses();
    let mut next = OBJECT_BASE;
    for s in file.sections() {
        let want = if s.is_alloc() && s.kind != SectionType::NULL {
            let at = next.next_multiple_of(s.addralign.max(1));
            next = at + s.size;
            at
        } else {
            0
        };
        assert_eq!(addresses[s.index], want, "{:?}", s.name);
    }
    // A symbol in a section is at its section's address plus its value;
    // a special index's is its value.
    let symbols = file.symbols();
    let global = symbols.iter().find(|s| s.name == b"global").unwrap();
    assert_eq!(
        file.symbol_address(global, &addresses),
        addresses[global.shndx as usize] + global.value
    );
    let common = symbols.iter().find(|s| s.name == b"common").unwrap();
    assert_eq!(file.symbol_address(common, &addresses), common.value);
    // An image is not an object.
    o.header.kind = turbonop_elf::FileType::Executable;
    o.forget_layout();
    let image = o.write().unwrap();
    assert!(turbonop_elf::Elf::parse(&image).is_ok());
    assert_eq!(
        ObjectFile::parse(&image).unwrap_err().kind,
        turbonop_core::ErrorKind::Unsupported
    );
    assert_eq!(
        turbonop_elf::file_kind(&image),
        Some(turbonop_elf::FileType::Executable)
    );
}

//! The inputs the tests link: objects and libraries made here.

use std::path::Path;

use crate::common::{at_rva, directory, n32, u16_at, u32_at};

/// A symbol of a made object: its name, and its section (1-based; 0 is
/// undefined).
pub struct Sym(pub &'static str, pub i16);

/// An x64 object of one `.text` section (`text`, its relocations: offset,
/// symbol index, type) and `syms`, all external.
pub fn object(text: &[u8], relocations: &[(u32, u32, u16)], syms: &[Sym]) -> Vec<u8> {
    let syms: Vec<Typed<'_>> = syms
        .iter()
        .map(|&Sym(name, section)| Typed {
            name,
            section,
            value: 0,
            ty: if section > 0 { 0x20 } else { 0 },
            class: 2,
        })
        .collect();
    object_typed(text, relocations, &syms)
}

/// A symbol of a made object, in full: its name, section (1-based; 0
/// undefined, -1 absolute), value, type (0x20 a function) and storage
/// class (2 external, 3 static).
#[derive(Clone, Copy)]
pub struct Typed<'a> {
    pub name: &'a str,
    pub section: i16,
    pub value: u32,
    pub ty: u16,
    pub class: u8,
}

/// An x64 object of one `.text` section (`text`, its relocations: offset,
/// symbol index, type) and `syms`.
pub fn object_typed(text: &[u8], relocations: &[(u32, u32, u16)], syms: &[Typed<'_>]) -> Vec<u8> {
    let mut strings = Vec::new();
    let mut records = Vec::new();
    for &Typed {
        name,
        section,
        value,
        ty,
        class,
    } in syms
    {
        let n = name.as_bytes();
        if n.len() <= 8 {
            let mut short = [0u8; 8];
            short[..n.len()].copy_from_slice(n);
            records.extend_from_slice(&short);
        } else {
            records.extend_from_slice(&[0; 4]);
            records.extend_from_slice(&(4 + n32(strings.len())).to_le_bytes());
            strings.extend_from_slice(n);
            strings.push(0);
        }
        records.extend_from_slice(&value.to_le_bytes());
        records.extend_from_slice(&section.to_le_bytes());
        records.extend_from_slice(&ty.to_le_bytes());
        records.push(class);
        records.push(0);
    }
    let text_at = 20 + 40;
    let relocations_at = text_at + text.len();
    let symbols_at = relocations_at + 10 * relocations.len();
    let mut o = Vec::new();
    o.extend_from_slice(&0x8664u16.to_le_bytes());
    o.extend_from_slice(&1u16.to_le_bytes());
    o.extend_from_slice(&0u32.to_le_bytes());
    o.extend_from_slice(&n32(symbols_at).to_le_bytes());
    o.extend_from_slice(&n32(syms.len()).to_le_bytes());
    o.extend_from_slice(&[0; 4]);
    o.extend_from_slice(b".text\0\0\0");
    for v in [
        0u32,
        0,
        n32(text.len()),
        n32(text_at),
        if relocations.is_empty() {
            0
        } else {
            n32(relocations_at)
        },
        0,
    ] {
        o.extend_from_slice(&v.to_le_bytes());
    }
    o.extend_from_slice(&u16::try_from(relocations.len()).unwrap().to_le_bytes());
    o.extend_from_slice(&0u16.to_le_bytes());
    o.extend_from_slice(&0x6050_0020u32.to_le_bytes());
    o.extend_from_slice(text);
    for &(at, symbol, kind) in relocations {
        o.extend_from_slice(&at.to_le_bytes());
        o.extend_from_slice(&symbol.to_le_bytes());
        o.extend_from_slice(&kind.to_le_bytes());
    }
    o.extend_from_slice(&records);
    o.extend_from_slice(&(4 + n32(strings.len())).to_le_bytes());
    o.extend_from_slice(&strings);
    o
}

/// An object that defines `name` (a `ret`).
pub fn defining(name: &'static str) -> Vec<u8> {
    object(&[0xC3], &[], &[Sym(name, 1)])
}

/// An archive of `members` (short names, each defining the names given),
/// with both linker members.
pub fn archive<Bytes: AsRef<[u8]>>(members: &[(&str, Bytes, &[&str])]) -> Vec<u8> {
    archive_with(&[], members)
}

/// [`archive`], with `tables` between its linker members and its files.
pub fn archive_with<Bytes: AsRef<[u8]>>(
    tables: &[(&str, &[u8])],
    members: &[(&str, Bytes, &[&str])],
) -> Vec<u8> {
    let header = |name: &str, size: usize| {
        format!("{name:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`\n", 0, 0, 0, 644).into_bytes()
    };
    let symbols: Vec<(usize, &str)> = members
        .iter()
        .enumerate()
        .flat_map(|(i, (_, _, names))| names.iter().map(move |n| (i, *n)))
        .collect();
    let names_size: usize = symbols.iter().map(|(_, n)| n.len() + 1).sum();
    let first_size = 4 + 4 * symbols.len() + names_size;
    let second_size = 4 + 4 * members.len() + 4 + 2 * symbols.len() + names_size;
    let pad = |n: usize| n + (n & 1);
    let mut at = 8 + 60 + pad(first_size) + 60 + pad(second_size);
    at += (tables.iter().map(|(_, data)| 60 + pad(data.len()))).sum::<usize>();
    let mut offsets = Vec::new();
    for (_, data, _) in members {
        offsets.push(n32(at));
        at += 60 + pad(data.as_ref().len());
    }
    let mut a = b"!<arch>\n".to_vec();
    a.extend(header("/", first_size));
    a.extend_from_slice(&n32(symbols.len()).to_be_bytes());
    for (i, _) in &symbols {
        a.extend_from_slice(&offsets[*i].to_be_bytes());
    }
    for (_, n) in &symbols {
        a.extend_from_slice(n.as_bytes());
        a.push(0);
    }
    if a.len() % 2 == 1 {
        a.push(b'\n');
    }
    let mut sorted = symbols.clone();
    sorted.sort_by(|x, y| x.1.cmp(y.1));
    a.extend(header("/", second_size));
    a.extend_from_slice(&n32(members.len()).to_le_bytes());
    for o in &offsets {
        a.extend_from_slice(&o.to_le_bytes());
    }
    a.extend_from_slice(&n32(sorted.len()).to_le_bytes());
    for (i, _) in &sorted {
        a.extend_from_slice(&(u16::try_from(*i).unwrap() + 1).to_le_bytes());
    }
    for (_, n) in &sorted {
        a.extend_from_slice(n.as_bytes());
        a.push(0);
    }
    if a.len() % 2 == 1 {
        a.push(b'\n');
    }
    let tables = (tables.iter()).map(|&(name, data)| (name.to_owned(), data));
    let files = members
        .iter()
        .map(|(name, data, _)| (format!("{name}/"), data.as_ref()));
    for (name, data) in tables.chain(files) {
        a.extend(header(&name, data.len()));
        a.extend_from_slice(data);
        if a.len() % 2 == 1 {
            a.push(b'\n');
        }
    }
    a
}

/// An x64 import object (the short form): `symbol` from `dll`, by name, of
/// code, with `hint`.
pub fn import(dll: &str, symbol: &str, hint: u16) -> Vec<u8> {
    import_for(0x8664, dll, symbol, hint)
}

/// [`import`], for `machine` (x86's `symbol` decorated, its name
/// undecorated).
pub fn import_for(machine: u16, dll: &str, symbol: &str, hint: u16) -> Vec<u8> {
    let name_type: u16 = if machine == 0x14C { 3 } else { 1 };
    let mut names = symbol.as_bytes().to_vec();
    names.push(0);
    names.extend_from_slice(dll.as_bytes());
    names.push(0);
    let mut o = Vec::new();
    o.extend_from_slice(&0u16.to_le_bytes());
    o.extend_from_slice(&0xFFFFu16.to_le_bytes());
    o.extend_from_slice(&0u16.to_le_bytes()); // version
    o.extend_from_slice(&machine.to_le_bytes());
    o.extend_from_slice(&0u32.to_le_bytes()); // time stamp
    o.extend_from_slice(&n32(names.len()).to_le_bytes());
    o.extend_from_slice(&hint.to_le_bytes());
    o.extend_from_slice(&(name_type << 2).to_le_bytes()); // code, by name
    o.extend_from_slice(&names);
    o
}

/// Where the 4-byte displacement at `at` in `code` (at `rva`) leads.
pub fn rel32(code: &[u8], rva: u32, at: usize) -> u32 {
    let disp = i32::from_le_bytes(code[at..at + 4].try_into().unwrap());
    let end = i64::from(rva) + i64::from(n32(at)) + 4;
    u32::try_from(end + i64::from(disp)).unwrap()
}

/// `main` calls `f` and `g` through their `__imp_` slots (as dllimport code
/// does), from `x.dll`, delay-loaded; delay.lib has a stand-in
/// `__delayLoadHelper2`.
pub fn delay_inputs(dir: &Path) {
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
    let helper = archive(&[(
        "helper.obj",
        defining("__delayLoadHelper2"),
        &["__delayLoadHelper2"],
    )]);
    std::fs::write(dir.join("delay.lib"), helper).unwrap();
}

/// An object whose `main` calls each of `names` through its `__imp_` slot,
/// in order.
pub fn calling(names: &[String]) -> Vec<u8> {
    let mut text = Vec::new();
    let mut relocations = Vec::new();
    let mut syms = vec![Sym("main", 1)];
    for (i, n) in names.iter().enumerate() {
        text.extend_from_slice(&[0xFF, 0x15, 0, 0, 0, 0]);
        relocations.push((n32(6 * i + 2), n32(i + 1), 4u16));
        syms.push(Sym(String::leak(format!("__imp_{n}")), 0));
    }
    text.push(0xC3);
    object(&text, &relocations, &syms)
}

/// An associative section (to section `with`).
pub fn associative(name: &'static str, characteristics: u32, data: &[u8], with: u16) -> Section {
    Section {
        name,
        characteristics,
        data: data.to_vec(),
        relocations: Vec::new(),
        comdat: Some((5, with)),
    }
}

/// A section of a made object: its name, characteristics, contents,
/// relocations (offset, symbol index, type), and for a COMDAT its
/// selection and (if associative) the 1-based section it goes with.
pub struct Section {
    pub name: &'static str,
    pub characteristics: u32,
    pub data: Vec<u8>,
    pub relocations: Vec<(u32, u32, u16)>,
    pub comdat: Option<(u8, u16)>,
}

/// Code (`.text$mn`), a COMDAT (selection any) if `comdat`.
pub fn code(data: &[u8], relocations: &[(u32, u32, u16)], comdat: bool) -> Section {
    Section {
        name: ".text$mn",
        characteristics: 0x6050_0020,
        data: data.to_vec(),
        relocations: relocations.to_vec(),
        comdat: comdat.then_some((2, 0)),
    }
}

/// A symbol of a made object: name, value, section (1-based; 0
/// undefined), type, storage class.
pub struct Symbol(pub &'static str, pub u32, pub i16, pub u16, pub u8);

/// An x64 object of `sections` and `symbols`. Each section has its symbol
/// (with its auxiliary record) first, so `symbols[k]` is symbol
/// `2 * sections.len() + k`.
pub fn coff(sections: &[Section], symbols: &[Symbol]) -> Vec<u8> {
    coff_for(0x8664, sections, symbols)
}

/// [`coff`], for `machine` (0xAA64: ARM64).
pub fn coff_for(machine: u16, sections: &[Section], symbols: &[Symbol]) -> Vec<u8> {
    let mut strings = Vec::new();
    let mut name8 = |n: &str| -> [u8; 8] {
        let n = n.as_bytes();
        let mut r = [0u8; 8];
        if n.len() <= 8 {
            r[..n.len()].copy_from_slice(n);
        } else {
            r[4..].copy_from_slice(&(4 + n32(strings.len())).to_le_bytes());
            strings.extend_from_slice(n);
            strings.push(0);
        }
        r
    };
    let mut records = Vec::new();
    for (i, sec) in sections.iter().enumerate() {
        records.extend_from_slice(&name8(sec.name));
        records.extend_from_slice(&0u32.to_le_bytes());
        records.extend_from_slice(&(i16::try_from(i).unwrap() + 1).to_le_bytes());
        records.extend_from_slice(&[0, 0, 3, 1]);
        let (selection, with) = sec.comdat.unwrap_or((0, 0));
        records.extend_from_slice(&n32(sec.data.len()).to_le_bytes());
        records.extend_from_slice(&u16::try_from(sec.relocations.len()).unwrap().to_le_bytes());
        records.extend_from_slice(&[0; 6]); // line numbers, checksum
        records.extend_from_slice(&with.to_le_bytes());
        records.extend_from_slice(&[selection, 0, 0, 0]);
    }
    for Symbol(name, value, section, ty, class) in symbols {
        records.extend_from_slice(&name8(name));
        records.extend_from_slice(&value.to_le_bytes());
        records.extend_from_slice(&section.to_le_bytes());
        records.extend_from_slice(&ty.to_le_bytes());
        records.extend_from_slice(&[*class, 0]);
    }
    let mut headers = Vec::new();
    let mut body = Vec::new();
    let start = 20 + 40 * sections.len();
    for sec in sections {
        let data_at = start + body.len();
        body.extend_from_slice(&sec.data);
        let relocations_at = start + body.len();
        for &(at, symbol, kind) in &sec.relocations {
            body.extend_from_slice(&at.to_le_bytes());
            body.extend_from_slice(&symbol.to_le_bytes());
            body.extend_from_slice(&kind.to_le_bytes());
        }
        // (A name longer than 8 bytes: `/` and its offset in the string
        // table, in decimal.)
        let long;
        let short = if sec.name.len() <= 8 {
            sec.name.as_bytes()
        } else {
            long = format!("/{}", 4 + strings.len());
            strings.extend_from_slice(sec.name.as_bytes());
            strings.push(0);
            long.as_bytes()
        };
        let mut n = [0u8; 8];
        n[..short.len()].copy_from_slice(short);
        headers.extend_from_slice(&n);
        let relocated = if sec.relocations.is_empty() {
            0
        } else {
            n32(relocations_at)
        };
        for v in [0, 0, n32(sec.data.len()), n32(data_at), relocated, 0] {
            headers.extend_from_slice(&v.to_le_bytes());
        }
        headers.extend_from_slice(&u16::try_from(sec.relocations.len()).unwrap().to_le_bytes());
        headers.extend_from_slice(&0u16.to_le_bytes());
        let comdat = if sec.comdat.is_some() { 0x1000 } else { 0 };
        headers.extend_from_slice(&(sec.characteristics | comdat).to_le_bytes());
    }
    let mut o = Vec::new();
    o.extend_from_slice(&machine.to_le_bytes());
    o.extend_from_slice(&u16::try_from(sections.len()).unwrap().to_le_bytes());
    o.extend_from_slice(&0u32.to_le_bytes());
    o.extend_from_slice(&n32(start + body.len()).to_le_bytes());
    o.extend_from_slice(&n32(2 * sections.len() + symbols.len()).to_le_bytes());
    o.extend_from_slice(&[0; 4]);
    o.extend(headers);
    o.extend(body);
    o.extend(records);
    o.extend_from_slice(&(4 + n32(strings.len())).to_le_bytes());
    o.extend(strings);
    o
}

/// An x64 object defining `name` (a `ret`, in `.text`) with `directives`
/// in its `.drectve`.
pub fn with_directives(name: &'static str, directives: &str) -> Vec<u8> {
    let text = [0xC3u8];
    let drectve = directives.as_bytes();
    let text_at = 20 + 2 * 40;
    let drectve_at = text_at + text.len();
    let symbols_at = drectve_at + drectve.len();
    let mut o = Vec::new();
    o.extend_from_slice(&0x8664u16.to_le_bytes());
    o.extend_from_slice(&2u16.to_le_bytes());
    o.extend_from_slice(&0u32.to_le_bytes());
    o.extend_from_slice(&n32(symbols_at).to_le_bytes());
    o.extend_from_slice(&1u32.to_le_bytes());
    o.extend_from_slice(&[0; 4]);
    for (sec, at, size, chars) in [
        (b".text\0\0\0", text_at, text.len(), 0x6050_0020u32),
        (b".drectve", drectve_at, drectve.len(), 0x0010_0A00),
    ] {
        o.extend_from_slice(sec);
        for v in [0u32, 0, n32(size), n32(at), 0, 0] {
            o.extend_from_slice(&v.to_le_bytes());
        }
        o.extend_from_slice(&[0; 4]);
        o.extend_from_slice(&chars.to_le_bytes());
    }
    o.extend_from_slice(&text);
    o.extend_from_slice(drectve);
    let mut short = [0u8; 8];
    short[..name.len()].copy_from_slice(name.as_bytes());
    o.extend_from_slice(&short);
    o.extend_from_slice(&0u32.to_le_bytes());
    o.extend_from_slice(&1i16.to_le_bytes());
    o.extend_from_slice(&0x20u16.to_le_bytes());
    o.push(2);
    o.push(0);
    o.extend_from_slice(&4u32.to_le_bytes());
    o
}

/// An object of `.r` (read-only data), `.u` (uninitialized data), `.w`
/// (writable data), `main` (`.text$mn`) and `PAGE` (code of its own), in
/// that order, as cl.exe orders an object's sections.
pub fn sections_object() -> Vec<u8> {
    let data = |name, characteristics, byte| Section {
        name,
        characteristics,
        data: vec![byte, 0, 0, 0],
        relocations: Vec::new(),
        comdat: None,
    };
    coff(
        &[
            data(".r", 0x4030_0040, 1),
            data(".u", 0xC030_0080, 0),
            data(".w", 0xC030_0040, 3),
            code(&[0xC3], &[], false),
            Section {
                name: "PAGE",
                characteristics: 0x6050_0020,
                data: vec![0xC3],
                relocations: Vec::new(),
                comdat: None,
            },
        ],
        &[
            Symbol("main", 0, 4, 0x20, 2),
            Symbol("paged", 0, 5, 0x20, 2),
        ],
    )
}

/// ARM64 code (`.text$mn`, 16-byte aligned) of `words` (instructions).
pub fn arm64_code(words: &[u32], relocations: &[(u32, u32, u16)]) -> Section {
    Section {
        name: ".text$mn",
        characteristics: 0x6050_0020,
        data: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
        relocations: relocations.to_vec(),
        comdat: None,
    }
}

/// `object` ([`coff`]'s) with its first sections' definitions' checksums.
pub fn with_checksums(mut object: Vec<u8>, checksums: &[u32]) -> Vec<u8> {
    let symbols = u32_at(&object, 8) as usize;
    for (i, checksum) in checksums.iter().enumerate() {
        // (Each section's symbol, then its definition: two records.)
        let at = symbols + 18 * (2 * i + 1) + 8;
        object[at..at + 4].copy_from_slice(&checksum.to_le_bytes());
    }
    object
}

/// x86 data (`.data`, read-write) of `data`, aligned to `align` (a power
/// of two).
pub fn x86_data(data: &[u8], align: u32, relocations: &[(u32, u32, u16)]) -> Section {
    Section {
        name: ".data",
        characteristics: 0xC000_0040 | ((align.trailing_zeros() + 1) << 20),
        data: data.to_vec(),
        relocations: relocations.to_vec(),
        comdat: None,
    }
}

/// `@feat.00` (absolute) of `flags`: 1, compatible with `/SAFESEH`.
pub fn feat(flags: u32) -> Symbol {
    Symbol("@feat.00", flags, -1, 0, 3)
}

/// An object of `main` and `dropped` ([`typed_procedures`]), `int ()` and
/// `float ()`.
pub fn procedures_with_types() -> Vec<u8> {
    typed_procedures([("main", 0x74), ("dropped", 0x40)])
}

/// An object of two functions (COMDATs, unreferenced), each given by its
/// name and the simple type it returns, with its symbols (`.debug$S`,
/// associative: an `S_GPROC32` naming its type) and the types (`.debug$T`:
/// an empty argument list, then the two functions').
pub fn typed_procedures(procedures: [(&'static str, u32); 2]) -> Vec<u8> {
    let [(first, first_returns), (second, second_returns)] = procedures;
    let symbols = |name: &str, ty: u32| {
        let mut body = Vec::new();
        for v in [0u32, 0, 0, 1, 0, 1, ty, 0] {
            body.extend_from_slice(&v.to_le_bytes());
        }
        body.extend_from_slice(&[0, 0, 0]);
        body.extend_from_slice(name.as_bytes());
        body.push(0);
        let mut records = Vec::new();
        records.extend_from_slice(&u16::try_from(2 + body.len()).unwrap().to_le_bytes());
        records.extend_from_slice(&0x1110u16.to_le_bytes()); // S_GPROC32
        records.extend(body);
        records.extend_from_slice(&[2, 0, 6, 0]); // S_END
        let mut d = 4u32.to_le_bytes().to_vec();
        d.extend_from_slice(&0xF1u32.to_le_bytes());
        d.extend_from_slice(&n32(records.len()).to_le_bytes());
        d.extend(records);
        while !d.len().is_multiple_of(4) {
            d.push(0);
        }
        d
    };
    let mut types = 4u32.to_le_bytes().to_vec();
    types.extend_from_slice(&[6, 0, 0x01, 0x12, 0, 0, 0, 0]); // LF_ARGLIST ()
    for ret in [first_returns, second_returns] {
        types.extend_from_slice(&[14, 0, 0x08, 0x10]); // LF_PROCEDURE
        types.extend_from_slice(&ret.to_le_bytes());
        types.extend_from_slice(&[0, 0, 0, 0]);
        types.extend_from_slice(&0x1000u32.to_le_bytes());
    }
    let debug = |data: Vec<u8>, with: u16, symbol: u32| Section {
        name: ".debug$S",
        characteristics: 0x4210_0040,
        data,
        // (The procedure's offset and section: SECREL, SECTION.)
        relocations: vec![(44, symbol, 0x0B), (48, symbol, 0x0A)],
        comdat: Some((5, with)),
    };
    let sections = [
        code(&[0xC3], &[], true),
        code(&[0x90, 0xC3], &[], true),
        debug(symbols(first, 0x1001), 1, 10),
        debug(symbols(second, 0x1002), 2, 11),
        Section {
            name: ".debug$T",
            characteristics: 0x4210_0040,
            data: types,
            relocations: Vec::new(),
            comdat: None,
        },
    ];
    coff(
        &sections,
        &[Symbol(first, 0, 1, 0x20, 2), Symbol(second, 0, 2, 0x20, 2)],
    )
}

/// A thin library (as `llvm-lib /llvmlibthin` writes one: `!<thin>`, a GNU
/// index of big-endian header offsets, a `//` table of the names, then a
/// header for each member, its file's size and no data) of `members`, each
/// a file's name against the library's directory and the names it
/// defines; the files are `dir`'s.
pub fn thin_archive(dir: &Path, at: &str, members: &[(&str, &[&str])]) -> Vec<u8> {
    let base = dir.join(at);
    let base = base.parent().unwrap();
    let header = |name: &str, fields: [&str; 4], size: usize| {
        let [date, uid, gid, mode] = fields;
        format!("{name:<16}{date:<12}{uid:<6}{gid:<6}{mode:<8}{size:<10}`\n").into_bytes()
    };
    let pad = |n: usize| n + (n & 1);
    let symbols: Vec<(usize, &str)> = members
        .iter()
        .enumerate()
        .flat_map(|(i, (_, names))| names.iter().map(move |n| (i, *n)))
        .collect();
    let index_size =
        4 + 4 * symbols.len() + symbols.iter().map(|(_, n)| n.len() + 1).sum::<usize>();
    let mut table = String::new();
    let mut names = Vec::new();
    for (file, _) in members {
        names.push(format!("/{}", table.len()));
        table.push_str(file);
        table.push_str("/\n");
    }
    let first = 8 + 60 + pad(index_size) + 60 + pad(table.len());
    let offsets: Vec<u32> = (0..members.len()).map(|i| n32(first + 60 * i)).collect();
    let mut a = b"!<thin>\n".to_vec();
    a.extend(header("/", ["0", "0", "0", "0"], index_size));
    a.extend_from_slice(&n32(symbols.len()).to_be_bytes());
    for (i, _) in &symbols {
        a.extend_from_slice(&offsets[*i].to_be_bytes());
    }
    for (_, n) in &symbols {
        a.extend_from_slice(n.as_bytes());
        a.push(0);
    }
    if a.len() % 2 == 1 {
        a.push(b'\n');
    }
    a.extend(header("//", ["", "", "", ""], table.len()));
    a.extend_from_slice(table.as_bytes());
    if a.len() % 2 == 1 {
        a.push(b'\n');
    }
    for ((file, _), name) in members.iter().zip(&names) {
        let size = std::fs::metadata(base.join(file)).unwrap().len();
        a.extend(header(
            name,
            ["0", "0", "0", "644"],
            usize::try_from(size).unwrap(),
        ));
    }
    a
}

/// An object whose `main` calls `alias`, a weak external (`search` its
/// characteristics) whose default is `target`, which the object defines.
pub fn weak_alias(search: u32) -> Vec<u8> {
    let function = |name, value| Typed {
        name,
        section: 1,
        value,
        ty: 0x20,
        class: 2,
    };
    let weak = Typed {
        name: "alias",
        section: 0,
        value: 0,
        ty: 0,
        class: 105,
    };
    let mut o = object_typed(
        &[0xE8, 0, 0, 0, 0, 0xC3, 0xC3],
        &[(1, 2, 4)],
        &[function("main", 0), function("target", 5), weak],
    );
    // `alias`'s auxiliary record: the default's index, the characteristics.
    let symbols_at = usize::try_from(u32::from_le_bytes(o[8..12].try_into().unwrap())).unwrap();
    o[symbols_at + 2 * 18 + 17] = 1;
    o[12..16].copy_from_slice(&4u32.to_le_bytes());
    let mut aux = [0u8; 18];
    aux[..4].copy_from_slice(&1u32.to_le_bytes());
    aux[4..8].copy_from_slice(&search.to_le_bytes());
    let strings_at = symbols_at + 3 * 18;
    o.splice(strings_at..strings_at, aux);
    o
}

/// Code that takes the address of each of `names`, named `start`.
pub fn taking(names: &[&'static str]) -> Vec<u8> {
    let mut text = Vec::new();
    let mut relocations = Vec::new();
    for i in 0..names.len() {
        relocations.push((n32(text.len()) + 3, n32(i), 4));
        text.extend_from_slice(&[0x48, 0x8D, 0x05, 0, 0, 0, 0]);
    }
    text.push(0xC3);
    let syms: Vec<Sym> = names
        .iter()
        .map(|&n| Sym(n, 0))
        .chain([Sym("start", 1)])
        .collect();
    object(&text, &relocations, &syms)
}

/// A `.debug$S` section of `subsections` (kind, contents), associative to
/// section `with` (1-based) of its object; `relocations` by offset in it.
pub fn debug_s(
    subsections: &[(u32, Vec<u8>)],
    with: u16,
    relocations: &[(u32, u32, u16)],
) -> Section {
    let mut data = 4u32.to_le_bytes().to_vec();
    for (kind, contents) in subsections {
        data.extend_from_slice(&kind.to_le_bytes());
        data.extend_from_slice(&n32(contents.len()).to_le_bytes());
        data.extend_from_slice(contents);
        data.resize(data.len().next_multiple_of(4), 0);
    }
    Section {
        name: ".debug$S",
        characteristics: 0x4210_0040,
        data,
        relocations: relocations.to_vec(),
        comdat: Some((5, with)),
    }
}

/// An object of `main`: `code_byte`, then a `ret`.
pub fn main_returning(code_byte: u8) -> Vec<u8> {
    coff(
        &[code(&[code_byte, 0xC3], &[], false)],
        &[Symbol("main", 0, 1, 0x20, 2)],
    )
}

/// The source links of the PDB at `path`: the streams `sourcelink$1` and
/// so on, as many as there are.
pub fn source_links(path: &Path) -> Vec<Vec<u8>> {
    let data = std::fs::read(path).unwrap();
    let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
    (1..)
        .map_while(|i| pdb.info().named_stream(&format!("sourcelink${i}")))
        .map(|s| pdb.msf().stream(s).unwrap().to_vec())
        .collect()
}

/// A section `name` of eight bytes holding the address of symbol `symbol`.
pub fn pointer_section(name: &'static str, characteristics: u32, symbol: u32) -> Section {
    Section {
        name,
        characteristics,
        data: vec![0; 8],
        relocations: vec![(0, symbol, 1)], // ADDR64
        comdat: None,
    }
}

/// The RVAs of the image's base relocations that aren't padding.
pub fn relocated(image: &[u8]) -> Vec<u32> {
    let (at, size) = directory(image, 5);
    if size == 0 {
        return Vec::new();
    }
    let mut rest = at_rva(image, at, size as usize);
    let mut sites = Vec::new();
    while !rest.is_empty() {
        let (page, n) = (u32_at(rest, 0), u32_at(rest, 4) as usize);
        for k in (8..n).step_by(2) {
            let entry = u16_at(rest, k);
            if entry >> 12 != 0 {
                sites.push(page + u32::from(entry & 0xFFF));
            }
        }
        rest = &rest[n..];
    }
    sites
}

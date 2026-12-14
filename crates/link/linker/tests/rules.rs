//! link.exe's rules that turbonop-link follows, each checked on a small link of
//! objects (and libraries) made here: what link.exe 14.52 does with the same
//! inputs, found by experiment, is what each test expects.

use turbonop_global_alloc as _;

use std::path::{Path, PathBuf};

use turbonop_linker::{args, config, link};

/// A symbol of a made object: its name, and its section (1-based; 0 is
/// undefined).
struct Sym(&'static str, i16);

/// An x64 object of one `.text` section (`text`, its relocations: offset,
/// symbol index, type) and `syms`, all external.
fn object(text: &[u8], relocations: &[(u32, u32, u16)], syms: &[Sym]) -> Vec<u8> {
    let syms: Vec<Typed> = syms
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
struct Typed {
    name: &'static str,
    section: i16,
    value: u32,
    ty: u16,
    class: u8,
}

/// An x64 object of one `.text` section (`text`, its relocations: offset,
/// symbol index, type) and `syms`.
fn object_typed(text: &[u8], relocations: &[(u32, u32, u16)], syms: &[Typed]) -> Vec<u8> {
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
fn defining(name: &'static str) -> Vec<u8> {
    object(&[0xC3], &[], &[Sym(name, 1)])
}

/// An archive of `members` (short names, each defining the names given),
/// with both linker members.
fn archive(members: &[(&str, Vec<u8>, &[&str])]) -> Vec<u8> {
    archive_with(&[], members)
}

/// [`archive`], with `tables` between its linker members and its files.
fn archive_with(tables: &[(&str, &[u8])], members: &[(&str, Vec<u8>, &[&str])]) -> Vec<u8> {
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
        at += 60 + pad(data.len());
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
        .map(|(name, data, _)| (format!("{name}/"), &data[..]));
    for (name, data) in tables.chain(files) {
        a.extend(header(&name, data.len()));
        a.extend_from_slice(data);
        if a.len() % 2 == 1 {
            a.push(b'\n');
        }
    }
    a
}

/// A scratch directory of its own for test `name`.
fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("turbonop-link-rules-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The command line's name for file `name` in `dir`: a relative path (an
/// absolute one starting with `/` would be an option).
fn input(dir: &Path, name: &str) -> String {
    let cwd = std::env::current_dir().unwrap();
    let path = dir.join(name);
    // Up from the current directory to what it shares with the path, then
    // down (on Windows, another drive: the path itself, which has no `/`).
    let (mut up, mut rest) = (PathBuf::new(), path.as_path());
    for a in cwd.ancestors() {
        if let Ok(r) = path.strip_prefix(a) {
            rest = r;
            break;
        }
        up.push("..");
    }
    up.join(rest).display().to_string()
}

/// Links `words` (a command line) in `dir`: the image's bytes, or the
/// errors' codes.
fn run(dir: &Path, words: &[&str]) -> Result<Vec<u8>, Vec<u32>> {
    let argv = words.iter().map(|w| {
        if w.starts_with('/') {
            (*w).to_owned()
        } else {
            input(dir, w)
        }
    });
    let words = args::command_line(argv, None, None, &|p| std::fs::read(p)).unwrap();
    let mut diags = Vec::new();
    let mut config = config::parse(&words, &mut diags);
    let out = dir.join("out.img");
    config.out = Some(out.clone());
    let outcome = link::link(config);
    let errors: Vec<u32> = outcome
        .diagnostics
        .iter()
        .filter(|d| !d.warning)
        .map(|d| d.code)
        .collect();
    if !errors.is_empty() || !outcome.written {
        return Err(errors);
    }
    Ok(std::fs::read(out).unwrap())
}

fn n32(v: usize) -> u32 {
    u32::try_from(v).unwrap()
}

fn u16_at(d: &[u8], o: usize) -> u16 {
    turbonop_core::u16_le_at(d, o).unwrap()
}

fn u32_at(d: &[u8], o: usize) -> u32 {
    turbonop_core::u32_le_at(d, o).unwrap()
}

/// The image's sections: (name, virtual size, RVA, raw size, file offset).
fn sections(d: &[u8]) -> Vec<(String, u32, u32, u32, u32)> {
    let pe = u32_at(d, 0x3C) as usize;
    let n = u16_at(d, pe + 6) as usize;
    let at = pe + 24 + u16_at(d, pe + 20) as usize;
    (0..n)
        .map(|i| {
            let h = at + 40 * i;
            let name = String::from_utf8_lossy(&d[h..h + 8])
                .trim_end_matches('\0')
                .to_owned();
            (
                name,
                u32_at(d, h + 8),
                u32_at(d, h + 12),
                u32_at(d, h + 16),
                u32_at(d, h + 20),
            )
        })
        .collect()
}

/// The bytes at `rva`.
fn at_rva(d: &[u8], rva: u32, n: usize) -> &[u8] {
    let (_, _, va, _, ptr) = sections(d)
        .into_iter()
        .find(|s| s.2 <= rva && rva < s.2 + s.1)
        .expect("a section holds it");
    let o = (ptr + rva - va) as usize;
    &d[o..o + n]
}

fn optional_header(d: &[u8]) -> usize {
    u32_at(d, 0x3C) as usize + 24
}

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

/// An x64 import object (the short form): `symbol` from `dll`, by name, of
/// code, with `hint`.
fn import(dll: &str, symbol: &str, hint: u16) -> Vec<u8> {
    import_for(0x8664, dll, symbol, hint)
}

/// [`import`], for `machine` (x86's `symbol` decorated, its name
/// undecorated).
fn import_for(machine: u16, dll: &str, symbol: &str, hint: u16) -> Vec<u8> {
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

/// Links `words` in `dir`: the image (or the errors' codes), and the
/// warnings' codes.
fn run_with_warnings(dir: &Path, words: &[&str]) -> (Result<Vec<u8>, Vec<u32>>, Vec<u32>) {
    let argv = words.iter().map(|w| {
        if w.starts_with('/') {
            (*w).to_owned()
        } else {
            input(dir, w)
        }
    });
    let words = args::command_line(argv, None, None, &|p| std::fs::read(p)).unwrap();
    let mut diags = Vec::new();
    let mut config = config::parse(&words, &mut diags);
    let out = dir.join("out.img");
    config.out = Some(out.clone());
    let outcome = link::link(config);
    let codes = |warning: bool| -> Vec<u32> {
        outcome
            .diagnostics
            .iter()
            .filter(|d| d.warning == warning)
            .map(|d| d.code)
            .collect()
    };
    let (errors, warnings) = (codes(false), codes(true));
    if !errors.is_empty() || !outcome.written {
        return (Err(errors), warnings);
    }
    (Ok(std::fs::read(out).unwrap()), warnings)
}

/// Data directory `i`: (RVA, size).
fn directory(d: &[u8], i: usize) -> (u32, u32) {
    let header = optional_header(d);
    // (PE32's, x86's, are 16 bytes before PE32+'s.)
    let directories = if u16_at(d, header) == 0x10B { 96 } else { 112 };
    let at = header + directories + 8 * i;
    (u32_at(d, at), u32_at(d, at + 4))
}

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

/// Where the 4-byte displacement at `at` in `code` (at `rva`) leads.
fn rel32(code: &[u8], rva: u32, at: usize) -> u32 {
    let disp = i32::from_le_bytes(code[at..at + 4].try_into().unwrap());
    let end = i64::from(rva) + i64::from(n32(at)) + 4;
    u32::try_from(end + i64::from(disp)).unwrap()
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

/// `main` calls `f` and `g` through their `__imp_` slots (as dllimport code
/// does), from `x.dll`, delay-loaded; delay.lib has a stand-in
/// `__delayLoadHelper2`.
fn delay_inputs(dir: &Path) {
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
    assert_eq!(&code[..0x36], &turbonop_linker::layout::TAIL_MERGE[..0x36]);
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

/// The DBI's optional debug stream `slot` of the PDB at `path` (2 the
/// fixups, 7 the unwind data's copy, 8 the function table's).
fn debug_stream(path: &Path, slot: usize) -> Option<Vec<u8>> {
    let data = std::fs::read(path).unwrap();
    let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
    let index = pdb.dbi().unwrap().debug_stream(slot)?;
    Some(pdb.msf().stream(index).unwrap().to_vec())
}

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

/// An object whose `main` calls each of `names` through its `__imp_` slot,
/// in order.
fn calling(names: &[String]) -> Vec<u8> {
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
    // One DLL: the five orders of docs/turbonop-link.md, then 7, 8 and 20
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

/// An x64 object: `main` (`lea rax, [x]` for each of `names`, then `ret`),
/// and per name a COMDAT (any) 8-byte `.rdata` section, `name` its symbol,
/// holding `main`'s address: pairs of identical data, told apart by name.
fn data_pairs(names: &[&str]) -> Vec<u8> {
    let count = 1 + names.len();
    let main = n32(2 * count); // after the section symbols and their aux
    let mut strings: Vec<u8> = Vec::new();
    let mut name8 = |n: &str| -> [u8; 8] {
        let mut r = [0u8; 8];
        if n.len() <= 8 {
            r[..n.len()].copy_from_slice(n.as_bytes());
        } else {
            r[4..].copy_from_slice(&(4 + n32(strings.len())).to_le_bytes());
            strings.extend_from_slice(n.as_bytes());
            strings.push(0);
        }
        r
    };
    let mut text = Vec::new();
    let mut text_relocations = Vec::new();
    for i in 0..names.len() {
        text.extend_from_slice(&[0x48, 0x8D, 0x05, 0, 0, 0, 0]);
        text_relocations.push((n32(7 * i + 3), main + 1 + n32(i), 4u16));
    }
    text.push(0xC3);
    // (name, characteristics, contents, relocations, COMDAT selection)
    let mut sections = vec![(b".text$mn", 0x6050_0020u32, text, text_relocations, 0u8)];
    for _ in names {
        sections.push((
            b".rdata\0\0",
            0x4040_1040,
            vec![0; 8],
            vec![(0, main, 1)],
            2,
        ));
    }
    let mut records = Vec::new();
    for (k, (name, _, data, relocations, selection)) in sections.iter().enumerate() {
        records.extend_from_slice(&name8(
            std::str::from_utf8(&name[..])
                .unwrap()
                .trim_end_matches('\0'),
        ));
        records.extend_from_slice(&0u32.to_le_bytes());
        records.extend_from_slice(&i16::try_from(k + 1).unwrap().to_le_bytes());
        records.extend_from_slice(&[0, 0, 3, 1]);
        records.extend_from_slice(&n32(data.len()).to_le_bytes());
        records.extend_from_slice(&u16::try_from(relocations.len()).unwrap().to_le_bytes());
        records.extend_from_slice(&[0; 8]);
        records.push(*selection);
        records.extend_from_slice(&[0; 3]);
    }
    let symbol_names: Vec<&str> = std::iter::once("main")
        .chain(names.iter().copied())
        .collect();
    for (k, n) in symbol_names.iter().enumerate() {
        records.extend_from_slice(&name8(n));
        records.extend_from_slice(&0u32.to_le_bytes());
        records.extend_from_slice(&i16::try_from(k + 1).unwrap().to_le_bytes());
        records.extend_from_slice(&[0, 0, 2, 0]);
    }
    let headers = 20 + 40 * count;
    let mut body = Vec::new();
    let mut section_headers = Vec::new();
    for (name, chars, data, relocations, _) in &sections {
        let data_at = headers + body.len();
        body.extend_from_slice(data);
        let relocations_at = headers + body.len();
        for (at, symbol, kind) in relocations {
            body.extend_from_slice(&at.to_le_bytes());
            body.extend_from_slice(&symbol.to_le_bytes());
            body.extend_from_slice(&kind.to_le_bytes());
        }
        section_headers.extend_from_slice(&name[..]);
        for v in [0, 0, n32(data.len()), n32(data_at), n32(relocations_at), 0] {
            section_headers.extend_from_slice(&v.to_le_bytes());
        }
        section_headers.extend_from_slice(&u16::try_from(relocations.len()).unwrap().to_le_bytes());
        section_headers.extend_from_slice(&0u16.to_le_bytes());
        section_headers.extend_from_slice(&chars.to_le_bytes());
    }
    let mut o = Vec::new();
    o.extend_from_slice(&0x8664u16.to_le_bytes());
    o.extend_from_slice(&u16::try_from(count).unwrap().to_le_bytes());
    o.extend_from_slice(&0u32.to_le_bytes());
    o.extend_from_slice(&n32(headers + body.len()).to_le_bytes());
    o.extend_from_slice(&(main + n32(symbol_names.len())).to_le_bytes());
    o.extend_from_slice(&[0; 4]);
    o.extend_from_slice(&section_headers);
    o.extend_from_slice(&body);
    o.extend_from_slice(&records);
    o.extend_from_slice(&(4 + n32(strings.len())).to_le_bytes());
    o.extend_from_slice(&strings);
    o
}

/// /OPT:ICF folds identical vtables (`??_7`), and no other read-only data,
/// however identical: not vbtables (`??_8`), RTTI (`??_R`), or constants.
#[test]
fn only_vtables_fold_among_data() {
    let dir = scratch("icf-data");
    let names = [
        "??_7A@@6B@",
        "??_7B@@6B@",
        "??_8A@@7B@",
        "??_8B@@7B@",
        "??_R4A@@6B@",
        "??_R4B@@6B@",
        "?x@@3QBHB",
        "?y@@3QBHB",
    ];
    std::fs::write(dir.join("d.obj"), data_pairs(&names)).unwrap();
    let image = run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/OPT:REF,ICF",
            "d.obj",
        ],
    )
    .expect("links");
    let code = at_rva(&image, 0x1000, 7 * names.len());
    let at: Vec<u32> = (0..names.len())
        .map(|i| rel32(code, 0x1000, 7 * i + 3))
        .collect();
    assert_eq!(at[0], at[1], "the vtables fold");
    for pair in at[2..].chunks(2) {
        assert_ne!(pair[0], pair[1], "the rest don't");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// /OPT:ICF compares a function's calls to itself as any other call, by
/// what they fold to: `a` and `b`, the same bytes, each calling `a` then
/// `b` (`a` itself first, `b` itself second), fold. (LLVM's traceBitCast
/// and traceGEP in clang, with and without /DEBUG.)
#[test]
fn calls_to_itself_fold_by_class() {
    let dir = scratch("icf-self");
    let calls = [0xE8, 0, 0, 0, 0, 0xE8, 0, 0, 0, 0, 0xC3];
    // (Symbols 6, 7, 8: main, a, b.)
    let both = [(1, 7, 4), (6, 8, 4)];
    let sections = [
        code(&calls, &both, false),
        code(&calls, &both, true),
        code(&calls, &both, true),
    ];
    let symbols = [
        Symbol("main", 0, 1, 0x20, 2),
        Symbol("a", 0, 2, 0x20, 2),
        Symbol("b", 0, 3, 0x20, 2),
    ];
    std::fs::write(dir.join("o.obj"), coff(&sections, &symbols)).unwrap();
    let image = run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/OPT:REF,ICF",
            "o.obj",
        ],
    )
    .expect("links");
    let code = at_rva(&image, 0x1000, 11).to_vec();
    assert_eq!(
        rel32(&code, 0x1000, 1),
        rel32(&code, 0x1000, 6),
        "a and b fold"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Links `objects` (each a file name and its contents; the first's first
/// section `main`, calling `a` at 1 and `b` at 6) with /OPT:REF,ICF and
/// `options`: whether `a` and `b` folded.
fn a_and_b_fold(name: &str, objects: &[(&str, Vec<u8>)], options: &[&str]) -> bool {
    let dir = scratch(name);
    let mut words = vec![
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/OPT:REF,ICF",
    ];
    words.extend_from_slice(options);
    for (file, contents) in objects {
        std::fs::write(dir.join(file), contents).unwrap();
        words.push(file);
    }
    let image = run(&dir, &words).expect("links");
    let code = at_rva(&image, 0x1000, 10).to_vec();
    let _ = std::fs::remove_dir_all(&dir);
    rel32(&code, 0x1000, 1) == rel32(&code, 0x1000, 6)
}

/// `main`, calling symbols `a` and `b` (symbol indices).
fn calls_a_and_b(a: u32, b: u32) -> Section {
    code(
        &[0xE8, 0, 0, 0, 0, 0xE8, 0, 0, 0, 0, 0xC3],
        &[(1, a, 4), (6, b, 4)],
        false,
    )
}

/// An associative section (to section `with`).
fn associative(name: &'static str, characteristics: u32, data: &[u8], with: u16) -> Section {
    Section {
        name,
        characteristics,
        data: data.to_vec(),
        relocations: Vec::new(),
        comdat: Some((5, with)),
    }
}

/// Under /DEBUG, /OPT:ICF folds only functions with as many associative
/// debug sections (`.debug$S`, `.debug$T`, `.debug$F`), whatever is in
/// them: link.exe keeps std's `Error::provide`, a `ret` with a `.debug$S`,
/// apart from the allocator shim's `ret`, which has none. Without /DEBUG
/// they don't count.
#[test]
fn under_debug_functions_fold_only_with_as_many_debug_sections() {
    const DEBUG: u32 = 0x4210_0040;
    let symbols = [
        Symbol("main", 0, 1, 0x20, 2),
        Symbol("a", 0, 2, 0x20, 2),
        Symbol("b", 0, 3, 0x20, 2),
    ];
    // (a with `a_debug` debug sections, b with `b_debug` named `b_name`,
    // of `b_size` bytes.)
    let object = |a_debug: usize, b_debug: usize, b_name: &'static str, b_size: usize| {
        let n = 3 + a_debug + b_debug;
        let first = 2 * u32::try_from(n).unwrap();
        let mut sections = vec![
            calls_a_and_b(first + 1, first + 2),
            code(&[0xC3], &[], true),
            code(&[0xC3], &[], true),
        ];
        for _ in 0..a_debug {
            sections.push(associative(".debug$S", DEBUG, &[4, 0, 0, 0], 2));
        }
        for _ in 0..b_debug {
            let mut data = vec![0; b_size];
            data[0] = 4;
            sections.push(associative(b_name, DEBUG, &data, 3));
        }
        vec![("o.obj", coff(&sections, &symbols))]
    };
    let debug = ["/DEBUG"];
    assert!(
        !a_and_b_fold("icf-debug-1", &object(1, 0, ".debug$S", 4), &debug),
        "one with debug information, one without: apart"
    );
    assert!(
        a_and_b_fold("icf-debug-2", &object(1, 0, ".debug$S", 4), &[]),
        "but without /DEBUG, they fold"
    );
    assert!(
        a_and_b_fold("icf-debug-3", &object(1, 1, ".debug$S", 8), &debug),
        "one each, different contents: fold"
    );
    assert!(
        a_and_b_fold("icf-debug-4", &object(1, 1, ".debug$T", 4), &debug),
        "a .debug$T counts as a .debug$S does"
    );
    assert!(
        !a_and_b_fold("icf-debug-5", &object(1, 2, ".debug$S", 4), &debug),
        "one against two: apart"
    );
}

/// /OPT:ICF compares relocations by the type of the symbol the referring
/// object names: a call through a function symbol (type 0x20) and a call
/// through a symbol of no type stay apart, though both name the same
/// function. (std's drop glue for `ThreadInit` calls its own
/// `Arc<Inner>::drop_slow`; procupine's copy calls it as rustc writes an
/// undefined symbol, of no type.)
#[test]
fn calls_differ_by_the_symbol_type_the_caller_names() {
    // o.obj: main, a (calling c), c; p.obj: b (calling c, undefined, of
    // type `ty`).
    let call = [0xE8, 0, 0, 0, 0, 0xC3];
    let o = coff(
        &[
            calls_a_and_b(7, 8),
            code(&call, &[(1, 9, 4)], true),
            code(&[0xC3, 0xCC], &[], true),
        ],
        &[
            Symbol("main", 0, 1, 0x20, 2),
            Symbol("a", 0, 2, 0x20, 2),
            Symbol("b", 0, 0, 0x20, 2),
            Symbol("c", 0, 3, 0x20, 2),
        ],
    );
    let p = |ty: u16| {
        coff(
            &[code(&call, &[(1, 3, 4)], true)],
            &[Symbol("b", 0, 1, 0x20, 2), Symbol("c", 0, 0, ty, 2)],
        )
    };
    assert!(
        a_and_b_fold(
            "icf-type-1",
            &[("o.obj", o.clone()), ("p.obj", p(0x20))],
            &[]
        ),
        "both through function symbols: fold"
    );
    assert!(
        !a_and_b_fold("icf-type-2", &[("o.obj", o), ("p.obj", p(0))], &[]),
        "one through a function symbol, one through a symbol of no type: apart"
    );
}

/// /OPT:ICF never folds a function with an associative section other than
/// code, unwind data (`.xdata`, `.pdata`), debug information and a C++ EH
/// `FuncInfo` (read-only data defining a `$cppxdata$` symbol; or a `??_7`
/// one): two identical functions each with an identical associative
/// `.rdata` that defines no symbol (LLVM's jump tables: rustc's
/// `decode_error_kind`) or one named otherwise stay apart, and so do ones
/// with writable data; with `.xdata` instead, or with the `.rdata`
/// defining `$cppxdata$`, they fold.
#[test]
fn functions_with_associative_data_fold_only_with_a_funcinfo() {
    let object = |name: &'static str, characteristics: u32, label: Option<&'static str>| {
        let mut symbols = vec![
            Symbol("main", 0, 1, 0x20, 2),
            Symbol("a", 0, 2, 0x20, 2),
            Symbol("b", 0, 3, 0x20, 2),
        ];
        if let Some(label) = label {
            symbols.push(Symbol(&label[..label.len() - 1], 0, 4, 0, 3));
            symbols.push(Symbol(label, 0, 5, 0, 3));
        }
        coff(
            &[
                calls_a_and_b(11, 12),
                code(&[0xC3], &[], true),
                code(&[0xC3], &[], true),
                associative(name, characteristics, &[1, 2, 3, 4], 2),
                associative(name, characteristics, &[1, 2, 3, 4], 3),
            ],
            &symbols,
        )
    };
    let cases = [
        (".rdata", 0x4030_0040, None, false, "with .rdata: apart"),
        (
            ".rdata",
            0x4030_0040,
            Some("$ip2state$bb"),
            false,
            "with .rdata defining another name: apart",
        ),
        (".data", 0xC030_0040, None, false, "with .data: apart"),
        (
            ".rdata",
            0x4030_0040,
            Some("$cppxdata$bb"),
            true,
            "with .rdata defining $cppxdata$: fold",
        ),
        (".xdata", 0x4030_0040, None, true, "with .xdata: fold"),
    ];
    for (i, (name, characteristics, label, folds, what)) in cases.into_iter().enumerate() {
        assert_eq!(
            a_and_b_fold(
                &format!("icf-assoc-{i}"),
                &[("o.obj", object(name, characteristics, label))],
                &[]
            ),
            folds,
            "{what}"
        );
    }
}

/// The thread-local template's first group (.tls) starts at the
/// template's largest alignment: merged into .rdata after an 8-byte
/// .rtc$IAA, the 8-byte .tls (aligned on 8) starts on 16 for its .tls$
/// (aligned on 16), and the .rtc$IAA group takes the 8 bytes between.
/// (/Z7 clang's `_tls_start` after `.rtc$TZZ`, under /DEBUG.)
#[test]
fn the_tls_template_starts_at_its_alignment() {
    let dir = scratch("tls-align");
    let lea = [0x48, 0x8D, 0x05, 0, 0, 0, 0];
    let code_bytes: Vec<u8> = lea.iter().copied().cycle().take(21).chain([0xC3]).collect();
    let data = |name: &'static str, characteristics: u32, byte: u8, n: usize| Section {
        name,
        characteristics,
        data: vec![byte; n],
        relocations: Vec::new(),
        comdat: None,
    };
    // (Symbols 8 to 11: main, r, t, u.)
    let sections = [
        code(&code_bytes, &[(3, 9, 4), (10, 10, 4), (17, 11, 4)], false),
        data(".rtc$IAA", 0x4040_0040, 0x11, 8),
        data(".tls", 0xC040_0040, 0x22, 8),
        data(".tls$", 0xC050_0040, 0x33, 16),
    ];
    let symbols = [
        Symbol("main", 0, 1, 0x20, 2),
        Symbol("r", 0, 2, 0, 2),
        Symbol("t", 0, 3, 0, 2),
        Symbol("u", 0, 4, 0, 2),
    ];
    std::fs::write(dir.join("t.obj"), coff(&sections, &symbols)).unwrap();
    let image = run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/MERGE:.rtc=.rdata",
            "t.obj",
        ],
    )
    .expect("links");
    let code = at_rva(&image, 0x1000, 21).to_vec();
    // link.exe 14.52: .rtc$IAA at 0x20C0 (16 bytes), .tls at 0x20D0, .tls$
    // at 0x20E0.
    assert_eq!(
        [
            rel32(&code, 0x1000, 3),
            rel32(&code, 0x1000, 10),
            rel32(&code, 0x1000, 17)
        ],
        [0x20C0, 0x20D0, 0x20E0]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// link.exe's manifest for `words`' options (an EXE's).
fn manifest_for(words: &[&str]) -> String {
    let args = args::command_line(words.iter().map(|w| (*w).to_owned()), None, None, &|p| {
        std::fs::read(p)
    })
    .unwrap();
    let mut diags = Vec::new();
    let config = config::parse(&args, &mut diags);
    String::from_utf8(turbonop_linker::manifest::xml(&config)).unwrap()
}

/// The default manifest's lines, as link.exe writes them (CRLF).
const MANIFEST_HEAD: &str = "<?xml version='1.0' encoding='UTF-8' standalone='yes'?>\r\n\
<assembly xmlns='urn:schemas-microsoft-com:asm.v1' manifestVersion='1.0'>\r\n";
const MANIFEST_UAC: &str = "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\">\r\n\
\x20   <security>\r\n\
\x20     <requestedPrivileges>\r\n\
\x20       <requestedExecutionLevel level='asInvoker' uiAccess='false' />\r\n\
\x20     </requestedPrivileges>\r\n\
\x20   </security>\r\n\
\x20 </trustInfo>\r\n";

/// The manifest's XML, as link.exe writes it: the UAC section (the
/// default, `/MANIFESTUAC`'s fragment, or none), then each dependency once.
#[test]
fn the_manifest_is_link_exes_xml() {
    let end = "</assembly>\r\n";
    assert_eq!(
        manifest_for(&["/MANIFEST"]),
        format!("{MANIFEST_HEAD}{MANIFEST_UAC}{end}")
    );
    assert_eq!(
        manifest_for(&["/MANIFEST", "/MANIFESTUAC"]),
        format!("{MANIFEST_HEAD}{MANIFEST_UAC}{end}")
    );
    assert_eq!(
        manifest_for(&["/MANIFEST", "/MANIFESTUAC:NO"]),
        format!("{MANIFEST_HEAD}{end}")
    );
    let admin = manifest_for(&[
        "/MANIFEST",
        "/MANIFESTUAC:level='requireAdministrator' uiAccess='true'",
    ]);
    assert!(admin.contains(
        "        <requestedExecutionLevel level='requireAdministrator' uiAccess='true' />\r\n"
    ));
    let dep = "/MANIFESTDEPENDENCY:type='win32' name='A.B' version='1.0.0.0'";
    let deps = manifest_for(&[
        "/MANIFEST",
        dep,
        "/MANIFESTDEPENDENCY:type='win32' name='C.D'",
        dep,
    ]);
    let block = |id: &str| {
        format!(
            "  <dependency>\r\n    <dependentAssembly>\r\n      <assemblyIdentity {id} />\r\n    </dependentAssembly>\r\n  </dependency>\r\n"
        )
    };
    assert_eq!(
        deps,
        format!(
            "{MANIFEST_HEAD}{MANIFEST_UAC}{}{}{end}",
            block("type='win32' name='A.B' version='1.0.0.0'"),
            block("type='win32' name='C.D'")
        ),
        "each dependency once, in order"
    );
}

/// The resources of an image: (type, name, language, data).
fn resources_of(d: &[u8]) -> Vec<(u32, u32, u32, Vec<u8>)> {
    let (base, _) = directory(d, 2);
    let mut out = Vec::new();
    let table = |o: u32| -> Vec<(u32, u32)> {
        let h = at_rva(d, base + o, 16);
        let n = u32::from(u16_at(h, 12)) + u32::from(u16_at(h, 14));
        let entries = at_rva(d, base + o + 16, 8 * n as usize);
        (0..n as usize)
            .map(|k| (u32_at(entries, 8 * k), u32_at(entries, 8 * k + 4)))
            .collect()
    };
    for (ty, o) in table(0) {
        for (name, o2) in table(o & 0x7FFF_FFFF) {
            for (lang, leaf) in table(o2 & 0x7FFF_FFFF) {
                let e = at_rva(d, base + leaf, 16);
                let (rva, size) = (u32_at(e, 0), u32_at(e, 4));
                out.push((ty, name, lang, at_rva(d, rva, size as usize).to_vec()));
            }
        }
    }
    out
}

/// `/MANIFEST:EMBED`: the manifest is the image's RT_MANIFEST (ID 1 for an
/// EXE, 2 for a DLL, or `ID=`'s), language 1033; `/MANIFEST` writes it
/// beside the image; a dependency alone asks for it beside the image too,
/// and `/MANIFEST:NO` for none; `/MANIFESTINPUT` without `/MANIFEST:EMBED`
/// is LNK1220.
#[test]
fn the_manifest_is_where_link_exe_puts_it() {
    let dir = scratch("manifest");
    std::fs::write(dir.join("main.obj"), defining("main")).unwrap();
    let base = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "main.obj",
    ];
    let link = |extra: &[&str]| run(&dir, &[&base[..], extra].concat());
    let xml = format!("{MANIFEST_HEAD}{MANIFEST_UAC}</assembly>\r\n").into_bytes();
    let image = link(&["/MANIFEST:EMBED"]).expect("links");
    assert_eq!(resources_of(&image), [(24, 1, 1033, xml.clone())]);
    assert!(!dir.join("out.img.manifest").exists());
    let image = link(&["/MANIFEST:EMBED,ID=5"]).expect("links");
    assert_eq!(resources_of(&image)[0].1, 5);
    let image = link(&["/MANIFEST:EMBED", "/DLL", "/NOENTRY"]).expect("links");
    assert_eq!(resources_of(&image)[0].1, 2, "a DLL's is 2");
    link(&["/MANIFEST"]).expect("links");
    assert_eq!(std::fs::read(dir.join("out.img.manifest")).unwrap(), xml);
    std::fs::remove_file(dir.join("out.img.manifest")).unwrap();
    let dep = "/MANIFESTDEPENDENCY:type='win32' name='A.B'";
    link(&[dep]).expect("links");
    assert!(
        dir.join("out.img.manifest").exists(),
        "a dependency asks for one"
    );
    std::fs::remove_file(dir.join("out.img.manifest")).unwrap();
    link(&[dep, "/MANIFEST:NO"]).expect("links");
    assert!(!dir.join("out.img.manifest").exists());
    assert_eq!(
        link(&["/MANIFEST", "/MANIFESTINPUT:x.manifest"]),
        Err(vec![1220])
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/MAP` writes link.exe's map (CRLF lines): the image's name, its time
/// stamp, its preferred load address, the groups (an empty `.edata` among
/// them), the publics by address (link.exe's 29 absolutes first, each
/// function marked `f`, each with its object), `__volatile_metadata`, the
/// entry point, and the statics.
#[test]
fn the_map_is_link_exes() {
    let dir = scratch("map");
    std::fs::write(dir.join("main.obj"), defining("main")).unwrap();
    std::fs::write(dir.join("other.obj"), defining("other")).unwrap();
    let map = dir.join("out.map");
    run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            &format!("/MAP:{}", input(&dir, "out.map")),
            "main.obj",
            "other.obj",
        ],
    )
    .expect("links");
    let text = String::from_utf8(std::fs::read(&map).unwrap()).unwrap();
    assert!(
        text.ends_with("\r\n") && !text.replace("\r\n", "").contains('\n'),
        "CRLF lines"
    );
    let lines: Vec<&str> = text.split("\r\n").collect();
    assert_eq!(lines[0], " out");
    assert!(lines[2].starts_with(" Timestamp is "), "{}", lines[2]);
    assert_eq!(lines[4], " Preferred load address is 0000000140000000");
    assert_eq!(
        lines[6],
        " Start         Length     Name                   Class"
    );
    assert_eq!(
        lines[7],
        " 0001:00000000 00000011H .text                   CODE"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with(" 0002:") && l.contains(" 00000000H .edata ")),
        "the empty .edata group"
    );
    let publics = lines
        .iter()
        .position(|l| l.contains("Publics by Value"))
        .expect("the publics");
    assert_eq!(
        lines[publics],
        "  Address         Publics by Value              Rva+Base               Lib:Object"
    );
    assert_eq!(
        lines[publics + 2],
        " 0000:00000000       __AbsoluteZero             0000000000000000     <absolute>"
    );
    let absolutes = lines.iter().filter(|l| l.ends_with("<absolute>")).count();
    assert_eq!(absolutes, 29);
    assert!(lines.contains(
        &" 0001:00000000       main                       0000000140001000 f   main.obj"
    ));
    assert!(lines.contains(
        &" 0001:00000010       other                      0000000140001010 f   other.obj"
    ));
    assert!(
        lines
            .iter()
            .any(|l| l.contains(" __volatile_metadata ") && l.ends_with("<linker-defined>")),
        "__volatile_metadata"
    );
    let entry = lines
        .iter()
        .position(|l| l.starts_with(" entry point at"))
        .expect("the entry point");
    assert_eq!(lines[entry], " entry point at        0001:00000000");
    assert_eq!(lines[entry + 2], " Static symbols");
    // And hexcavator reads it.
    let parsed = turbonop_linkmap::parse(&text);
    assert_eq!(parsed.module, "out");
    assert_eq!(parsed.load_address, Some(0x1_4000_0000));
    assert_eq!(parsed.entry_point, Some((1, 0)));
    assert!(
        parsed
            .groups
            .iter()
            .any(|g| g.name == ".text" && g.length == 0x11)
    );
    let main = parsed
        .symbols
        .iter()
        .find(|s| s.name == "main")
        .expect("main");
    assert_eq!(
        (main.va, main.function, main.is_static),
        (0x1_4000_1000, true, false)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The map's publics of other kinds (common data, an absolute symbol, an
/// alternate name's, an import's thunk and address and its DLL's tables'),
/// and `/MAPINFO:EXPORTS`' exports, by ordinal, with the names they're
/// exported by: link.exe 14.52's lines for these objects.
#[test]
fn the_map_lists_every_kind_of_symbol_and_the_exports() {
    let dir = scratch("map-kinds");
    // (`call f`; `call [__imp_g]`; `lea rax, other`; `lea rax, room`.)
    let text = [
        0xE8, 0, 0, 0, 0, 0xFF, 0x15, 0, 0, 0, 0, 0x48, 0x8D, 0x05, 0, 0, 0, 0, 0x48, 0x8D, 0x05,
        0, 0, 0, 0, 0xC3,
    ];
    let main = coff(
        &[code(
            &text,
            &[(1, 3, 4), (7, 4, 4), (14, 5, 4), (21, 6, 4)],
            false,
        )],
        &[
            Symbol("main", 0, 1, 0x20, 2),
            Symbol("f", 0, 0, 0x20, 2),
            Symbol("__imp_g", 0, 0, 0, 2),
            Symbol("other", 0, 0, 0x20, 2),
            Symbol("room", 24, 0, 0, 2),
            Symbol("fixed", 0x1234, -1, 0, 2),
        ],
    );
    std::fs::write(dir.join("main.obj"), main).unwrap();
    // (The import library of a DLL of `f` and `g`, the linker's own: its
    // descriptors too.)
    let functions = [code(&[0xC3], &[], false), code(&[0x90, 0xC3], &[], false)];
    let exported = [Symbol("f", 0, 1, 0x20, 2), Symbol("g", 0, 2, 0x20, 2)];
    std::fs::write(dir.join("x.obj"), coff(&functions, &exported)).unwrap();
    let library = format!("/IMPLIB:{}", input(&dir, "x.lib"));
    let words = [
        "/NODEFAULTLIB",
        "/DLL",
        "/NOENTRY",
        "/EXPORT:f",
        "/EXPORT:g",
    ];
    run(&dir, &[&words[..], &[&library, "x.obj"]].concat()).expect("links");
    run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/DLL",
            "/NOENTRY",
            "/OPT:NOREF",
            "/NOIMPLIB",
            "/ALTERNATENAME:other=main",
            "/EXPORT:main,@7",
            "/EXPORT:public=main",
            "/EXPORT:room,@3,NONAME,DATA",
            "/MAPINFO:EXPORTS",
            "/MAP",
            "main.obj",
            "x.lib",
        ],
    )
    .expect("links");
    let map = std::fs::read_to_string(dir.join("out.map")).unwrap();
    let absolute = map.find(" 0000:00001234 ").expect("the absolute symbol");
    let listed: Vec<&str> = map[absolute..].lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(
        listed,
        [
            " 0000:00001234       fixed                      0000000000001234     <absolute>",
            " 0001:00000000       main                       0000000180001000 f   main.obj",
            " 0001:00000000       other                      0000000180001000 f   main.obj",
            " 0001:0000001a       f                          000000018000101a f   x:out.img",
            " 0001:00000020       g                          0000000180001020 f   x:out.img",
            " 0002:00000000       __imp_g                    0000000180002000     x:out.img",
            " 0002:00000008       __imp_f                    0000000180002008     x:out.img",
            " 0002:00000010       \\177out_NULL_THUNK_DATA    0000000180002010     x:out.img",
            " 0002:0000009c       __volatile_metadata        000000018000209c     <linker-defined>",
            " 0002:00000190       __IMPORT_DESCRIPTOR_out    0000000180002190     x:out.img",
            " 0002:000001a4       __NULL_IMPORT_DESCRIPTOR   00000001800021a4     x:out.img",
            " 0003:00000000       room                       0000000180003000     <common>",
            " entry point at        0000:00000000",
            " Static symbols",
            " 0000:00000000       .debug$S                   0000000180000000     out.exp",
            " 0000:00000000       .debug$S                   0000000180000000     x:out.img",
            " 0000:00000000       .debug$S                   0000000180000000     x:out.img",
            " 0002:00000040       .edata                     0000000180002040     out.exp",
            " 0002:00000068       rgpv                       0000000180002068     out.exp",
            " 0002:0000007c       rgszName                   000000018000207c     out.exp",
            " 0002:00000084       rgwOrd                     0000000180002084     out.exp",
            " 0002:00000088       szName                     0000000180002088     out.exp",
            " 0002:00000090       $N00007                    0000000180002090     out.exp",
            " 0002:00000095       $N00004                    0000000180002095     out.exp",
            " 0002:000001d8       .idata$6                   00000001800021d8     x:out.img",
            " Exports",
            "  ordinal    name",
            "        3    room",
            "        4    main",
            "               exported name: public",
            "        7    main",
        ]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The map's statics: each import member loaded has a `.debug$S` static
/// (link.exe makes one for the member it expands), listed at the image's
/// base in section 0 (with /DEBUG at minus the image's size, else at 0);
/// with /DEBUG or /OPT:NOREF (under /OPT:REF without /DEBUG, none).
#[test]
fn the_map_lists_each_imports_debug_s() {
    let dir = scratch("map-imports");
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
    // (Listed with /OPT:NOREF or /DEBUG; not under /OPT:REF without it.)
    let lines = |opt: &str| {
        let image = run(
            &dir,
            &[
                "/NODEFAULTLIB",
                "/ENTRY:main",
                "/SUBSYSTEM:CONSOLE",
                opt,
                &format!("/MAP:{}", input(&dir, "out.map")),
                "main.obj",
                "x.lib",
            ],
        )
        .expect("links");
        let size = u32_at(&image, optional_header(&image) + 56);
        let text = String::from_utf8(std::fs::read(dir.join("out.map")).unwrap()).unwrap();
        // (Without /DEBUG, at 0; with it, back from the image's end.)
        let offset = if opt == "/DEBUG" {
            0u32.wrapping_sub(size)
        } else {
            0
        };
        let expected = format!(
            " 0000:{offset:08x}       .debug$S                   0000000140000000     x:x.dll"
        );
        let statics = text.split("Static symbols").nth(1).unwrap().to_owned();
        statics.lines().filter(|l| *l == expected).count()
    };
    assert_eq!(lines("/OPT:NOREF"), 2);
    assert_eq!(lines("/DEBUG"), 2);
    assert_eq!(lines("/OPT:REF"), 0);
    // A DLL's export object has one too, as an object of the command
    // line's: first at the base. With /NOEXP link.exe's is a temporary file
    // (`lnk{GUID}.tmp`) whose statics it doesn't list but that one.
    let statics = |extra: &str| {
        let mut words = vec![
            "/NODEFAULTLIB",
            "/NOENTRY",
            "/DLL",
            "/DEBUG",
            "/EXPORT:main",
            "main.obj",
            "x.lib",
        ];
        let map = format!("/MAP:{}", input(&dir, "out.map"));
        words.push(&map);
        if !extra.is_empty() {
            words.push(extra);
        }
        let image = run(&dir, &words).expect("links");
        let size = u32_at(&image, optional_header(&image) + 56);
        let text = String::from_utf8(std::fs::read(dir.join("out.map")).unwrap()).unwrap();
        let statics: Vec<String> = text
            .split("Static symbols")
            .nth(1)
            .unwrap()
            .lines()
            .filter(|l| !l.is_empty())
            .map(str::to_owned)
            .collect();
        (statics, 0u32.wrapping_sub(size))
    };
    let (lines, offset) = statics("");
    assert_eq!(
        lines[0],
        format!(" 0000:{offset:08x}       .debug$S                   0000000180000000     out.exp")
    );
    assert!(lines[1].ends_with("x:x.dll"), "{lines:?}");
    assert!(
        lines
            .iter()
            .any(|l| l.contains(" rgpv ") && l.ends_with("out.exp"))
    );
    let (lines, _) = statics("/NOEXP");
    assert!(!lines.iter().any(|l| l.ends_with(".exp")), "{lines:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A DLL's export object (`.exp`, beside its import library) is link.exe's:
/// an x64 object stamped 0xFFFFFFFF of `.edata` (the export directory, its
/// addresses left to relocations), `.debug$S` (the object's name, the
/// linker, its environment, and an `S_EXPORT` per export), and `.drectve`
/// (with a `.def` file's `LIBRARY`: `/DLL /OUT:` its DLL); its symbols
/// `@comp.id`, `@feat.00`, the two sections', the directory's parts, then
/// the exports' (undefined). Without a `.def` file, no `.drectve`; with
/// `/NOIMPLIB`, still an export object; none with `/NOEXP`.
#[test]
fn the_export_object_is_link_exes() {
    let dir = scratch("exp");
    std::fs::write(dir.join("f.obj"), defining("func")).unwrap();
    std::fs::write(
        dir.join("f.def"),
        "LIBRARY named
EXPORTS
    func
",
    )
    .unwrap();
    let def = format!("/DEF:{}", input(&dir, "f.def"));
    let link = |extra: &[&str]| {
        let mut words = vec!["/NODEFAULTLIB", "/NOENTRY", "/DLL"];
        words.extend_from_slice(extra);
        words.push("f.obj");
        run(&dir, &words).expect("links");
    };
    link(&[&def]);
    let exp = std::fs::read(dir.join("out.exp")).expect("the export object");
    assert!(dir.join("out.lib").exists(), "the import library");
    assert_eq!(u16_at(&exp, 0), 0x8664);
    assert_eq!(u16_at(&exp, 2), 3, "three sections");
    assert_eq!(u32_at(&exp, 4), 0xFFFF_FFFF, "the time stamp");
    let section = |i: usize| {
        let h = 20 + 40 * i;
        let name = String::from_utf8_lossy(&exp[h..h + 8])
            .trim_end_matches('\0')
            .to_owned();
        let (size, at) = (u32_at(&exp, h + 16) as usize, u32_at(&exp, h + 20) as usize);
        (name, u32_at(&exp, h + 36), exp[at..at + size].to_vec())
    };
    let (edata, debug, drectve) = (section(0), section(1), section(2));
    assert_eq!((edata.0.as_str(), edata.1), (".edata", 0x4000_0040));
    assert_eq!((debug.0.as_str(), debug.1), (".debug$S", 0x4210_0040));
    assert_eq!((drectve.0.as_str(), drectve.1), (".drectve", 0x200));
    // The directory: time stamp 0xFFFFFFFF, one function, one name.
    assert_eq!(u32_at(&edata.2, 4), 0xFFFF_FFFF);
    assert_eq!((u32_at(&edata.2, 20), u32_at(&edata.2, 24)), (1, 1));
    assert_eq!(&drectve.2[..3], b"\xEF\xBB\xBF", "a byte order mark");
    assert_eq!(&drectve.2[3..], b" /DLL /OUT:named.dll");
    // .debug$S: CodeView 4, then S_OBJNAME naming the object.
    assert_eq!(u32_at(&debug.2, 0), 4);
    assert!(debug.2.windows(7).any(|w| w == b"out.exp"), "S_OBJNAME");
    assert!(
        debug.2.windows(18).any(|w| w == b"Microsoft (R) LINK"),
        "S_COMPILE3"
    );
    assert!(debug.2.windows(5).any(|w| w == b"func\0"), "S_EXPORT");
    // Without a .def file: no .drectve.
    link(&["/EXPORT:func"]);
    let exp = std::fs::read(dir.join("out.exp")).expect("the export object");
    assert_eq!(u16_at(&exp, 2), 2, "two sections");
    // (Its relocations on 2 bytes, after an `.edata` of an odd size.)
    let (size, at, relocations) = (u32_at(&exp, 36), u32_at(&exp, 40), u32_at(&exp, 44));
    assert_eq!((size % 2, relocations), (1, at + size + 1));
    // With /NOIMPLIB, the export object alone; with /NOEXP, none.
    for f in ["out.exp", "out.lib"] {
        std::fs::remove_file(dir.join(f)).unwrap();
    }
    link(&[&def, "/NOIMPLIB"]);
    assert!(
        dir.join("out.exp").exists() && !dir.join("out.lib").exists(),
        "/NOIMPLIB"
    );
    std::fs::remove_file(dir.join("out.exp")).unwrap();
    link(&[&def, "/NOEXP"]);
    assert!(
        !dir.join("out.exp").exists() && dir.join("out.lib").exists(),
        "/NOEXP"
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

/// A section of a made object: its name, characteristics, contents,
/// relocations (offset, symbol index, type), and for a COMDAT its
/// selection and (if associative) the 1-based section it goes with.
struct Section {
    name: &'static str,
    characteristics: u32,
    data: Vec<u8>,
    relocations: Vec<(u32, u32, u16)>,
    comdat: Option<(u8, u16)>,
}

/// Code (`.text$mn`), a COMDAT (selection any) if `comdat`.
fn code(data: &[u8], relocations: &[(u32, u32, u16)], comdat: bool) -> Section {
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
struct Symbol(&'static str, u32, i16, u16, u8);

/// An x64 object of `sections` and `symbols`. Each section has its symbol
/// (with its auxiliary record) first, so `symbols[k]` is symbol
/// `2 * sections.len() + k`.
fn coff(sections: &[Section], symbols: &[Symbol]) -> Vec<u8> {
    coff_for(0x8664, sections, symbols)
}

/// [`coff`], for `machine` (0xAA64: ARM64).
fn coff_for(machine: u16, sections: &[Section], symbols: &[Symbol]) -> Vec<u8> {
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

/// The COFF groups the image's POGO (coffgrp) debug entry lists: (RVA,
/// size, name).
fn coff_groups(image: &[u8]) -> Vec<(u32, u32, String)> {
    let (debug, size) = directory(image, 6);
    let entries = at_rva(image, debug, size as usize).to_vec();
    let mut groups = Vec::new();
    for e in entries.chunks(28) {
        if u32_at(e, 12) != 13 {
            continue;
        }
        let data = at_rva(image, u32_at(e, 20), u32_at(e, 16) as usize).to_vec();
        let mut at = 4;
        while at + 8 <= data.len() {
            let (rva, len) = (u32_at(&data, at), u32_at(&data, at + 4));
            let end = data[at + 8..].iter().position(|&b| b == 0).unwrap() + at + 8;
            groups.push((
                rva,
                len,
                String::from_utf8_lossy(&data[at + 8..end]).into_owned(),
            ));
            at = (end + 1 + 3) & !3;
        }
    }
    groups
}

/// `main` (a function) calling `a`..`f`, each code of its own object
/// (`mov al, n; ret`, or with a byte before it):
/// - a: not a COMDAT, a function;
/// - b: not a COMDAT, a symbol without a type (as an assembler's);
/// - c: a COMDAT without a type;
/// - d: a COMDAT function;
/// - e: a static function at 1, `e` (no type) at 0;
/// - f: `f` (no type) at 0 and a function `ff` at 0 too (padded).
fn padded_inputs(dir: &Path) {
    let calls: Vec<u8> = (0..6)
        .flat_map(|_| [0xE8, 0, 0, 0, 0])
        .chain([0xC3])
        .collect();
    let relocations: Vec<(u32, u32, u16)> = (0..6).map(|k| (1 + 5 * k, 3 + k, 4)).collect();
    let mut symbols = vec![Symbol("main", 0, 1, 0x20, 2)];
    for n in ["a", "b", "c", "d", "e", "f"] {
        symbols.push(Symbol(n, 0, 0, 0, 2));
    }
    std::fs::write(
        dir.join("main.obj"),
        coff(&[code(&calls, &relocations, false)], &symbols),
    )
    .unwrap();
    let one = |name: &str, body: &[u8], comdat: bool, symbols: &[Symbol]| {
        std::fs::write(
            dir.join(format!("{name}.obj")),
            coff(&[code(body, &[], comdat)], symbols),
        )
        .unwrap();
    };
    one("a", &[0xB0, 1, 0xC3], false, &[Symbol("a", 0, 1, 0x20, 2)]);
    one("b", &[0xB0, 2, 0xC3], false, &[Symbol("b", 0, 1, 0, 2)]);
    one("c", &[0xB0, 3, 0xC3], true, &[Symbol("c", 0, 1, 0, 2)]);
    one("d", &[0xB0, 4, 0xC3], true, &[Symbol("d", 0, 1, 0x20, 2)]);
    one(
        "e",
        &[0xB0, 5, 0xC3, 0xC3],
        false,
        &[Symbol("e", 0, 1, 0, 2), Symbol("s", 1, 1, 0x20, 3)],
    );
    one(
        "f",
        &[0xB0, 6, 0xC3],
        false,
        &[Symbol("f", 0, 1, 0, 2), Symbol("ff", 0, 1, 0x20, 2)],
    );
}

/// /FUNCTIONPADMIN: padding (int3) before each piece of code with a
/// function at its start (COMDAT or not: by the symbol's type), then its
/// alignment; none before code an assembler's symbols name. The group
/// starts before the padding. Without a number, x64's is 6 bytes.
#[test]
fn function_padding_is_link_exes() {
    let dir = scratch("padmin");
    padded_inputs(&dir);
    let link = |pad: &str| {
        let mut words = vec![
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            pad,
            "main.obj",
        ];
        words.extend(["a.obj", "b.obj", "c.obj", "d.obj", "e.obj", "f.obj"]);
        run(&dir, &words).expect("links")
    };
    let targets = |image: &[u8], main: u32| {
        let code = at_rva(image, main, 30).to_vec();
        (0..6)
            .map(|k| rel32(&code, main, 1 + 5 * k))
            .collect::<Vec<u32>>()
    };
    let plain = link("/OPT:NOREF");
    assert_eq!(
        targets(&plain, 0x1000),
        [0x1020, 0x1030, 0x1040, 0x1050, 0x1060, 0x1070]
    );
    // main: 16 bytes of padding, then main (31 bytes); a padded (16, then
    // aligned to 16); b, c not; d padded; e not; f padded.
    let sixteen = link("/FUNCTIONPADMIN:16");
    assert_eq!(
        targets(&sixteen, 0x1010),
        [0x1040, 0x1050, 0x1060, 0x1080, 0x1090, 0x10B0]
    );
    assert!(at_rva(&sixteen, 0x1000, 16).iter().all(|&b| b == 0xCC));
    assert!(at_rva(&sixteen, 0x1043, 13).iter().all(|&b| b == 0xCC));
    let groups = coff_groups(&sixteen);
    assert_eq!(
        (groups[0].0, groups[0].1, groups[0].2.as_str()),
        (0x1000, 0xB3, ".text$mn")
    );
    // 6: main on 16 after the padding, a 6 bytes past its end, aligned.
    let six = link("/FUNCTIONPADMIN");
    assert_eq!(
        targets(&six, 0x1010),
        [0x1040, 0x1050, 0x1060, 0x1070, 0x1080, 0x1090]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A DLL's export directory goes after the inputs' groups and before the
/// imports'; link.exe's .rdata$voltmd and .rdata$zzzdbg then go before the
/// first group that sorts after them: a DLL without imports or unwind
/// data has .rdata, .edata, .rdata$voltmd, .rdata$zzzdbg.
#[test]
fn the_export_directory_is_where_link_exe_puts_it() {
    let dir = scratch("edata");
    std::fs::write(dir.join("e.obj"), defining("exported")).unwrap();
    let image = run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/DLL",
            "/NOENTRY",
            "/EXPORT:exported",
            "e.obj",
        ],
    )
    .expect("links");
    let names: Vec<String> = coff_groups(&image).into_iter().map(|g| g.2).collect();
    assert_eq!(
        names,
        [
            ".text",
            ".rdata",
            ".edata",
            ".rdata$voltmd",
            ".rdata$zzzdbg"
        ]
    );
    // With unwind data (.xdata), .edata is after it, and link.exe's own
    // groups before it.
    let xdata = Section {
        name: ".xdata",
        characteristics: 0x4030_0040,
        data: vec![1, 4, 1, 0, 4, 0x42, 0, 0],
        relocations: Vec::new(),
        comdat: None,
    };
    let object = coff(
        &[code(&[0xC3], &[], false), xdata],
        &[Symbol("exported", 0, 1, 0x20, 2)],
    );
    std::fs::write(dir.join("u.obj"), object).unwrap();
    let image = run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/DLL",
            "/NOENTRY",
            "/EXPORT:exported",
            "u.obj",
        ],
    )
    .expect("links");
    let names: Vec<String> = coff_groups(&image).into_iter().map(|g| g.2).collect();
    assert_eq!(
        names,
        [
            ".text$mn",
            ".rdata",
            ".rdata$voltmd",
            ".rdata$zzzdbg",
            ".xdata",
            ".edata"
        ]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `main` calls `f` and `g`, COMDATs, each with unwind data (`.xdata`,
/// associative): the order main, f, g.
fn ordered_inputs(dir: &Path) {
    let xdata = |n: u8, with: u16| Section {
        name: ".xdata",
        characteristics: 0x4030_0040,
        data: vec![1, 4, 1, 0, 4, 0x42, 0, 0, n],
        relocations: Vec::new(),
        comdat: Some((5, with)),
    };
    let sections = [
        code(
            &[0xE8, 0, 0, 0, 0, 0xE8, 0, 0, 0, 0, 0xC3],
            &[(1, 11, 4), (6, 12, 4)],
            true,
        ),
        code(&[0xB0, 1, 0xC3], &[], true),
        xdata(1, 2),
        code(&[0xB0, 2, 0xC3], &[], true),
        xdata(2, 4),
    ];
    let symbols = [
        Symbol("main", 0, 1, 0x20, 2),
        Symbol("f", 0, 2, 0x20, 2),
        Symbol("g", 0, 4, 0x20, 2),
    ];
    std::fs::write(dir.join("o.obj"), coff(&sections, &symbols)).unwrap();
}

/// /ORDER:@file: the functions it names go first in their group, in its
/// order, the rest after them as they were; their associative sections
/// (unwind data) follow them. A name nothing defines is LNK4037.
#[test]
fn order_is_link_exes() {
    let dir = scratch("order");
    ordered_inputs(&dir);
    std::fs::write(dir.join("order.txt"), "g\nnosuchfunction\nf\n").unwrap();
    let order = format!("/ORDER:@{}", input(&dir, "order.txt"));
    let words = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        order.as_str(),
        "o.obj",
    ];
    let (image, warnings) = run_with_warnings(&dir, &words);
    let image = image.expect("links");
    assert_eq!(warnings, [4037]);
    // g, f, main.
    let code = at_rva(&image, 0x1020, 11).to_vec();
    assert_eq!(at_rva(&image, 0x1000, 3), [0xB0, 2, 0xC3]);
    assert_eq!(at_rva(&image, 0x1010, 3), [0xB0, 1, 0xC3]);
    assert_eq!(
        [rel32(&code, 0x1020, 1), rel32(&code, 0x1020, 6)],
        [0x1010, 0x1000]
    );
    // g's unwind data first.
    let groups = coff_groups(&image);
    let xdata = groups
        .iter()
        .find(|g| g.2 == ".xdata")
        .expect("an .xdata group");
    assert_eq!(at_rva(&image, xdata.0 + 8, 1), [2]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// An archive's members: each header and its data.
fn archive_members(d: &[u8]) -> Vec<(&[u8], &[u8])> {
    assert_eq!(&d[..8], b"!<arch>\n");
    let mut out = Vec::new();
    let mut at = 8;
    while at < d.len() {
        let h = &d[at..at + 60];
        let size: usize = std::str::from_utf8(&h[48..58])
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        out.push((h, &d[at + 60..at + 60 + size]));
        at += 60 + size + (size & 1);
    }
    out
}

/// A DLL's import library, as link.exe 14.52 writes it: every member's
/// date -1; the descriptors (each with a `.debug$S` of `S_OBJNAME_ST` and
/// `S_COMPILE2_ST`, and an `@comp.id` for product 0x101), then the short
/// imports in the order of their names (bytes: `B` < `_` < `a`); the first
/// linker member's symbols in the order the exports were given, each
/// member's sorted, and the second linker member's members in that order
/// too; each member's time stamp the first 4 bytes of its SHA-256 (with the
/// stamp 0xFFFFFFFF) with the top two bits set; an export given an ordinal
/// imported by it. And the image's ordinals: the unnumbered exports, by
/// name, take the free ones from the smallest given up.
#[test]
fn the_import_library_is_link_exes() {
    use sha2::Digest;
    let dir = scratch("implib");
    let names = ["zeta", "alpha", "Beta", "_under", "impl1", "impl2", "impl4"];
    let syms: Vec<Sym> = names.iter().map(|&n| Sym(n, 1)).collect();
    std::fs::write(dir.join("f.obj"), object(&[0xC3], &[], &syms)).unwrap();
    let image = run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/NOENTRY",
            "/DLL",
            "/EXPORT:zeta",
            "/EXPORT:x=impl2,@7",
            "/EXPORT:alpha",
            "/EXPORT:Beta",
            "/EXPORT:impl1,DATA",
            "/EXPORT:impl4,@4,NONAME",
            "/EXPORT:_under",
            "f.obj",
        ],
    )
    .expect("links");
    let lib = std::fs::read(dir.join("out.lib")).expect("the import library");
    let members = archive_members(&lib);
    assert_eq!(members.len(), 2 + 3 + 7);
    for (h, _) in &members {
        assert_eq!(&h[16..48], b"-1                      0       ", "the date");
    }
    let stamp = |data: &[u8], at: usize| {
        let mut d = data.to_vec();
        d[at..at + 4].fill(0xFF);
        let h = sha2::Sha256::digest(&d);
        u32::from_le_bytes([h[0], h[1], h[2], h[3]]) | 0xC000_0000
    };
    let section_names = |o: &[u8]| -> Vec<String> {
        (0..usize::from(u16_at(o, 2)))
            .map(|i| {
                String::from_utf8_lossy(&o[20 + 40 * i..28 + 40 * i])
                    .trim_end_matches('\0')
                    .to_owned()
            })
            .collect()
    };
    // The descriptors' objects.
    let wanted: [&[&str]; 3] = [
        &[".debug$S", ".idata$2", ".idata$6"],
        &[".debug$S", ".idata$3"],
        &[".debug$S", ".idata$5", ".idata$4"],
    ];
    let mut want_debug = 2u32.to_le_bytes().to_vec();
    want_debug.extend_from_slice(&[2 + 4 + 1 + 7, 0, 9, 0, 0, 0, 0, 0, 7]);
    want_debug.extend_from_slice(b"out.img");
    want_debug.extend_from_slice(&[39, 0, 0x13, 0x10, 7, 0, 0, 0, 0xD0, 0]);
    want_debug.extend_from_slice(&[0, 0, 0, 0, 0, 0, 14, 0, 52, 0, 0xA5, 0x90, 18]);
    want_debug.extend_from_slice(b"Microsoft (R) LINK");
    for (k, want) in wanted.iter().enumerate() {
        let (h, o) = members[2 + k];
        assert_eq!(&h[..16], b"out.img/        ");
        assert_eq!(section_names(o), *want);
        assert_eq!(u32_at(o, 4), stamp(o, 4), "the time stamp");
        // .debug$S: on 1, discardable, read-only.
        assert_eq!(u32_at(o, 20 + 36), 0x4210_0040);
        let at = u32_at(o, 20 + 20) as usize;
        assert_eq!(&o[at..at + u32_at(o, 20 + 16) as usize], want_debug);
        // The first symbol: @comp.id, absolute.
        let symbols = u32_at(o, 8) as usize;
        assert_eq!(&o[symbols..symbols + 8], b"@comp.id");
        assert_eq!(u32_at(o, symbols + 8), 0x0101_90A5);
        assert_eq!(u16_at(o, symbols + 12), 0xFFFF);
    }
    // The descriptor's .idata$6 has as its relocations' pointer .idata$2's
    // (it has none).
    let d = members[2].1;
    assert_eq!(u16_at(d, 20 + 40 + 32), 3);
    assert_eq!(u32_at(d, 20 + 80 + 24), u32_at(d, 20 + 40 + 24));
    // The imports, by name: (name, hint or ordinal, type: code 0, data 1,
    // and the name type (by name 1, by ordinal 0) << 2).
    let imports: Vec<(&[u8], u16, u16)> = members[5..]
        .iter()
        .map(|(_, o)| {
            assert_eq!(u32_at(o, 8), stamp(o, 8), "the time stamp");
            let name = o[20..].split(|&b| b == 0).next().unwrap();
            (name, u16_at(o, 16), u16_at(o, 18))
        })
        .collect();
    assert_eq!(
        imports,
        [
            (&b"Beta"[..], 0, 4),
            (b"_under", 1, 4),
            (b"alpha", 2, 4),
            (b"impl1", 3, 5),
            (b"impl4", 4, 0),
            (b"x", 7, 0),
            (b"zeta", 5, 4),
        ]
    );
    // Each import member's offset in the file.
    let mut offsets = std::collections::HashMap::new();
    let mut at = 8u32;
    for (_, o) in &members {
        if o.starts_with(&[0, 0, 0xFF, 0xFF]) {
            let name = o[20..].split(|&b| b == 0).next().unwrap();
            offsets.insert(name.to_vec(), at);
        }
        at += 60 + n32(o.len() + (o.len() & 1));
    }
    // The first linker member: symbols as the exports were given, each
    // member's sorted ("Beta" < "__imp_Beta" < "__imp_alpha" < "alpha"),
    // and the offsets of the members where they are.
    let first = members[0].1;
    let count = u32::from_be_bytes(first[..4].try_into().unwrap()) as usize;
    let strings: Vec<&[u8]> = first[4 + 4 * count..]
        .split(|&b| b == 0)
        .take(count)
        .collect();
    assert_eq!(
        strings,
        [
            &b"__IMPORT_DESCRIPTOR_out"[..],
            b"__NULL_IMPORT_DESCRIPTOR",
            b"\x7fout_NULL_THUNK_DATA",
            b"__imp_zeta",
            b"zeta",
            b"__imp_x",
            b"x",
            b"__imp_alpha",
            b"alpha",
            b"Beta",
            b"__imp_Beta",
            b"__imp_impl1",
            b"__imp_impl4",
            b"impl4",
            b"__imp__under",
            b"_under",
        ]
    );
    let be = |i: usize| u32::from_be_bytes(first[4 + 4 * i..8 + 4 * i].try_into().unwrap());
    assert_eq!(be(3), offsets[&b"zeta"[..]]);
    assert_eq!(be(9), offsets[&b"Beta"[..]]);
    // The second linker member's members: in that order too.
    let second = members[1].1;
    assert_eq!(u32_at(second, 0), 10);
    let table: Vec<u32> = (3..10).map(|i| u32_at(second, 4 + 4 * i)).collect();
    let given = ["zeta", "x", "alpha", "Beta", "impl1", "impl4", "_under"];
    let want: Vec<u32> = given.iter().map(|n| offsets[n.as_bytes()]).collect();
    assert_eq!(table, want);
    // The image's ordinals: 4 and 7 given; Beta, _under, alpha, impl1,
    // zeta (by name) take 5, 6, 8, 9, 10.
    let (edata, _) = directory(&image, 0);
    let header = at_rva(&image, edata, 40);
    assert_eq!(u32_at(header, 16), 4, "the base");
    assert_eq!(u32_at(header, 20), 7, "the functions");
    let (names_at, ordinals_at) = (u32_at(header, 32), u32_at(header, 36));
    let mut by_name = Vec::new();
    for k in 0..u32_at(header, 24) {
        let name_rva = u32_at(at_rva(&image, names_at + 4 * k, 4), 0);
        let name = at_rva(&image, name_rva, 8)
            .split(|&b| b == 0)
            .next()
            .unwrap();
        let ordinal = u16_at(at_rva(&image, ordinals_at + 2 * k, 2), 0) + 4;
        by_name.push((String::from_utf8_lossy(name).into_owned(), ordinal));
    }
    let want: Vec<(String, u16)> = [
        ("Beta", 5),
        ("_under", 6),
        ("alpha", 8),
        ("impl1", 9),
        ("x", 7),
        ("zeta", 10),
    ]
    .iter()
    .map(|&(n, o)| (n.to_owned(), o))
    .collect();
    assert_eq!(by_name, want);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The export directory's strings, as link.exe lays them out: after the
/// DLL's name, by export in the order of their names (not what `EXPORTAS`
/// exports them as), each's name then its forwarder's; the name pointers
/// sorted by exported name. And a name exported twice is kept once, the
/// first (the command line's before an object's directive), by its name:
/// `EXPORTAS` aside.
#[test]
fn the_export_directorys_strings_are_link_exes() {
    let dir = scratch("edata-strings");
    // (link.exe wants the forwarded function's name defined, Target.)
    let syms = [Sym("alpha", 1), Sym("beta", 1), Sym("Target", 1)];
    std::fs::write(dir.join("f.obj"), object(&[0xC3], &[], &syms)).unwrap();
    std::fs::write(
        dir.join("f.def"),
        "LIBRARY out.img\nEXPORTS\n    fwd = other.Target\n",
    )
    .unwrap();
    let def = format!("/DEF:{}", input(&dir, "f.def"));
    let image = run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/NOENTRY",
            "/DLL",
            "/EXPORT:beta",
            &def,
            "/EXPORT:alpha,EXPORTAS,zz",
            "/EXPORT:alpha",
            "f.obj",
        ],
    )
    .expect("links");
    let (edata, _) = directory(&image, 0);
    let header = at_rva(&image, edata, 40);
    assert_eq!(u32_at(header, 20), 3, "three functions");
    let names = u32_at(header, 24);
    assert_eq!(names, 3);
    let want = b"out.img\0zz\0beta\0fwd\0other.Target\0";
    let strings = at_rva(&image, u32_at(header, 12), want.len());
    assert_eq!(strings, want);
    // The names sorted, and their ordinals: by name, alpha (zz), beta,
    // fwd.
    let (names_at, ordinals_at) = (u32_at(header, 32), u32_at(header, 36));
    let mut sorted = Vec::new();
    for k in 0..names {
        let rva = u32_at(at_rva(&image, names_at + 4 * k, 4), 0);
        let name = at_rva(&image, rva, 4).split(|&b| b == 0).next().unwrap();
        let ordinal = u16_at(at_rva(&image, ordinals_at + 2 * k, 2), 0) + 1;
        sorted.push((String::from_utf8_lossy(name).into_owned(), ordinal));
    }
    let want: Vec<(String, u16)> = [("beta", 2), ("fwd", 3), ("zz", 1)]
        .iter()
        .map(|&(n, o)| (n.to_owned(), o))
        .collect();
    assert_eq!(sorted, want);
    let _ = std::fs::remove_dir_all(&dir);
}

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
    let image = run(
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
        let image = run(&dir, &words).expect("links");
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
        let image = run(&dir, &words).expect("links");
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
        let image = run(&dir, &words).expect("links");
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
        let image = run(&dir, &words).expect("links");
        for index in [used, unused] {
            let there = image.windows(4).any(|w| w == index);
            assert_eq!(there, left, "{guard} {index:X?}");
        }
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
        let image = run(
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

/// An x64 object defining `name` (a `ret`, in `.text`) with `directives`
/// in its `.drectve`.
fn with_directives(name: &'static str, directives: &str) -> Vec<u8> {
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

/// Links `words` in `dir` to `dir/name` (its import library, with exports,
/// `dir/` the name's stem `.lib`): the image's bytes, or the errors' codes.
fn run_as(dir: &Path, words: &[&str], name: &str) -> Result<Vec<u8>, Vec<u32>> {
    let argv = words.iter().map(|w| {
        if w.starts_with('/') {
            (*w).to_owned()
        } else {
            input(dir, w)
        }
    });
    let words = args::command_line(argv, None, None, &|p| std::fs::read(p)).unwrap();
    let mut diags = Vec::new();
    let mut config = config::parse(&words, &mut diags);
    let out = dir.join(name);
    config.out = Some(out.clone());
    let outcome = link::link(config);
    if outcome.diagnostics.iter().any(|d| !d.warning) || !outcome.written {
        return Err(outcome.diagnostics.iter().map(|d| d.code).collect());
    }
    Ok(std::fs::read(out).unwrap())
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

/// `/FAILIFMISMATCH` (an object's directive): the first value a key is
/// given, in the order the files load, is what the others must match;
/// each file that doesn't is LNK2038, and the link ends with LNK1319. The
/// same value again is fine; on the command line the option is ignored.
/// (As link.exe 14.52 does.)
#[test]
fn failifmismatch_values_must_match() {
    let dir = scratch("failifmismatch");
    let write =
        |file: &str, name, d| std::fs::write(dir.join(file), with_directives(name, d)).unwrap();
    write(
        "main.obj",
        "main",
        " /FAILIFMISMATCH:Key=One /FAILIFMISMATCH:Other=X",
    );
    write("a.obj", "a", " /FAILIFMISMATCH:Key=One");
    write("b.obj", "b", " /FAILIFMISMATCH:Key=Two");
    write("d.obj", "d", " /FAILIFMISMATCH:Other=Y");
    let base = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "main.obj",
    ];
    let link = |more: &[&str]| {
        let mut words = base.to_vec();
        words.extend_from_slice(more);
        run_with_warnings(&dir, &words)
    };
    assert!(link(&["a.obj"]).0.is_ok(), "the same value");
    assert_eq!(link(&["a.obj", "b.obj"]).0.err(), Some(vec![2038, 1319]));
    assert_eq!(
        link(&["a.obj", "d.obj", "b.obj"]).0.err(),
        Some(vec![2038, 2038, 1319])
    );
    // (On the command line: ignored, LNK4044, as config's tests check.)
    assert!(link(&["/FAILIFMISMATCH:Key=Three", "a.obj"]).0.is_ok());
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/DISALLOWLIB` (an object's directive): a default library the link
/// uses anyway is a warning (LNK4098), once, whether its members are
/// loaded or not; a library named on the command line isn't one. (As
/// link.exe 14.52 does.)
#[test]
fn a_disallowed_default_library_is_a_warning() {
    let dir = scratch("disallowlib");
    std::fs::write(
        dir.join("main.obj"),
        with_directives("main", " /DEFAULTLIB:x.lib"),
    )
    .unwrap();
    std::fs::write(dir.join("e.obj"), with_directives("e", " /DISALLOWLIB:X")).unwrap();
    std::fs::write(
        dir.join("e2.obj"),
        with_directives("e2", " /DISALLOWLIB:x.lib"),
    )
    .unwrap();
    std::fs::write(dir.join("plain.obj"), defining("main")).unwrap();
    std::fs::write(
        dir.join("x.lib"),
        archive(&[("x.obj", defining("x"), &["x"])]),
    )
    .unwrap();
    let libpath = format!("/LIBPATH:{}", dir.display());
    let link = |files: &[&str]| {
        let mut words = vec!["/ENTRY:main", "/SUBSYSTEM:CONSOLE", libpath.as_str()];
        words.extend_from_slice(files);
        run_with_warnings(&dir, &words)
    };
    for files in [
        &["main.obj", "e.obj"][..],
        &["e.obj", "main.obj"],
        &["main.obj", "e.obj", "e2.obj"],
    ] {
        let (image, warnings) = link(files);
        assert!(image.is_ok(), "{files:?}");
        assert_eq!(warnings, [4098], "{files:?}");
    }
    let (image, warnings) = link(&["plain.obj", "e.obj", "x.lib"]);
    assert!(image.is_ok());
    assert!(warnings.is_empty(), "a command line library: {warnings:?}");
    // (`/IGNORE:4098`: not reported.)
    let (image, warnings) = link(&["/IGNORE:4098", "main.obj", "e.obj"]);
    assert!(image.is_ok());
    assert!(warnings.is_empty(), "ignored: {warnings:?}");
    // (`/WX`: the warning an error, LNK1218, no image; `/WX:` naming
    // another, or the warning ignored: linked.)
    let (image, warnings) = link(&["/WX", "main.obj", "e.obj"]);
    assert_eq!(image.err(), Some(vec![1218]));
    assert_eq!(warnings, [4098]);
    assert!(!dir.join("out.img").exists(), "no image left");
    assert!(link(&["/WX:4099", "main.obj", "e.obj"]).0.is_ok());
    assert!(link(&["/WX", "/WX:NO", "main.obj", "e.obj"]).0.is_ok());
    let (image, warnings) = link(&["/WX", "/IGNORE:4098", "main.obj", "e.obj"]);
    assert!(image.is_ok());
    assert!(warnings.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/DEFAULTLIB:a.lib` (an option or an object's directive) is a library
/// of that file name the command line gives, by any path, before or after
/// the object: no other a.lib searched for. (As link.exe 14.52 and lld
/// do.) Only y\a.lib, on the library path, defines `from_y`.
#[test]
fn a_default_library_is_an_input_of_its_file_name() {
    let dir = scratch("defaultlib-file-name");
    for sub in ["x", "y"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    std::fs::write(
        dir.join("main.obj"),
        object(
            &[0xE8, 0, 0, 0, 0, 0xC3],
            &[(1, 1, 4)],
            &[Sym("main", 1), Sym("from_y", 0)],
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("d.obj"),
        with_directives("d", " /DEFAULTLIB:a.lib"),
    )
    .unwrap();
    std::fs::write(
        dir.join("x").join("a.lib"),
        archive(&[("xa.obj", defining("from_x"), &["from_x"])]),
    )
    .unwrap();
    std::fs::write(
        dir.join("y").join("a.lib"),
        archive(&[("ya.obj", defining("from_y"), &["from_y"])]),
    )
    .unwrap();
    let libpath = format!("/LIBPATH:{}", dir.join("y").display());
    let link = |files: &[&str]| {
        let mut words = vec![
            "/NODEFAULTLIB:libcmt",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            libpath.as_str(),
        ];
        words.extend_from_slice(files);
        run(&dir, &words)
    };
    assert!(link(&["main.obj", "d.obj"]).is_ok(), "y\\a.lib searched");
    for files in [
        &["main.obj", "d.obj", "x/a.lib"][..],
        &["x/a.lib", "main.obj", "d.obj"],
        &["main.obj", "x/a.lib", "/DEFAULTLIB:a.lib"],
        &["main.obj", "x/a.lib", "/DEFAULTLIB:a"],
    ] {
        let codes = link(files).expect_err("from_y unresolved");
        assert!(codes.contains(&2019), "{files:?}: {codes:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// What the output and the files beside it are named without `/OUT`, as
/// link.exe 14.52 names them: for the first input that isn't a library
/// (with libraries alone, LNK1159); a `.def` file's `LIBRARY` names the
/// image and the map, not the others.
#[test]
fn outputs_are_named_for_the_first_object() {
    let dir = scratch("output-names");
    write_all(
        &dir,
        &[
            ("a.obj", defining("f")),
            ("k.lib", archive(&[("g.obj", defining("g"), &["g"])])),
            ("named.def", b"LIBRARY other\r\nEXPORTS f\r\n".to_vec()),
        ],
    );
    let path = |n: &str| dir.join(n).display().to_string();
    // The errors, and the files made. (In a process of its own, whose
    // directory is `dir`: the names are in the current one.)
    let link = |words: &[&str]| -> (Vec<u32>, Vec<String>) {
        let before = files_of(&dir);
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "a_link_in_its_directory",
                "--ignored",
                "--nocapture",
            ])
            .current_dir(&dir)
            .env("TURBONOP_RULES_WORDS", words.join("\n"))
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&child.stdout).into_owned();
        let codes = said
            .lines()
            .find_map(|l| l.split_once("codes=").map(|c| c.1))
            .unwrap_or_else(|| panic!("{said}"))
            .split_whitespace()
            .map(|c| c.parse().unwrap())
            .collect();
        let mut made = files_of(&dir);
        made.retain(|f| !before.contains(f));
        for f in &made {
            std::fs::remove_file(dir.join(f)).unwrap();
        }
        (codes, made)
    };
    let library = std::fs::read(path("k.lib")).unwrap();
    for (words, codes, made) in [
        (
            &["k.lib", "a.obj", "/EXPORT:f", "/DEBUG", "/MAP"][..],
            &[][..],
            &["a.dll", "a.exp", "a.lib", "a.map", "a.pdb"][..],
        ),
        (
            &["a.obj", "/DEF:named.def", "/DEBUG", "/MAP"],
            &[],
            &["a.exp", "a.lib", "a.pdb", "other.dll", "other.map"],
        ),
        (
            &["a.obj", "/DEF:named.def", "/OUT:x.dll"],
            &[],
            &["x.dll", "x.exp", "x.lib"],
        ),
        (&["k.lib", "/DEF:named.def"], &[1159], &[]),
        // (An image that failed there is left, empty, if `/OUT` names it.)
        (&["a.obj", "/EXPORT:h"], &[2001, 1120], &[]),
        (
            &["a.obj", "/EXPORT:h", "/OUT:x.dll"],
            &[2001, 1120],
            &["x.dll"],
        ),
    ] {
        let (c, m) = link(words);
        assert_eq!(
            (&c[..], &m[..]),
            (
                codes,
                &made.iter().map(|&m| m.to_owned()).collect::<Vec<_>>()[..]
            ),
            "{words:?}"
        );
    }
    assert_eq!(std::fs::read(path("k.lib")).unwrap(), library);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The names of the files in `dir`, sorted.
fn files_of(dir: &Path) -> Vec<String> {
    let mut files: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|f| f.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    files.sort();
    files
}

/// A DLL linked from the current directory, its command line
/// `TURBONOP_RULES_WORDS` (one word a line), for
/// [`outputs_are_named_for_the_first_object`]: the errors' codes, printed.
#[test]
#[ignore = "a test's link in a process of its own"]
fn a_link_in_its_directory() {
    let Ok(words) = std::env::var("TURBONOP_RULES_WORDS") else {
        return;
    };
    let argv = ["/DLL", "/NOENTRY", "/NODEFAULTLIB"]
        .into_iter()
        .chain(words.lines())
        .map(str::to_owned);
    let words = args::command_line(argv, None, None, &|p| std::fs::read(p)).unwrap();
    let outcome = link::link(config::parse(&words, &mut Vec::new()));
    let codes: Vec<String> = outcome
        .diagnostics
        .iter()
        .filter(|d| !d.warning && d.code != u32::MAX)
        .map(|d| d.code.to_string())
        .collect();
    println!("codes={}", codes.join(" "));
}

/// Default libraries as link.exe 14.52 searches them: the command line's
/// before the objects', each opened only when the search comes to it with a
/// name still undefined (a missing one, or a file that isn't a library, is
/// nothing until then, and the link ends at the first), and none a
/// `/NODEFAULTLIB` rules out, though a later object says so.
#[test]
fn default_libraries_are_searched_as_link_exe_does() {
    let dir = scratch("default-libraries");
    let directives: [(&str, &str); 8] = [
        ("a", " /DEFAULTLIB:liba"),
        ("b", " /DEFAULTLIB:libb"),
        ("b_none", " /DEFAULTLIB:libb /DEFAULTLIB:none"),
        ("none_b", " /DEFAULTLIB:none /DEFAULTLIB:libb"),
        ("not", " /DEFAULTLIB:notone"),
        ("no_a", " /NODEFAULTLIB:liba"),
        ("no", " /NODEFAULTLIB"),
        ("dis", " /DISALLOWLIB:none"),
    ];
    for (name, said) in directives {
        std::fs::write(dir.join(format!("{name}.obj")), with_directives(name, said)).unwrap();
    }
    // (`x`, told apart by what it returns.)
    let x = |byte: u8| object(&[0xB0, byte, 0xC3], &[], &[Sym("x", 1)]);
    write_all(
        &dir,
        &[
            ("start.obj", taking(&["x"])),
            ("nothing.obj", defining("start")),
            ("liba.lib", archive(&[("xa.obj", x(b'a'), &["x"])])),
            ("libb.lib", archive(&[("xb.obj", x(b'b'), &["x"])])),
            ("notone.lib", b"not a library".to_vec()),
        ],
    );
    let at = format!("/LIBPATH:{}", dir.display());
    // Which library's `x` the image has, or the errors.
    let link = |words: &[&str]| -> Result<char, Vec<u32>> {
        let mut all = vec!["/ENTRY:start", "/SUBSYSTEM:CONSOLE", at.as_str()];
        all.extend_from_slice(words);
        let image = run(&dir, &all)?;
        let has = |byte| image.windows(3).any(|w| w == [0xB0, byte, 0xC3]);
        Ok(match (has(b'a'), has(b'b')) {
            (true, false) => 'a',
            (false, true) => 'b',
            (false, false) => '-',
            (true, true) => '2',
        })
    };
    // (In another case than the object's, where a file's name allows it.)
    let libb = if cfg!(windows) {
        "/DEFAULTLIB:LIBB.lib"
    } else {
        "/DEFAULTLIB:libb.lib"
    };
    for (words, want) in [
        // The command line's first, though an object names another.
        (&["start.obj", "b.obj", "/DEFAULTLIB:liba"][..], Ok('a')),
        (&["start.obj", "a.obj", "b.obj", libb], Ok('b')),
        (&["start.obj", "a.obj", "b.obj"], Ok('a')),
        // A missing one: only if it is come to.
        (&["nothing.obj", "none_b.obj"], Ok('-')),
        (&["nothing.obj", "/DEFAULTLIB:none"], Ok('-')),
        (&["nothing.obj", "not.obj"], Ok('-')),
        (&["start.obj", "b_none.obj"], Ok('b')),
        (&["start.obj", "none_b.obj"], Err(vec![1104])),
        (&["start.obj", "b.obj", "/DEFAULTLIB:none"], Err(vec![1104])),
        (&["start.obj", "not.obj"], Err(vec![1136])),
        (&["start.obj", "b_none.obj", "/INCLUDE:y"], Err(vec![1104])),
        // (But one disallowed before it is named is opened there.)
        (&["start.obj", "dis.obj", "b_none.obj"], Err(vec![1104])),
        (&["start.obj", "b_none.obj", "dis.obj"], Ok('b')),
        // Ruled out, before or after it is named.
        (&["start.obj", "a.obj", "no_a.obj", "b.obj"], Ok('b')),
        (&["start.obj", "no_a.obj", "a.obj", "b.obj"], Ok('b')),
        (
            &["start.obj", "no_a.obj", "b.obj", "/DEFAULTLIB:liba"],
            Ok('b'),
        ),
        (&["start.obj", "a.obj", "no.obj"], Err(vec![2019, 1120])),
        (
            &["start.obj", "none_b.obj", "no.obj"],
            Err(vec![2019, 1120]),
        ),
        // An input that can't be opened ends the link: the first alone.
        (
            &["m1.obj", "start.obj", "m2.obj", "none_b.obj"],
            Err(vec![1181]),
        ),
    ] {
        assert_eq!(link(words), want, "{words:?}");
    }
    let missing = link_outcome(
        &dir,
        &[
            "/ENTRY:start",
            "/SUBSYSTEM:CONSOLE",
            "start.obj",
            "none_b.obj",
        ]
        .map(str::to_owned),
    );
    assert_eq!(
        missing.diagnostics[0].line(),
        "LINK : fatal error LNK1104: cannot open file 'none.lib'"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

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

/// Each DLL's imports (by name), in the import directory's order.
fn import_names(image: &[u8]) -> Vec<(String, Vec<String>)> {
    let (rva, size) = directory(image, 1);
    let name = |rva: u32| {
        let s = at_rva(image, rva, 64);
        String::from_utf8_lossy(&s[..s.iter().position(|&b| b == 0).unwrap()]).into_owned()
    };
    let mut out = Vec::new();
    for d in at_rva(image, rva, size as usize).chunks(20) {
        if u32_at(d, 12) == 0 {
            break;
        }
        let mut names = Vec::new();
        for k in 0.. {
            let entry = u32_at(at_rva(image, u32_at(d, 0) + 8 * k, 8), 0);
            if entry == 0 {
                break;
            }
            names.push(name(entry + 2));
        }
        out.push((name(u32_at(d, 12)), names));
    }
    out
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

/// Links `words` in `dir` (to `dir/out.img`, or `dir/out.dll` with
/// `/DLL`): its output's lines, as link.exe would write them.
fn output_lines(dir: &Path, words: &[&str]) -> Vec<String> {
    let argv = words.iter().map(|w| {
        if w.starts_with('/') {
            (*w).to_owned()
        } else {
            input(dir, w)
        }
    });
    let words = args::command_line(argv, None, None, &|p| std::fs::read(p)).unwrap();
    let mut diags = Vec::new();
    let mut config = config::parse(&words, &mut diags);
    let name = if config.dll { "out.dll" } else { "out.img" };
    config.out = Some(PathBuf::from(input(dir, name)));
    link::link(config)
        .diagnostics
        .iter()
        .map(turbonop_linker::resolve::LinkError::line)
        .collect()
}

/// link.exe's messages, line for line (link.exe 14.52):
/// - An unresolved symbol is LNK2019 "referenced in function" by its
///   first reference, in the sections' order, when that is in a function;
///   otherwise LNK2001, though a function refers to it later (a table of
///   functions in `.rdata` before the code: cl's order).
/// - `/FORCE:MULTIPLE`: each symbol defined again is LNK4006, and the image
///   made says LNK4088, last.
/// - A DLL's import library and export object: "Creating library x.lib
///   and object x.exp" (or the one of them made), before LNK4088.
#[test]
fn link_exes_messages() {
    let dir = scratch("messages");
    // `b` referred to at 0 (before any function) and from main, at 0x11.
    let mut text = vec![0u8; 0x20];
    text[0x10] = 0xE8;
    text[0x15] = 0xC3;
    let first_from_data = object(
        &text,
        &[(0, 1, 1), (0x11, 1, 4)],
        &[Sym("main", 1), Sym("b", 0)],
    );
    // With main at 0, the first reference is in it.
    let mut text = vec![0u8; 0x20];
    text[0] = 0xE8;
    text[5] = 0xC3;
    let first_from_code = object(
        &text,
        &[(1, 1, 4), (0x10, 1, 1)],
        &[Sym("main", 1), Sym("b", 0)],
    );
    // (main at 0x10: a symbol's value.)
    let first_from_data = {
        let mut o = first_from_data;
        let symbols = u32_at(&o, 8) as usize;
        o[symbols + 8..symbols + 12].copy_from_slice(&0x10u32.to_le_bytes());
        o
    };
    std::fs::write(dir.join("data.obj"), first_from_data).unwrap();
    std::fs::write(dir.join("code.obj"), first_from_code).unwrap();
    let base = ["/NODEFAULTLIB", "/ENTRY:main", "/SUBSYSTEM:CONSOLE"];
    let with = |more: &[&str]| -> Vec<String> {
        let words: Vec<&str> = base.iter().chain(more).copied().collect();
        output_lines(&dir, &words)
    };
    assert_eq!(
        with(&["data.obj"])[0],
        "data.obj : error LNK2001: undefined symbol b"
    );
    assert_eq!(
        with(&["code.obj"])[0],
        "code.obj : error LNK2019: undefined symbol b, used by function main"
    );
    // /FORCE:MULTIPLE, in a DLL with an export.
    std::fs::write(dir.join("one.obj"), defining("f")).unwrap();
    std::fs::write(dir.join("two.obj"), defining("f")).unwrap();
    let lines = output_lines(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/DLL",
            "/NOENTRY",
            "/EXPORT:f",
            "/FORCE:MULTIPLE",
            "one.obj",
            "two.obj",
        ],
    );
    let out = input(&dir, "out");
    assert_eq!(
        lines,
        [
            "two.obj : warning LNK4006: f is also defined in one.obj; the first definition is used"
                .to_owned(),
            format!("   Creating library {out}.lib and object {out}.exp"),
            // (The output as the command line names it, its directory too.)
            format!(
                "{out}.dll : warning LNK4088: the image is made in spite of the errors, as /FORCE asks; it may not work"
            ),
        ]
    );
    // Without the export object, or the import library.
    let lines = output_lines(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/DLL",
            "/NOENTRY",
            "/EXPORT:f",
            "/NOEXP",
            "one.obj",
        ],
    );
    assert_eq!(lines, [format!("   Creating library {out}.lib")]);
    let lines = output_lines(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/DLL",
            "/NOENTRY",
            "/EXPORT:f",
            "/NOIMPLIB",
            "one.obj",
        ],
    );
    assert_eq!(lines, [format!("   Creating object {out}.exp")]);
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
        let codes: Vec<u32> = outcome.diagnostics.iter().map(|d| d.code).collect();
        assert_eq!((codes, outcome.written), (vec![1367], false));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Links `words` (options as given; other words inputs, named as [`input`]
/// names them): the outcome, with a repro case's lines.
fn link_outcome(dir: &Path, words: &[String]) -> link::Outcome {
    let argv = words.iter().map(|w| {
        if w.starts_with('/') {
            w.clone()
        } else {
            input(dir, w)
        }
    });
    let words = args::command_line(argv, None, None, &|p| std::fs::read(p)).unwrap();
    let mut diags = Vec::new();
    let config = config::parse(&words, &mut diags);
    assert!(diags.is_empty(), "{diags:?}");
    link::link(config)
}

/// `link.rsp`'s lines, from its bytes: UTF-16LE with a byte-order mark,
/// each argument quoted on a line ending CR LF (link.exe's form, checked
/// whole).
#[cfg(windows)]
fn response_lines(bytes: &[u8]) -> Vec<String> {
    assert_eq!(bytes[..2], [0xFF, 0xFE], "a byte-order mark");
    let units: Vec<u16> = bytes[2..]
        .chunks(2)
        .map(|p| u16::from_le_bytes([p[0], p[1]]))
        .collect();
    let text = String::from_utf16(&units).unwrap();
    let lines: Vec<String> = text
        .strip_suffix("\r\n")
        .unwrap()
        .split("\r\n")
        .map(|l| {
            l.strip_prefix('"')
                .and_then(|l| l.strip_suffix('"'))
                .unwrap_or_else(|| panic!("quoted: {l}"))
                .to_owned()
        })
        .collect();
    let mut again = vec![0xFF, 0xFE];
    for u in lines
        .iter()
        .map(|l| format!("\"{l}\"\r\n"))
        .collect::<String>()
        .encode_utf16()
    {
        again.extend_from_slice(&u.to_le_bytes());
    }
    assert_eq!(again, bytes);
    lines
}

/// A repro case (`/LINKREPRO`) as link.exe 14.52 makes one: every file the
/// link read copied into the directory (a second of a name `b.2.obj`),
/// `link.rsp` (the options as written, those naming a file the case's
/// copy, `/LINKREPRO` and `/LIBPATH` dropped; then the inputs) and
/// `env.setting`; its lines said as link.exe says them. Made only for the
/// output `/LINKREPROTARGET` names; made when the link fails; LNK1144 (and
/// no link) when the directory doesn't exist.
// (Windows paths: `link.rsp` names its files `.\x`, as link.exe's.)
#[cfg(windows)]
#[test]
fn a_repro_case_is_link_exes() {
    let dir = scratch("linkrepro");
    for sub in ["sub", "out", "case", "other", "failed"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    std::fs::write(dir.join("b.obj"), defining("b")).unwrap();
    std::fs::write(dir.join("sub").join("b.obj"), defining("c")).unwrap();
    std::fs::write(
        dir.join("x.lib"),
        archive(&[("d.obj", defining("d"), &["d"])]),
    )
    .unwrap();
    std::fs::write(dir.join("x.def"), "EXPORTS\r\n  b\r\n").unwrap();
    let at = |p: &str| dir.join(p).display().to_string();
    let words = |case: &str, more: &[&str]| -> Vec<String> {
        let mut w: Vec<String> = [
            "/DLL".to_owned(),
            "/NOENTRY".to_owned(),
            "/NODEFAULTLIB".to_owned(),
            format!("/DEF:{}", at("x.def")),
            format!("/LIBPATH:{}", at("sub")),
            format!("/MAP:{}", at(r"out\x.map")),
            format!("/LINKREPRO:{}", at(case)),
            format!("/OUT:{}", at(r"out\x.dll")),
        ]
        .into();
        w.extend(more.iter().map(|m| (*m).to_owned()));
        w
    };
    let inputs = ["b.obj", r"sub\b.obj", "x.lib"];
    let outcome = link_outcome(&dir, &words("case", &inputs));
    assert!(outcome.written, "{:?}", outcome.diagnostics);
    let case = dir.join("case");
    assert_eq!(
        response_lines(&std::fs::read(case.join("link.rsp")).unwrap()),
        [
            "/DLL",
            "/NOENTRY",
            "/NODEFAULTLIB",
            r"/def:.\x.def",
            r"/map:.\x.map",
            r"/out:.\x.dll",
            r".\b.obj",
            r".\b.2.obj",
            r".\x.lib",
        ]
    );
    let mut said = vec![
        format!("LINK : writing a LINK_REPRO case to '{}'", at("case")),
        format!("Copying: {}", at("x.def")),
    ];
    said.extend(
        inputs
            .iter()
            .map(|i| format!("Copying: {}", input(&dir, i))),
    );
    assert_eq!(outcome.messages, said);
    for (from, to) in [
        ("x.def", "x.def"),
        ("b.obj", "b.obj"),
        (r"sub\b.obj", "b.2.obj"),
        ("x.lib", "x.lib"),
    ] {
        assert_eq!(
            std::fs::read(dir.join(from)).unwrap(),
            std::fs::read(case.join(to)).unwrap(),
            "{to}"
        );
    }
    // (The environment, `NAME=value` lines; not shown: it holds secrets.)
    let env = std::fs::read(case.join("env.setting")).unwrap();
    assert!(env.ends_with(b"\r\n") && env.contains(&b'='));
    assert_eq!(std::fs::read_dir(&case).unwrap().count(), 6);

    // Only for the output /LINKREPROTARGET names: its full path, or its
    // end after a separator.
    let other = link_outcome(&dir, &words("other", &["/LINKREPROTARGET:y.dll", "b.obj"]));
    assert!(other.written && other.messages.is_empty());
    assert_eq!(std::fs::read_dir(dir.join("other")).unwrap().count(), 0);
    let named = link_outcome(
        &dir,
        &words("other", &[r"/LINKREPROTARGET:OUT\X.DLL", "b.obj"]),
    );
    assert!(named.written && !named.messages.is_empty());
    assert!(dir.join("other").join("link.rsp").is_file());

    // A failed link's case: what it read.
    std::fs::write(
        dir.join("main.obj"),
        object(
            &[0xE8, 0, 0, 0, 0, 0xC3],
            &[(1, 1, 4)],
            &[Sym("main", 1), Sym("missing", 0)],
        ),
    )
    .unwrap();
    let failed = link_outcome(&dir, &words("failed", &["main.obj"]));
    assert!(!failed.written);
    assert!(failed.diagnostics.iter().any(|d| d.code == 1120));
    assert_eq!(
        response_lines(&std::fs::read(dir.join("failed").join("link.rsp")).unwrap())[6..],
        [r".\main.obj"]
    );
    assert!(dir.join("failed").join("main.obj").is_file());

    // A directory that doesn't exist: LNK1144, and no link.
    let _ = std::fs::remove_file(dir.join("out").join("x.dll"));
    let missing = link_outcome(&dir, &words("nowhere", &["b.obj"]));
    assert!(!missing.written);
    let codes: Vec<u32> = missing.diagnostics.iter().map(|d| d.code).collect();
    assert_eq!(codes, [1144]);
    assert_eq!(
        missing.diagnostics[0].line(),
        format!(
            "LINK : fatal error LNK1144: LINK_REPRO names what can't be opened: '{}'",
            std::path::absolute(dir.join("nowhere").join("link.rsp"))
                .unwrap()
                .display()
        )
    );
    assert!(!dir.join("out").join("x.dll").exists());
    // (The environments first: the directory may stay, its inputs mapped.)
    for case in ["case", "other", "failed"] {
        std::fs::remove_file(dir.join(case).join("env.setting")).unwrap();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A `/Zi` object's type server, in a repro case: copied, and mapped to
/// its copy by `/PDBMAP:from=to` (`from` where it was found, a full path
/// in lower case, as link.exe writes it); `/PDBMAP` read: the type server
/// at `from` read from `to`. `/LINKREPROFULLPATHRSP`: the inputs' full
/// paths, and (as a case is made too) each type server's map to itself.
// (Windows paths: `link.rsp` names its files `.\x`, as link.exe's.)
#[cfg(windows)]
#[test]
fn a_type_server_is_mapped_to_its_copy() {
    let testdata = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/coff");
    let dir = scratch("pdbmap");
    for sub in ["orig", "else", "case"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    std::fs::copy(
        testdata.join("objects-zi.obj"),
        dir.join("orig").join("objects-zi.obj"),
    )
    .unwrap();
    // (Its type server elsewhere, of another name: found by the map only.)
    let server = dir.join("else").join("servers.pdb");
    std::fs::copy(testdata.join("objects-zi.pdb"), &server).unwrap();
    // (It names it so, where it was built.)
    let named = r"R:\testdata\coff\objects-zi.pdb";
    let base = [
        "/DLL",
        "/NOENTRY",
        "/NODEFAULTLIB",
        "/FORCE:UNRESOLVED",
        "/DEBUG",
    ];
    let object = r"orig\objects-zi.obj";
    if !Path::new(named).exists() {
        let mut w = base.to_vec();
        w.push(object);
        let (image, warnings) = run_with_warnings(&dir, &w);
        assert!(image.is_ok());
        assert!(warnings.contains(&4099), "{warnings:?}");
    }
    let map = format!("/PDBMAP:{named}={}", server.display());
    let mut w = base.to_vec();
    w.extend([map.as_str(), object]);
    let (image, warnings) = run_with_warnings(&dir, &w);
    assert!(image.is_ok());
    assert!(!warnings.contains(&4099), "{warnings:?}");

    // A case of a link that finds it beside its object.
    std::fs::copy(
        testdata.join("objects-zi.pdb"),
        dir.join("orig").join("objects-zi.pdb"),
    )
    .unwrap();
    let full_rsp = dir.join("full.rsp");
    let mut words: Vec<String> = base.iter().map(|w| (*w).to_owned()).collect();
    words.extend([
        format!("/LINKREPRO:{}", dir.join("case").display()),
        format!("/LINKREPROFULLPATHRSP:{}", full_rsp.display()),
        format!("/OUT:{}", dir.join("x.dll").display()),
        object.to_owned(),
    ]);
    let outcome = link_outcome(&dir, &words);
    assert!(outcome.written, "{:?}", outcome.diagnostics);
    let found = std::path::absolute(dir.join("orig").join("objects-zi.pdb")).unwrap();
    let found = found.display().to_string().to_lowercase();
    let case = dir.join("case");
    assert_eq!(
        response_lines(&std::fs::read(case.join("link.rsp")).unwrap()),
        [
            "/DLL",
            "/NOENTRY",
            "/NODEFAULTLIB",
            "/FORCE:UNRESOLVED",
            "/DEBUG",
            r"/out:.\x.dll",
            r".\objects-zi.obj",
            &format!(r"/pdbmap:{found}=.\objects-zi.pdb"),
        ]
    );
    assert_eq!(
        outcome.messages.last().unwrap(),
        &format!("Copying: {found}")
    );
    assert_eq!(
        std::fs::read(case.join("objects-zi.pdb")).unwrap(),
        std::fs::read(testdata.join("objects-zi.pdb")).unwrap()
    );
    let object_full = std::path::absolute(dir.join("orig").join("objects-zi.obj")).unwrap();
    assert_eq!(
        response_lines(&std::fs::read(&full_rsp).unwrap()),
        [
            object_full.display().to_string(),
            format!("/pdbmap:{found}={found}"),
        ]
    );
    // (The environment first: the directory may stay, its inputs mapped.)
    std::fs::remove_file(case.join("env.setting")).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

/// A `/Zi` object's type server is the one it was compiled with: a PDB of
/// another GUID (made again since), an older age than the object's, or that
/// isn't a PDB has link.exe's warning, and the object's module is empty (not
/// its symbols with another PDB's types). It is looked for where it was,
/// beside the object, and beside the PDB the link writes.
#[cfg(windows)]
#[test]
fn a_type_server_is_the_one_the_object_was_compiled_with() {
    let testdata = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/coff");
    let dir = scratch("type-server");
    let object = std::fs::read(testdata.join("objects-zi.obj")).unwrap();
    // (Its LF_TYPESERVER2: the kind, the GUID, the age, the path.)
    let name = br"\testdata\coff\objects-zi.pdb";
    let at = object.windows(name.len()).position(|w| w == name).unwrap();
    let record = object[..at]
        .windows(2)
        .rposition(|w| w == [0x15, 0x15])
        .unwrap();
    let (guid, age) = (record + 2, record + 18);
    let mut other = object.clone();
    other[guid] ^= 1;
    let mut later = object.clone();
    later[age..age + 4].copy_from_slice(&1000u32.to_le_bytes());
    let server = std::fs::read(testdata.join("objects-zi.pdb")).unwrap();
    // The warnings about the object, and whether its module has symbols.
    let links = std::cell::Cell::new(0);
    let link = |object: &[u8], beside: Option<&[u8]>, at_pdb: Option<&[u8]>| {
        // (A directory for each link: one keeps its inputs mapped.)
        links.set(links.get() + 1);
        let dir = dir.join(links.get().to_string());
        for (sub, server) in [("o", beside), ("p", at_pdb)] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
            if let Some(b) = server {
                std::fs::write(dir.join(sub).join("objects-zi.pdb"), b).unwrap();
            }
        }
        std::fs::write(dir.join("o").join("x.obj"), object).unwrap();
        let pdb = dir.join("p").join("x.pdb");
        let mut words: Vec<String> = [
            "/DLL",
            "/NOENTRY",
            "/NODEFAULTLIB",
            "/FORCE:UNRESOLVED",
            "/DEBUG",
        ]
        .map(str::to_owned)
        .into();
        words.push(format!("/PDB:{}", pdb.display()));
        words.push(format!("/OUT:{}", dir.join("x.dll").display()));
        words.push(r"o\x.obj".to_owned());
        let outcome = link_outcome(&dir, &words);
        assert!(outcome.written, "{:?}", outcome.diagnostics);
        let said: Vec<u32> = outcome
            .diagnostics
            .iter()
            .filter(|d| {
                d.source.as_deref() == Some("x.obj")
                    && d.message.contains("debug information is left out")
            })
            .map(|d| d.code)
            .collect();
        let data = std::fs::read(&pdb).unwrap();
        let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
        let dbi = pdb.dbi().unwrap();
        let module = dbi
            .modules()
            .iter()
            .find(|m| m.name.ends_with(b"x.obj"))
            .expect("the object's module");
        (said, module.header.sym_byte_size.get() > 4)
    };
    // (Two servers of one GUID, each its object's by its name: the Visual
    // C++ libraries' have all the same.)
    let two = dir.join("two");
    std::fs::create_dir_all(&two).unwrap();
    let renamed = |byte: u8| {
        let mut o = object.clone();
        o[at + name.len() - 5] = byte;
        o
    };
    let mut older = server.clone();
    older.truncate(64);
    write_all(
        &two,
        &[
            ("a.obj", renamed(b'a')),
            ("b.obj", renamed(b'b')),
            ("objects-za.pdb", server.clone()),
            ("objects-zb.pdb", older),
        ],
    );
    let mut words: Vec<String> = [
        "/DLL",
        "/NOENTRY",
        "/NODEFAULTLIB",
        "/FORCE",
        "/DEBUG",
        "a.obj",
        "b.obj",
    ]
    .map(str::to_owned)
    .into();
    words.push(format!("/OUT:{}", two.join("x.dll").display()));
    let about: Vec<(u32, Option<String>)> = link_outcome(&two, &words)
        .diagnostics
        .into_iter()
        .filter(|d| d.message.contains("debug information is left out"))
        .map(|d| (d.code, d.source))
        .collect();
    assert_eq!(about, [(4203, Some("b.obj".to_owned()))]);
    // (Where the test data's object was compiled, there is none.)
    if Path::new(r"R:\testdata\coff\objects-zi.pdb").exists() {
        return;
    }
    let garbage = &b"not a PDB"[..];
    assert_eq!(link(&object, Some(&server), None), (vec![], true));
    assert_eq!(link(&object, None, Some(&server)), (vec![], true));
    assert_eq!(link(&object, Some(garbage), Some(&server)), (vec![], true));
    assert_eq!(link(&object, None, None), (vec![4099], false));
    assert_eq!(link(&object, None, Some(garbage)), (vec![4203], false));
    assert_eq!(link(&other, None, Some(&server)), (vec![4204], false));
    assert_eq!(link(&later, None, Some(&server)), (vec![4205], false));
    let _ = std::fs::remove_dir_all(&dir);
}

/// An object that uses a precompiled header whose object isn't in the link:
/// LNK2011 about the first that does (they want a symbol of its by an
/// `/INCLUDE` directive); and, if the symbol is there but the header isn't
/// the one it was compiled with, LNK4206, its module without symbols.
#[test]
fn a_precompiled_headers_object_is_needed() {
    let dir = scratch("precompiled-missing");
    write_all(
        &dir,
        &[
            ("main.obj", defining("start")),
            ("u.obj", with_directives("u", " /INCLUDE:__@@_PchSym_x")),
            ("v.obj", with_directives("v", " /INCLUDE:__@@_PchSym_x")),
        ],
    );
    let words = [
        "/NODEFAULTLIB",
        "/ENTRY:start",
        "/SUBSYSTEM:CONSOLE",
        "main.obj",
        "u.obj",
        "v.obj",
    ];
    let outcome = link_outcome(&dir, &words.map(str::to_owned));
    let errors: Vec<String> = outcome
        .diagnostics
        .iter()
        .map(turbonop_linker::resolve::LinkError::line)
        .collect();
    assert_eq!(
        errors[0],
        "u.obj : error LNK2011: its precompiled header's object isn't in the link; the image may not work"
    );
    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(errors[1].ends_with("fatal error LNK1120: 1 undefined symbols"));

    // (.debug$T: LF_PRECOMP, 2 records from 0x1000, signature 7, h.obj.)
    let mut types = vec![4, 0, 0, 0];
    types.extend_from_slice(&22u16.to_le_bytes());
    types.extend_from_slice(&0x1509u16.to_le_bytes());
    for v in [0x1000u32, 2, 7] {
        types.extend_from_slice(&v.to_le_bytes());
    }
    types.extend_from_slice(b"h.obj\0\xF2\xF1");
    let debug = Section {
        name: ".debug$T",
        characteristics: 0x4210_0040,
        data: types,
        relocations: Vec::new(),
        comdat: None,
    };
    let user = coff(
        &[code(&[0xC3], &[], false), debug],
        &[Symbol("start", 0, 1, 0x20, 2)],
    );
    std::fs::write(dir.join("w.obj"), user).unwrap();
    // (h.obj made again, of that signature, with one record: an
    // LF_ENDPRECOMP.)
    let mut records = vec![4, 0, 0, 0, 6, 0, 0x14, 0];
    records.extend_from_slice(&7u32.to_le_bytes());
    let header = Section {
        name: ".debug$P",
        characteristics: 0x4210_0040,
        data: records,
        relocations: Vec::new(),
        comdat: None,
    };
    std::fs::write(dir.join("h.obj"), coff(&[header], &[])).unwrap();
    for objects in [&["w.obj"][..], &["w.obj", "h.obj"]] {
        let out = format!("/OUT:{}", dir.join("w.exe").display());
        let words = [
            &[
                "/NODEFAULTLIB",
                "/ENTRY:start",
                "/SUBSYSTEM:CONSOLE",
                "/DEBUG",
                &out,
            ][..],
            objects,
        ]
        .concat();
        let words: Vec<String> = words.into_iter().map(str::to_owned).collect();
        let outcome = link_outcome(&dir, &words);
        assert!(outcome.written);
        let said: Vec<String> = outcome
            .diagnostics
            .iter()
            .map(turbonop_linker::resolve::LinkError::line)
            .collect();
        assert_eq!(
            said,
            [
                "w.obj : warning LNK4206: its precompiled header's types can't be found: 'h.obj' isn't in the link, or has changed; its debug information is left out"
            ]
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Two precompiled headers of one signature are told apart by the names
/// their objects were compiled to, in any case, wherever they are in the
/// link; objects that name neither lose their types (LNK4206).
#[test]
fn precompiled_headers_of_one_signature_are_told_apart() {
    const SIGNATURE: u32 = 7;
    let dir = scratch("precompiled-signature");
    let debug = |name: &'static str, data: Vec<u8>| Section {
        name,
        characteristics: 0x4210_0040,
        data,
        relocations: Vec::new(),
        comdat: None,
    };
    let record = |kind: u16, body: &[u8]| {
        let mut body = body.to_vec();
        while !(body.len() + 4).is_multiple_of(4) {
            body.push(0);
        }
        let len = u16::try_from(body.len() + 2).unwrap();
        [&len.to_le_bytes()[..], &kind.to_le_bytes(), &body].concat()
    };
    // (A header's object, compiled to `name`: `pointers` LF_POINTERs to
    // int, each with other attributes, and its LF_ENDPRECOMP.)
    let header = |name: &str, pointers: u32| {
        let mut types = 4u32.to_le_bytes().to_vec();
        for i in 0..pointers {
            let attributes = 0x0001_000C | i << 8;
            let body = [0x74u32.to_le_bytes(), attributes.to_le_bytes()].concat();
            types.extend(record(0x1002, &body));
        }
        types.extend(record(0x0014, &SIGNATURE.to_le_bytes()));
        // (S_OBJNAME, in a subsection of symbols.)
        let objname = [&SIGNATURE.to_le_bytes()[..], name.as_bytes(), b"\0"].concat();
        let objname = record(0x1101, &objname);
        let mut symbols = 4u32.to_le_bytes().to_vec();
        symbols.extend(0xF1u32.to_le_bytes());
        symbols.extend(u32::try_from(objname.len()).unwrap().to_le_bytes());
        symbols.extend(objname);
        let sections = [debug(".debug$S", symbols), debug(".debug$P", types)];
        coff(&sections, &[])
    };
    // (An object that uses `count` records of the header of `name`.)
    let user = |function: &'static str, name: &str, count: u32| {
        let mut body = Vec::new();
        for v in [0x1000, count, SIGNATURE] {
            body.extend(v.to_le_bytes());
        }
        body.extend(name.as_bytes());
        body.push(0);
        let types = [4u32.to_le_bytes().to_vec(), record(0x1509, &body)].concat();
        coff(
            &[code(&[0xC3], &[], false), debug(".debug$T", types)],
            &[Symbol(function, 0, 1, 0x20, 2)],
        )
    };
    let objects = [
        ("few.obj", header("c:\\x\\few.obj", 1)),
        ("many.obj", header("c:\\x\\many.obj", 4)),
        ("a.obj", user("start", "c:\\x\\FEW.obj", 2)),
        ("b.obj", user("b", "C:\\x\\many.obj", 5)),
        ("c.obj", user("c", "c:\\x\\neither.obj", 1)),
    ];
    write_all(&dir, &objects);
    let link = |objects: &[&str]| -> Vec<(u32, Option<String>)> {
        let mut words: Vec<String> = [
            "/NODEFAULTLIB",
            "/ENTRY:start",
            "/SUBSYSTEM:CONSOLE",
            "/DEBUG",
        ]
        .map(str::to_owned)
        .into();
        words.push(format!("/OUT:{}", dir.join("out.exe").display()));
        words.extend(objects.iter().map(|&o| o.to_owned()));
        let outcome = link_outcome(&dir, &words);
        assert!(outcome.written);
        (outcome.diagnostics.iter())
            .map(|d| (d.code, d.source.clone()))
            .collect()
    };
    // (With the other's records, `b.obj` would have too few.)
    for order in [
        ["few.obj", "many.obj", "a.obj", "b.obj"],
        ["many.obj", "few.obj", "b.obj", "a.obj"],
        ["a.obj", "b.obj", "many.obj", "few.obj"],
    ] {
        assert_eq!(link(&order), [], "{order:?}");
    }
    assert_eq!(
        link(&["a.obj", "c.obj", "few.obj", "many.obj"]),
        [(4206, Some("c.obj".to_owned()))]
    );
    // (The only one of its signature is the one, whatever its name.)
    assert_eq!(link(&["a.obj", "c.obj", "few.obj"]), []);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A repro case of an incremental relink has its objects' type servers,
/// though the relink could copy their modules from the last PDB.
#[cfg(windows)]
#[test]
fn a_relinks_repro_case_has_its_type_servers() {
    let testdata = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/coff");
    let dir = scratch("repro-relink");
    let case = dir.join("case");
    std::fs::create_dir_all(&case).unwrap();
    for name in ["objects-zi.obj", "objects-zi.pdb"] {
        std::fs::copy(testdata.join(name), dir.join(name)).unwrap();
    }
    let mut words: Vec<String> = [
        "/DLL",
        "/NOENTRY",
        "/NODEFAULTLIB",
        "/FORCE:UNRESOLVED",
        "/DEBUG",
        "/TURBONOP:incremental",
        "objects-zi.obj",
    ]
    .map(str::to_owned)
    .into();
    words.push(format!("/OUT:{}", dir.join("x.dll").display()));
    let outcome = link_outcome(&dir, &words);
    assert!(outcome.written, "{:?}", outcome.diagnostics);
    words.push(format!("/LINKREPRO:{}", case.display()));
    let outcome = link_outcome(&dir, &words);
    assert!(outcome.written, "{:?}", outcome.diagnostics);
    let copied = case.join("objects-zi.pdb").is_file();
    std::fs::remove_file(case.join("env.setting")).unwrap();
    assert!(copied, "{:?}", outcome.messages);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The image's CodeView record: the PDB's GUID and age.
fn codeview(image: &[u8]) -> ([u8; 16], u32) {
    let (rva, size) = directory(image, 6);
    for e in at_rva(image, rva, size as usize).chunks(28) {
        if u32_at(e, 12) == 2 {
            let cv = at_rva(image, u32_at(e, 20), 24);
            assert_eq!(&cv[..4], b"RSDS");
            return (cv[4..20].try_into().unwrap(), u32_at(cv, 20));
        }
    }
    panic!("no CodeView record");
}

/// A link that writes over a PDB already there makes it that PDB's next
/// age, as link.exe does: the age is the old one's and one (in the image's
/// CodeView record and in the PDB), and the GUID stays the old PDB's; with
/// /Brepro the GUID is the image's hash still (the age isn't in it), the
/// same as a link without the old PDB. (link.exe 14.52: ages 1, 2, 3 for
/// three links of the same command line, with or without /Brepro.)
#[test]
fn a_pdb_written_over_is_its_next_age() {
    let dir = scratch("pdb-age");
    std::fs::write(dir.join("main.obj"), defining("main")).unwrap();
    for repro in [false, true] {
        let _ = std::fs::remove_file(dir.join("out.pdb"));
        let mut words = vec![
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/DEBUG",
        ];
        if repro {
            words.push("/Brepro");
        }
        words.push("main.obj");
        let ids: Vec<([u8; 16], u32)> = (0..3)
            .map(|_| codeview(&run(&dir, &words).expect("links")))
            .collect();
        assert_eq!(ids.iter().map(|i| i.1).collect::<Vec<_>>(), [1, 2, 3]);
        assert!(ids.iter().all(|i| i.0 == ids[0].0), "{ids:x?}");
        let data = std::fs::read(dir.join("out.pdb")).unwrap();
        let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
        assert_eq!((pdb.info().guid(), pdb.info().age()), ids[2]);
    }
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

/// A DLL's name's contribution in the PDB is as long as its import
/// descriptor's object has it: rustc's import libraries don't pad one to an
/// even size, as lib.exe's do (link.exe 14.52's, the same).
#[test]
fn a_dlls_names_contribution_is_its_objects() {
    let dir = scratch("dll-name-size");
    let main = object(
        &[0xFF, 0x15, 0, 0, 0, 0, 0xC3],
        &[(2, 1, 4)],
        &[Sym("main", 1), Sym("__imp_f", 0)],
    );
    std::fs::write(dir.join("main.obj"), main).unwrap();
    for name in [&b"xx.dll\0"[..], b"xx.dll\0\0"] {
        let idata = |name, characteristics, data: &[u8]| Section {
            name,
            characteristics,
            data: data.to_vec(),
            relocations: Vec::new(),
            comdat: None,
        };
        let descriptor = coff(
            &[
                idata(".idata$2", 0xC030_0040, &[0; 20]),
                idata(".idata$6", 0xC020_0040, name),
            ],
            &[Symbol("__IMPORT_DESCRIPTOR_xx", 0, 1, 0, 2)],
        );
        let library = archive(&[
            ("xx.dll", descriptor, &["__IMPORT_DESCRIPTOR_xx"]),
            ("xx.dll", import("xx.dll", "f", 0), &["f", "__imp_f"]),
        ]);
        write_aged(&dir.join("xx.lib"), &library);
        assert!(!patched_apart(&dir, &debug_link(&["main.obj", "xx.lib"])));
        let data = std::fs::read(dir.join("out.pdb")).unwrap();
        let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
        let dbi = pdb.dbi().unwrap();
        let named = |c: &&turbonop_pdb::dbi::SectionContrib| c.characteristics.get() == 0xC020_0040;
        let contributions = dbi.section_contribs().unwrap();
        let sizes: Vec<i32> = contributions
            .iter()
            .filter(named)
            .map(|c| c.size.get())
            .collect();
        assert_eq!(sizes, [i32::try_from(name.len()).unwrap()]);
    }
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
        let image = run(&dir, &[options, &base[..]].concat()).expect("links");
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

/// `/NOIMPLIB` and `/IMPLIB`: the later holds.
#[test]
fn an_import_library_named_after_noimplib_is_written() {
    let dir = scratch("implib-after");
    std::fs::write(dir.join("a.obj"), object(&[0xC3], &[], &[Sym("A0", 1)])).unwrap();
    let library = dir.join("q.lib");
    let named = format!("/IMPLIB:{}", library.display());
    for (options, written) in [
        (["/NOIMPLIB", &named], true),
        ([&named, "/NOIMPLIB"], false),
    ] {
        let base = ["/NODEFAULTLIB", "/NOENTRY", "/DLL", "/EXPORT:A0", "a.obj"];
        run(&dir, &[&base[..], &options].concat()).expect("links");
        assert_eq!(library.exists(), written, "{options:?}");
        let _ = std::fs::remove_file(&library);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// An object of another machine than the target's, as link.exe 14.52 says
/// it: `/MACHINE`'s, or the first file's; LNK1112 (fatal: the link goes no
/// further), about the object as the command line names it. A library
/// whose members are of another machine gives the link nothing: its names
/// stay unresolved, and LNK4272 about it follows them.
#[test]
fn a_file_of_another_machine() {
    let dir = scratch("machine");
    std::fs::write(dir.join("one.obj"), defining("f")).unwrap();
    // (An x86 object: the same, its machine 0x14C.)
    let mut x86 = defining("g");
    x86[..2].copy_from_slice(&0x014Cu16.to_le_bytes());
    std::fs::write(dir.join("x86.obj"), &x86).unwrap();
    let dll = ["/NODEFAULTLIB", "/DLL", "/NOENTRY"];
    let with = |more: &[&str]| -> Vec<String> {
        let words: Vec<&str> = dll.iter().chain(more).copied().collect();
        output_lines(&dir, &words)
    };
    let one = input(&dir, "one.obj");
    let x86_path = input(&dir, "x86.obj");
    assert_eq!(
        with(&["/MACHINE:X86", "one.obj"]),
        [format!(
            "{one} : fatal error LNK1112: an object for x64, in a link for x86"
        )]
    );
    assert_eq!(
        with(&["one.obj", "x86.obj"]),
        [format!(
            "{x86_path} : fatal error LNK1112: an object for x86, in a link for x64"
        )]
    );
    // A library of x86 members: nothing in it for main's `g`.
    std::fs::write(dir.join("x86.lib"), archive(&[("x86.obj", x86, &["g"])])).unwrap();
    let main = object(
        &[0xE8, 0, 0, 0, 0, 0xC3],
        &[(1, 1, 4)],
        &[Sym("main", 1), Sym("g", 0)],
    );
    std::fs::write(dir.join("main.obj"), main).unwrap();
    let lib = input(&dir, "x86.lib");
    let out = input(&dir, "out.img");
    let whole = format!("/WHOLEARCHIVE:{lib}");
    for library in ["x86.lib", &whole] {
        let options = ["/NODEFAULTLIB", "/ENTRY:main", "/SUBSYSTEM:CONSOLE"];
        assert_eq!(
            output_lines(&dir, &[&options[..], &["main.obj", library]].concat()),
            [
                "main.obj : error LNK2019: undefined symbol g, used by function main".to_owned(),
                format!("{lib} : warning LNK4272: a library for x86, in a link for x64"),
                format!("{out} : fatal error LNK1120: 1 undefined symbols"),
            ]
        );
    }
    // (Loaded whole, its members are passed over without a word.)
    assert_eq!(with(&["one.obj", &whole]), Vec::<String>::new());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Every library is searched, whatever its first member is, as link.exe
/// 14.52 does: a Windows SDK's import library with a table of type hashes
/// (`/<XFGHASHMAP>/`) first, which isn't an object at all; one with a stray
/// file first; and one whose first member is of another machine. LNK4272 is
/// only about a library that gave nothing to a link with undefined symbols,
/// told by the member of its first symbol, by name.
#[test]
fn a_library_is_searched_whatever_its_first_member_is() {
    let dir = scratch("first-member");
    let x64 = |name| defining(name);
    let x86 = |name| {
        let mut object = defining(name);
        object[..2].copy_from_slice(&0x014Cu16.to_le_bytes());
        object
    };
    // (As user32.lib's begins: the first member's offset, and a hash.)
    let hashes: &[u8] = &[
        0x1A, 0x03, 0, 0, 0x70, 0x6B, 0x59, 0x50, 0x76, 0x0E, 0x31, 0xBB,
    ];
    let main = object(
        &[0xE8, 0, 0, 0, 0, 0xC3],
        &[(1, 1, 4)],
        &[Sym("main", 1), Sym("g", 0)],
    );
    std::fs::write(dir.join("main.obj"), main).unwrap();
    // (Each library a file of its own: one read stays open.)
    let link = |name: &str, library: Vec<u8>| {
        std::fs::write(dir.join(name), library).unwrap();
        let options = ["/NODEFAULTLIB", "/ENTRY:main", "/SUBSYSTEM:CONSOLE"];
        output_lines(&dir, &[&options[..], &["main.obj", name]].concat())
    };
    let none = Vec::<String>::new();
    let g = || ("g.obj", x64("g"), &["g"][..]);
    let hash_map = ("/<XFGHASHMAP>/", hashes);
    assert_eq!(link("map.lib", archive_with(&[hash_map], &[g()])), none);
    assert_eq!(
        link(
            "stray.lib",
            archive(&[("a.txt", hashes.to_vec(), &[]), g()])
        ),
        none
    );
    assert_eq!(
        link("other.lib", archive(&[("f.obj", x86("f"), &["f"]), g()])),
        none
    );

    // Undefined, the first symbol's member x64's: not a word of the
    // library; x86's, though the first member is x64's: LNK4272.
    let undefined = "main.obj : error LNK2019: undefined symbol g, used by function main";
    let out = input(&dir, "out.img");
    let ends = format!("{out} : fatal error LNK1120: 1 undefined symbols");
    let x86_g = || ("g.obj", x86("g"), &["g"][..]);
    assert_eq!(
        link(
            "mixed.lib",
            archive(&[
                ("z.obj", x86("z"), &["z"]),
                ("f.obj", x64("f"), &["f"]),
                x86_g()
            ])
        ),
        [undefined.to_owned(), ends.clone()]
    );
    let lib = input(&dir, "foreign.lib");
    assert_eq!(
        link(
            "foreign.lib",
            archive(&[
                ("z.obj", x64("z"), &["z"]),
                ("f.obj", x86("f"), &["f"]),
                x86_g()
            ])
        ),
        [
            undefined.to_owned(),
            format!("{lib} : warning LNK4272: a library for x86, in a link for x64"),
            ends
        ]
    );
    // A machine that isn't one ends the link there.
    let mut odd = defining("a");
    odd[..2].copy_from_slice(&0x031Au16.to_le_bytes());
    assert_eq!(
        link("odd.lib", archive(&[("a.obj", odd, &["a"]), x86_g()])),
        [
            undefined.to_owned(),
            "LINK : fatal error LNK1113: a library for machine 0x31A, which isn't known".to_owned()
        ]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A PDB's module's symbol records: each one's kind and contents.
fn module_records(pdb: &turbonop_pdb::Pdb<'_>, module: usize) -> Vec<(u16, Vec<u8>)> {
    let dbi = pdb.dbi().unwrap();
    let stream = pdb.module_stream(&dbi.modules()[module]).unwrap();
    let stream = stream.expect("its stream");
    let b = stream.symbol_bytes();
    let mut records = Vec::new();
    let mut at = 0usize;
    while at + 4 <= b.len() {
        let end = at + 2 + usize::from(u16_at(b, at));
        records.push((u16_at(b, at + 2), b[at + 4..end].to_vec()));
        at = end;
    }
    records
}

/// The export object (the `.exp`) is a module of the PDB, as link.exe
/// 14.52 links it into the image: after the objects loaded before the
/// exports were looked up, before an import's modules. It has an `S_EXPORT`
/// for each export, by its name (its ordinal; 1 `CONSTANT`, 2 `DATA`, 4
/// `PRIVATE`, 8 `NONAME`, 0x10 an ordinal given, 0x20 a forwarder; the
/// symbol's name, a forwarder's own), the `.def` file as its source, and
/// the export directory. (`__guard_flags` is no public, if nothing but the
/// linker knows it.)
#[test]
fn the_export_object_is_a_module_of_the_pdb() {
    let dir = scratch("export-module");
    let symbols = [Sym("main", 1), Sym("other", 1)];
    std::fs::write(dir.join("main.obj"), object(&[0xC3], &[], &symbols)).unwrap();
    let def = dir.join("x.def");
    std::fs::write(
        &def,
        "EXPORTS\n e=main CONSTANT\n d=other @9 NONAME DATA\n c=main PRIVATE\n b=x.other\n a=main @4\n",
    )
    .unwrap();
    let link = |more: &[&str]| {
        let mut words = vec!["/NODEFAULTLIB", "/ENTRY:main", "/SUBSYSTEM:CONSOLE"];
        words.extend(["/DEBUG", "main.obj"]);
        words.extend(more);
        run(&dir, &words).expect("links");
        std::fs::read(dir.join("out.pdb")).unwrap()
    };
    let names = |pdb: &turbonop_pdb::Pdb<'_>| -> Vec<Vec<u8>> {
        let dbi = pdb.dbi().unwrap();
        dbi.modules().iter().map(|m| m.name.to_vec()).collect()
    };
    let path = |name: &str| {
        let path = std::path::absolute(dir.join(name)).unwrap();
        path.display().to_string().into_bytes()
    };

    let data = link(&[&format!("/DEF:{}", def.display())]);
    let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
    let linker = b"* Linker *".to_vec();
    assert_eq!(
        names(&pdb),
        [path("main.obj"), path("out.exp"), linker.clone()]
    );
    let records = module_records(&pdb, 1);
    let kinds: Vec<u16> = records.iter().map(|r| r.0).collect();
    assert_eq!(kinds[..3], [0x1101, 0x113C, 0x113D]);
    let exports: Vec<(u16, u16, String)> = records[3..]
        .iter()
        .map(|(kind, b)| {
            assert_eq!(*kind, 0x1138);
            let name = b[4..].split(|&b| b == 0).next().unwrap();
            let name = String::from_utf8_lossy(name).into_owned();
            (u16_at(b, 0), u16_at(b, 2), name)
        })
        .collect();
    let of = |ordinal, flags, name: &str| (ordinal, flags, name.to_owned());
    assert_eq!(
        exports,
        [
            of(4, 0x10, "main"),
            of(5, 0x20, "b"),
            of(6, 4, "main"),
            of(9, 0x1A, "other"),
            of(7, 1, "main"),
        ]
    );
    let dbi = pdb.dbi().unwrap();
    let files: Vec<Vec<u8>> = dbi
        .module_files(1)
        .unwrap()
        .iter()
        .map(|f| f.to_vec())
        .collect();
    assert_eq!(files, [path("x.def")]);
    let image = std::fs::read(dir.join("out.img")).unwrap();
    let mine: Vec<u32> = dbi
        .section_contribs()
        .unwrap()
        .iter()
        .filter(|c| c.module_index.get() == 1)
        .map(|c| n32(usize::try_from(c.size.get()).unwrap()))
        .collect();
    assert_eq!(mine, [directory(&image, 0).1]);
    let publics = publics_of(&dir.join("out.pdb"));
    assert!(
        publics.iter().all(|p| p.0 != "__guard_flags"),
        "{publics:?}"
    );

    // With /NOEXP too; without exports, none.
    let data = link(&["/EXPORT:main", "/NOEXP"]);
    let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
    assert_eq!(names(&pdb).len(), 3);
    let data = link(&[]);
    let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
    assert_eq!(names(&pdb), [path("main.obj"), linker]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `* Linker *` lists the image's COFF groups (`S_COFFGROUP`) as the
/// image's own list has them, as link.exe 14.52 does: the linker's own
/// too (`.edata`, `.rdata$voltmd`), each up to the next one's start; and
/// those whose sections are all empty, which the image's list hasn't.
#[test]
fn the_linkers_coff_groups_are_the_images() {
    let dir = scratch("linker-groups");
    let guard = Section {
        name: ".gfids$y",
        characteristics: 0x4030_0040,
        data: vec![0; 4],
        relocations: Vec::new(),
        comdat: None,
    };
    std::fs::write(
        dir.join("main.obj"),
        coff(
            &[code(&[0xC3], &[], false), guard],
            &[Symbol("main", 0, 1, 0x20, 2)],
        ),
    )
    .unwrap();
    let image = run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/DEBUG",
            "/EXPORT:main",
            "main.obj",
        ],
    )
    .expect("links");
    let data = std::fs::read(dir.join("out.pdb")).unwrap();
    let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
    let starts: Vec<u32> = sections(&image).iter().map(|s| s.2).collect();
    let last = pdb.dbi().unwrap().modules().len() - 1;
    let mut characteristics = Vec::new();
    let groups: Vec<(u32, u32, String)> = module_records(&pdb, last)
        .iter()
        .filter(|r| r.0 == 0x1137)
        .map(|(_, b)| {
            let name = b[14..].split(|&b| b == 0).next().unwrap();
            let name = String::from_utf8_lossy(name).into_owned();
            characteristics.push((name.clone(), u32_at(b, 4)));
            let section = usize::from(u16_at(b, 12)) - 1;
            (starts[section] + u32_at(b, 8), u32_at(b, 0), name)
        })
        .collect();
    let (empty, groups): (Vec<_>, Vec<_>) = groups.into_iter().partition(|g| g.1 == 0);
    assert_eq!(groups, coff_groups(&image));
    let empty: Vec<&str> = empty.iter().map(|g| g.2.as_str()).collect();
    assert_eq!(empty, [".gfids$y"]);
    for (name, expected) in [(".edata", 0x4000_0040), (".rdata$voltmd", 0x4000_0040)] {
        let found = characteristics.iter().find(|c| c.0 == name);
        assert_eq!(found.map(|c| c.1), Some(expected), "{name}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/PDBINJECT:MAPFILE`: the map (as `/MAP` writes it) in the PDB, its
/// `/CompressedMapFile` stream: a 32-byte header (`SLPM`, 1, 1 (zstd), 32,
/// the frame's size and the map's, u64 each), then a zstd frame; with
/// `/MAP` or without (link.exe 14.52's).
#[test]
fn the_map_is_injected_into_the_pdb() {
    let dir = scratch("pdbinject");
    delay_inputs(&dir);
    let link = |more: &[&str]| {
        let mut words = vec![
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/DELAYLOAD:X.DLL",
            "/DEBUG",
        ];
        words.extend_from_slice(more);
        words.extend(["main.obj", "x.lib", "delay.lib"]);
        let (image, _) = run_with_warnings(&dir, &words);
        image.expect("links");
        let data = std::fs::read(dir.join("out.pdb")).unwrap();
        let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
        pdb.info()
            .named_stream("/CompressedMapFile")
            .map(|i| pdb.msf().stream(i).unwrap().to_vec())
    };
    assert!(link(&[]).is_none());
    let map = format!("/MAP:{}", input(&dir, "out.map"));
    let stream = link(&["/PDBINJECT:MAPFILE", &map]).expect("the stream");
    assert_eq!(&stream[..4], b"SLPM");
    let word = |o: usize| u32_at(&stream, o);
    assert_eq!((word(4), word(8), word(12)), (1, 1, 32));
    let size = |o: usize| u64::from_le_bytes(stream[o..o + 8].try_into().unwrap());
    assert_eq!(size(16), (stream.len() - 32) as u64);
    let mut text = Vec::new();
    std::io::Read::read_to_end(
        &mut ruzstd::decoding::StreamingDecoder::new(&stream[32..]).unwrap(),
        &mut text,
    )
    .unwrap();
    assert_eq!(size(24), text.len() as u64);
    assert_eq!(text, std::fs::read(dir.join("out.map")).unwrap());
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
        let image = run(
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

/// More of link.exe 14.52's messages, line for line:
/// - an export nothing defines: from the command line, about the link,
///   from the `.def` file, about it; either ends the link there (the
///   objects' unresolved symbols unsaid), LNK1120 about the import library;
///   from a directive, about `<out>.exp`, among the others;
/// - `/SECTION` naming a section the image hasn't: LNK4039;
/// - a C++ name: as undname shows it (without `__ptr64`), quoted, then as
///   decorated.
#[test]
fn more_of_link_exes_messages() {
    let dir = scratch("messages2");
    std::fs::write(dir.join("one.obj"), defining("f")).unwrap();
    // main: calls `g`, which nothing defines.
    let main = object(
        &[0xE8, 0, 0, 0, 0, 0xC3],
        &[(1, 1, 4)],
        &[Sym("main", 1), Sym("g", 0)],
    );
    std::fs::write(dir.join("main.obj"), main).unwrap();
    std::fs::write(dir.join("x.def"), "EXPORTS\n  nothere\n").unwrap();
    let dll = ["/NODEFAULTLIB", "/DLL", "/NOENTRY"];
    let with = |more: &[&str]| -> Vec<String> {
        let words: Vec<&str> = dll.iter().chain(more).copied().collect();
        output_lines(&dir, &words)
    };
    let lib = input(&dir, "out.lib");
    assert_eq!(
        with(&["/EXPORT:nothere", "main.obj"]),
        [
            "LINK : error LNK2001: undefined symbol nothere".to_owned(),
            format!("{lib} : fatal error LNK1120: 1 undefined symbols"),
        ]
    );
    let def = format!("/DEF:{}", input(&dir, "x.def"));
    assert_eq!(
        with(&[&def, "main.obj"]),
        [
            "x.def : error LNK2001: undefined symbol nothere".to_owned(),
            format!("{lib} : fatal error LNK1120: 1 undefined symbols"),
        ]
    );
    let lines = with(&["/SECTION:.nothere,R", "one.obj"]);
    assert_eq!(
        lines,
        ["LINK : warning LNK4039: /SECTION names '.nothere', which the image doesn't have"]
    );
    assert_eq!(
        turbonop_linker::resolve::shown_symbol("?m@K@ns@@QEBAHN@Z"),
        "\"public: int __cdecl ns::K::m(double)const \" (?m@K@ns@@QEBAHN@Z)"
    );
    assert_eq!(turbonop_linker::resolve::shown_symbol("cfunc"), "cfunc");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Each section header's name and characteristics, in order.
fn section_characteristics(d: &[u8]) -> Vec<(String, u32)> {
    let pe = u32_at(d, 0x3C) as usize;
    let n = u16_at(d, pe + 6) as usize;
    let at = pe + 24 + u16_at(d, pe + 20) as usize;
    (0..n)
        .map(|i| {
            let h = at + 40 * i;
            let name = String::from_utf8_lossy(&d[h..h + 8])
                .trim_end_matches('\0')
                .to_owned();
            (name, u32_at(d, h + 36))
        })
        .collect()
}

/// An object of `.r` (read-only data), `.u` (uninitialized data), `.w`
/// (writable data), `main` (`.text$mn`) and `PAGE` (code of its own), in
/// that order, as cl.exe orders an object's sections.
fn sections_object() -> Vec<u8> {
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

/// link.exe's order of sections (link.exe 14.52): code first, then
/// uninitialized data, then initialized data, each as the link meets them
/// (its own .rdata, .data and .pdata first among initialized data). An
/// object's code section of its own (a driver's `PAGE`) follows `.text`,
/// and its uninitialized data comes before `.rdata`.
#[test]
fn sections_are_in_link_exes_order() {
    let dir = scratch("section-order");
    std::fs::write(dir.join("a.obj"), sections_object()).unwrap();
    let base = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/INCLUDE:paged",
        "/Brepro",
        "a.obj",
    ];
    let image = run(&dir, &base).expect("links");
    assert_eq!(
        section_characteristics(&image),
        [
            (".text".to_owned(), 0x6000_0020),
            ("PAGE".to_owned(), 0x6000_0020),
            (".u".to_owned(), 0xC000_0080),
            (".rdata".to_owned(), 0x4000_0040),
            (".r".to_owned(), 0x4000_0040),
            (".w".to_owned(), 0xC000_0040),
        ]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/MERGE` as link.exe carries it out (link.exe 14.52): the destination
/// keeps its memory attributes and takes the stronger contents (code over
/// initialized data over uninitialized), and with them its place; a
/// section a merge makes comes after the inputs'. Its diagnostics, line
/// for line: LNK4254 for attributes that differ (not read-only data into
/// code), LNK4253 for a section merged already (link.exe's own `.xdata`
/// merge too), LNK1145 for a cycle, LNK1272 and LNK1184 for names that
/// can't be merged.
#[test]
fn merges_are_link_exes() {
    let dir = scratch("merges");
    std::fs::write(dir.join("a.obj"), sections_object()).unwrap();
    let base = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/INCLUDE:paged",
        "/Brepro",
        "a.obj",
    ];
    let with = |more: &[&str]| -> (Vec<(String, u32)>, Vec<String>) {
        let words: Vec<&str> = base.iter().chain(more).copied().collect();
        let image = run(&dir, &words).expect("links");
        (section_characteristics(&image), output_lines(&dir, &words))
    };
    let names = |s: &[(String, u32)]| s.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>();
    // Code into read-only data: code, read-only, first.
    let (s, lines) = with(&["/MERGE:.text=.r"]);
    assert_eq!(s[0], (".r".to_owned(), 0x4000_0020));
    assert_eq!(names(&s)[1], "PAGE");
    assert_eq!(
        lines,
        [
            "LINK : warning LNK4254: merging section '.text' (60000020) into '.r' (40000040), whose attributes it takes"
        ]
    );
    // Read-only data into code: no warning.
    let (s, lines) = with(&["/MERGE:.r=.text"]);
    assert!(!names(&s).contains(&".r".to_owned()));
    assert_eq!(lines, Vec::<String>::new());
    // Into a section no input has: made, after the inputs' sections.
    let (s, lines) = with(&["/MERGE:.r=.x"]);
    assert_eq!(names(&s), [".text", "PAGE", ".u", ".rdata", ".w", ".x"]);
    assert_eq!(s[5].1, 0x4000_0040);
    assert_eq!(lines, Vec::<String>::new());
    // Initialized data into uninitialized: initialized.
    let (s, _) = with(&["/MERGE:.r=.u"]);
    assert_eq!(names(&s), [".text", "PAGE", ".rdata", ".u", ".w"]);
    assert_eq!(s[3].1, 0xC000_0040);
    // Merged twice: the first stays.
    let (_, lines) = with(&["/MERGE:.r=.w", "/MERGE:.r=.data"]);
    assert_eq!(
        lines,
        [
            "LINK : warning LNK4254: merging section '.r' (40000040) into '.w' (C0000040), whose attributes it takes",
            "LINK : warning LNK4254: merging section '.r' (40000040) into '.data' (C0000040), whose attributes it takes",
            "LINK : warning LNK4253: section '.r' isn't merged into '.data': an earlier /MERGE took it to '.w'",
        ]
    );
    // link.exe's own merge of .xdata, after the command line's.
    let (_, lines) = with(&["/MERGE:.xdata=.w"]);
    assert_eq!(
        lines,
        [
            "LINK : warning LNK4254: merging section '.xdata' (40000040) into '.w' (C0000040), whose attributes it takes",
            "LINK : warning LNK4253: section '.xdata' isn't merged into '.rdata': an earlier /MERGE took it to '.w'",
        ]
    );
    let fails = |more: &[&str]| {
        let words: Vec<&str> = base.iter().chain(more).copied().collect();
        output_lines(&dir, &words)
    };
    assert_eq!(
        fails(&["/MERGE:.text=.text"]),
        ["LINK : fatal error LNK1145: the /MERGE options go round in a circle at section '.text'"]
    );
    assert_eq!(
        fails(&["/MERGE:.text=.r", "/MERGE:.r=.text"]),
        [
            "LINK : warning LNK4254: merging section '.text' (60000020) into '.r' (40000040), whose attributes it takes",
            "LINK : warning LNK4254: merging section '.r' (40000020) into '.text' (60000020), whose attributes it takes",
            "LINK : fatal error LNK1145: the /MERGE options go round in a circle at section '.r'",
        ]
    );
    assert_eq!(
        fails(&["/MERGE:.w=.rsrc"]),
        ["LINK : fatal error LNK1272: section '.rsrc' can't be merged"]
    );
    assert_eq!(
        fails(&["/MERGE:.idata$5=.w"]),
        ["LINK : fatal error LNK1184: '.idata$5' can't name a section, in 'MERGE:.idata$5=.w'"]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A `/MERGE` from `.tls`, as link.exe 14.52 carries it out: its own
/// placing of the TLS template in `.rdata` comes after the command line's
/// merges and is of wherever `.tls` went, changing no attributes:
/// `/MERGE:.tls=.r` takes `.r` into `.rdata`, and `.tls=.text` takes the
/// code there, `.rdata` staying read-only data. `.tls=.rdata` and
/// `.rdata=.tls` close cycles (LNK1145, for `.rdata` and for `.tls`).
#[test]
fn merges_from_tls_are_link_exes() {
    let dir = scratch("merges-tls");
    std::fs::write(dir.join("a.obj"), sections_object()).unwrap();
    let tls = coff(
        &[Section {
            name: ".tls$",
            characteristics: 0xC030_0040,
            data: vec![5, 0, 0, 0],
            relocations: Vec::new(),
            comdat: None,
        }],
        &[],
    );
    std::fs::write(dir.join("t.obj"), tls).unwrap();
    let base = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/INCLUDE:paged",
        "/Brepro",
        "a.obj",
        "t.obj",
    ];
    let words = |more: &[&'static str]| base.iter().chain(more).copied().collect::<Vec<_>>();
    let with = |more: &[&'static str]| {
        let image = run(&dir, &words(more)).expect("links");
        (
            section_characteristics(&image),
            output_lines(&dir, &words(more)),
        )
    };
    let names = |s: &[(String, u32)]| s.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>();
    let (s, _) = with(&[]);
    assert_eq!(names(&s), [".text", "PAGE", ".u", ".rdata", ".r", ".w"]);
    let (s, lines) = with(&["/MERGE:.tls=.r"]);
    assert_eq!(names(&s), [".text", "PAGE", ".u", ".rdata", ".w"]);
    assert_eq!(
        lines,
        [
            "LINK : warning LNK4254: merging section '.tls' (C0000040) into '.r' (40000040), whose attributes it takes"
        ]
    );
    let (s, _) = with(&["/MERGE:.tls=.text"]);
    assert_eq!(names(&s), ["PAGE", ".u", ".rdata", ".r", ".w"]);
    assert_eq!(s[2], (".rdata".to_owned(), 0x4000_0040));
    // (Into a section no input has: nothing.)
    let (s, lines) = with(&["/MERGE:.tls=.new"]);
    assert_eq!(names(&s), [".text", "PAGE", ".u", ".rdata", ".r", ".w"]);
    assert_eq!(lines, Vec::<String>::new());
    assert_eq!(
        output_lines(&dir, &words(&["/MERGE:.tls=.rdata"])),
        [
            "LINK : warning LNK4254: merging section '.tls' (C0000040) into '.rdata' (40000040), whose attributes it takes",
            "LINK : fatal error LNK1145: the /MERGE options go round in a circle at section '.rdata'",
        ]
    );
    assert_eq!(
        output_lines(&dir, &words(&["/MERGE:.rdata=.tls"])),
        [
            "LINK : warning LNK4254: merging section '.rdata' (40000040) into '.tls' (C0000040), whose attributes it takes",
            "LINK : fatal error LNK1145: the /MERGE options go round in a circle at section '.tls'",
        ]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `.rdata` merged into a section link.exe would place in `.rdata` itself:
/// no cycle where it doesn't place it (`.edata` then takes the exports
/// too; `.00cfg` with `/GUARD`'s tables and no import loaded), LNK1145
/// where it does, and where `.edata` was merged in turn.
#[test]
fn read_only_data_merged_into_the_linkers_sections() {
    let dir = scratch("merges-placed");
    let object = coff(
        &[
            code(&[0xC3], &[], false),
            Section {
                name: ".rdata",
                characteristics: 0x4040_0040,
                data: vec![1; 8],
                relocations: Vec::new(),
                comdat: None,
            },
        ],
        &[Symbol("main", 0, 1, 0x20, 2)],
    );
    std::fs::write(dir.join("a.obj"), object).unwrap();
    let link = |more: &[&str]| {
        let options = [
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "a.obj",
        ];
        run(&dir, &[&options[..], more].concat()).map(|image| {
            let names = sections(&image).into_iter().map(|s| s.0);
            names.collect::<Vec<_>>()
        })
    };
    let edata = "/MERGE:.rdata=.edata";
    for more in [
        &[edata][..],
        &[edata, "/EXPORT:main"],
        &["/MERGE:.rdata=.x", "/MERGE:.x=.edata"],
    ] {
        assert_eq!(link(more).expect("links"), [".text", ".edata"], "{more:?}");
    }
    let guard_pointers = "/MERGE:.rdata=.00cfg";
    assert_eq!(
        link(&[guard_pointers, "/GUARD:CF"]).expect("links"),
        [".text", ".00cfg"]
    );
    for more in [
        &[edata, "/MERGE:.edata=.foo"][..],
        &["/MERGE:.edata=.foo", edata],
        &["/MERGE:.rdata=.x", "/MERGE:.x=.edata", "/MERGE:.edata=.foo"],
        &[guard_pointers],
        &["/MERGE:.rdata=.gfids", "/GUARD:CF"],
        &["/MERGE:.rdata=.xdata"],
        &[edata, "/MERGE:.edata=.rdata"],
    ] {
        assert!(link(more).is_err(), "{more:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// An imported function has a `.text`, its thunk's, whether or not it's
/// used, so a program with code in `PAGE` alone has one to merge
/// `.rdata` into: code, which the imports then stay out of (`.idata`).
/// Without an import, `.text` is as `.rdata` is.
#[test]
fn an_imported_function_has_text() {
    let dir = scratch("thunk-text");
    let program = |symbol: &'static str| {
        // (Symbol 5: after the sections' own two each, and main.)
        let call = code(&[0xFF, 0x15, 0, 0, 0, 0, 0xC3], &[(2, 5, 4)], false);
        let page = Section {
            name: "PAGE",
            ..call
        };
        coff(
            &[
                page,
                Section {
                    name: ".rdata",
                    characteristics: 0x4040_0040,
                    data: vec![1; 8],
                    relocations: Vec::new(),
                    comdat: None,
                },
            ],
            &[
                Symbol("main", 0, 1, 0x20, 2),
                Symbol(symbol, 0, i16::from(symbol == "local") * 2, 0, 2),
            ],
        )
    };
    let library = archive(&[(
        "x.dll",
        import_for(0x8664, "x.dll", "g", 0),
        &["g", "__imp_g"],
    )]);
    write_all(
        &dir,
        &[
            ("by_pointer.obj", program("__imp_g")),
            ("by_thunk.obj", program("g")),
            ("without.obj", program("local")),
            ("x.lib", library),
        ],
    );
    for (object, expected) in [
        ("by_pointer.obj", &["PAGE", ".text", ".idata"][..]),
        ("by_thunk.obj", &["PAGE", ".text", ".idata"]),
        ("without.obj", &["PAGE", ".text"]),
    ] {
        let words = [
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/MERGE:.rdata=.text",
            object,
            "x.lib",
        ];
        let image = run(&dir, &words).expect("links");
        let names: Vec<_> = sections(&image).into_iter().map(|s| s.0).collect();
        assert_eq!(names, expected, "{object}");
    }
    let words = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/MERGE:.text=.rdata",
        "by_pointer.obj",
        "x.lib",
    ];
    assert_eq!(run_with_warnings(&dir, &words).1, [4254]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Uninitialized data (.bss) goes where .data goes, after the inputs'
/// groups, as link.exe lays it out; merged by name (`/MERGE:.bss=.data`),
/// it is a group as any, by name: before .data's, its zeros in the file.
#[test]
fn uninitialized_data_goes_after_data_unless_merged_by_name() {
    let dir = scratch("bss-merge");
    let object = coff(
        &[
            code(&[0xC3], &[], false),
            Section {
                name: ".data",
                characteristics: 0xC030_0040,
                data: vec![7, 0, 0, 0],
                relocations: Vec::new(),
                comdat: None,
            },
            Section {
                name: ".bss",
                characteristics: 0xC030_0080,
                data: vec![0; 4],
                relocations: Vec::new(),
                comdat: None,
            },
        ],
        &[Symbol("main", 0, 1, 0x20, 2)],
    );
    std::fs::write(dir.join("a.obj"), object).unwrap();
    let base = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/Brepro",
        "a.obj",
    ];
    let data = |more: &[&str]| {
        let words: Vec<&str> = base.iter().chain(more).copied().collect();
        let image = run(&dir, &words).expect("links");
        let (_, size, rva, raw, _) = sections(&image)
            .into_iter()
            .find(|s| s.0 == ".data")
            .expect(".data");
        (size, raw, at_rva(&image, rva, 8).to_vec())
    };
    let (size, raw, bytes) = data(&[]);
    assert_eq!((size, raw), (8, 0x200));
    assert_eq!(bytes[..4], [7, 0, 0, 0]);
    let (size, _, bytes) = data(&["/MERGE:.bss=.data"]);
    assert_eq!(size, 8);
    assert_eq!(bytes, [0, 0, 0, 0, 7, 0, 0, 0]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A .CRT section in the image (one the CRT's directives didn't merge
/// into .rdata): link.exe's LNK4210, about each object in it, in the order
/// of their contributions (groups by name), a library member's as
/// `lib(member)`.
#[test]
fn a_crt_section_of_its_own_is_warned_of() {
    let dir = scratch("crt-section");
    let object = coff(
        &[
            code(&[0xC3], &[], false),
            Section {
                name: ".CRT$XCU",
                characteristics: 0x4030_0040,
                data: vec![0; 8],
                relocations: Vec::new(),
                comdat: None,
            },
        ],
        &[Symbol("main", 0, 1, 0x20, 2)],
    );
    std::fs::write(dir.join("a.obj"), object).unwrap();
    let base = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "a.obj",
    ];
    assert_eq!(
        output_lines(&dir, &base),
        [
            "a.obj : warning LNK4210: has a .CRT section that stays in the image: its static constructors or destructors may never run"
        ]
    );
    let merged: Vec<&str> = base.iter().copied().chain(["/MERGE:.CRT=.rdata"]).collect();
    assert_eq!(output_lines(&dir, &merged), Vec::<String>::new());
    // Several objects: by their groups (`$XCA` before `$XCU`), the
    // library's member in its place.
    let crt = |group: &'static str, name: &'static str| {
        coff(
            &[Section {
                name: group,
                characteristics: 0x4030_0040,
                data: vec![0; 8],
                relocations: Vec::new(),
                comdat: None,
            }],
            &[Symbol(name, 0, 1, 0, 2)],
        )
    };
    std::fs::write(dir.join("z.obj"), crt(".CRT$XCZ", "z")).unwrap();
    std::fs::write(dir.join("b.obj"), crt(".CRT$XCA", "b")).unwrap();
    let lib = archive(&[("m.obj", crt(".CRT$XCL", "m"), &["m"])]);
    std::fs::write(dir.join("m.lib"), lib).unwrap();
    let several: Vec<&str> = base
        .iter()
        .copied()
        .chain(["z.obj", "b.obj", "/INCLUDE:m", "m.lib"])
        .collect();
    let warned = |name: &str| {
        format!(
            "{name} : warning LNK4210: has a .CRT section that stays in the image: its static constructors or destructors may never run"
        )
    };
    assert_eq!(
        output_lines(&dir, &several),
        [
            warned("b.obj"),
            warned("m.lib(m.obj)"),
            warned("a.obj"),
            warned("z.obj"),
        ]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// ARM64 code (`.text$mn`, 16-byte aligned) of `words` (instructions).
fn arm64_code(words: &[u32], relocations: &[(u32, u32, u16)]) -> Section {
    Section {
        name: ".text$mn",
        characteristics: 0x6050_0020,
        data: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
        relocations: relocations.to_vec(),
        comdat: None,
    }
}

/// The 32-bit words at `rva`.
fn words_at(image: &[u8], rva: u32, n: usize) -> Vec<u32> {
    at_rva(image, rva, 4 * n)
        .chunks(4)
        .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
        .collect()
}

/// Where the branch (`b`, `bl`) at `rva` goes.
fn branch_target(image: &[u8], rva: u32) -> u32 {
    let w = words_at(image, rva, 1)[0];
    let imm = i64::from(w & 0x03FF_FFFF);
    let imm = if imm & 0x0200_0000 != 0 {
        imm - 0x0400_0000
    } else {
        imm
    };
    u32::try_from(i64::from(rva) + 4 * imm).unwrap()
}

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

/// The PDB's section contributions as (size, data CRC), by the sizes of the
/// image's input sections (each made a size of its own).
fn contribution_crcs(pdb: &Path) -> Vec<(u32, u32)> {
    let data = std::fs::read(pdb).unwrap();
    let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
    let dbi = pdb.dbi().unwrap();
    let mut out: Vec<(u32, u32)> = dbi
        .section_contribs()
        .unwrap()
        .iter()
        .map(|c| (u32::try_from(c.size.get()).unwrap(), c.data_crc.get()))
        .collect();
    out.sort_unstable();
    out
}

/// `object` ([`coff`]'s) with its first sections' definitions' checksums.
fn with_checksums(mut object: Vec<u8>, checksums: &[u32]) -> Vec<u8> {
    let symbols = u32_at(&object, 8) as usize;
    for (i, checksum) in checksums.iter().enumerate() {
        // (Each section's symbol, then its definition: two records.)
        let at = symbols + 18 * (2 * i + 1) + 8;
        object[at..at + 4].copy_from_slice(&checksum.to_le_bytes());
    }
    object
}

/// Section contributions' data CRCs, as link.exe 14.52 writes them.
/// Without /OPT:ICF: the checksum each input section's definition gives,
/// whatever its bytes are (an assembler's gives 0). With /OPT:ICF, what ICF hashed: the object's own
/// `.chks64` entry's low half if it has one, else for code and unwind data
/// that may fold the first four bytes of their SHA-256, and 0 for the rest
/// (a function's exception table among them).
#[test]
fn contribution_crcs_are_link_exes() {
    let dir = scratch("crcs");
    let section = |name: &'static str, characteristics: u32, len: usize, seed: u8| Section {
        name,
        characteristics,
        data: (0..len)
            .map(|i| seed.wrapping_add(u8::try_from(i % 251).unwrap()))
            .collect(),
        relocations: Vec::new(),
        comdat: None,
    };
    let rdata = 0x4030_0040;
    // main (a COMDAT), its unwind data and exception table, and a constant.
    let mut text = code(&[0xC3; 16], &[], true);
    text.data[0] = 0x90;
    let mut unwind = section(".xdata", rdata, 12, 1);
    unwind.comdat = Some((5, 1));
    let mut table = section(".rdata", rdata, 28, 2);
    table.comdat = Some((5, 1));
    let constant = section(".rdata", rdata, 20, 3);
    let main = [text, unwind, table, constant];
    let main_sums = [0x1111_0000, 0x1222_0000, 0x1333_0000, 0x1444_0000];
    std::fs::write(
        dir.join("main.obj"),
        with_checksums(coff(&main, &[Symbol("main", 0, 1, 0x20, 2)]), &main_sums),
    )
    .unwrap();
    // A compiler's object with its checksums (.chks64: each section's 8
    // bytes, its own last).
    let mut checked = vec![
        code(&[0xCC; 24], &[], true),
        section(".rdata", rdata, 36, 4),
        section(".chks64", 0x0000_0A00, 24, 0),
    ];
    checked[2].data = [0x1111_2222_3333_4444u64, 0x5555_6666_7777_8888, 0]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    std::fs::write(
        dir.join("checked.obj"),
        with_checksums(
            coff(&checked, &[Symbol("helper", 0, 1, 0x20, 2)]),
            &[0x2111_0000, 0x2222_0000],
        ),
    )
    .unwrap();
    // An assembler's (MASM 14's @comp.id).
    let masm = [section(".text$mn", 0x6050_0020, 40, 5)];
    std::fs::write(
        dir.join("masm.obj"),
        coff(
            &masm,
            &[
                Symbol("@comp.id", 0x0103_0000, -1, 0, 3),
                Symbol("asm", 0, 1, 0x20, 2),
            ],
        ),
    )
    .unwrap();
    let sha = |s: &Section| {
        use sha2::Digest;
        let h = sha2::Sha256::digest(&s.data);
        u32::from_le_bytes([h[0], h[1], h[2], h[3]])
    };
    let link = |icf: &str| {
        run(
            &dir,
            &[
                "/NODEFAULTLIB",
                "/ENTRY:main",
                "/SUBSYSTEM:CONSOLE",
                "/DEBUG",
                "/OPT:NOREF",
                icf,
                "main.obj",
                "checked.obj",
                "masm.obj",
            ],
        )
        .expect("links");
        contribution_crcs(&dir.join("out.pdb"))
    };
    let mut want = vec![
        (16, main_sums[0]),
        (12, main_sums[1]),
        (28, main_sums[2]),
        (20, main_sums[3]),
        (24, 0x2111_0000),
        (36, 0x2222_0000),
        (40, 0),
    ];
    want.sort_unstable();
    let plain = link("/OPT:NOICF");
    for w in &want {
        assert!(plain.contains(w), "{w:x?} in {plain:x?}");
    }
    let mut want = vec![
        (16, sha(&main[0])),
        (12, sha(&main[1])),
        (28, 0),
        (20, 0),
        (24, 0x3333_4444),
        (36, 0x7777_8888),
        (40, 0),
    ];
    want.sort_unstable();
    let folded = link("/OPT:ICF");
    for w in &want {
        assert!(folded.contains(w), "{w:x?} in {folded:x?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Links `words` (a command line) in `dir` into `out.img`: whether a patch
/// relink did it (`/TURBONOP:incremental`'s), and the errors' codes.
fn run_patching(dir: &Path, words: &[&str]) -> (bool, Vec<u32>) {
    let argv = words.iter().map(|w| {
        if w.starts_with('/') {
            (*w).to_owned()
        } else {
            input(dir, w)
        }
    });
    let words = args::command_line(argv, None, None, &|p| std::fs::read(p)).unwrap();
    let mut diags = Vec::new();
    let mut config = config::parse(&words, &mut diags);
    config.out = Some(dir.join("out.img"));
    let outcome = link::link(config);
    let errors = outcome
        .diagnostics
        .iter()
        .filter(|d| !d.warning)
        .map(|d| d.code)
        .collect();
    (outcome.times.iter().any(|t| t.0 == "patch"), errors)
}

/// A link of the command line `TURBONOP_RULES_WORDS` (one word a line) in
/// `TURBONOP_RULES_DIR`, for a test that needs it done in a process of its
/// own: what [`run_patching`] says, printed.
#[test]
#[ignore = "a test's link in a process of its own (a_patch_relinks_contribution_crcs')"]
fn link_in_a_process_of_its_own() {
    let (Ok(dir), Ok(words)) = (
        std::env::var("TURBONOP_RULES_DIR"),
        std::env::var("TURBONOP_RULES_WORDS"),
    ) else {
        return;
    };
    let words: Vec<&str> = words.lines().collect();
    let (patch, errors) = run_patching(Path::new(&dir), &words);
    println!("patch={patch} errors={errors:?}");
}

/// Links `words` in `dir` in a process of its own, without errors: whether
/// a patch relink did it.
fn patched_apart(dir: &Path, words: &[&str]) -> bool {
    let said = linked_apart(dir, words);
    assert!(said.contains("errors=[]"), "{said}");
    said.contains("patch=true")
}

/// Links `words` in `dir` in a process of its own: what it said (its
/// errors' codes too, `errors=[...]`).
fn linked_apart(dir: &Path, words: &[&str]) -> String {
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "link_in_a_process_of_its_own",
            "--ignored",
            "--nocapture",
        ])
        .env("TURBONOP_RULES_DIR", dir)
        .env("TURBONOP_RULES_WORDS", words.join("\n"))
        .output()
        .unwrap();
    // (Its errors too: why a relink wasn't a patch, say.)
    String::from_utf8_lossy(&[child.stdout, child.stderr].concat()).into_owned()
}

/// [`debug_link`]'s words in the incremental layout, nothing unreferenced
/// left out.
fn incremental_link<'a>(words: &[&'a str]) -> Vec<&'a str> {
    let mut all = debug_link(&["/OPT:NOREF", "/TURBONOP:incremental"]);
    all.extend_from_slice(words);
    all
}

/// Code told by `name`, its first bytes `mov al, name`, of `size` bytes.
fn named_code(name: u8, size: usize) -> Vec<u8> {
    let mut bytes = vec![0x90; size];
    bytes[..2].copy_from_slice(&[0xB0, name]);
    bytes[size - 1] = 0xC3;
    bytes
}

/// What the function at `rva` of `image` is told by ([`named_code`]), by way
/// of the stubs that lead there.
fn name_at(image: &[u8], mut rva: u32) -> u8 {
    loop {
        match at_rva(image, rva, 5) {
            [0xE9, offset @ ..] => {
                let offset = i32::from_le_bytes(offset.try_into().unwrap());
                rva = (rva + 5).wrapping_add_signed(offset);
            }
            [0xB0, name, ..] => return *name,
            other => panic!("{other:x?} at {rva:#x}"),
        }
    }
}

/// What the function that `main` (the entry point) calls first is told by.
fn called_by_main(image: &[u8]) -> u8 {
    let main = u32_at(image, optional_header(image) + 16);
    let call = at_rva(image, main, 5);
    assert_eq!(call[0], 0xE8);
    let offset = i32::from_le_bytes(call[1..].try_into().unwrap());
    name_at(image, (main + 5).wrapping_add_signed(offset))
}

/// `main`, which calls `callee`.
fn main_calling(callee: &'static str) -> Vec<u8> {
    coff(
        &[code(&[0xE8, 0, 0, 0, 0, 0xC3], &[(1, 3, 4)], false)],
        &[Symbol("main", 0, 1, 0x20, 2), Symbol(callee, 0, 0, 0x20, 2)],
    )
}

/// `bytes` written to `path`, as a file of ten seconds ago: one whose time
/// a relink trusts.
fn write_aged(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
    let then = std::time::SystemTime::now() - std::time::Duration::from_secs(10);
    std::fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(then)
        .unwrap();
}

/// A thin library's members change without it: each relink reads them.
#[test]
fn relinks_read_a_thin_librarys_members() {
    let dir = scratch("relink-thin");
    write_aged(&dir.join("main.obj"), &main_calling("f"));
    let member = |name: u8| {
        coff(
            &[code(&named_code(name, 16), &[], true)],
            &[Symbol("f", 0, 1, 0x20, 2)],
        )
    };
    std::fs::write(dir.join("f.obj"), member(1)).unwrap();
    let thin = thin_archive(&dir, "thin.lib", &[("f.obj", &["f"])]);
    write_aged(&dir.join("thin.lib"), &thin);
    let words = incremental_link(&["main.obj", "thin.lib"]);
    for name in 1..5u8 {
        std::fs::write(dir.join("f.obj"), member(name)).unwrap();
        patched_apart(&dir, &words);
        let image = std::fs::read(dir.join("out.img")).unwrap();
        assert_eq!(called_by_main(&image), name);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// An object whose symbol table alone changed, another function's name in
/// the place of the one it called, calls that one after a relink.
#[test]
fn a_relink_sees_a_symbols_other_name() {
    let dir = scratch("relink-symbol");
    let functions = coff(
        &[
            code(&named_code(1, 16), &[], true),
            code(&named_code(2, 16), &[], true),
        ],
        &[Symbol("foo", 0, 1, 0x20, 2), Symbol("bar", 0, 2, 0x20, 2)],
    );
    std::fs::write(dir.join("functions.obj"), functions).unwrap();
    let words = incremental_link(&["main.obj", "functions.obj"]);
    for (callee, name) in [("foo", 1u8), ("bar", 2), ("foo", 1)] {
        std::fs::write(dir.join("main.obj"), main_calling(callee)).unwrap();
        patched_apart(&dir, &words);
        let image = std::fs::read(dir.join("out.img")).unwrap();
        assert_eq!(called_by_main(&image), name, "{callee}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A function that moved within its object's section, one before it grown,
/// is exported, or the entry point, where it is now.
#[test]
fn a_relink_moves_the_exports_and_entry_point() {
    let dir = scratch("relink-shifted");
    for (what, options) in [
        ("exported", &["/DLL", "/EXPORT:g"][..]),
        ("the entry point", &["/ENTRY:g"][..]),
    ] {
        let _ = std::fs::remove_file(dir.join("out.ilk"));
        let mut words = incremental_link(options);
        if what == "exported" {
            words.push("/NOENTRY");
            words.retain(|w| *w != "/ENTRY:main");
        }
        words.push("fg.obj");
        for size in [16usize, 19, 17] {
            let mut both = named_code(1, size);
            both.extend(named_code(2, 16));
            let object = coff(
                &[code(&both, &[], false)],
                &[
                    Symbol("f", 0, 1, 0x20, 2),
                    Symbol("g", n32(size), 1, 0x20, 2),
                ],
            );
            std::fs::write(dir.join("fg.obj"), object).unwrap();
            patched_apart(&dir, &words);
            let image = std::fs::read(dir.join("out.img")).unwrap();
            let g = if what == "exported" {
                let (exports, _) = directory(&image, 0);
                let addresses = u32_at(at_rva(&image, exports, 40), 28);
                u32_at(at_rva(&image, addresses, 4), 0)
            } else {
                u32_at(&image, optional_header(&image) + 16)
            };
            assert_eq!(name_at(&image, g), 2, "{what}, f of {size} bytes");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A patch that adds an import gives it what a full link does in the PDB's
/// contributions: one for each entry of its DLL's tables, the tables' ends
/// after them, one for its name; all in their places' order.
#[test]
fn a_patch_gives_added_imports_their_contributions() {
    let dir = scratch("relink-added-import");
    // (`call [__imp_one]`, and `two` too.)
    let main = |imports: &[&'static str]| {
        let mut bytes = Vec::new();
        let mut relocations = Vec::new();
        let mut symbols = vec![Symbol("main", 0, 1, 0x20, 2)];
        for (k, &name) in (0u32..).zip(imports) {
            bytes.extend_from_slice(&[0xFF, 0x15, 0, 0, 0, 0]);
            relocations.push((6 * k + 2, 3 + k, 4));
            symbols.push(Symbol(name, 0, 0, 0, 2));
        }
        // (As long with one as with two.)
        bytes.resize(15, 0x90);
        bytes.push(0xC3);
        coff(&[code(&bytes, &relocations, false)], &symbols)
    };
    let library = archive(&[
        (
            "one.obj/",
            import("a.dll", "one", 0),
            &["one", "__imp_one"][..],
        ),
        (
            "two.obj/",
            import("a.dll", "two", 0),
            &["two", "__imp_two"][..],
        ),
    ]);
    write_aged(&dir.join("a.lib"), &library);
    let words = incremental_link(&["main.obj", "a.lib"]);
    write_aged(&dir.join("main.obj"), &main(&["__imp_one"]));
    patched_apart(&dir, &words);
    std::fs::write(dir.join("main.obj"), main(&["__imp_one", "__imp_two"])).unwrap();
    let said = linked_apart(&dir, &words);
    assert!(said.contains("patch=true"), "{said}");
    let data = std::fs::read(dir.join("out.pdb")).unwrap();
    let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
    let all = pdb.dbi().unwrap().section_contribs().unwrap();
    let place =
        |c: &turbonop_pdb::dbi::SectionContrib| (c.section.get(), c.offset.get(), c.size.get());
    let places: Vec<_> = all.iter().map(place).collect();
    for w in places.windows(2) {
        assert!((w[0].0, w[0].1 + w[0].2) <= (w[1].0, w[1].1), "{places:?}");
    }
    let count = |characteristics: u32, size: i32| {
        all.iter()
            .filter(|c| c.characteristics.get() == characteristics && c.size.get() == size)
            .count()
    };
    // (Two entries in each of two tables; two names, "one" and "two".)
    assert_eq!(count(0xC040_1040, 8), 4);
    assert_eq!(count(0xC020_1040, 6), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A function's other name (an `/ALTERNATENAME`'s here) moves with it in a
/// patch: its public is where the function is.
#[test]
fn a_patch_moves_a_functions_other_names() {
    let dir = scratch("relink-other-name-moved");
    let f = |size: usize| {
        coff(
            &[code(&named_code(1, size), &[], false)],
            &[Symbol("f", 0, 1, 0x20, 2)],
        )
    };
    write_aged(&dir.join("main.obj"), &main_calling("other"));
    write_aged(&dir.join("f.obj"), &f(32));
    let words = incremental_link(&["/ALTERNATENAME:other=f", "main.obj", "f.obj"]);
    patched_apart(&dir, &words);
    let place = |name: &str| {
        let publics = publics_of(&dir.join("out.pdb"));
        let p = publics.iter().find(|p| p.0 == name).expect(name);
        (p.1, p.2)
    };
    let first = place("f");
    assert_eq!(place("other"), first);
    std::fs::write(dir.join("f.obj"), f(400)).unwrap();
    let said = linked_apart(&dir, &words);
    assert!(said.contains("patch=true"), "{said}");
    assert_ne!(place("f"), first, "moved");
    assert_eq!(place("other"), place("f"));
    assert_eq!(
        called_by_main(&std::fs::read(dir.join("out.img")).unwrap()),
        1
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A definition removed that another object has as a weak external: that
/// object's is its default again.
#[test]
fn a_relink_gives_a_weak_external_its_default_back() {
    let dir = scratch("relink-weak-default");
    write_aged(&dir.join("main.obj"), &weak_alias(3));
    let b = |name: &'static str| {
        coff(
            &[
                code(&named_code(7, 32), &[], false),
                code(&named_code(8, 32), &[], false),
            ],
            &[Symbol("b", 0, 1, 0x20, 2), Symbol(name, 0, 2, 0x20, 2)],
        )
    };
    write_aged(&dir.join("b.obj"), &b("alias"));
    let words = incremental_link(&["main.obj", "b.obj"]);
    patched_apart(&dir, &words);
    let read = || std::fs::read(dir.join("out.img")).unwrap();
    assert_eq!(called_by_main(&read()), 8);
    std::fs::write(dir.join("b.obj"), b("unrelated")).unwrap();
    patched_apart(&dir, &words);
    let image = read();
    let mut at = u32_at(&image, optional_header(&image) + 16);
    // (The call, then any stubs, to `target`: a `ret`.)
    while let [0xE8 | 0xE9, offset @ ..] = at_rva(&image, at, 5) {
        let offset = i32::from_le_bytes(offset.try_into().unwrap());
        at = (at + 5).wrapping_add_signed(offset);
    }
    assert_eq!(at_rva(&image, at, 1), [0xC3]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Two members of a library with one name, their sections alike, each keep
/// a place of their own in a relink that isn't a patch (`/MAP`'s).
#[test]
fn a_relink_keeps_members_of_one_name_apart() {
    let dir = scratch("relink-twins-placed");
    let member = |symbol: &'static str, name: u8| {
        coff(
            &[code(&named_code(name, 32), &[], false)],
            &[Symbol(symbol, 0, 1, 0x20, 2)],
        )
    };
    let words = incremental_link(&["/MAP", "/INCLUDE:a", "/INCLUDE:b", "main.obj", "twins.lib"]);
    std::fs::write(dir.join("main.obj"), defining("main")).unwrap();
    for (a, b) in [(0x11u8, 0x12u8), (0x11, 0x13), (0x14, 0x13)] {
        let members = [
            ("util.obj/", member("a", a), &["a"][..]),
            ("util.obj/", member("b", b), &["b"][..]),
        ];
        std::fs::write(dir.join("twins.lib"), archive(&members)).unwrap();
        patched_apart(&dir, &words);
        let image = std::fs::read(dir.join("out.img")).unwrap();
        for name in [a, b] {
            let code = named_code(name, 32);
            assert!(image.windows(32).any(|w| w == code), "{name:#x}");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A datum whose alignment grew is aligned after a relink that isn't a
/// patch, too.
#[test]
fn a_relink_aligns_what_needs_more() {
    let dir = scratch("relink-aligned");
    let data = |fill: u8, size: usize, alignment: u32| {
        let section = Section {
            name: ".data",
            characteristics: 0xC000_0040 | alignment,
            data: vec![fill; size],
            relocations: Vec::new(),
            comdat: None,
        };
        coff(&[section], &[])
    };
    std::fs::write(dir.join("main.obj"), defining("main")).unwrap();
    std::fs::write(dir.join("first.obj"), data(0x55, 4, 0x0030_0000)).unwrap();
    for options in [&["/MAP"][..], &[]] {
        let _ = std::fs::remove_file(dir.join("out.ilk"));
        let mut words = incremental_link(options);
        words.extend(["main.obj", "first.obj", "v.obj"]);
        for (alignment, bytes) in [(0x0030_0000, 4u32), (0x0050_0000, 16)] {
            std::fs::write(dir.join("v.obj"), data(0x77, 16, alignment)).unwrap();
            patched_apart(&dir, &words);
            let image = std::fs::read(dir.join("out.img")).unwrap();
            let at = image.windows(16).position(|w| w == [0x77; 16]).unwrap();
            let (_, _, rva, _, file) = sections(&image)
                .into_iter()
                .filter(|s| s.4 as usize <= at)
                .max_by_key(|s| s.4)
                .unwrap();
            let rva = rva + n32(at) - file;
            assert!(rva.is_multiple_of(bytes), "{rva:#x}, {options:?}");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// An import library that couldn't be written, or that is gone, is written
/// by the next relink, though nothing changed.
#[test]
fn a_relink_writes_a_missing_import_library() {
    let dir = scratch("relink-implib");
    let object = coff(
        &[code(&named_code(1, 16), &[], true)],
        &[Symbol("g", 0, 1, 0x20, 2)],
    );
    std::fs::write(dir.join("g.obj"), object).unwrap();
    let mut words = incremental_link(&["/DLL", "/NOENTRY", "/EXPORT:g", "g.obj"]);
    words.retain(|w| *w != "/ENTRY:main");
    // (A directory of its name: it can't be written.)
    let library = dir.join("out.lib");
    std::fs::create_dir(&library).unwrap();
    let said = linked_apart(&dir, &words);
    assert!(said.contains("errors=[1104]"), "{said}");
    std::fs::remove_dir(&library).unwrap();
    for what in ["after it couldn't be", "once it was removed"] {
        patched_apart(&dir, &words);
        assert!(library.is_file(), "{what}");
        std::fs::remove_file(&library).unwrap();
    }
    patched_apart(&dir, &words);
    assert!(dir.join("out.exp").is_file());
    let _ = std::fs::remove_dir_all(&dir);
}

/// A relink with `/Brepro` is never a patch, which doesn't hash the whole
/// image: its time stamp is a full link's.
#[test]
fn a_reproducible_relink_has_its_hash() {
    let dir = scratch("relink-brepro");
    let words = incremental_link(&["/Brepro", "main.obj", "f.obj"]);
    std::fs::write(dir.join("main.obj"), main_calling("f")).unwrap();
    for name in [1u8, 2] {
        let object = coff(
            &[code(&named_code(name, 16), &[], true)],
            &[Symbol("f", 0, 1, 0x20, 2)],
        );
        std::fs::write(dir.join("f.obj"), object).unwrap();
        assert!(!patched_apart(&dir, &words));
        let image = std::fs::read(dir.join("out.img")).unwrap();
        assert_ne!(u32_at(&image, u32_at(&image, 0x3C) as usize + 8), 0);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A warning `/WX` makes an error of is one again in the next relink.
#[test]
fn a_relink_says_again_what_wx_refused() {
    let dir = scratch("relink-wx");
    std::fs::write(dir.join("main.obj"), defining("main")).unwrap();
    let words = incremental_link(&["/WX", "/SECTION:.none,R", "main.obj"]);
    for _ in 0..3 {
        let said = linked_apart(&dir, &words);
        assert!(said.contains("errors=[1218]"), "{said}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A link that can't replace the image (it is running, say) leaves its PDB
/// as it was.
#[cfg(windows)]
#[test]
fn an_image_that_stays_keeps_its_pdb() {
    use std::os::windows::fs::OpenOptionsExt;
    const SHARE_READ: u32 = 1;
    let dir = scratch("image-locked");
    for words in [debug_link(&["main.obj"]), incremental_link(&["main.obj"])] {
        std::fs::write(dir.join("main.obj"), defining("main")).unwrap();
        patched_apart(&dir, &words);
        let pdb = std::fs::read(dir.join("out.pdb")).unwrap();
        let image = std::fs::read(dir.join("out.img")).unwrap();
        let running = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(SHARE_READ)
            .open(dir.join("out.img"))
            .unwrap();
        let main = [code(&named_code(1, 64), &[], false)];
        let main = coff(&main, &[Symbol("main", 0, 1, 0x20, 2)]);
        std::fs::write(dir.join("main.obj"), main).unwrap();
        let said = linked_apart(&dir, &words);
        assert!(said.contains("errors=[1104]"), "{said}");
        drop(running);
        assert!(std::fs::read(dir.join("out.img")).unwrap() == image);
        assert!(std::fs::read(dir.join("out.pdb")).unwrap() == pdb);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A file an option names (`/ORDER`'s, `/STUB`'s, `/BASE:@`'s) that changed
/// makes the relink a full one, which takes the new file: its stub, its
/// base, and its order (which the last layout, kept, wouldn't have). With
/// the files as they were, a changed object is patched in.
#[test]
fn a_relink_takes_the_files_options_name() {
    let dir = scratch("named-files");
    let at = |n: &str| std::path::absolute(dir.join(n)).unwrap();
    let options = [
        format!("/ORDER:@{}", at("order.txt").display()),
        format!("/STUB:{}", at("stub.exe").display()),
        format!("/BASE:@{},me", at("bases.txt").display()),
    ];
    let mut words = vec![
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/DEBUG",
        "/OPT:NOREF",
        "/TURBONOP:incremental",
    ];
    words.extend(options.iter().map(String::as_str));
    words.push("main.obj");
    let stub = |fill: u8| {
        let mut b = vec![fill; 0x80];
        b[..2].copy_from_slice(b"MZ");
        b[0x18] = 0x40;
        b
    };
    for (what, fill, order, stub_fill, base, patched) in [
        ("the first link", 1u8, "f g", 1u8, "0x180000000", false),
        ("an object changed", 2, "f g", 1, "0x180000000", true),
        ("the order changed", 2, "g f", 1, "0x180000000", false),
        ("an object changed", 3, "g f", 1, "0x180000000", true),
        ("the stub changed", 3, "g f", 2, "0x180000000", false),
        ("an object changed", 4, "g f", 2, "0x180000000", true),
        ("the base changed", 4, "g f", 2, "0x190000000", false),
    ] {
        // (main, f and g, each told by its first bytes.)
        let body = |name: u8| code(&[0xB0, name, 0xB0, fill, 0xC3], &[], true);
        let mut main = [body(0), body(b'f'), body(b'g')];
        main[0].comdat = None;
        let symbols = [
            Symbol("main", 0, 1, 0x20, 2),
            Symbol("f", 0, 2, 0x20, 2),
            Symbol("g", 0, 3, 0x20, 2),
        ];
        std::fs::write(dir.join("main.obj"), coff(&main, &symbols)).unwrap();
        std::fs::write(dir.join("order.txt"), order.replace(' ', "\r\n")).unwrap();
        std::fs::write(dir.join("stub.exe"), stub(stub_fill)).unwrap();
        std::fs::write(dir.join("bases.txt"), format!("me {base} 0x10000000\r\n")).unwrap();
        assert_eq!(patched_apart(&dir, &words), patched, "{what}: patched");

        let image = std::fs::read(dir.join("out.img")).unwrap();
        let place = |name: u8| {
            let wanted = [0xB0, name, 0xB0, fill, 0xC3];
            let mut found = image.windows(5).enumerate().filter(|w| w.1 == wanted);
            let at = found.next().expect("the function, as it is now").0;
            assert!(found.next().is_none());
            at
        };
        assert_eq!(
            place(b'f') < place(b'g'),
            order == "f g",
            "{what}: the functions' order"
        );
        assert_eq!(image[0x7F], stub_fill, "{what}: the stub");
        let pe = u32_at(&image, 0x3C) as usize;
        assert_eq!(
            format!(
                "{:#x}",
                u64::from_le_bytes(image[pe + 48..pe + 56].try_into().unwrap())
            ),
            base,
            "{what}: the base"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// With `/MAP` no relink is a patch, which writes no map: the map is the
/// image's, each time.
#[test]
fn a_relink_writes_its_map() {
    let dir = scratch("map-relink");
    let words = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/DEBUG",
        "/TURBONOP:incremental",
        "/MAP",
        "main.obj",
    ];
    for fill in [1u8, 2] {
        let main = [code(&[0xB0, fill, 0xC3], &[], false)];
        std::fs::write(
            dir.join("main.obj"),
            coff(&main, &[Symbol("main", 0, 1, 0x20, 2)]),
        )
        .unwrap();
        let _ = std::fs::remove_file(dir.join("out.map"));
        assert!(!patched_apart(&dir, &words), "patched");
        let map = std::fs::read_to_string(dir.join("out.map")).unwrap();
        assert!(map.contains(" main "), "{map}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// An image made native by an object's directive has its checksum, after a
/// relink too.
#[test]
fn a_native_images_relink_has_its_checksum() {
    let dir = scratch("native-relink");
    std::fs::write(
        dir.join("says.obj"),
        with_directives("says", " /SUBSYSTEM:NATIVE "),
    )
    .unwrap();
    let words = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/DEBUG",
        "/TURBONOP:incremental",
        "main.obj",
        "says.obj",
    ];
    for fill in [1u8, 2] {
        let main = [code(&[0xB0, fill, 0xC3], &[], false)];
        std::fs::write(
            dir.join("main.obj"),
            coff(&main, &[Symbol("main", 0, 1, 0x20, 2)]),
        )
        .unwrap();
        patched_apart(&dir, &words);
        let image = std::fs::read(dir.join("out.img")).unwrap();
        let at = turbonop_linker::write::checksum_offset(&image);
        assert_eq!(u16_at(&image, at + 4), 1, "a native image");
        assert_eq!(
            u32_at(&image, at),
            turbonop_linker::write::checksum(&image),
            "link {fill}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// An incremental link keeps the imports apart, in `.idata`: one section,
/// with the import library's characteristics (its null descriptor's, read
/// and write), the directory's null entry right after the DLLs' (it once
/// went to a second `.idata` of its own, leaving the directory unended).
#[test]
fn an_incremental_links_import_directory_ends_with_its_null_entry() {
    let dir = scratch("incremental-idata");
    std::fs::write(dir.join("x.obj"), object(&[0xC3], &[], &[Sym("f", 1)])).unwrap();
    run(
        &dir,
        &["/NODEFAULTLIB", "/NOENTRY", "/DLL", "/EXPORT:f", "x.obj"],
    )
    .expect("the DLL links");
    std::fs::rename(dir.join("out.lib"), dir.join("x.lib")).unwrap();
    let main = object(
        &[0xFF, 0x15, 0, 0, 0, 0, 0xC3],
        &[(2, 1, 4)], // REL32 to __imp_f
        &[Sym("main", 1), Sym("__imp_f", 0)],
    );
    std::fs::write(dir.join("main.obj"), main).unwrap();
    let image = run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/TURBONOP:incremental",
            "main.obj",
            "x.lib",
        ],
    )
    .expect("links");
    let idata: Vec<(String, u32)> = section_characteristics(&image)
        .into_iter()
        .filter(|s| s.0 == ".idata")
        .collect();
    assert_eq!(idata, [(".idata".to_owned(), 0xC000_0040)]);
    let (rva, size) = directory(&image, 1);
    assert_eq!(size, 2 * 20, "x.dll's entry and the null one");
    assert_eq!(at_rva(&image, rva + 20, 20), [0; 20], "the null entry");
    assert_eq!(
        import_names(&image),
        [("out.img".to_owned(), vec!["f".to_owned()])]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// An incremental link's contributions carry their sections' CRCs as a
/// full link's do (an incremental link folds nothing: the checksum each
/// one's definition gives), and a patch relink has a changed section's.
#[test]
fn a_patch_relinks_contribution_crcs() {
    let dir = scratch("crcs-patch");
    let data = |seed: u8| Section {
        name: ".data",
        characteristics: 0xC030_0040,
        data: (0..44u8).map(|i| i.wrapping_mul(7) ^ seed).collect(),
        relocations: Vec::new(),
        comdat: None,
    };
    let main = [code(&[0x90, 0xC3], &[], false)];
    std::fs::write(
        dir.join("main.obj"),
        coff(&main, &[Symbol("main", 0, 1, 0x20, 2)]),
    )
    .unwrap();
    let words = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/DEBUG",
        "/TURBONOP:incremental",
        "main.obj",
        "data.obj",
    ];
    for (seed, patched) in [(1u8, false), (2, true)] {
        let d = [data(seed)];
        std::fs::write(
            dir.join("data.obj"),
            with_checksums(
                coff(&d, &[Symbol("table", 0, 1, 0, 2)]),
                &[0x5000_0000 | u32::from(seed)],
            ),
        )
        .unwrap();
        // (Each link in a process of its own: a link's inputs stay mapped
        // until its process ends, and the next link's is rewritten.)
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "link_in_a_process_of_its_own",
                "--ignored",
                "--nocapture",
            ])
            .env("TURBONOP_RULES_DIR", &dir)
            .env("TURBONOP_RULES_WORDS", words.join("\n"))
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&child.stdout);
        assert!(said.contains("errors=[]"), "{said}");
        assert!(
            said.contains(&format!("patch={patched}")),
            "a patch relink: {said}"
        );
        let crcs = contribution_crcs(&dir.join("out.pdb"));
        let want = (44, 0x5000_0000 | u32::from(seed));
        assert!(crcs.contains(&want), "{want:x?} in {crcs:x?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// What a PDB says of its injected sources: each `/src/headerblock`
/// entry's (name, virtual name, CRC, size, its stream's bytes), and
/// `* Linker *`'s source files with their checksums' kinds and bytes.
type Injected = (
    Vec<(String, String, u32, u32, Vec<u8>)>,
    Vec<(String, u8, Vec<u8>)>,
);

fn injected_sources(pdb: &Path) -> Injected {
    let data = std::fs::read(pdb).unwrap();
    let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
    let names = pdb.names().unwrap();
    let name = |o: u32| String::from_utf8(names.get(o).unwrap().to_vec()).unwrap();
    let stream = |n: &str| -> Option<Vec<u8>> {
        let s = pdb.msf().stream(pdb.info().named_stream(n)?).ok()?;
        Some(s.to_vec())
    };
    let mut sources = Vec::new();
    if let Some(block) = stream("/src/headerblock") {
        assert_eq!(u32_at(&block, 0), 19_980_827, "the header's version");
        assert_eq!(u32_at(&block, 4) as usize, block.len(), "the header's size");
        let count = u32_at(&block, 64) as usize;
        let words = u32_at(&block, 72) as usize;
        let at = 76 + 4 * words + 4;
        for k in 0..count {
            let e = at + 44 * k;
            let (file, virtual_name) = (name(u32_at(&block, e + 20)), name(u32_at(&block, e + 28)));
            assert_eq!(
                u32_at(&block, e),
                u32_at(&block, e + 28),
                "keyed by its virtual name"
            );
            let bytes = stream(&format!("/src/files/{virtual_name}")).expect("its stream");
            sources.push((
                file,
                virtual_name,
                u32_at(&block, e + 12),
                u32_at(&block, e + 16),
                bytes,
            ));
        }
    }
    sources.sort();
    let dbi = pdb.dbi().unwrap();
    let (i, linker) = dbi
        .modules()
        .iter()
        .enumerate()
        .find(|(_, m)| m.name == b"* Linker *")
        .unwrap();
    let files = dbi.module_files(i).unwrap();
    let mut checksums = Vec::new();
    let s = pdb.module_stream(linker).unwrap().unwrap();
    for (kind, c) in s.subsections() {
        if kind != 0xF4 {
            continue;
        }
        let mut at = 0usize;
        while at + 6 <= c.len() {
            let len = usize::from(c[at + 4]);
            checksums.push((
                name(u32_at(c, at)),
                c[at + 5],
                c[at + 6..at + 6 + len].to_vec(),
            ));
            at = (at + 6 + len).next_multiple_of(4);
        }
    }
    let files: Vec<String> = files
        .iter()
        .map(|f| String::from_utf8(f.to_vec()).unwrap())
        .collect();
    assert_eq!(
        files,
        checksums.iter().map(|c| c.0.clone()).collect::<Vec<_>>(),
        "* Linker *'s files are its checksums'"
    );
    (sources, checksums)
}

/// The `/NATVIS` files, in the PDB as link.exe 14.52 puts them there: each
/// an injected source (`/src/headerblock`'s entry: its name as given, its
/// virtual name that in lower case, the PDB's CRC-32 of it and its size;
/// its bytes in `/src/files/<virtual name>`), and each a source file of
/// `* Linker *` by its full path, with its SHA-256. One that can't be read
/// is LNK1104.
#[test]
fn natvis_files_are_in_the_pdb_as_link_exes() {
    let dir = scratch("natvis");
    let main = [code(&[0xC3], &[], false)];
    std::fs::write(
        dir.join("main.obj"),
        coff(&main, &[Symbol("main", 0, 1, 0x20, 2)]),
    )
    .unwrap();
    let files = [
        ("One.natvis", &b"<AutoVisualizer/>"[..]),
        ("two.natvis", b"<two/>"),
    ];
    for (n, b) in files {
        std::fs::write(dir.join(n), b).unwrap();
    }
    let full = |n: &str| {
        std::path::absolute(dir.join(n))
            .unwrap()
            .display()
            .to_string()
    };
    // (The second with slashes, as rustc gives them: its virtual name has
    // backslashes.)
    let given = |n: &str| match n {
        "two.natvis" => full(n).replace('\\', "/"),
        _ => full(n),
    };
    let flags: Vec<String> = files
        .iter()
        .map(|f| format!("/NATVIS:{}", given(f.0)))
        .collect();
    let mut words = vec![
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/DEBUG",
    ];
    words.extend(flags.iter().map(String::as_str));
    words.push("main.obj");
    run(&dir, &words).expect("links");
    let (sources, checksums) = injected_sources(&dir.join("out.pdb"));
    let mut want: Vec<_> = files
        .iter()
        .map(|&(n, b)| {
            (
                given(n),
                full(n).to_lowercase().replace('/', "\\"),
                turbonop_core::crc32::update(0, b),
                n32(b.len()),
                b.to_vec(),
            )
        })
        .collect();
    want.sort();
    assert_eq!(sources, want);
    let want: Vec<_> = files
        .iter()
        .map(|&(n, b)| {
            use sha2::Digest;
            (full(n), 3, sha2::Sha256::digest(b).to_vec())
        })
        .collect();
    assert_eq!(checksums, want);
    // (One that isn't there.)
    let missing = format!("/NATVIS:{}", full("missing.natvis"));
    assert_eq!(
        run(
            &dir,
            &[
                "/NODEFAULTLIB",
                "/ENTRY:main",
                "/SUBSYSTEM:CONSOLE",
                "/DEBUG",
                &missing,
                "main.obj"
            ]
        ),
        Err(vec![1104])
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A patch relink keeps the last PDB's injected sources (`/NATVIS`'s) if
/// the files are as they were; one that changed makes the relink a full
/// one, its new bytes in the PDB.
#[test]
fn a_patch_keeps_the_natvis_files() {
    let dir = scratch("natvis-patch");
    let natvis = std::path::absolute(dir.join("a.natvis")).unwrap();
    let flag = format!("/NATVIS:{}", natvis.display());
    let words = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/DEBUG",
        "/TURBONOP:incremental",
        &flag,
        "main.obj",
    ];
    for (code_byte, text, patched) in [
        (0x90u8, &b"<first/>"[..], false),
        (0xCC, b"<first/>", true),
        (0xCC, b"<second/>", false),
    ] {
        let main = [code(&[code_byte, 0xC3], &[], false)];
        std::fs::write(
            dir.join("main.obj"),
            coff(&main, &[Symbol("main", 0, 1, 0x20, 2)]),
        )
        .unwrap();
        std::fs::write(&natvis, text).unwrap();
        assert_eq!(patched_apart(&dir, &words), patched, "a patch relink");
        let (sources, checksums) = injected_sources(&dir.join("out.pdb"));
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0].4, text, "the file's bytes");
        assert_eq!(checksums.len(), 1);
    }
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
    let image = run(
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
        let image = run(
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

/// link.exe 14.52's exports, line for line:
/// - The `.def` file's exports come first, then the command line's, then
///   the objects' directives'; the first of a name is kept. A repeat is
///   LNK4197 if it says otherwise: a `.def`'s or the command line's if it
///   differs at all; a directive's (about its object, in order among its
///   other messages) if it gives another ordinal, adds `NONAME` or
///   `PRIVATE`, differs in `DATA`, or names another symbol as written, and
///   for `EXPORTAS` only against a `.def`'s or the command line's.
/// - A forwarder (`x=dll.g`) needs `g` defined (one by ordinal,
///   `dll.#5`, its own name): LNK2001 for each export of the `.def` or the
///   command line whose symbol nothing defines, by export name, about the
///   `.def` or the link, even with `/FORCE:UNRESOLVED`.
/// - An object's first bad export (LNK1161, LNK1119) ends the link.
#[test]
fn exports_are_link_exes() {
    let dir = scratch("export-repeats");
    std::fs::write(dir.join("f.obj"), defining("f")).unwrap();
    let dll = ["/NODEFAULTLIB", "/DLL", "/NOENTRY"];
    let with = |more: &[&str]| -> Vec<String> {
        let words: Vec<&str> = dll.iter().chain(more).copied().collect();
        let mut lines = output_lines(&dir, &words);
        lines.retain(|l| !l.starts_with("   Creating library"));
        lines
    };
    let repeated = |about: &str, name: &str| {
        format!(
            "{about} : warning LNK4197: '{name}' is exported more than once; the first export counts"
        )
    };
    // Directives, against the command line's `gg,@7`: `gg` (no ordinal)
    // agrees; PRIVATE added, EXPORTAS (against the command line's), DATA
    // don't; `gg,` agrees but has an extra delimiter.
    std::fs::write(
        dir.join("g.obj"),
        with_directives(
            "gg",
            "/EXPORT:gg /EXPORT:gg,PRIVATE /EXPORT:gg,EXPORTAS,zz /EXPORT:gg,DATA /EXPORT:gg,",
        ),
    )
    .unwrap();
    let g = "g.obj";
    assert_eq!(
        with(&["/EXPORT:gg,@7", "f.obj", "g.obj"]),
        [
            repeated(g, "gg"),
            repeated(g, "gg"),
            repeated(g, "gg"),
            format!("{g} : warning LNK4051: /EXPORT has a comma too many"),
        ]
    );
    // Among directives: EXPORTAS never; against the first, not the last.
    std::fs::write(
        dir.join("h.obj"),
        with_directives(
            "hh",
            "/EXPORT:hh,@3 /EXPORT:hh,EXPORTAS,zz /EXPORT:hh,@4 /EXPORT:hh,@3 /EXPORT:hh",
        ),
    )
    .unwrap();
    assert_eq!(with(&["f.obj", "h.obj"]), [repeated("h.obj", "hh")]);
    // The .def's first, then the command line's (each against the .def's
    // `f @3`; the command line's about the link). The .def's dropped
    // `f @5` still counts in the ordinals' range: three slots, 3 to 5.
    std::fs::write(dir.join("o.def"), "EXPORTS\n  f @3\n  f @3\n  f @5\n").unwrap();
    let def = format!("/DEF:{}", input(&dir, "o.def"));
    let words = ["/EXPORT:f,@4", &def, "/EXPORT:f,@4", "f.obj"];
    assert_eq!(
        with(&words),
        [
            // (Named as given, its directory too.)
            repeated(&input(&dir, "o.def"), "f"),
            repeated("LINK", "f"),
            repeated("LINK", "f")
        ]
    );
    let all: Vec<&str> = dll.iter().chain(&words).copied().collect();
    let image = run(&dir, &all).expect("links");
    let header = at_rva(&image, directory(&image, 0).0, 40);
    assert_eq!((u32_at(header, 16), u32_at(header, 20)), (3, 3));
    // Exports whose symbols nothing defines, by export name.
    std::fs::write(dir.join("mix.def"), "EXPORTS\n  m=other.k\n  c=zz1\n").unwrap();
    let def = format!("/DEF:{}", input(&dir, "mix.def"));
    let lib = input(&dir, "out.lib");
    let unresolved =
        |about: &str, name: &str| format!("{about} : error LNK2001: undefined symbol {name}");
    assert_eq!(
        with(&[
            &def,
            "/EXPORT:d=other.h",
            "/EXPORT:a=yy",
            "/EXPORT:x=other.f",
            "f.obj"
        ]),
        [
            unresolved("LINK", "yy"),
            unresolved("mix.def", "zz1"),
            unresolved("LINK", "h"),
            unresolved("mix.def", "k"),
            format!("{lib} : fatal error LNK1120: 4 undefined symbols"),
        ]
    );
    assert_eq!(
        with(&["/EXPORT:x=other.#5", "/FORCE:UNRESOLVED", "f.obj"]),
        [
            unresolved("LINK", "x"),
            format!("{lib} : fatal error LNK1120: 1 undefined symbols"),
        ]
    );
    // An object's first bad export ends the link.
    std::fs::write(
        dir.join("bad.obj"),
        with_directives("bad", "/EXPORT:bad,BAD /EXPORT:bad,@0"),
    )
    .unwrap();
    assert_eq!(
        with(&["f.obj", "bad.obj"]),
        ["bad.obj : fatal error LNK1161: malformed export"]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// link.exe 14.52's unresolved symbols, line for line: what the command
/// line wants first (the `/INCLUDE`s in order, then the entry point), a
/// line for each object that refers to it (LNK2001), or the link's if none
/// does; then the rest by first reference, each followed by a line for
/// each other object that refers to it (LNK2001, though from a function),
/// in the objects' order. LNK1120 counts symbols.
#[test]
fn every_object_that_refers_to_an_unresolved_symbol_is_said() {
    let dir = scratch("unresolved-objects");
    // fa calls alpha; fb calls alpha and beta.
    let a = object(
        &[0xE8, 0, 0, 0, 0, 0xC3],
        &[(1, 1, 4)],
        &[Sym("fa", 1), Sym("alpha", 0)],
    );
    let b = object(
        &[0xE8, 0, 0, 0, 0, 0xE8, 0, 0, 0, 0, 0xC3],
        &[(1, 1, 4), (6, 2, 4)],
        &[Sym("fb", 1), Sym("alpha", 0), Sym("beta", 0)],
    );
    std::fs::write(dir.join("a.obj"), a).unwrap();
    std::fs::write(dir.join("b.obj"), b).unwrap();
    let lines = output_lines(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:fa",
            "/SUBSYSTEM:CONSOLE",
            "/INCLUDE:fb",
            "/INCLUDE:beta",
            "/INCLUDE:gamma",
            "a.obj",
            "b.obj",
        ],
    );
    let out = input(&dir, "out.img");
    assert_eq!(
        lines,
        [
            "b.obj : error LNK2001: undefined symbol beta".to_owned(),
            "LINK : error LNK2001: undefined symbol gamma".to_owned(),
            "a.obj : error LNK2019: undefined symbol alpha, used by function fa".to_owned(),
            "b.obj : error LNK2001: undefined symbol alpha".to_owned(),
            format!("{out} : fatal error LNK1120: 3 undefined symbols"),
        ]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// link.exe 14.52's order of messages: each object's invalid directives
/// (LNK4229) and then its symbols' (LNK2005) as it is loaded; then the
/// exports pass, the command line's exports' messages and each object's
/// directives' in the objects' order; then LNK4216 for an export named for
/// the entry point.
#[test]
fn the_exports_messages_come_after_the_objects() {
    let dir = scratch("exports-pass");
    std::fs::write(dir.join("e.obj"), defining("e")).unwrap();
    std::fs::write(
        dir.join("y.obj"),
        with_directives("e", "/EXPORT:y1, /BOGUS1"),
    )
    .unwrap();
    std::fs::write(
        dir.join("z.obj"),
        with_directives("e", "/EXPORT:z1, /BOGUS2"),
    )
    .unwrap();
    std::fs::write(dir.join("y1.obj"), defining("y1")).unwrap();
    std::fs::write(dir.join("z1.obj"), defining("z1")).unwrap();
    let lines = output_lines(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/DLL",
            "/ENTRY:e",
            "/EXPORT:e,",
            "e.obj",
            "y.obj",
            "z.obj",
            "y1.obj",
            "z1.obj",
        ],
    );
    let out = input(&dir, "out.dll");
    let lnk4051 = |about: &str| format!("{about} : warning LNK4051: /EXPORT has a comma too many");
    assert_eq!(
        lines,
        [
            "y.obj : warning LNK4229: skipped a directive this linker doesn't know: '/BOGUS1'"
                .to_owned(),
            "y.obj : error LNK2005: e is also defined in e.obj".to_owned(),
            "z.obj : warning LNK4229: skipped a directive this linker doesn't know: '/BOGUS2'"
                .to_owned(),
            "z.obj : error LNK2005: e is also defined in e.obj".to_owned(),
            lnk4051("LINK"),
            lnk4051("y.obj"),
            lnk4051("z.obj"),
            "LINK : warning LNK4216: the entry point is exported too: e".to_owned(),
            format!(
                "   Creating library {} and object {}",
                input(&dir, "out.lib"),
                input(&dir, "out.exp")
            ),
            format!(
                "{out} : fatal error LNK1169: no image made, because of the duplicate symbols above"
            ),
        ]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// An object defining `function` (code) with a `.foo` section of
/// `characteristics`.
fn foo_object(function: &'static str, characteristics: u32) -> Vec<u8> {
    coff(
        &[
            code(&[0xC3], &[], false),
            Section {
                name: ".foo",
                characteristics,
                data: vec![1, 0, 0, 0],
                relocations: Vec::new(),
                comdat: None,
            },
        ],
        &[Symbol(function, 0, 1, 0x20, 2)],
    )
}

/// LNK4078 (link.exe 14.52): each new set of attributes of a section name
/// after its first, about the object it first comes in, with that
/// section's characteristics, as each object loads (a library member's
/// after the command line's objects); alignment doesn't count.
#[test]
fn sections_of_a_name_with_other_attributes_are_said() {
    let dir = scratch("lnk4078");
    std::fs::write(dir.join("a.obj"), foo_object("main", 0x4030_0040)).unwrap();
    std::fs::write(dir.join("g.obj"), foo_object("getg", 0x4050_0040)).unwrap();
    std::fs::write(dir.join("f.obj"), foo_object("getf", 0x6030_0040)).unwrap();
    std::fs::write(dir.join("f2.obj"), foo_object("getf2", 0x6030_0040)).unwrap();
    std::fs::write(
        dir.join("b.lib"),
        archive(&[("b.obj", foo_object("getb", 0xC030_0040), &["getb"])]),
    )
    .unwrap();
    let lines = output_lines(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/INCLUDE:getb",
            "/INCLUDE:getg",
            "/INCLUDE:getf",
            "/INCLUDE:getf2",
            "a.obj",
            "b.lib",
            "g.obj",
            "f.obj",
            "f2.obj",
        ],
    );
    let lnk4078 = |about: &str, characteristics: &str| {
        format!(
            "{about} : warning LNK4078: another section '.foo', with attributes of its own ({characteristics})"
        )
    };
    assert_eq!(
        lines,
        [
            lnk4078("f.obj", "60300040"),
            lnk4078("b.lib(b.obj)", "C0300040"),
        ]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// link.exe's import library (link.exe 14.52): written, and said, where
/// its exports pass ends (before the unresolved symbols' lines and the
/// layout's warnings), even when the link ends at its unresolved symbols
/// (LNK1120) or its symbols defined twice (LNK1169); not when an export's
/// symbol is unresolved, which ends the link before LNK4216. A `.def` file
/// that can't be read is LNK1104, in the exports pass, after the objects'
/// own messages.
#[test]
fn the_import_library_is_written_where_the_exports_pass_ends() {
    let dir = scratch("creating-library");
    std::fs::write(dir.join("e.obj"), defining("e")).unwrap();
    std::fs::write(dir.join("e2.obj"), defining("e")).unwrap();
    let out = input(&dir, "out.dll");
    let lib = input(&dir, "out.lib");
    let exp = input(&dir, "out.exp");
    let creating = format!("   Creating library {lib} and object {exp}");
    let lnk4216 = "LINK : warning LNK4216: the entry point is exported too: e".to_owned();
    let base = ["/NODEFAULTLIB", "/DLL", "/ENTRY:e", "/EXPORT:e", "e.obj"];
    let lines = |more: &[&str]| {
        let _ = std::fs::remove_file(dir.join("out.lib"));
        let _ = std::fs::remove_file(dir.join("out.exp"));
        let words: Vec<&str> = base.iter().chain(more).copied().collect();
        let lines = output_lines(&dir, &words);
        let written = (dir.join("out.lib").exists(), dir.join("out.exp").exists());
        (lines, written)
    };
    assert_eq!(
        lines(&["/SECTION:.zzz,R"]),
        (
            vec![
                lnk4216.clone(),
                creating.clone(),
                "LINK : warning LNK4039: /SECTION names '.zzz', which the image doesn't have"
                    .to_owned(),
            ],
            (true, true)
        )
    );
    assert_eq!(
        lines(&["/INCLUDE:nope"]),
        (
            vec![
                lnk4216.clone(),
                creating.clone(),
                "LINK : error LNK2001: undefined symbol nope".to_owned(),
                format!("{out} : fatal error LNK1120: 1 undefined symbols"),
            ],
            (true, true)
        )
    );
    assert_eq!(
        lines(&["e2.obj"]),
        (
            vec![
                "e2.obj : error LNK2005: e is also defined in e.obj".to_owned(),
                lnk4216.clone(),
                creating.clone(),
                format!(
                    "{out} : fatal error LNK1169: no image made, because of the duplicate symbols above"
                ),
            ],
            (true, true)
        )
    );
    assert_eq!(
        lines(&["/EXPORT:nope2", "/INCLUDE:nope"]),
        (
            vec![
                "LINK : error LNK2001: undefined symbol nope2".to_owned(),
                format!("{lib} : fatal error LNK1120: 1 undefined symbols"),
            ],
            (false, false)
        )
    );
    let def = input(&dir, "missing.def");
    assert_eq!(
        lines(&["e2.obj", &format!("/DEF:{def}")]),
        (
            vec![
                "e2.obj : error LNK2005: e is also defined in e.obj".to_owned(),
                format!("LINK : fatal error LNK1104: cannot open file '{def}'"),
            ],
            (false, false)
        )
    );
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
    let lnk1295 = config::Diagnostic::Fatal(
        1295,
        "'/FIXED' can't be combined with '/DYNAMICBASE'; remove '/FIXED'".into(),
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
        let got = run(&dir, &words).map(|image| {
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
        [config::Diagnostic::Warning(
            4075,
            "'/FIXED' has no effect together with '/PROFILE'".into()
        )]
    );
    for (more, want) in [
        (&["/FIXED", "/PROFILE"][..], (0x8160, 0x0022)),
        (&["/DYNAMICBASE:NO", "/PROFILE"][..], (0x8120, 0x0022)),
    ] {
        let image = run(&dir, &with(more)).expect("links");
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

/// An import library's descriptor objects (its DLL's descriptor, the null
/// descriptor, the null thunk: three objects of one name in one library)
/// are one module, as link.exe 14.52 makes them: where the first was
/// loaded, named for the DLL, its records theirs one after another (C11's
/// `S_OBJNAME_ST` and `S_COMPILE2_ST` written as `S_OBJNAME` and
/// `S_COMPILE2`). It has the import tables' pieces those objects made
/// (the directory entry, the null one, the tables' terminators, the DLL's
/// name); `Import:` has each import's entries, hint/name and thunk.
#[test]
fn an_import_librarys_descriptor_objects_are_one_module() {
    let root = scratch("descriptors");
    let (dll, exe) = (root.join("dll"), root.join("exe"));
    std::fs::create_dir_all(&dll).unwrap();
    std::fs::create_dir_all(&exe).unwrap();
    let syms = [Sym("zeta", 1), Sym("alpha", 1)];
    std::fs::write(dll.join("f.obj"), object(&[0xC3], &[], &syms)).unwrap();
    run(
        &dll,
        &[
            "/NODEFAULTLIB",
            "/NOENTRY",
            "/DLL",
            "/EXPORT:zeta",
            "/EXPORT:alpha",
            "f.obj",
        ],
    )
    .expect("the DLL links");
    std::fs::copy(dll.join("out.lib"), exe.join("x.lib")).unwrap();
    std::fs::write(
        exe.join("main.obj"),
        calling(&["zeta".to_owned(), "alpha".to_owned()]),
    )
    .unwrap();
    run(
        &exe,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/DEBUG",
            "main.obj",
            "x.lib",
        ],
    )
    .expect("links");
    let data = std::fs::read(exe.join("out.pdb")).unwrap();
    let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
    let dbi = pdb.dbi().unwrap();
    let names: Vec<&[u8]> = dbi.modules().iter().map(|m| m.name).collect();
    let main = std::path::absolute(exe.join("main.obj")).unwrap();
    assert_eq!(
        names,
        [
            main.display().to_string().as_bytes(),
            b"out.img",
            b"Import:out.img",
            b"* Linker *"
        ]
    );
    let module = &dbi.modules()[1];
    let s = pdb.module_stream(module).unwrap().expect("its stream");
    let b = s.symbol_bytes();
    let mut kinds = Vec::new();
    let mut at = 0usize;
    while at + 4 <= b.len() {
        kinds.push(u16_at(b, at + 2));
        at += 2 + usize::from(u16_at(b, at));
    }
    assert_eq!(kinds, [0x1101, 0x1116, 0x1101, 0x1116, 0x1101, 0x1116]);
    assert!(b.windows(8).any(|w| w == b"out.img\0"), "S_OBJNAME's name");
    // (Each module's contributions: size and characteristics.)
    let of = |m: u16| {
        let mut v: Vec<(i32, u32)> = dbi
            .section_contribs()
            .unwrap()
            .iter()
            .filter(|c| c.module_index.get() == m)
            .map(|c| (c.size.get(), c.characteristics.get()))
            .collect();
        v.sort_unstable();
        v
    };
    assert_eq!(
        of(1),
        [
            (8, 0xC020_0040),
            (8, 0xC040_0040),
            (8, 0xC040_0040),
            (20, 0xC030_0040),
            (20, 0xC030_0040)
        ]
    );
    assert_eq!(
        of(2),
        [
            (6, 0x6010_1020),
            (6, 0x6010_1020),
            (8, 0xC020_1040),
            (8, 0xC020_1040),
            (8, 0xC040_1040),
            (8, 0xC040_1040),
            (8, 0xC040_1040),
            (8, 0xC040_1040)
        ]
    );
    let _ = std::fs::remove_dir_all(&root);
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
                .filter(|d| !d.warning)
                .map(|d| {
                    let source = d.source.as_deref().map(|s| Path::new(s).file_name());
                    (d.code, d.message.as_str(), source.flatten())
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

/// x86 data (`.data`, read-write) of `data`, aligned to `align` (a power
/// of two).
fn x86_data(data: &[u8], align: u32, relocations: &[(u32, u32, u16)]) -> Section {
    Section {
        name: ".data",
        characteristics: 0xC000_0040 | ((align.trailing_zeros() + 1) << 20),
        data: data.to_vec(),
        relocations: relocations.to_vec(),
        comdat: None,
    }
}

/// `@feat.00` (absolute) of `flags`: 1, compatible with `/SAFESEH`.
fn feat(flags: u32) -> Symbol {
    Symbol("@feat.00", flags, -1, 0, 3)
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
            let image = run(&dir, &words).expect("links");
            if kind == addr && !fixed {
                // A DLL without /DYNAMICBASE: not moved.
                let dll = run(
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
            let image =
                run(&dir, &words).unwrap_or_else(|_| panic!("{:?}", output_lines(&dir, &words)));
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
                    run(&dir, &["/ENTRY:main", heva, name.as_str()]),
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

/// A `/DEF` makes the export directory, the import library and the export
/// object though it exports nothing (its tables' addresses 0), on every
/// machine; and in its `EXPORTS`, only a statement written in capitals
/// (not `DATA`, `CODE`...) ends the list: `Data DATA` exports `Data`. (As
/// link.exe 14.52.)
#[test]
fn a_def_file_makes_exports_even_of_nothing() {
    let dir = scratch("def-empty");
    for machine in [0x14Cu16, 0x8664] {
        let c = |n: &'static str| if machine == 0x14C { n } else { &n[1..] };
        let o = coff_for(
            machine,
            &[code(&[0xC3], &[], false), x86_data(&[0; 4], 4, &[])],
            &[
                feat(1),
                Symbol(c("_Plain"), 0, 1, 0x20, 2),
                Symbol(c("_Data"), 0, 2, 0, 2),
            ],
        );
        let obj = format!("a{machine:x}.obj");
        std::fs::write(dir.join(&obj), o).unwrap();
        std::fs::write(dir.join("empty.def"), "LIBRARY\nEXPORTS\n").unwrap();
        let def = format!("/DEF:{}", input(&dir, "empty.def"));
        let image = run(&dir, &["/BREPRO", "/DLL", "/NOENTRY", &def, &obj]).expect("links");
        let opt = optional_header(&image);
        let directories = if machine == 0x14C { 96 } else { 112 };
        let (edata, size) = (
            u32_at(&image, opt + directories),
            u32_at(&image, opt + directories + 4),
        );
        assert_eq!(size, 0x28 + 8, "{machine:x}: the directory and out.img");
        let header = at_rva(&image, edata, 40);
        assert_eq!(&header[20..40], [0; 20], "{machine:x}: no tables");
        assert!(dir.join("out.lib").exists() && dir.join("out.exp").exists());
        std::fs::write(dir.join("data.def"), "EXPORTS\n  Data DATA\n  Plain\n").unwrap();
        let def = format!("/DEF:{}", input(&dir, "data.def"));
        let image = run(&dir, &["/BREPRO", "/DLL", "/NOENTRY", &def, &obj]).expect("links");
        let header = at_rva(&image, u32_at(&image, opt + directories), 40);
        assert_eq!(u32_at(header, 24), 2, "{machine:x}: Data and Plain");
        let _ = std::fs::remove_file(dir.join("out.lib"));
        let _ = std::fs::remove_file(dir.join("out.exp"));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// How link.exe 14.52's exports pass ends a link, and what it leaves:
/// - A fatal error there (an export unresolved, an ordinal given twice, a
///   `.def` file it can't read or parse) leaves the image it opened there,
///   empty; no import library. /FORCE:UNRESOLVED doesn't let an export's
///   unresolved symbol through.
/// - An ordinal given twice is LNK1121, after the line about the import
///   library.
/// - An export whose symbol has an `@` (decorated) is the export object's
///   reference: unresolved, it is said after the objects', about the
///   `.exp`, with a hint of the name undecorated if that is defined; the
///   import library is still written, and /FORCE:UNRESOLVED exports it
///   with no address.
/// - The `.def` file's `NAME` or `LIBRARY`, unlike the image's name, is
///   LNK4070 after the line about the import library.
#[test]
fn the_exports_pass_ends_the_link_as_link_exes() {
    let dir = scratch("exports-pass-ends");
    std::fs::write(dir.join("e.obj"), defining("e")).unwrap();
    std::fs::write(dir.join("f.obj"), defining("f")).unwrap();
    let out = input(&dir, "out.dll");
    let lib = input(&dir, "out.lib");
    let exp = input(&dir, "out.exp");
    let creating = format!("   Creating library {lib} and object {exp}");
    let def = input(&dir, "x.def");
    let base = ["/NODEFAULTLIB", "/DLL", "/NOENTRY", "e.obj", "f.obj"];
    // The lines, the image's size (if any) and whether the import library
    // was written.
    let lines = |more: &[&str], text: Option<&str>| {
        for f in ["out.dll", "out.lib", "out.exp"] {
            let _ = std::fs::remove_file(dir.join(f));
        }
        let mut words: Vec<&str> = base.iter().chain(more).copied().collect();
        let def_word = format!("/DEF:{def}");
        if let Some(t) = text {
            std::fs::write(dir.join("x.def"), t).unwrap();
            words.push(&def_word);
        }
        let lines = output_lines(&dir, &words);
        let image = std::fs::metadata(dir.join("out.dll")).ok().map(|m| m.len());
        (lines, image, dir.join("out.lib").exists())
    };
    assert_eq!(
        lines(&["/EXPORT:e,@3", "/EXPORT:f,@3"], None),
        (
            vec![
                creating.clone(),
                "LINK : fatal error LNK1121: two exports have ordinal 3".to_owned(),
            ],
            Some(0),
            false
        )
    );
    assert_eq!(
        lines(&[], Some("EXPORTS\n e @4\n f @4\n")),
        (
            vec![
                creating.clone(),
                format!("{def} : fatal error LNK1121: two exports have ordinal 4"),
            ],
            Some(0),
            false
        )
    );
    assert_eq!(
        lines(&["/FORCE:UNRESOLVED", "/EXPORT:nope"], None),
        (
            vec![
                "LINK : error LNK2001: undefined symbol nope".to_owned(),
                format!("{lib} : fatal error LNK1120: 1 undefined symbols"),
            ],
            Some(0),
            false
        )
    );
    assert_eq!(
        lines(&[], Some("EXPORTS\n e @0\n")),
        (
            vec![format!(
                "{def}(2) : fatal error LNK1119: not an export ordinal: '0'"
            )],
            Some(0),
            false
        )
    );
    let hint = "  Defined symbols with similar names:".to_owned();
    assert_eq!(
        lines(&["/EXPORT:f@8"], Some("EXPORTS\n e@4\n _e@4\n")),
        (
            vec![
                creating.clone(),
                "out.exp : error LNK2001: undefined symbol _e@4".to_owned(),
                "out.exp : error LNK2001: undefined symbol e@4".to_owned(),
                hint.clone(),
                "    e".to_owned(),
                "out.exp : error LNK2001: undefined symbol f@8".to_owned(),
                hint.clone(),
                "    f".to_owned(),
                format!("{out} : fatal error LNK1120: 3 undefined symbols"),
            ],
            None,
            true
        )
    );
    let (forced, image, _) = lines(&["/FORCE:UNRESOLVED", "/EXPORT:e@4"], None);
    assert_eq!(
        forced,
        [
            creating.clone(),
            "out.exp : error LNK2001: undefined symbol e@4".to_owned(),
            hint.clone(),
            "    e".to_owned(),
            format!(
                "{out} : warning LNK4088: the image is made in spite of the errors, as /FORCE asks; it may not work"
            ),
        ]
    );
    assert!(image.is_some_and(|n| n > 0));
    assert_eq!(
        lines(&[], Some("NAME other\nEXPORTS\n e\n")).0,
        [
            creating.clone(),
            format!(
                "out.exp : warning LNK4070: the export file was made for other.exe, but the output is '{out}'; its /OUT is not followed"
            ),
        ]
    );
    assert_eq!(
        lines(&[], Some("LIBRARY OUT.DLL\nEXPORTS\n e\n")).0,
        [creating]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A `.def` file with no exports still makes link.exe's export table (no
/// address table: `AddressOfFunctions` 0), import library and export
/// object.
#[test]
fn an_empty_def_file_makes_an_empty_export_table() {
    let dir = scratch("empty-def");
    std::fs::write(dir.join("e.obj"), defining("e")).unwrap();
    std::fs::write(dir.join("x.def"), "; nothing\n").unwrap();
    let def = format!("/DEF:{}", input(&dir, "x.def"));
    let image = run(&dir, &["/NODEFAULTLIB", "/DLL", "/NOENTRY", &def, "e.obj"]).unwrap();
    let (rva, size) = directory(&image, 0);
    assert!(rva != 0 && size >= 40);
    let d = at_rva(&image, rva, 40);
    assert_eq!(u32_at(d, 20), 0, "NumberOfFunctions");
    assert_eq!(u32_at(d, 28), 0, "AddressOfFunctions");
    assert!(dir.join("out.lib").exists() && dir.join("out.exp").exists());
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

/// An object of `main` and `dropped` ([`typed_procedures`]), `int ()` and
/// `float ()`.
fn procedures_with_types() -> Vec<u8> {
    typed_procedures([("main", 0x74), ("dropped", 0x40)])
}

/// An object of two functions (COMDATs, unreferenced), each given by its
/// name and the simple type it returns, with its symbols (`.debug$S`,
/// associative: an `S_GPROC32` naming its type) and the types (`.debug$T`:
/// an empty argument list, then the two functions').
fn typed_procedures(procedures: [(&'static str, u32); 2]) -> Vec<u8> {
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

/// Each function a PDB's modules have (`S_GPROC32`), sorted, with the
/// simple type its type returns: `None` if it names no procedure type.
fn returned_types(pdb: &Path) -> Vec<(String, Option<u32>)> {
    let data = std::fs::read(pdb).unwrap();
    let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
    let returned: std::collections::HashMap<u32, u32> = (0x1000u32..)
        .zip(pdb.types().unwrap().iter())
        .filter(|(_, (_, r))| r.kind == 0x1008)
        .map(|(i, (_, r))| (i, u32_at(r.data, 0)))
        .collect();
    let mut found = Vec::new();
    for module in pdb.dbi().unwrap().modules() {
        let Some(stream) = pdb.module_stream(module).unwrap() else {
            continue;
        };
        let mut rest = stream.symbol_bytes();
        while rest.len() >= 4 {
            let (record, next) = rest.split_at(2 + usize::from(u16_at(rest, 0)));
            if u16_at(record, 2) == 0x1110 {
                let name = record[39..].split(|&b| b == 0).next().unwrap();
                found.push((
                    String::from_utf8(name.to_vec()).unwrap(),
                    returned.get(&u32_at(record, 28)).copied(),
                ));
            }
            rest = next;
        }
    }
    found.sort();
    found
}

/// A relink's unchanged objects keep their types when the PDB there isn't
/// the last incremental link's: one a link without the incremental layout
/// wrote since, say. (Their modules can't be copied from it.)
#[test]
fn a_relink_over_another_links_pdb_keeps_the_types() {
    let dir = scratch("relink-other-pdb");
    std::fs::write(dir.join("p.obj"), procedures_with_types()).unwrap();
    let plain = debug_link(&["/OPT:NOREF", "p.obj"]);
    let incremental = debug_link(&["/OPT:NOREF", "/TURBONOP:incremental", "p.obj"]);
    let types = [
        ("dropped".to_owned(), Some(0x40)),
        ("main".to_owned(), Some(0x74)),
    ];
    for (what, words) in [
        ("the first link", &incremental),
        ("one without the layout", &plain),
        ("a relink", &incremental),
        ("another", &incremental),
    ] {
        patched_apart(&dir, words);
        assert_eq!(returned_types(&dir.join("out.pdb")), types, "{what}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Two members of a library with one name keep their own types through
/// relinks, with neither changed and with each.
#[test]
fn members_of_one_name_keep_their_types() {
    let dir = scratch("relink-twins");
    std::fs::write(dir.join("p.obj"), procedures_with_types()).unwrap();
    let words = debug_link(&[
        "/OPT:NOREF",
        "/TURBONOP:incremental",
        "/INCLUDE:a",
        "/INCLUDE:c",
        "p.obj",
        "twins.lib",
    ]);
    let full = debug_link(&[
        "/OPT:NOREF",
        "/INCLUDE:a",
        "/INCLUDE:c",
        "p.obj",
        "twins.lib",
    ]);
    for (what, a, c) in [
        ("the first link", 0x10, 0x20),
        ("the first changed", 0x11, 0x20),
        ("the second changed", 0x11, 0x21),
        ("both changed", 0x10, 0x20),
    ] {
        let members = [
            (
                "util.obj/",
                typed_procedures([("a", a), ("b", 0x12)]),
                &["a", "b"][..],
            ),
            (
                "util.obj/",
                typed_procedures([("c", c), ("d", 0x13)]),
                &["c", "d"][..],
            ),
        ];
        std::fs::write(dir.join("twins.lib"), archive(&members)).unwrap();
        patched_apart(&dir, &words);
        let relinked = returned_types(&dir.join("out.pdb"));
        let want = [
            ("a", a),
            ("b", 0x12),
            ("c", c),
            ("d", 0x13),
            ("dropped", 0x40),
            ("main", 0x74),
        ];
        assert_eq!(
            relinked,
            want.map(|(n, t)| (n.to_owned(), Some(t))),
            "{what}"
        );
        // (And relinked with nothing changed, the PDB not the last one's.)
        patched_apart(&dir, &full);
        patched_apart(&dir, &words);
        assert_eq!(returned_types(&dir.join("out.pdb")), relinked, "{what}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The PDB keeps the types of what /OPT:REF removed, as link.exe 14.52's
/// does (the same types with /OPT:REF as without), though not its symbols:
/// `dropped`'s `float ()` is in the TPI, `dropped` in no module.
#[test]
fn types_of_what_opt_ref_removed_stay() {
    let dir = scratch("types-ref");
    std::fs::write(dir.join("p.obj"), procedures_with_types()).unwrap();
    for opt in ["/OPT:REF", "/OPT:NOREF"] {
        run(
            &dir,
            &[
                "/NODEFAULTLIB",
                "/ENTRY:main",
                "/SUBSYSTEM:CONSOLE",
                "/DEBUG",
                opt,
                "p.obj",
            ],
        )
        .expect("links");
        let data = std::fs::read(dir.join("out.pdb")).unwrap();
        let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
        let returns: Vec<u32> = pdb
            .types()
            .unwrap()
            .iter()
            .filter(|(_, r)| r.kind == 0x1008)
            .map(|(_, r)| u32::from_le_bytes(r.data[0..4].try_into().unwrap()))
            .collect();
        assert_eq!(returns, [0x74, 0x40], "{opt}: both procedures' types");
        let dbi = pdb.dbi().unwrap();
        let named = |name: &[u8]| {
            dbi.modules().iter().any(|m| {
                pdb.module_stream(m)
                    .unwrap()
                    .is_some_and(|s| s.symbol_bytes().windows(name.len()).any(|w| w == name))
            })
        };
        assert!(named(b"main\0"), "{opt}: main's symbols");
        assert_eq!(named(b"dropped\0"), opt == "/OPT:NOREF", "{opt}: dropped's");
    }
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
        [config::Diagnostic::Fatal(
            1325,
            "/NOENTRY is for DLLs; remove it, or add /DLL".into()
        )]
    );
    let (c, diags) = parsed("/DRIVER:wdm,uponly");
    assert!(diags.is_empty(), "{diags:?}");
    let d = c.driver.unwrap();
    assert!(d.wdm && d.up_only);
    assert_eq!(
        link::output_path(&parsed("/DRIVER x.obj").0).map(|p| p.display().to_string()),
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

/// A thin library (as `llvm-lib /llvmlibthin` writes one: `!<thin>`, a GNU
/// index of big-endian header offsets, a `//` table of the names, then a
/// header for each member, its file's size and no data) of `members`, each
/// a file's name against the library's directory and the names it
/// defines; the files are `dir`'s.
fn thin_archive(dir: &Path, at: &str, members: &[(&str, &[&str])]) -> Vec<u8> {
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

/// A thin library's members are read from their files (named against the
/// library's directory): its link is the regular library's, and so with
/// `/WHOLEARCHIVE`; a member's file gone is LNK1181.
#[test]
fn a_thin_library_links_as_its_members() {
    let dir = scratch("thin");
    std::fs::create_dir_all(dir.join("o")).unwrap();
    std::fs::create_dir_all(dir.join("l")).unwrap();
    // `main` calls f and g; h is defined but not wanted.
    let main = object(
        &[0xE8, 0, 0, 0, 0, 0xE8, 0, 0, 0, 0, 0xC3],
        &[(1, 1, 4), (6, 2, 4)],
        &[Sym("main", 1), Sym("f", 0), Sym("g", 0)],
    );
    std::fs::write(dir.join("main.obj"), main).unwrap();
    let h = object(&[0x90, 0xC3], &[], &[Sym("h", 1)]);
    let files = [("f", defining("f")), ("g", defining("g")), ("h", h)];
    for (n, data) in &files {
        std::fs::write(dir.join(format!("o/{n}.obj")), data).unwrap();
    }
    let members: [(&str, &[&str]); 3] = [
        ("../o/f.obj", &["f"]),
        ("../o/g.obj", &["g"]),
        ("../o/h.obj", &["h"]),
    ];
    std::fs::write(
        dir.join("l/thin.lib"),
        thin_archive(&dir, "l/thin.lib", &members),
    )
    .unwrap();
    let regular: Vec<(&str, Vec<u8>, &[&str])> = files
        .iter()
        .zip(&members)
        .map(|((_, data), (name, defined))| (*name, data.clone(), *defined))
        .collect();
    std::fs::write(dir.join("regular.lib"), archive(&regular)).unwrap();
    let words = |lib: &'static str, whole: bool| {
        let mut w = vec![
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/Brepro",
        ];
        if whole {
            w.push("/WHOLEARCHIVE");
        }
        w.extend(["main.obj", lib]);
        w
    };
    for whole in [false, true] {
        let thin = run(&dir, &words("l/thin.lib", whole)).expect("the thin library links");
        let regular = run(&dir, &words("regular.lib", whole)).expect("the regular one links");
        assert_eq!(thin, regular, "/WHOLEARCHIVE {whole}");
    }
    assert_ne!(
        run(&dir, &words("l/thin.lib", false)).unwrap(),
        run(&dir, &words("l/thin.lib", true)).unwrap(),
        "h only with /WHOLEARCHIVE"
    );
    // (Inputs are mapped for the process's life: a library of its own, its
    // member's file never read before.)
    std::fs::write(dir.join("o/gone.obj"), defining("g")).unwrap();
    let gone: [(&str, &[&str]); 2] = [("../o/f.obj", &["f"]), ("../o/gone.obj", &["g"])];
    std::fs::write(
        dir.join("l/gone.lib"),
        thin_archive(&dir, "l/gone.lib", &gone),
    )
    .unwrap();
    std::fs::remove_file(dir.join("o/gone.obj")).unwrap();
    assert_eq!(run(&dir, &words("l/gone.lib", false)), Err(vec![1181]));
    let _ = std::fs::remove_dir_all(&dir);
}

/// An object whose `main` calls `alias`, a weak external (`search` its
/// characteristics) whose default is `target`, which the object defines.
fn weak_alias(search: u32) -> Vec<u8> {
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

/// A weak external that is an alias (`IMAGE_WEAK_EXTERN_SEARCH_ALIAS`,
/// clang-cl's `??_E` destructors) has no library searched for its name,
/// even where another object refers to the name plainly: link.exe takes
/// the default, and the member that defines the name (and the default, as
/// Chromium's do) isn't loaded.
#[test]
fn an_alias_weak_external_searches_no_library() {
    let dir = scratch("weak-alias");
    std::fs::write(dir.join("main.obj"), weak_alias(3)).unwrap();
    // `other` refers to alias plainly.
    let other = object(
        &[0xE8, 0, 0, 0, 0, 0xC3],
        &[(1, 1, 4)],
        &[Sym("other", 1), Sym("alias", 0)],
    );
    std::fs::write(dir.join("other.obj"), other).unwrap();
    let m = object(&[0xC3, 0xC3], &[], &[Sym("alias", 1), Sym("target", 1)]);
    std::fs::write(
        dir.join("m.lib"),
        archive(&[("m.obj", m, &["alias", "target"])]),
    )
    .unwrap();
    let options = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/Brepro",
    ];
    let link = |inputs: &[&'static str]| {
        let mut w = options.to_vec();
        w.extend(inputs);
        run(&dir, &w)
    };
    let alone = link(&["main.obj"]).expect("the default is taken");
    assert_eq!(link(&["main.obj", "m.lib"]), Ok(alone));
    for inputs in [
        ["/INCLUDE:other", "main.obj", "other.obj", "m.lib"],
        ["/INCLUDE:other", "other.obj", "main.obj", "m.lib"],
    ] {
        assert!(link(&inputs).is_ok(), "{inputs:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/PDBPAGESIZE`, as link.exe's: the PDB's block size (its MSF header's,
/// after the 32-byte magic); 4096 without it.
#[test]
fn pdb_page_size_is_the_pdbs_block_size() {
    let dir = scratch("pdbpagesize");
    std::fs::write(dir.join("main.obj"), defining("main")).unwrap();
    for (option, size) in [
        (None, 4096u32),
        (Some("/PDBPAGESIZE:8192"), 8192),
        (Some("/PDBPAGESIZE:16384"), 16384),
        (Some("/PDBPAGESIZE:32768"), 32768),
        (Some("/PDBPAGESIZE:4096"), 4096),
    ] {
        let mut words = vec![
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/DEBUG",
        ];
        words.extend(option);
        words.push("main.obj");
        run(&dir, &words).expect("links");
        let pdb = std::fs::read(dir.join("out.pdb")).unwrap();
        assert_eq!(u32_at(&pdb, 32), size, "{option:?}");
        assert_eq!(pdb.len() % usize::try_from(size).unwrap(), 0, "{option:?}");
    }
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
    assert!(run(&dir, &words(&["/FORCE"])).is_ok(), "forced");
    // (A low fixed base takes all: here 0x2000, from each field's end and
    // the bytes after it.)
    let image = run(&dir, &words(&["/FIXED", "/BASE:0x10000"])).expect("links");
    let second = sections(&image)[0].2 + 0x10;
    let field = |at: u32| u32_at(at_rva(&image, second + at, 4), 0);
    assert_eq!(field(1), 0x2000 - (second + 1 + 4));
    assert_eq!(field(6), 0x2000 - (second + 6 + 4 + 4));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A label past the last of its section's data is in that section, as
/// link.exe 14.52 has it: its SECTION and SECREL are the section's number
/// and its size.
#[test]
fn a_label_at_its_sections_end_is_in_it() {
    let dir = scratch("end-label");
    let plain = |name, characteristics, data, relocations| Section {
        name,
        characteristics,
        data,
        relocations,
        comdat: None,
    };
    let object = coff(
        &[
            code(&[0xC3], &[], false),
            plain(".data", 0xC050_0040, vec![0x11; 100], vec![]),
            plain(
                ".rdata",
                0x4050_0040,
                vec![0; 8],
                vec![(0, 7, 0x0A), (4, 7, 0x0B)],
            ),
        ],
        &[Symbol("main", 0, 1, 0x20, 2), Symbol("tail", 100, 2, 0, 2)],
    );
    std::fs::write(dir.join("a.obj"), object).unwrap();
    let image = run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "a.obj",
        ],
    )
    .expect("links");
    let all = sections(&image);
    let data = all.iter().position(|s| s.0 == ".data").unwrap();
    let rdata = all.iter().find(|s| s.0 == ".rdata").unwrap();
    let field = at_rva(&image, rdata.2, 8);
    assert_eq!(usize::from(u16_at(field, 0)), data + 1);
    assert_eq!(u32_at(field, 4), 100);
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
        run(&dir, &words).expect("forced")
    };
    let flagged = image(&["/DEPENDENTLOADFLAG:0x800"]);
    assert_eq!(flagged[..0x80], image(&[])[..0x80]);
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

/// A group nothing is in but sections `/OPT:REF` dropped isn't among the
/// COFF groups, and the padding after its place is the last one's, as in
/// link.exe 14.52's image of the same object: here the unwind data's, of
/// a function only the export's object has (so a DLL that exports a leaf
/// function, without `/DEBUG`).
#[test]
fn a_group_of_dropped_sections_is_not_listed() {
    let dir = scratch("dropped-group");
    let data = |name, data: &[u8], relocations: &[(u32, u32, u16)]| Section {
        name,
        characteristics: 0x4030_0040,
        data: data.to_vec(),
        relocations: relocations.to_vec(),
        comdat: Some((5, 2)),
    };
    let object = coff(
        &[
            code(&[0xB8, 1, 0, 0, 0, 0xC3], &[], true),
            code(
                &[0x48, 0x83, 0xEC, 0x28, 0x48, 0x83, 0xC4, 0x28, 0xC3],
                &[],
                true,
            ),
            data(".xdata", &[1, 4, 1, 0, 4, 0x42, 0, 0], &[]),
            data(
                ".pdata",
                &[0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0],
                &[(0, 9, 3), (4, 9, 3), (8, 4, 3)],
            ),
        ],
        &[
            Symbol("leaf", 0, 1, 0x20, 2),
            Symbol("other", 0, 2, 0x20, 2),
        ],
    );
    std::fs::write(dir.join("a.obj"), object).unwrap();
    let words = ["/NODEFAULTLIB", "/DLL", "/NOENTRY", "/EXPORT:leaf", "a.obj"];
    let image = run(&dir, &words).expect("links");
    let groups = coff_groups(&image);
    let names: Vec<&str> = groups.iter().map(|g| g.2.as_str()).collect();
    assert_eq!(
        names,
        [
            ".text$mn",
            ".rdata",
            ".rdata$voltmd",
            ".rdata$zzzdbg",
            ".edata"
        ]
    );
    // Each runs to the next.
    for w in groups[1..].windows(2) {
        assert_eq!(w[0].0 + w[0].1, w[1].0, "{} to {}", w[0].2, w[1].2);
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

/// A section aligned to more than the image's sections are is LNK1164,
/// without `/ALIGN` too (its 4096).
#[test]
fn a_section_aligned_past_the_images_is_an_error() {
    let dir = scratch("big-alignment");
    let aligned = |characteristics: u32| {
        let big = Section {
            name: "big",
            characteristics: 0xC000_0040 | characteristics,
            data: vec![1; 4],
            relocations: Vec::new(),
            comdat: None,
        };
        coff(
            &[code(&[0xC3], &[], false), big],
            &[Symbol("main", 0, 1, 0x20, 2)],
        )
    };
    std::fs::write(dir.join("4096.obj"), aligned(0x00D0_0000)).unwrap();
    std::fs::write(dir.join("8192.obj"), aligned(0x00E0_0000)).unwrap();
    let link = |more: &[&str]| {
        let mut words = vec!["/NODEFAULTLIB", "/ENTRY:main", "/SUBSYSTEM:CONSOLE"];
        words.extend(more);
        run(&dir, &words)
    };
    assert!(link(&["4096.obj"]).is_ok());
    assert_eq!(link(&["8192.obj"]).unwrap_err(), [1164]);
    let image = link(&["8192.obj", "/ALIGN:8192"]).expect("links");
    let big = sections(&image).into_iter().find(|s| s.0 == "big").unwrap();
    assert_eq!(big.2 % 8192, 0);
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
    let image = run(&dir, &words).expect("links");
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

/// An export object of more relocations than a section's header counts
/// (two for each export by name, four for the directory): the header says
/// so, and a first relocation counts them, itself too.
#[test]
fn an_export_object_of_many_relocations_counts_them() {
    let dir = scratch("many-exports");
    std::fs::write(dir.join("f.obj"), defining("f")).unwrap();
    for (exports, overflow) in [(32_765usize, false), (32_766, true), (40_000, true)] {
        let def: String = (0..exports).map(|i| format!(" e{i:05}=f\n")).collect();
        let name = format!("x{exports}.def");
        std::fs::write(dir.join(&name), format!("EXPORTS\n{def}")).unwrap();
        let option = format!("/DEF:{}", input(&dir, &name));
        let words = ["/NODEFAULTLIB", "/DLL", "/NOENTRY", &option, "f.obj"];
        run(&dir, &words).expect("links");
        let exp = std::fs::read(dir.join("out.exp")).unwrap();
        // .edata's header, the first.
        let (relocations, characteristics) =
            (u32_at(&exp, 20 + 24) as usize, u32_at(&exp, 20 + 36));
        let count = usize::from(u16_at(&exp, 20 + 32));
        assert_eq!(characteristics & 0x0100_0000 != 0, overflow, "{exports}");
        let real = 2 * exports + 4;
        if overflow {
            assert_eq!(count, 0xFFFF);
            assert_eq!(u32_at(&exp, relocations) as usize, real + 1);
        } else {
            assert_eq!(count, real);
        }
        // What follows them starts where they end: .debug$S.
        let after = relocations + 10 * (real + usize::from(overflow));
        assert_eq!(u32_at(&exp, 20 + 40 + 20) as usize, after, "{exports}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Links `words` in `dir`: the codes of what it says, errors and warnings,
/// in order, and the image if one was made.
fn said(dir: &Path, words: &[&str]) -> (Vec<u32>, Option<Vec<u8>>) {
    let (image, mut warnings) = run_with_warnings(dir, words);
    // (Not "Creating library ...".)
    warnings.retain(|&code| code != turbonop_linker::resolve::LinkError::NOTE);
    match image {
        Ok(image) => (warnings, Some(image)),
        Err(errors) => (warnings.into_iter().chain(errors).collect(), None),
    }
}

/// Writes `objects` in `dir`.
fn write_all(dir: &Path, objects: &[(&str, Vec<u8>)]) {
    for (name, bytes) in objects {
        std::fs::write(dir.join(name), bytes).unwrap();
    }
}

/// Where each of the code's first `n` references (`lea rax, [x]`) goes.
fn references(image: &[u8], n: usize) -> Vec<u32> {
    let rva = text_rva(image);
    let code = at_rva(image, rva, 7 * n);
    (0..n).map(|i| rel32(code, rva, 7 * i + 3)).collect()
}

/// Where the code starts.
fn text_rva(image: &[u8]) -> u32 {
    sections(image)
        .into_iter()
        .find(|s| s.0 == ".text")
        .expect("code")
        .2
}

/// Code that takes the address of each of `names`, named `start`.
fn taking(names: &[&'static str]) -> Vec<u8> {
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

/// A COMDAT of `fill`, led by `a`, with `others` in it (4 bytes on).
fn comdat_of(selection: u8, size: usize, fill: u8, others: &[&'static str]) -> Vec<u8> {
    let section = Section {
        name: ".rdata$a",
        characteristics: 0x4030_0040,
        data: vec![fill; size],
        relocations: Vec::new(),
        comdat: Some((selection, 0)),
    };
    let symbols: Vec<Symbol> = [Symbol("a", 0, 1, 0, 2)]
        .into_iter()
        .chain(others.iter().map(|&n| Symbol(n, 4, 1, 0, 2)))
        .collect();
    coff(&[section], &symbols)
}

const START: [&str; 3] = ["/NODEFAULTLIB", "/ENTRY:start", "/SUBSYSTEM:CONSOLE"];

/// Links `inputs` with [`START`].
fn started(dir: &Path, inputs: &[&str]) -> (Vec<u32>, Option<Vec<u8>>) {
    said(dir, &[&START[..], inputs].concat())
}

/// Copies of a COMDAT as link.exe 14.52 takes them: the earlier one's
/// selection decides, and its other symbols are definitions in each copy.
#[test]
fn copies_of_a_comdat_are_link_exes() {
    let dir = scratch("comdat-copies");
    write_all(
        &dir,
        &[
            ("a.obj", taking(&["a"])),
            ("ab.obj", taking(&["a", "b"])),
            ("any.obj", comdat_of(2, 8, 1, &[])),
            ("anyb.obj", comdat_of(2, 8, 2, &["b"])),
            ("anyb2.obj", comdat_of(2, 8, 3, &["b"])),
            ("largest.obj", comdat_of(6, 4, 4, &[])),
            ("nodup.obj", comdat_of(1, 8, 5, &[])),
            ("newest.obj", comdat_of(7, 8, 6, &[])),
            ("newest2.obj", comdat_of(7, 8, 7, &[])),
        ],
    );
    // LARGEST after ANY replaces it, though smaller.
    let (codes, image) = started(&dir, &["a.obj", "any.obj", "largest.obj"]);
    assert_eq!(codes, []);
    let image = image.expect("links");
    assert_eq!(at_rva(&image, references(&image, 1)[0], 4), [4; 4]);
    // Another selection is a duplicate; two NEWESTs are invalid.
    assert_eq!(
        started(&dir, &["a.obj", "any.obj", "nodup.obj"]).0,
        [2005, 1169]
    );
    assert_eq!(
        started(&dir, &["a.obj", "newest.obj", "newest2.obj"]).0,
        [1163]
    );
    assert_eq!(started(&dir, &["a.obj", "newest.obj"]).0, []);
    // Another symbol of two copies is a duplicate; of only the one dropped,
    // defined, at the image's base.
    assert_eq!(
        started(&dir, &["ab.obj", "anyb.obj", "anyb2.obj"]).0,
        [2005, 1169]
    );
    let (codes, image) = started(&dir, &["ab.obj", "any.obj", "anyb.obj"]);
    assert_eq!(codes, []);
    let image = image.expect("links");
    let [a, b] = references(&image, 2)[..] else {
        unreachable!()
    };
    assert_eq!(at_rva(&image, a, 8), [1; 8]);
    assert_eq!(b, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A symbol of a section associated with a COMDAT dropped: a definition, at
/// the image's base, and the section isn't in the image.
#[test]
fn symbols_associated_with_a_dropped_comdat_are_the_image_base() {
    let dir = scratch("dropped-associate");
    let pair = |fill: u8, b: bool| {
        let data = |name, selection| Section {
            name,
            characteristics: 0x4030_0040,
            data: vec![fill; 8],
            relocations: Vec::new(),
            comdat: Some(selection),
        };
        let mut symbols = vec![Symbol("a", 0, 1, 0, 2)];
        if b {
            symbols.push(Symbol("b", 0, 2, 0, 2));
        }
        coff(
            &[data(".rdata$a", (2, 0)), data(".rdata$b", (5, 1))],
            &symbols,
        )
    };
    write_all(
        &dir,
        &[
            ("ab.obj", taking(&["a", "b"])),
            ("one.obj", pair(1, false)),
            ("two.obj", pair(2, true)),
            ("three.obj", pair(3, true)),
        ],
    );
    let (codes, image) = started(&dir, &["ab.obj", "one.obj", "two.obj"]);
    assert_eq!(codes, []);
    let image = image.expect("links");
    assert_eq!(references(&image, 2)[1], 0);
    assert!(!image.windows(8).any(|w| w == [2; 8]));
    assert_eq!(
        started(&dir, &["ab.obj", "two.obj", "three.obj"]).0,
        [2005, 1169]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// What link.exe 14.52 won't read as an object: a COMDAT section nothing
/// names (LNK1143), a machine it doesn't know (LNK1136; 32-bit Arm's too),
/// and ARM64EC's without `/MACHINE` (LNK1392).
#[test]
fn objects_link_exe_refuses_are_refused() {
    let dir = scratch("refused-objects");
    let unnamed = coff(
        &[Section {
            name: ".rdata$a",
            characteristics: 0x4030_0040,
            data: vec![1; 8],
            relocations: Vec::new(),
            comdat: Some((2, 0)),
        }],
        &[],
    );
    let mut undefined = object(&[0xC3], &[], &[Sym("f", 1)]);
    // (Its one section made a COMDAT, with no definition.)
    let characteristics = 20 + 36;
    undefined[characteristics + 1] |= 0x10;
    write_all(
        &dir,
        &[
            ("s.obj", taking(&[])),
            ("unnamed.obj", unnamed),
            ("undefined.obj", undefined),
        ],
    );
    assert_eq!(started(&dir, &["s.obj", "unnamed.obj"]).0, [1143]);
    assert_eq!(started(&dir, &["s.obj", "undefined.obj"]).0, [1143]);
    for (machine, code) in [
        (0x0166u16, 1136),
        (0x01C4, 1136),
        (0x0200, 1136),
        (0x9041, 1136),
        (0xA641, 1392),
        (0x0EBC, 0),
    ] {
        let mut o = taking(&[]);
        o[..2].copy_from_slice(&machine.to_le_bytes());
        let name = format!("m{machine:x}.obj");
        std::fs::write(dir.join(&name), o).unwrap();
        assert_eq!(started(&dir, &[&name]).0, [code], "{machine:#x}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/ENTRY:f` and `/EXPORT:f` found as `?f@@YAXXZ`, and an object that refers
/// to a plain `f` nothing defines: with `/ENTRY` the image's base, with
/// `/EXPORT` unresolved, as link.exe 14.52 has them.
#[test]
fn a_name_found_decorated_is_still_the_objects_own() {
    let dir = scratch("found-decorated");
    let o = object(
        &[0xE8, 0, 0, 0, 0, 0xC3],
        &[(1, 1, 4)],
        &[Sym("?f@@YAXXZ", 1), Sym("f", 0)],
    );
    write_all(&dir, &[("f.obj", o), ("s.obj", taking(&[]))]);
    let image = run(
        &dir,
        &["/NODEFAULTLIB", "/ENTRY:f", "/SUBSYSTEM:CONSOLE", "f.obj"],
    )
    .expect("links");
    let text = text_rva(&image);
    assert_eq!(rel32(at_rva(&image, text, 6), text, 1), 0);
    for order in [["f.obj", "s.obj"], ["s.obj", "f.obj"]] {
        let words = [&["/DLL", "/EXPORT:f"][..], &order].concat();
        assert_eq!(started(&dir, &words).0, [2019, 1120]);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// An import beside another definition: a duplicate where an object or an
/// absolute symbol has the name, over a common and an `/ALTERNATENAME`'s
/// alias, as in link.exe 14.52. And a `/WHOLEARCHIVE` library's imports are
/// loaded only if something refers to them.
#[test]
fn an_import_beside_a_definition_is_link_exes() {
    let dir = scratch("import-beside");
    let typed = |section, value| {
        object_typed(
            &[0xC3],
            &[],
            &[Typed {
                name: "f",
                section,
                value,
                ty: 0,
                class: 2,
            }],
        )
    };
    write_all(
        &dir,
        &[
            ("imp.obj", taking(&["__imp_f"])),
            ("both.obj", taking(&["f", "__imp_f"])),
            ("f.obj", taking(&["f"])),
            ("defines.obj", typed(1, 0)),
            ("common.obj", typed(0, 32)),
            ("absolute.obj", typed(-1, 0x1234)),
            (
                "d.lib",
                archive(&[("d.dll", import("d.dll", "f", 0), &["f", "__imp_f"])]),
            ),
        ],
    );
    assert_eq!(
        started(&dir, &["imp.obj", "defines.obj", "d.lib"]).0,
        [2005, 1169]
    );
    assert_eq!(
        started(&dir, &["imp.obj", "absolute.obj", "d.lib"]).0,
        [2005, 1169]
    );
    let (codes, image) = started(&dir, &["both.obj", "common.obj", "d.lib"]);
    assert_eq!(codes, []);
    let image = image.expect("links");
    // (The import's thunk: `jmp [...]`.)
    assert_eq!(at_rva(&image, references(&image, 2)[0], 2), [0xFF, 0x25]);
    assert_eq!(
        started(
            &dir,
            &["f.obj", "defines.obj", "/WHOLEARCHIVE:d.lib", "d.lib"]
        )
        .0,
        []
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Weak externals and `/ALTERNATENAME`s that lead back to themselves are
/// unresolved, and `/FORCE` links them to the image's base.
#[test]
fn aliases_in_a_circle_are_unresolved() {
    let dir = scratch("alias-circle");
    let directives = Section {
        name: ".drectve",
        characteristics: 0x0010_0A00,
        data: b"/ALTERNATENAME:a=b /ALTERNATENAME:b=a ".to_vec(),
        relocations: Vec::new(),
        comdat: None,
    };
    let o = coff(
        &[
            code(&[0x48, 0x8D, 0x05, 0, 0, 0, 0, 0xC3], &[(3, 4, 4)], false),
            directives,
        ],
        &[Symbol("a", 0, 0, 0, 2), Symbol("start", 0, 1, 0x20, 2)],
    );
    std::fs::write(dir.join("a.obj"), o).unwrap();
    assert_eq!(started(&dir, &["a.obj"]).0, [2019, 1120]);
    let (_, image) = started(&dir, &["a.obj", "/FORCE"]);
    assert_eq!(references(&image.expect("links"), 1), [0]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A weak external whose default nothing defines is unresolved besides it; an
/// `/ALTERNATENAME`'s source is instead of its target, unless something
/// refers to that too: as link.exe 14.52 says them.
#[test]
fn an_alias_of_something_undefined_is_undefined_too() {
    let dir = scratch("undefined-aliases");
    let mut weak = weak_alias(3);
    // (`target` undefined: its value and section 0.)
    let symbols_at = usize::try_from(u32_at(&weak, 8)).unwrap();
    weak[symbols_at + 18 + 8..][..6].fill(0);
    write_all(
        &dir,
        &[
            ("weak.obj", weak),
            ("to_a.obj", taking(&["a"])),
            ("to_both.obj", taking(&["b", "a"])),
        ],
    );
    // Each unresolved symbol's code and name.
    let unresolved = |words: &[&str]| -> Vec<(String, String)> {
        let common = ["/NODEFAULTLIB", "/SUBSYSTEM:CONSOLE"];
        output_lines(&dir, &[&common[..], words].concat())
            .iter()
            .filter_map(|line| {
                let (before, symbol) = line.split_once("undefined symbol ")?;
                let code = before.split("LNK").nth(1)?.get(..4)?;
                Some((code.to_owned(), symbol.split(',').next()?.to_owned()))
            })
            .collect()
    };
    let expected = |lines: &[(&str, &str)]| -> Vec<(String, String)> {
        (lines
            .iter()
            .map(|(c, s)| ((*c).to_owned(), (*s).to_owned())))
        .collect()
    };
    for force in [&[][..], &["/FORCE"]] {
        let of = |words: &[&str]| unresolved(&[words, force].concat());
        assert_eq!(
            of(&["weak.obj", "/ENTRY:main"]),
            expected(&[("2001", "target"), ("2019", "alias")])
        );
        assert_eq!(
            of(&["to_a.obj", "/ENTRY:start", "/ALTERNATENAME:a=b"]),
            expected(&[("2019", "a")])
        );
        assert_eq!(
            of(&["to_both.obj", "/ENTRY:start", "/ALTERNATENAME:a=b"]),
            expected(&[("2019", "b"), ("2019", "a")])
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// One object named twice, once as it is and once as `/LIBPATH` finds it.
#[test]
fn an_object_found_twice_is_taken_once() {
    let dir = scratch("found-twice");
    std::fs::create_dir(dir.join("sub")).unwrap();
    write_all(
        &dir,
        &[("s.obj", taking(&[])), ("sub/unlike.obj", defining("x"))],
    );
    let libpath = format!("/LIBPATH:{}", dir.join("sub").display());
    let argv = [
        "/NODEFAULTLIB".to_owned(),
        "/ENTRY:start".to_owned(),
        "/SUBSYSTEM:CONSOLE".to_owned(),
        libpath,
        input(&dir, "s.obj"),
        input(&dir, "sub/unlike.obj"),
        "unlike.obj".to_owned(),
    ];
    let words = args::command_line(argv, None, None, &|p| std::fs::read(p)).unwrap();
    let mut config = config::parse(&words, &mut Vec::new());
    config.out = Some(dir.join("out.img"));
    let codes: Vec<u32> = link::link(config)
        .diagnostics
        .iter()
        .map(|d| d.code)
        .collect();
    assert_eq!(codes, [4042]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The entry point link.exe 14.52 asks for, by the subsystem and what the
/// objects define.
#[test]
fn the_entry_point_is_link_exes() {
    let dir = scratch("entry-points");
    write_all(
        &dir,
        &[
            ("main.obj", defining("main")),
            ("wmain.obj", defining("wmain")),
            ("WinMain.obj", defining("WinMain")),
            ("wWinMain.obj", defining("wWinMain")),
        ],
    );
    // (The entry point each defines: unresolved unless it's the one.)
    for entry in [
        "mainCRTStartup",
        "wmainCRTStartup",
        "WinMainCRTStartup",
        "wWinMainCRTStartup",
        "NtProcessStartup",
        "__PosixProcessStartup",
    ] {
        std::fs::write(dir.join(format!("{entry}.obj")), defining(entry)).unwrap();
    }
    for (inputs, subsystem, entry, warnings) in [
        (&["main.obj"][..], "CONSOLE", "mainCRTStartup", &[][..]),
        (&["wmain.obj"], "CONSOLE", "wmainCRTStartup", &[]),
        (&["WinMain.obj"], "CONSOLE", "mainCRTStartup", &[]),
        (&["wWinMain.obj"], "CONSOLE", "mainCRTStartup", &[]),
        (
            &["main.obj", "wmain.obj"],
            "CONSOLE",
            "mainCRTStartup",
            &[4067],
        ),
        (&["wmain.obj"], "WINDOWS", "WinMainCRTStartup", &[]),
        (&["wWinMain.obj"], "WINDOWS", "wWinMainCRTStartup", &[]),
        (
            &["WinMain.obj", "wWinMain.obj"],
            "WINDOWS",
            "WinMainCRTStartup",
            &[4067],
        ),
        (&["main.obj"], "NATIVE", "NtProcessStartup", &[]),
        (&["main.obj"], "POSIX", "__PosixProcessStartup", &[]),
        (&["wWinMain.obj"], "", "wWinMainCRTStartup", &[]),
        (&["main.obj", "wWinMain.obj"], "", "mainCRTStartup", &[4031]),
    ] {
        let option = format!("/SUBSYSTEM:{subsystem}");
        let startup = format!("{entry}.obj");
        let mut words = vec!["/NODEFAULTLIB", &startup];
        words.extend(inputs);
        if !subsystem.is_empty() {
            words.push(&option);
        }
        let (codes, image) = said(&dir, &words);
        assert_eq!(codes, warnings, "{inputs:?} {subsystem}");
        assert!(image.is_some(), "{inputs:?} {subsystem}");
    }
    let ends = |words: &[&str]| said(&dir, &[&["/NODEFAULTLIB", "main.obj"], words].concat());
    assert_eq!(ends(&["/SUBSYSTEM:EFI_APPLICATION"]).0, [1561]);
    assert_eq!(ends(&["/SUBSYSTEM:BOOT_APPLICATION"]).0, [1561]);
    // A DLL of these needs none.
    assert_eq!(ends(&["/SUBSYSTEM:NATIVE", "/DLL"]).0, []);
    assert_eq!(ends(&["/SUBSYSTEM:BOOT_APPLICATION", "/DLL"]).0, []);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/ENTRY:f` with more than one symbol it could be ends the link: LNK4022,
/// an LNK4002 for each, and LNK1152, as link.exe 14.52 says them, `/FORCE`
/// or not.
#[test]
fn an_ambiguous_entry_point_ends_the_link() {
    let dir = scratch("entry-ambiguous");
    let two = object(&[0xC3], &[], &[Sym("?f@@YAXXZ", 1), Sym("?f@@YAXH@Z", 1)]);
    std::fs::write(dir.join("two.obj"), two).unwrap();
    for force in [&[][..], &["/FORCE"]] {
        let options = ["/NODEFAULTLIB", "/ENTRY:f", "/SUBSYSTEM:CONSOLE", "two.obj"];
        let (codes, image) = said(&dir, &[&options[..], force].concat());
        assert_eq!((codes, image), (vec![4022, 4002, 4002, 1152], None));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// What only refers to `main` and its like says the subsystem and the entry
/// point too, as link.exe 14.52 has it, and, if the objects name none, what
/// the libraries' members do.
#[test]
fn the_entry_point_is_told_by_the_names_alone() {
    let dir = scratch("entry-point-names");
    let wmain_and_x = || {
        let names = [Sym("wmain", 1), Sym("x", 1)];
        archive(&[("wmain.obj", object(&[0xC3], &[], &names), &["wmain", "x"])])
    };
    write_all(
        &dir,
        &[
            ("main.obj", defining("main")),
            ("main_crt.obj", defining("mainCRTStartup")),
            ("wmain_crt.obj", defining("wmainCRTStartup")),
            ("to_wmain.obj", taking(&["wmain"])),
            ("to_WinMain.obj", taking(&["WinMain"])),
            ("to_x.obj", taking(&["x"])),
            ("wmain.lib", wmain_and_x()),
        ],
    );
    let link = |words: &[&str]| {
        let (codes, image) = said(&dir, &[&["/NODEFAULTLIB"], words].concat());
        let subsystem = image.map(|d| u16_at(&d, optional_header(&d) + 68));
        (codes, subsystem)
    };
    let ends = |codes: &[u32]| (codes.to_vec(), None);
    // (Both: `wmain` itself, and the `wmainCRTStartup` wanted for it.)
    assert_eq!(link(&["to_wmain.obj"]), ends(&[2019, 2001, 1120]));
    assert_eq!(
        link(&["main.obj", "main_crt.obj", "to_WinMain.obj"]),
        ends(&[4031, 2019, 1120])
    );
    // (Given an entry point as well.)
    assert_eq!(
        link(&["main.obj", "to_WinMain.obj", "/ENTRY:main"]),
        ends(&[4031, 2019, 1120])
    );
    // (Named by a member loaded for something else; not one left out.)
    let crts = ["to_x.obj", "main_crt.obj", "wmain_crt.obj"];
    let (codes, image) = said(&dir, &[&["/NODEFAULTLIB", "wmain.lib"], &crts[..]].concat());
    let image = image.expect("links");
    let entry = u32_at(&image, optional_header(&image) + 16);
    let code = text_rva(&image);
    assert_eq!(codes, []);
    // (`to_x.obj`'s code (8 bytes), then the two entry points', aligned.)
    assert_eq!(entry - code, 0x20);
    assert_eq!(
        link(&["main_crt.obj", "wmain_crt.obj", "wmain.lib"]),
        ends(&[1561])
    );
    // (Never a DLL's: Windows, if its own objects name none.)
    assert_eq!(
        link(&["to_x.obj", "wmain.lib", "/DLL", "/NOENTRY"]),
        (vec![], Some(2))
    );
    // (The exports the command line asks for end the link first.)
    assert_eq!(link(&["main_crt.obj", "/EXPORT:none"]), ends(&[2001, 1120]));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Commons as link.exe 14.52 places them: with the first object that
/// declares each, though a later one's is larger; the last object's
/// first; and each object's from its last symbol to its first.
#[test]
fn commons_are_in_link_exes_order() {
    let dir = scratch("commons-order");
    let data = Section {
        name: ".data",
        characteristics: 0xC030_0040,
        data: vec![0; 32],
        relocations: (0..4).map(|k| (8 * k, 5 + k, 1)).collect(),
        comdat: None,
    };
    let common = |name, size| Symbol(name, size, 0, 0, 2);
    write_all(
        &dir,
        &[
            (
                "first.obj",
                coff(
                    &[code(&[0xC3], &[], false), data],
                    &[
                        Symbol("main", 0, 1, 0x20, 2),
                        common("b", 8),
                        common("d", 8),
                        common("a", 8),
                        common("c", 0),
                    ],
                ),
            ),
            (
                "second.obj",
                coff(
                    &[code(&[0xC3], &[], false)],
                    &[common("c", 8), common("b", 16), common("a", 4)],
                ),
            ),
        ],
    );
    let image = run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "first.obj",
            "second.obj",
        ],
    )
    .expect("links");
    let data = sections(&image)
        .into_iter()
        .find(|s| s.0 == ".data")
        .expect(".data");
    let mut places: Vec<(u64, &str)> = ["b", "d", "a", "c"]
        .into_iter()
        .enumerate()
        .map(|(k, name)| {
            let at = at_rva(&image, data.2 + 8 * n32(k), 8);
            (u64::from_le_bytes(at.try_into().unwrap()), name)
        })
        .collect();
    places.sort_unstable();
    let order: Vec<&str> = places.iter().map(|p| p.1).collect();
    // (c is the second object's: the first only refers to it.)
    assert_eq!(order, ["c", "a", "d", "b"]);
    // (b of its larger size, so aligned to 16.)
    let after_c = places.iter().map(|p| p.0 - places[0].0);
    assert_eq!(after_c.collect::<Vec<_>>(), [0, 8, 16, 32]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Commons of several files (link.exe 14.52): the command line's objects',
/// the last first, then each library's, the last loaded first.
#[test]
fn commons_go_last_file_first() {
    let dir = scratch("commons-files");
    let defining = |function: &'static str, common: &'static str| {
        coff(
            &[code(&[0xC3], &[], false)],
            &[Symbol(function, 0, 1, 0x20, 2), Symbol(common, 8, 0, 0, 2)],
        )
    };
    let names = ["a", "b", "c", "d"];
    let data = Section {
        name: ".data",
        characteristics: 0xC030_0040,
        data: vec![0; 32],
        relocations: (0..4).map(|k| (8 * k, 5 + k, 1)).collect(),
        comdat: None,
    };
    let mut symbols = vec![Symbol("main", 0, 1, 0x20, 2)];
    symbols.extend(names.map(|name| Symbol(name, 0, 0, 0, 2)));
    let main = coff(&[code(&[0xC3], &[], false), data], &symbols);
    write_all(
        &dir,
        &[
            ("main.obj", main),
            ("a.obj", defining("fa", "a")),
            ("b.obj", defining("fb", "b")),
            (
                "cd.lib",
                archive(&[
                    ("c.obj", defining("fc", "c"), &["fc", "c"]),
                    ("d.obj", defining("fd", "d"), &["fd", "d"]),
                ]),
            ),
        ],
    );
    let order = |inputs: &[&str]| -> String {
        let options = ["/NODEFAULTLIB", "/ENTRY:main", "/SUBSYSTEM:CONSOLE"];
        let image = run(&dir, &[&options[..], inputs].concat()).expect("links");
        let data = sections(&image).into_iter().find(|s| s.0 == ".data");
        let pointers = at_rva(&image, data.expect(".data").2, 32);
        let mut places: Vec<(&[u8], &str)> = pointers.chunks(8).zip(names).collect();
        places.sort_unstable_by_key(|p| u64::from_le_bytes(p.0.try_into().unwrap()));
        places.iter().map(|p| p.1).collect()
    };
    assert_eq!(order(&["main.obj", "a.obj", "b.obj", "cd.lib"]), "badc");
    assert_eq!(order(&["b.obj", "cd.lib", "a.obj", "main.obj"]), "abdc");
    let _ = std::fs::remove_dir_all(&dir);
}

/// `.bss` starts at the alignment of a common `/OPT:REF` discards, as of
/// any section it does; not at that of one something else defines.
#[test]
fn a_discarded_common_still_aligns_bss() {
    let dir = scratch("commons-discarded");
    let data = |size: usize, align: u32| Section {
        name: ".data",
        characteristics: 0xC000_0040 | align,
        data: vec![1; size],
        relocations: Vec::new(),
        comdat: None,
    };
    let main = coff(
        &[code(&[0xC3], &[], false), data(4, 0x0030_0000)],
        &[Symbol("main", 0, 1, 0x20, 2)],
    );
    let common = coff(&[], &[Symbol("unused", 64, 0, 0, 2)]);
    let defined = coff(&[data(4, 0x0030_0000)], &[Symbol("unused", 0, 1, 0, 2)]);
    write_all(
        &dir,
        &[
            ("main.obj", main),
            ("common.obj", common),
            ("defined.obj", defined),
        ],
    );
    let size = |inputs: &[&str]| {
        let options = ["/NODEFAULTLIB", "/ENTRY:main", "/SUBSYSTEM:CONSOLE"];
        let image = run(&dir, &[&options[..], inputs].concat()).expect("links");
        let data = sections(&image).into_iter().find(|s| s.0 == ".data");
        data.expect(".data").1
    };
    assert_eq!(size(&["main.obj"]), 4);
    assert_eq!(size(&["main.obj", "common.obj"]), 32);
    assert_eq!(size(&["main.obj", "common.obj", "defined.obj"]), 8);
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
            let image = run(&dir, &words).expect("links");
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

/// When link.exe 14.52 warns of a subsystem version too low (LNK4010), an
/// entry point that isn't a DLL's (LNK4086, x86) and a missing load
/// configuration (LNK4266).
#[test]
fn warnings_about_the_kind_of_image() {
    let dir = scratch("kind-of-image");
    let object = |machine, name, calls: Option<&'static str>| {
        let call: &[(u32, u32, u16)] = match (calls, machine) {
            (None, _) => &[],
            (_, 0x14C) => &[(1, 3, 0x14)],
            _ => &[(1, 3, 4)],
        };
        let mut symbols = vec![Symbol(name, 0, 1, 0x20, 2)];
        symbols.extend(calls.map(|name| Symbol(name, 0, 0, 0x20, 2)));
        coff_for(
            machine,
            &[code(&[0xE8, 0, 0, 0, 0, 0xC3], call, false)],
            &symbols,
        )
    };
    let data = Section {
        name: ".data",
        characteristics: 0xC030_0040,
        data: vec![1; 8],
        relocations: Vec::new(),
        comdat: None,
    };
    write_all(
        &dir,
        &[
            ("f.obj", object(0x8664, "f", None)),
            ("calls.obj", object(0x8664, "f", Some("none"))),
            ("f86.obj", object(0x14C, "_f", None)),
            ("calls86.obj", object(0x14C, "_f", Some("_none"))),
            ("data.obj", coff(&[data], &[Symbol("d", 0, 1, 0, 2)])),
            (
                "directive.obj",
                with_directives("g", "/SUBSYSTEM:CONSOLE,4.0"),
            ),
        ],
    );
    let said = |words: &str| -> Vec<u32> {
        let out = format!("/OUT:{}", input(&dir, "out.img"));
        let words: Vec<String> = ["/NODEFAULTLIB".to_owned(), out]
            .into_iter()
            .chain(words.split(' ').map(str::to_owned))
            .collect();
        let outcome = link_outcome(&dir, &words);
        outcome.diagnostics.iter().map(|d| d.code).collect()
    };
    for (words, codes) in [
        // (The version is said whatever else is wrong, and first.)
        (
            "/ENTRY:f calls.obj /SUBSYSTEM:CONSOLE,4.0",
            &[4010, 2019, 1120][..],
        ),
        ("/ENTRY:f calls.obj directive.obj", &[4010, 2019, 1120]),
        (
            "/ENTRY:f f.obj none.obj /SUBSYSTEM:CONSOLE,4.0",
            &[4010, 1181],
        ),
        // (Not yet known to be x64, x86's least is enough.)
        ("/ENTRY:f none.obj /SUBSYSTEM:CONSOLE,5.1", &[1181]),
        ("/ENTRY:f f.obj /SUBSYSTEM:CONSOLE,5.1", &[4010]),
        ("/ENTRY:f f86.obj /SUBSYSTEM:CONSOLE,5.1", &[]),
        // (Before the unresolved symbols; not for these subsystems' DLLs.)
        ("/ENTRY:f f86.obj /DLL", &[4086]),
        ("/ENTRY:f calls86.obj /DLL", &[4086, 2019, 1120]),
        ("/ENTRY:f f86.obj /DLL /SUBSYSTEM:NATIVE", &[]),
        ("/ENTRY:f f86.obj /DLL /SUBSYSTEM:POSIX", &[]),
        ("/ENTRY:f f86.obj /SUBSYSTEM:EFI_APPLICATION", &[]),
        ("/ENTRY:f f86.obj /SUBSYSTEM:BOOT_APPLICATION", &[4086]),
        ("/ENTRY:f f86.obj /DLL /SUBSYSTEM:BOOT_APPLICATION", &[]),
        // (Of an image Windows loads, and with a function for the table.)
        ("/ENTRY:f f.obj /SUBSYSTEM:CONSOLE /GUARD:CF", &[4266]),
        ("/ENTRY:f f.obj /SUBSYSTEM:EFI_APPLICATION /GUARD:CF", &[]),
        ("/ENTRY:f f.obj /SUBSYSTEM:BOOT_APPLICATION /GUARD:CF", &[]),
        ("/NOENTRY /DLL data.obj /GUARD:CF", &[]),
        (
            "/ENTRY:f f.obj /SUBSYSTEM:CONSOLE /GUARD:CF /SECTION:.none,R /DEPENDENTLOADFLAG:2048",
            &[4266, 4039, 4266],
        ),
        (
            "/ENTRY:f f.obj /SUBSYSTEM:EFI_APPLICATION /DEPENDENTLOADFLAG:2048",
            &[],
        ),
    ] {
        assert_eq!(said(words), codes, "{words}");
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
        let image = run(&dir, &[&options[..], words].concat()).expect("links");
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
        let image = run(&dir, &[&options[..], &into_code, words].concat()).expect("links");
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
        let image = run(&dir, &[&options[..], words].concat()).expect("links");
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

/// A section that doesn't say what it contains has initialized data, as
/// link.exe 14.52 takes it: the image's section says so, and one of its
/// name that does say so is of the same attributes (no LNK4078).
#[test]
fn a_section_that_doesnt_say_has_initialized_data() {
    let dir = scratch("no-contents-flag");
    let object = |main, characteristics| {
        let foo = Section {
            name: "foo",
            characteristics,
            data: vec![1; 4],
            relocations: Vec::new(),
            comdat: None,
        };
        coff(
            &[code(&[0xC3], &[], false), foo],
            &[Symbol(main, 0, 1, 0x20, 2)],
        )
    };
    write_all(
        &dir,
        &[
            ("a.obj", object("main", 0x4030_0000)),
            ("b.obj", object("other", 0x4030_0040)),
        ],
    );
    let options = ["/NODEFAULTLIB", "/ENTRY:main", "/SUBSYSTEM:CONSOLE"];
    let words = [&options[..], &["a.obj", "b.obj", "/OPT:NOREF"]].concat();
    let (image, warnings) = run_with_warnings(&dir, &words);
    assert_eq!(warnings, [0u32; 0]);
    let image = image.expect("links");
    let pe = u32_at(&image, 0x3C) as usize;
    let headers = pe + 24 + u16_at(&image, pe + 20) as usize;
    let foo: Vec<_> = (sections(&image).iter().enumerate())
        .filter(|(_, s)| s.0 == "foo")
        .map(|(i, _)| u32_at(&image, headers + 40 * i + 36))
        .collect();
    assert_eq!(foo, [0x4000_0040]);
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
        let image = run(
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

/// A PDB's publics: each one's name, section, offset and flags, by name.
fn publics_of(path: &Path) -> Vec<(String, u16, u32, u32)> {
    let data = std::fs::read(path).unwrap();
    let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
    let records = pdb.symbol_records();
    let mut out = Vec::new();
    for record in turbonop_codeview::symbols::SymbolIter::new(records, 0) {
        if let Ok(turbonop_codeview::symbols::Symbol::Public {
            flags,
            offset,
            segment,
            name,
        }) = record.parse()
        {
            let name = String::from_utf8_lossy(name).into_owned();
            out.push((name, segment, offset, flags));
        }
    }
    out.sort_unstable();
    out
}

/// The PDB's publics as link.exe 14.52 lists them: a function's flag by its
/// symbol's type alone (a label in code has none, nor an alias of one), a
/// common's and an absolute symbol's too; no function override's name or
/// its default's; what the linker defines, where it is.
#[test]
fn publics_are_link_exes() {
    let dir = scratch("publics");
    let data = Section {
        name: ".data",
        characteristics: 0xC030_0040,
        data: vec![0; 32],
        relocations: vec![(0, 6, 1), (8, 7, 1), (16, 8, 1), (24, 9, 1)],
        comdat: None,
    };
    let directives = Section {
        name: ".drectve",
        characteristics: 0x0010_0A00,
        data: b" /ALTERNATENAME:to_code=main /ALTERNATENAME:to_label=label".to_vec(),
        relocations: Vec::new(),
        comdat: None,
    };
    std::fs::write(
        dir.join("main.obj"),
        coff(
            &[code(&[0xC3; 32], &[], false), data, directives],
            &[
                Symbol("to_code", 0, 0, 0, 2),
                Symbol("to_label", 0, 0, 0x20, 2),
                Symbol("__guard_flags", 0, 0, 0, 2),
                Symbol("__guard_fids_table", 0, 0, 0, 2),
                Symbol("main", 0, 1, 0x20, 2),
                Symbol("label", 8, 1, 0, 2),
                Symbol("f_$fo_default$", 12, 1, 0x20, 2),
                Symbol("g$fo_default$", 13, 1, 0x20, 2),
                Symbol("absolute", 0x1234, -1, 0, 2),
                Symbol("absolute_function", 0x77, -1, 0x20, 2),
                Symbol("common_function", 16, 0, 0x20, 2),
            ],
        ),
    )
    .unwrap();
    run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/DEBUG",
            "main.obj",
        ],
    )
    .expect("links");
    let publics = publics_of(&dir.join("out.pdb"));
    let absolute = publics
        .iter()
        .find(|p| p.0 == "absolute")
        .expect("absolute")
        .1;
    let of = |name: &str, segment, offset, flags| (name.to_owned(), segment, offset, flags);
    assert_eq!(
        publics,
        [
            of("__guard_fids_table", absolute, 0, 0),
            of("__guard_flags", absolute, 0, 0),
            of("absolute", absolute, 0x1234, 0),
            of("absolute_function", absolute, 0x77, 2),
            of("common_function", 3, 0x20, 2),
            of("g$fo_default$", 1, 13, 2),
            of("label", 1, 8, 0),
            of("main", 1, 0, 2),
            of("to_code", 1, 0, 2),
            of("to_label", 1, 8, 0),
        ]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The import tables in the PDB are where they are in the image: an x86
/// address table's entries and its end (`\x7f<dll>_NULL_THUNK_DATA`) are 4
/// bytes each, and each `__IMPORT_DESCRIPTOR_<dll>` is that DLL's entry in
/// the directory. Nor are the base relocations a contribution.
#[test]
fn import_tables_in_the_pdb_are_the_images() {
    for (machine, pointer) in [(0x14Cu16, 4u32), (0x8664, 8)] {
        let dir = scratch(&format!("import-publics-{machine:x}"));
        let x86 = machine == 0x14C;
        let kind = if x86 { 6 } else { 1 };
        let names: [&'static str; 3] = if x86 {
            ["__imp__one", "__imp__two", "__imp__three"]
        } else {
            ["__imp_one", "__imp_two", "__imp_three"]
        };
        let data = Section {
            name: ".data",
            characteristics: 0xC030_0040,
            data: vec![0; 24],
            relocations: (0..3).map(|k| (8 * k, 5 + k, kind)).collect(),
            comdat: None,
        };
        let main = coff_for(
            machine,
            &[code(&[0xC3], &[], false), data],
            &[
                Symbol(if x86 { "_main" } else { "main" }, 0, 1, 0x20, 2),
                Symbol(names[0], 0, 0, 0, 2),
                Symbol(names[1], 0, 0, 0, 2),
                Symbol(names[2], 0, 0, 0, 2),
            ],
        );
        let symbol = |name: &str| {
            if x86 {
                format!("_{name}")
            } else {
                name.to_owned()
            }
        };
        write_all(
            &dir,
            &[
                ("main.obj", main),
                // (zz.dll's first, so first in the directory.)
                ("one.obj", import_for(machine, "zz.dll", &symbol("one"), 0)),
                ("two.obj", import_for(machine, "aa.dll", &symbol("two"), 0)),
                (
                    "three.obj",
                    import_for(machine, "aa.dll", &symbol("three"), 0),
                ),
            ],
        );
        let image = run(
            &dir,
            &[
                "/NODEFAULTLIB",
                "/ENTRY:main",
                "/SUBSYSTEM:CONSOLE",
                "/DEBUG",
                "main.obj",
                "one.obj",
                "two.obj",
                "three.obj",
            ],
        )
        .expect("links");
        let sections = sections(&image);
        let publics = publics_of(&dir.join("out.pdb"));
        let rva = |name: &str| {
            let p = publics.iter().find(|p| p.0 == name).expect(name);
            sections[usize::from(p.1) - 1].2 + p.2
        };
        for (dll, imports) in [("zz", 1), ("aa", 2)] {
            let entry = rva(&format!("__IMPORT_DESCRIPTOR_{dll}"));
            let entry = at_rva(&image, entry, 20);
            let name = at_rva(&image, u32_at(entry, 12), 7);
            assert_eq!(name, format!("{dll}.dll\0").as_bytes());
            let end = rva(&format!("\x7f{dll}_NULL_THUNK_DATA"));
            assert_eq!(end, u32_at(entry, 16) + pointer * imports, "{dll}");
        }
        assert_eq!(at_rva(&image, rva("__NULL_IMPORT_DESCRIPTOR"), 20), [0; 20]);
        // The contributions: three entries in each table, and their ends.
        let data = std::fs::read(dir.join("out.pdb")).unwrap();
        let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
        let contributions = pdb.dbi().unwrap().section_contribs().unwrap();
        let align = if pointer == 8 {
            0x0040_0000
        } else {
            0x0030_0000
        };
        let entries = contributions
            .iter()
            .filter(|c| c.characteristics.get() == 0xC000_1040 | align)
            .filter(|c| c.size.get() == pointer.cast_signed());
        assert_eq!(entries.count(), 6);
        let relocated = sections.iter().position(|s| s.0 == ".reloc").unwrap() + 1;
        assert!(
            contributions
                .iter()
                .all(|c| usize::from(c.section.get()) != relocated)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// A `.debug$S` section of `subsections` (kind, contents), associative to
/// section `with` (1-based) of its object; `relocations` by offset in it.
fn debug_s(subsections: &[(u32, Vec<u8>)], with: u16, relocations: &[(u32, u32, u16)]) -> Section {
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

/// `words`, a link to a console image with a PDB whose entry is `main`,
/// without libraries.
fn debug_link<'a>(words: &[&'a str]) -> Vec<&'a str> {
    let mut all = vec![
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/DEBUG",
    ];
    all.extend_from_slice(words);
    all
}

/// An object of `main`: `code_byte`, then a `ret`.
fn main_returning(code_byte: u8) -> Vec<u8> {
    coff(
        &[code(&[code_byte, 0xC3], &[], false)],
        &[Symbol("main", 0, 1, 0x20, 2)],
    )
}

/// The source links of the PDB at `path`: the streams `sourcelink$1` and
/// so on, as many as there are.
fn source_links(path: &Path) -> Vec<Vec<u8>> {
    let data = std::fs::read(path).unwrap();
    let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
    (1..)
        .map_while(|i| pdb.info().named_stream(&format!("sourcelink${i}")))
        .map(|s| pdb.msf().stream(s).unwrap().to_vec())
        .collect()
}

/// The `/SOURCELINK` files, in the PDB as link.exe 14.52 puts them there:
/// each a stream, `sourcelink$1` and so on, and one more, empty; each a
/// source file of `* Linker *`, with its SHA-256, in the command line's
/// order among `/NATVIS`'s. One that can't be read is LNK1104, an empty
/// one LNK1136, a `/NATVIS` file's error the first; without `/DEBUG` they
/// aren't read.
#[test]
fn source_links_are_in_the_pdb_as_link_exes() {
    let dir = scratch("sourcelink");
    std::fs::write(dir.join("main.obj"), main_returning(0x90)).unwrap();
    let full = |n: &str| {
        let path = std::path::absolute(dir.join(n)).unwrap();
        path.display().to_string()
    };
    let files = [
        ("SOURCELINK", "one.json", &b"{\"documents\":{}}"[..]),
        ("NATVIS", "a.natvis", b"<a/>"),
        ("SOURCELINK", "two.json", b"not JSON"),
    ];
    for (_, name, bytes) in files {
        std::fs::write(dir.join(name), bytes).unwrap();
    }
    let flags: Vec<String> = files
        .iter()
        .map(|(option, name, _)| format!("/{option}:{}", full(name)))
        .collect();
    let flags: Vec<&str> = flags.iter().map(String::as_str).collect();
    run(&dir, &debug_link(&[&flags[..], &["main.obj"]].concat())).expect("links");
    let pdb = dir.join("out.pdb");
    assert_eq!(
        source_links(&pdb),
        [files[0].2.to_vec(), files[2].2.to_vec(), Vec::new()]
    );
    let (injected, checksums) = injected_sources(&pdb);
    assert_eq!(injected.len(), 1, "the /NATVIS file's alone");
    let want = files.map(|(_, name, bytes)| {
        use sha2::Digest;
        (full(name), 3, sha2::Sha256::digest(bytes).to_vec())
    });
    assert_eq!(checksums, want);

    std::fs::write(dir.join("empty"), []).unwrap();
    let link = |n: &str| format!("/SOURCELINK:{}", full(n));
    let visualizer = |n: &str| format!("/NATVIS:{}", full(n));
    let (missing, empty) = (link("missing"), link("empty"));
    let (missing_natvis, empty_natvis) = (visualizer("missing"), visualizer("empty"));
    for (words, code) in [
        (&[&missing][..], 1104),
        (&[&empty], 1136),
        (&[&empty_natvis], 1136),
        (&[&empty, &missing_natvis], 1104),
    ] {
        let words: Vec<&str> = words.iter().map(|w| w.as_str()).collect();
        let words = debug_link(&[&words[..], &["main.obj"]].concat());
        assert_eq!(run(&dir, &words), Err(vec![code]), "{words:?}");
    }
    let no_debug = ["/NODEFAULTLIB", "/ENTRY:main", &missing, "main.obj"];
    run(&dir, &no_debug).expect("links: without /DEBUG the file isn't read");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A patch relink keeps the last PDB's source link if its file is as it
/// was, and makes the stripped PDB of the new one; a file that changed
/// makes the relink a full one.
#[test]
fn a_patch_keeps_the_source_link_and_strips_again() {
    let dir = scratch("sourcelink-patch");
    let file = std::path::absolute(dir.join("a.json")).unwrap();
    let flag = format!("/SOURCELINK:{}", file.display());
    let words = debug_link(&["/TURBONOP:incremental", "/PDBSTRIPPED", &flag, "main.obj"]);
    for (code_byte, text, patched) in [
        (0x90u8, &b"{}"[..], false),
        (0xCC, b"{}", true),
        (0xCC, b"{ }", false),
    ] {
        std::fs::write(dir.join("main.obj"), main_returning(code_byte)).unwrap();
        std::fs::write(&file, text).unwrap();
        assert_eq!(patched_apart(&dir, &words), patched, "a patch relink");
        let pdb = dir.join("out.pdb");
        assert_eq!(source_links(&pdb), [text.to_vec(), Vec::new()]);
        let [full, stripped] = [pdb, dir.join("out.stripped.pdb")].map(|p| {
            let data = std::fs::read(p).unwrap();
            turbonop_pdb::Pdb::parse(&data).unwrap().info().guid()
        });
        assert_eq!(full, stripped, "the stripped PDB is the new one's");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/PDBSTRIPPED`, as link.exe 14.52's: a PDB of the same GUID and age,
/// beside the PDB if not named (`out.stripped.pdb`), of the publics, the
/// modules and, of their symbols, the local functions without their types;
/// no types, source files or source link. A file there that is no PDB is
/// LNK1201, the PDB itself LNK1212; without `/DEBUG` there is none.
#[test]
fn a_stripped_pdb_has_no_private_symbols() {
    let dir = scratch("stripped");
    // main, and a local function, each with its symbol (S_GPROC32,
    // S_LPROC32), of type 0x1003 (no types: LF_... are none's here).
    let proc = |kind: u16, offset: u32, name: &str| {
        let mut b = kind.to_le_bytes().to_vec();
        for v in [0, 0, 0, 1, 0, 0, 0x74, offset] {
            b.extend_from_slice(&u32::to_le_bytes(v));
        }
        b.extend_from_slice(&[0, 0, 0]); // segment, flags
        b.extend_from_slice(name.as_bytes());
        b.push(0);
        b.resize((b.len() + 2).next_multiple_of(4) - 2, 0);
        let mut record = u16::try_from(b.len()).unwrap().to_le_bytes().to_vec();
        record.extend(b);
        record.extend([2, 0, 6, 0]); // S_END
        record
    };
    let mut symbols = proc(0x1110, 0, "main");
    let local_at = n32(symbols.len());
    symbols.extend(proc(0x110F, 1, "local"));
    // (The section's own contents begin 12 bytes in; each record's offset
    // and section are 32 and 36 bytes in it.)
    let main_symbol = 4;
    let relocations: Vec<(u32, u32, u16)> = [0, local_at]
        .iter()
        .flat_map(|at| [(at + 44, main_symbol, 0x0B), (at + 48, main_symbol, 0x0A)])
        .collect();
    let object = coff(
        &[
            code(&[0xC3, 0xC3], &[], true),
            debug_s(&[(0xF1, symbols)], 1, &relocations),
        ],
        &[Symbol("main", 0, 1, 0x20, 2)],
    );
    std::fs::write(dir.join("main.obj"), object).unwrap();
    std::fs::write(dir.join("a.json"), "{}").unwrap();
    let source_link = format!("/SOURCELINK:{}", dir.join("a.json").display());
    run(
        &dir,
        &debug_link(&["/PDBSTRIPPED", &source_link, "main.obj"]),
    )
    .expect("links");
    let full = std::fs::read(dir.join("out.pdb")).unwrap();
    let full = turbonop_pdb::Pdb::parse(&full).unwrap();
    let stripped = std::fs::read(dir.join("out.stripped.pdb")).unwrap();
    let stripped = turbonop_pdb::Pdb::parse(&stripped).unwrap();
    assert_eq!(stripped.info().guid(), full.info().guid());
    assert_eq!(stripped.info().age(), full.info().age());
    assert!(source_links(&dir.join("out.stripped.pdb")).is_empty());
    let (f, s) = (full.dbi().unwrap(), stripped.dbi().unwrap());
    let names = |modules: &[turbonop_pdb::dbi::Module<'_>]| -> Vec<Vec<u8>> {
        modules.iter().map(|m| m.name.to_vec()).collect()
    };
    assert_eq!(names(f.modules()), names(s.modules()));
    let count = full.publics().unwrap().address_map().len();
    assert_eq!(stripped.publics().unwrap().address_map().len(), count);
    for m in s.modules() {
        let stream = stripped.module_stream(m).unwrap();
        if !m.name.ends_with(b"main.obj") {
            assert!(stream.is_none(), "{:?}", String::from_utf8_lossy(m.name));
            continue;
        }
        let stream = stream.expect("its local function");
        let symbols = stream.symbol_bytes();
        let kinds: Vec<u16> = turbonop_pdb_write::gsi::records(symbols)
            .map(|r| u16_at(r, 2))
            .collect();
        assert_eq!(kinds, [0x110F, 6], "S_LPROC32, S_END");
        let first = turbonop_pdb_write::gsi::records(symbols).next().unwrap();
        assert_eq!(u32_at(first, 28), 0, "its type");
        assert_eq!((u32_at(first, 32), u16_at(first, 36)), (1, 1), "its place");
        assert!(first[39..].starts_with(b"local\0"));
        assert_eq!(stream.subsections().count(), 0, "no lines or checksums");
    }
    // (By name; over what isn't a PDB; over the PDB; and without /DEBUG.)
    let path = |n: &str| dir.join(n).display().to_string();
    let named = format!("/PDBSTRIPPED:{}", path("named.pdb"));
    run(&dir, &debug_link(&[&named, "main.obj"])).expect("links");
    run(&dir, &debug_link(&[&named, "main.obj"])).expect("links over a PDB");
    std::fs::write(dir.join("named.pdb"), "text").unwrap();
    let words = debug_link(&[&named, "main.obj"]);
    assert_eq!(run(&dir, &words), Err(vec![1201]));
    assert_eq!(std::fs::read(dir.join("named.pdb")).unwrap(), b"text");
    let same = format!("/PDBSTRIPPED:{}", path("out.pdb"));
    let words = debug_link(&[&same, "main.obj"]);
    assert_eq!(run(&dir, &words), Err(vec![1212]));
    std::fs::remove_file(dir.join("out.stripped.pdb")).unwrap();
    let no_debug = ["/NODEFAULTLIB", "/ENTRY:main", "/PDBSTRIPPED", "main.obj"];
    run(&dir, &no_debug).expect("links");
    assert!(!dir.join("out.stripped.pdb").exists());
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

/// `/PDBINJECT:MAPFILE`'s map is of the whole link: no relink with it is a
/// patch, so the PDB has the new image's.
#[test]
fn a_relink_with_an_injected_map_is_a_full_one() {
    let dir = scratch("map-patch");
    let words = debug_link(&["/TURBONOP:incremental", "/PDBINJECT:MAPFILE", "main.obj"]);
    for code_byte in [0x90, 0xCC] {
        std::fs::write(dir.join("main.obj"), main_returning(code_byte)).unwrap();
        assert!(!patched_apart(&dir, &words), "a full relink");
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

/// A DLL's imports from two libraries are two `Import:` modules' (link.exe
/// 14.52), in the libraries' order: each has every import's records, with
/// its thunk's or without one, and its tables' entries, name and thunk for
/// contributions. An import a patch adds is its library's module's too.
#[test]
fn a_dlls_imports_are_their_librarys_modules() {
    let dir = scratch("import-libraries");
    for (library, names) in [("b.lib", &["g", "k"][..]), ("a.lib", &["f", "h"])] {
        let imp: Vec<String> = names.iter().map(|n| format!("__imp_{n}")).collect();
        let defines: Vec<[&str; 2]> = names.iter().zip(&imp).map(|(n, i)| [*n, &i[..]]).collect();
        let members: Vec<(&str, Vec<u8>, &[&str])> = names
            .iter()
            .zip(&defines)
            .map(|(n, defines)| ("x.dll", import_for(0x8664, "x.dll", n, 0), &defines[..]))
            .collect();
        write_aged(&dir.join(library), &archive(&members));
    }
    // (main calls each of `calls`, by its thunk or through its pointer.)
    let main = |calls: &[&'static str]| {
        let mut bytes = Vec::new();
        let mut relocations = Vec::new();
        let mut symbols = vec![Symbol("main", 0, 1, 0x20, 2)];
        for &name in calls {
            let by_pointer = name.starts_with("__imp_");
            bytes.extend_from_slice(if by_pointer { &[0xFF, 0x15] } else { &[0xE8] });
            relocations.push((n32(bytes.len()), 2 + n32(symbols.len()), 4));
            bytes.extend_from_slice(&[0; 4]);
            symbols.push(Symbol(name, 0, 0, if by_pointer { 0 } else { 0x20 }, 2));
        }
        bytes.resize(0x40, 0xC3);
        coff(&[code(&bytes, &relocations, false)], &symbols)
    };
    // (Each `Import:` module's library, records' names and thunks, and how
    // many contributions it has.)
    let modules = || -> Vec<(String, usize, Vec<String>, usize)> {
        let data = std::fs::read(dir.join("out.pdb")).unwrap();
        let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
        let dbi = pdb.dbi().unwrap();
        let contributions = dbi.section_contribs().unwrap();
        let all = dbi.modules().iter().enumerate();
        all.filter(|(_, m)| m.name == b"Import:x.dll")
            .map(|(i, m)| {
                let stream = pdb.module_stream(m).unwrap().unwrap();
                let records: Vec<&[u8]> =
                    turbonop_pdb_write::gsi::records(stream.symbol_bytes()).collect();
                let of = |kind: u16| records.iter().filter(move |r| u16_at(r, 2) == kind);
                let thunk = |r: &&[u8]| {
                    let name = r[25..].split(|&b| b == 0).next().unwrap();
                    String::from_utf8_lossy(name).into_owned()
                };
                let library = String::from_utf8_lossy(m.object_name).into_owned();
                let library = library.rsplit(['/', '\\']).next().unwrap().to_owned();
                let objects = of(0x1101).count(); // S_OBJNAME
                let thunks = of(0x1102).map(thunk).collect(); // S_THUNK32
                let mine = contributions.iter();
                let mine = mine.filter(|c| usize::from(c.module_index.get()) == i);
                (library, objects, thunks, mine.count())
            })
            .collect()
    };
    let module = |library: &str, imports: usize, thunks: &[&str]| {
        let names: Vec<String> = thunks.iter().map(|&t| t.to_owned()).collect();
        let contributions = 3 * imports + names.len();
        (library.to_owned(), imports, names, contributions)
    };
    std::fs::write(dir.join("main.obj"), main(&["f", "__imp_h", "__imp_g"])).unwrap();
    let words = debug_link(&["/OPT:REF", "main.obj", "b.lib", "a.lib"]);
    assert!(!patched_apart(&dir, &words));
    let full = [module("b.lib", 1, &[]), module("a.lib", 2, &["f"])];
    assert_eq!(modules(), full);

    // (A library an object asks for is searched after the command line's,
    // and its module is after theirs.)
    let directive = Section {
        name: ".drectve",
        characteristics: 0x0010_0A00,
        data: b" /DEFAULTLIB:a.lib ".to_vec(),
        relocations: Vec::new(),
        comdat: None,
    };
    std::fs::write(dir.join("asks.obj"), coff(&[directive], &[])).unwrap();
    let here = format!("/LIBPATH:{}", dir.display());
    let words = debug_link(&["/OPT:REF", &here, "asks.obj", "main.obj", "b.lib"]);
    assert_eq!(words[0], "/NODEFAULTLIB");
    assert!(!patched_apart(&dir, &words[1..]));
    assert_eq!(modules(), full);

    let words = incremental_link(&["main.obj", "b.lib", "a.lib"]);
    for (calls, patched, expected) in [
        (
            &["f", "__imp_g"][..],
            false,
            [module("b.lib", 1, &["g"]), module("a.lib", 1, &["f"])],
        ),
        (
            &["f", "__imp_g", "__imp_k"],
            true,
            [module("b.lib", 2, &["g", "k"]), module("a.lib", 1, &["f"])],
        ),
        (
            &["f", "__imp_g", "__imp_k", "__imp_h"],
            true,
            [
                module("b.lib", 2, &["g", "k"]),
                module("a.lib", 2, &["f", "h"]),
            ],
        ),
    ] {
        std::fs::write(dir.join("main.obj"), main(calls)).unwrap();
        let said = linked_apart(&dir, &words);
        assert!(said.contains("errors=[]"), "{said}");
        assert_eq!(said.contains("patch=true"), patched, "{calls:?}: {said}");
        assert_eq!(modules(), expected, "{calls:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A delay-loaded DLL's imports are `Import:` modules as others are (link.exe
/// 14.52): each import's code and table entries its library's module's; the
/// DLL's own pieces the first import's that loaded, though `/OPT:REF`
/// discards it (then the tail merge comes before the first import kept). x64
/// has an import's own thunk before its `__imp_load_`, x86 after it. The
/// helper is in the image only while a delay-loaded import is, and a guarded
/// function only x64's.
#[test]
fn a_delay_loaded_dlls_pieces_are_its_first_imports_modules() {
    for x86 in [false, true] {
        let dir = scratch(if x86 {
            "delay-modules-x86"
        } else {
            "delay-modules"
        });
        let machine = if x86 { 0x14C } else { 0x8664 };
        let (call, through) = if x86 { (0x14, 6) } else { (4, 4) };
        let [main, dead, f, imp_f, g, imp_g, h, imp_h, helper] = if x86 {
            [
                "_main",
                "_dead",
                "_f",
                "__imp__f",
                "_g",
                "__imp__g",
                "_h",
                "__imp__h",
                "___delayLoadHelper2@8",
            ]
        } else {
            [
                "main",
                "dead",
                "f",
                "__imp_f",
                "g",
                "__imp_g",
                "h",
                "__imp_h",
                "__delayLoadHelper2",
            ]
        };
        // (`dead`, which nothing calls, loads f; the helper is a COMDAT.)
        let made = [
            code(&[0xFF, 0x15, 0, 0, 0, 0, 0xC3], &[(2, 6, through)], true),
            code(&[0x0F, 0x0B, 0xC3], &[], true),
        ];
        let symbols = [
            Symbol(dead, 0, 1, 0x20, 2),
            Symbol(helper, 0, 2, 0x20, 2),
            Symbol(imp_f, 0, 0, 0, 2),
        ];
        let object = coff_for(machine, &made, &symbols);
        std::fs::write(dir.join("dead.obj"), object).unwrap();
        // (main calls g itself, and h through its pointer.)
        let calls = [0xE8, 0, 0, 0, 0, 0xFF, 0x15, 0, 0, 0, 0, 0xC3];
        let calls = code(&calls, &[(1, 3, call), (7, 4, through)], false);
        let symbols = [
            Symbol(main, 0, 1, 0x20, 2),
            Symbol(g, 0, 0, 0x20, 2),
            Symbol(imp_h, 0, 0, 0, 2),
        ];
        let object = coff_for(machine, &[calls], &symbols);
        std::fs::write(dir.join("main.obj"), object).unwrap();
        let object = coff_for(machine, &[code(&[0xC3], &[], false)], &symbols[..1]);
        std::fs::write(dir.join("none.obj"), object).unwrap();
        let library = |imports: &[(&str, [&str; 2])]| {
            let members: Vec<(&str, Vec<u8>, &[&str])> = imports
                .iter()
                .map(|(n, defines)| ("x.dll", import_for(machine, "x.dll", n, 0), &defines[..]))
                .collect();
            archive(&members)
        };
        std::fs::write(dir.join("a.lib"), library(&[(f, [f, imp_f])])).unwrap();
        let b = library(&[(g, [g, imp_g]), (h, [h, imp_h])]);
        std::fs::write(dir.join("b.lib"), b).unwrap();

        // (The `Import:` modules' libraries, thunks (in the records' order)
        // and contributions' count; and the image.)
        let link = |objects: &[&str]| {
            let mut words = debug_link(&["/OPT:REF", "/GUARD:CF", "/DELAYLOAD:x.dll"]);
            words.extend_from_slice(objects);
            words.extend(["a.lib", "b.lib"]);
            let image = run(&dir, &words).expect("links");
            let data = std::fs::read(dir.join("out.pdb")).unwrap();
            let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
            let dbi = pdb.dbi().unwrap();
            let contributions = dbi.section_contribs().unwrap();
            let mut modules = Vec::new();
            for (i, m) in dbi.modules().iter().enumerate() {
                if m.name != b"Import:x.dll" {
                    continue;
                }
                let stream = pdb.module_stream(m).unwrap().unwrap();
                let thunks: Vec<(String, u32)> =
                    turbonop_pdb_write::gsi::records(stream.symbol_bytes())
                        .filter(|r| u16_at(r, 2) == 0x1102) // S_THUNK32
                        .map(|r| {
                            let name = r[25..].split(|&b| b == 0).next().unwrap();
                            (String::from_utf8_lossy(name).into_owned(), u32_at(r, 16))
                        })
                        .collect();
                let library = String::from_utf8_lossy(m.object_name).into_owned();
                let library = library.rsplit(['/', '\\']).next().unwrap().to_owned();
                let mine = contributions.iter();
                let mine = mine.filter(|c| usize::from(c.module_index.get()) == i);
                modules.push((library, thunks, mine.count()));
            }
            (image, modules)
        };
        let names = |thunks: &[(String, u32)]| -> Vec<String> {
            thunks.iter().map(|t| t.0.clone()).collect()
        };
        let helpers = |image: &[u8]| {
            let text = sections(image)
                .into_iter()
                .find(|s| s.0 == ".text")
                .unwrap();
            let code = at_rva(image, text.2, text.1 as usize).to_vec();
            let at = code.windows(3).position(|w| w == [0x0F, 0x0B, 0xC3]);
            at.map(|at| text.2 + n32(at))
        };

        let (image, modules) = link(&["dead.obj", "main.obj"]);
        // (The DLL's: the tail merge, its name, module handle, descriptor,
        // the null descriptor, the three tables' ends; x64's unwind data.
        // An import's: its code, three entries, its hint and name.)
        let [(a, first, dlls), (b, rest, others)] = &modules[..] else {
            panic!("{modules:?}");
        };
        assert_eq!((&a[..], &b[..]), ("a.lib", "b.lib"));
        assert_eq!(names(first), ["__tailMerge_x_dll"]);
        assert_eq!((*dlls, *others), (if x86 { 8 } else { 9 }, 6 + 5));
        let order = if x86 {
            ["__imp_load_h", "__imp_load_g", "g"]
        } else {
            ["__imp_load_h", "g", "__imp_load_g"]
        };
        assert_eq!(names(rest), order);
        // (In the image: the tail merge, g's as in the records, h's.)
        let placed = [first[0].1, rest[1].1, rest[2].1, rest[0].1];
        assert!(placed.is_sorted(), "{placed:?}");
        let helper = helpers(&image).expect("the helper");
        let groups = coff_groups(&image);
        let gfids = groups.iter().find(|g| g.2 == ".gfids").expect(".gfids");
        let guarded = at_rva(&image, gfids.0, gfids.1 as usize).chunks(4);
        let guarded = guarded.map(|e| u32_at(e, 0)).any(|e| e == helper);
        assert_eq!(guarded, !x86, "the helper guarded");

        // (Nothing delay-loaded is used: the import has its records, and
        // the helper isn't there.)
        let (image, modules) = link(&["dead.obj", "none.obj"]);
        assert_eq!(modules, [("a.lib".to_owned(), Vec::new(), 0)]);
        assert_eq!(helpers(&image), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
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

/// What the messages about directives name: an `/INCLUDE`'s unresolved
/// symbol and a `/MERGE`'s warnings, the object that gave it.
#[test]
fn messages_name_the_object_whose_directive_it_is() {
    let dir = scratch("directive-messages");
    let object = with_directives("main", "/include:nosuch");
    std::fs::write(dir.join("a.obj"), object).unwrap();
    let base = ["/NODEFAULTLIB", "/SUBSYSTEM:CONSOLE", "/ENTRY:main"];
    let lines = output_lines(&dir, &[&base[..], &["a.obj"]].concat());
    assert!(
        lines[0].ends_with("a.obj : error LNK2001: undefined symbol nosuch"),
        "{lines:?}"
    );
    let object = with_directives("main", "/merge:.text=.data /merge:.text=.rdata");
    std::fs::write(dir.join("b.obj"), object).unwrap();
    let lines = output_lines(&dir, &[&base[..], &["b.obj"]].concat());
    assert!(
        lines
            .iter()
            .any(|l| l.contains("b.obj : warning LNK4253: section '.text' isn't merged")),
        "{lines:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/ORDER` orders COMDATs alone: another function is LNK4065, ignored.
#[test]
fn only_comdats_are_ordered() {
    let dir = scratch("order-comdats");
    let object = |name: &'static str, comdat: bool| {
        coff(
            &[code(&[0xC3], &[], comdat)],
            &[Symbol(name, 0, 1, 0x20, 2)],
        )
    };
    std::fs::write(dir.join("a.obj"), object("main", true)).unwrap();
    std::fs::write(dir.join("b.obj"), object("plain", false)).unwrap();
    std::fs::write(dir.join("order.txt"), "plain\nmain\nmissing\n").unwrap();
    let order = format!("/ORDER:@{}", dir.join("order.txt").display());
    let (image, warnings) = run_with_warnings(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/SUBSYSTEM:CONSOLE",
            "/ENTRY:main",
            "/OPT:NOREF",
            &order,
            "a.obj",
            "b.obj",
        ],
    );
    assert!(image.is_ok());
    assert_eq!(warnings, [4065, 4037]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/ENTRY` and `/NOENTRY`: the last given counts; before a `/NOENTRY`, an
/// `/ENTRY` nothing defines is no error.
#[test]
fn the_last_of_entry_and_noentry_counts() {
    let dir = scratch("entry-noentry");
    std::fs::write(dir.join("f.obj"), defining("f")).unwrap();
    let entry = |options: &[&str]| {
        let words = [&["/NODEFAULTLIB", "/DLL"], options, &["f.obj"]].concat();
        run(&dir, &words).map(|image| u32_at(&image, optional_header(&image) + 16))
    };
    assert_eq!(entry(&["/NOENTRY", "/ENTRY:f"]), Ok(0x1000));
    assert_eq!(entry(&["/ENTRY:f", "/NOENTRY"]), Ok(0));
    assert_eq!(entry(&["/ENTRY:missing", "/NOENTRY"]), Ok(0));
    assert_eq!(
        entry(&["/NOENTRY", "/ENTRY:missing"]),
        Err(vec![2001, 1120])
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The order the libraries are searched in: for the command line's
/// `/INCLUDE`s and its `/ENTRY`, then what the objects want (a directive's
/// `/INCLUDE` after its object's symbols), and, once nothing more of those
/// is found, for the exports, by the names they are exported by; those of
/// a member's directive too.
#[test]
fn includes_are_searched_for_first_and_exports_last() {
    let dir = scratch("search-order");
    // (Each calls the next.)
    let calls = |name: &'static str, callee: &'static str| {
        object(
            &[0xE8, 0, 0, 0, 0, 0xC3],
            &[(1, 1, 4)],
            &[Sym(name, 1), Sym(callee, 0)],
        )
    };
    std::fs::write(dir.join("main.obj"), calls("main", "near")).unwrap();
    std::fs::write(dir.join("other.obj"), calls("other", "says")).unwrap();
    let members = [
        ("x2.obj", defining("x2"), &["x2"][..]),
        ("near.obj", calls("near", "far"), &["near"]),
        ("far.obj", defining("far"), &["far"]),
        ("x1.obj", calls("x1", "deep"), &["x1"]),
        ("deep.obj", defining("deep"), &["deep"]),
        ("inc.obj", defining("inc"), &["inc"]),
        ("ent.obj", defining("ent"), &["ent"]),
        (
            "says.obj",
            with_directives("says", "/export:x2 /include:inc"),
            &["says"],
        ),
    ];
    std::fs::write(dir.join("l.lib"), archive(&members)).unwrap();
    let order = |words: &[&str]| {
        let base = ["/NODEFAULTLIB", "/DLL", "/OPT:NOREF", "/OPT:NOICF", "/MAP"];
        let (image, _) = run_with_warnings(&dir, &[&base[..], words, &["l.lib"]].concat());
        assert!(image.is_ok(), "{words:?}: {image:?}");
        let map = std::fs::read_to_string(dir.join("out.map")).unwrap();
        let mut functions: Vec<(&str, &str)> = map
            .lines()
            .filter(|l| l.starts_with(" 0001:"))
            .filter_map(|l| {
                let mut words = l.split_whitespace();
                let (_, name, rva) = (words.next()?, words.next()?, words.next()?);
                (rva.len() == 16).then_some((rva, name))
            })
            .collect();
        functions.sort_unstable();
        let names: Vec<&str> = functions.into_iter().map(|(_, name)| name).collect();
        names.join(" ")
    };
    assert_eq!(
        order(&["/NOENTRY", "main.obj", "/EXPORT:x2", "/EXPORT:x1"]),
        "main near far x1 x2 deep"
    );
    assert_eq!(
        order(&["/NOENTRY", "main.obj", "/EXPORT:b=x1", "/EXPORT:a=x2"]),
        "main near far x2 x1 deep"
    );
    assert_eq!(
        order(&["main.obj", "/ENTRY:ent", "/INCLUDE:inc"]),
        "main inc ent near far"
    );
    assert_eq!(
        order(&["/NOENTRY", "other.obj", "main.obj"]),
        "other main says near inc far x2"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The exports the command line names are looked up once the libraries gave
/// what the objects want: among the objects' definitions and the libraries'
/// names, as given, then as the undecorated name of one symbol. A
/// forwarder's function is only looked up, its member not loaded; an
/// alternate name isn't a definition; and what a member loaded for an
/// export exports itself is too late.
#[test]
fn exports_are_looked_up_in_objects_and_libraries() {
    let dir = scratch("export-lookup");
    std::fs::write(dir.join("main.obj"), defining("main")).unwrap();
    std::fs::write(dir.join("int.obj"), defining("?f@@YAHH@Z")).unwrap();
    let members = [
        ("void.obj", defining("?f@@YAHXZ"), &["?f@@YAHXZ"][..]),
        ("g1.obj", defining("?g@@YAHXZ"), &["?g@@YAHXZ"]),
        ("g2.obj", defining("g"), &["g"]),
        ("more.obj", with_directives("more", "/export:g"), &["more"]),
    ];
    std::fs::write(dir.join("l.lib"), archive(&members)).unwrap();
    let link = |words: &[&str]| {
        let base = ["/NODEFAULTLIB", "/DLL", "/NOENTRY", "/OPT:NOREF", "/MAP"];
        let (image, _) = run_with_warnings(&dir, &[&base[..], words, &["l.lib"]].concat());
        assert!(image.is_ok(), "{words:?}: {image:?}");
        std::fs::read_to_string(dir.join("out.map")).unwrap()
    };
    let has = |map: &str, name: &str| {
        map.lines()
            .any(|l| l.split_whitespace().nth(1) == Some(name))
    };
    let map = link(&["main.obj", "/EXPORT:f"]);
    assert!(has(&map, "?f@@YAHXZ"), "{map}");
    let map = link(&["main.obj", "/EXPORT:g"]);
    assert!(has(&map, "g") && !has(&map, "?g@@YAHXZ"), "{map}");
    let map = link(&["main.obj", "/EXPORT:h=other.f"]);
    assert!(has(&map, "?h@@YAHXZ") && !has(&map, "?f@@YAHXZ"), "{map}");
    let map = link(&["main.obj", "/EXPORT:more"]);
    assert!(has(&map, "more") && !has(&map, "g"), "{map}");

    let failed = |words: &[&str]| {
        let base = ["/NODEFAULTLIB", "/DLL", "/NOENTRY"];
        let lines = output_lines(&dir, &[&base[..], words, &["l.lib"]].concat());
        lines[..lines.len() - 1].to_vec()
    };
    let lines = failed(&["main.obj", "int.obj", "/EXPORT:f"]);
    let expected = [
        "LINK : warning LNK4022: more than one symbol could be 'f'",
        "LINK : warning LNK4002: \"int __cdecl f(int)\" (?f@@YAHH@Z) defined in ",
        "LINK : warning LNK4002: \"int __cdecl f(void)\" (?f@@YAHXZ) defined in ",
        "LINK : error LNK2001: undefined symbol f",
    ];
    assert_eq!(lines.len(), expected.len(), "{lines:?}");
    for (line, start) in lines.iter().zip(expected) {
        assert!(line.starts_with(start), "{lines:?}");
    }
    assert!(lines[1].ends_with("int.obj") && lines[2].ends_with("l.lib"));
    assert_eq!(
        failed(&["main.obj", "/ALTERNATENAME:a=main", "/EXPORT:a"]),
        ["LINK : error LNK2001: undefined symbol a"]
    );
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

/// The map's `__guard_flags`: 0 unless the image is instrumented (an object
/// compiled with `/guard:cf`, or exports); with `/GUARD:CF` and no function
/// table, a stride of 0 less 4 in the top nibble.
#[test]
fn the_maps_guard_flags_are_link_exes() {
    let dir = scratch("map-guard-flags");
    // (cl's @feat.00.)
    let object = coff(
        &[code(&[0xC3], &[], false)],
        &[
            Symbol("f", 0, 1, 0x20, 2),
            Symbol("@feat.00", 0x8001_0090, -1, 0, 3),
        ],
    );
    std::fs::write(dir.join("f.obj"), object).unwrap();
    let flags = |words: &[&str]| {
        let base = ["/NODEFAULTLIB", "/DLL", "/NOENTRY", "/MAP", "f.obj"];
        let (image, _) = run_with_warnings(&dir, &[&base[..], words].concat());
        assert!(image.is_ok(), "{words:?}");
        let map = std::fs::read_to_string(dir.join("out.map")).unwrap();
        let line = map.lines().find(|l| l.contains(" __guard_flags ")).unwrap();
        line.split_whitespace().next().unwrap().to_owned()
    };
    assert_eq!(flags(&[]), "0000:00000000");
    assert_eq!(flags(&["/EXPORT:f"]), "0000:00000100");
    assert_eq!(flags(&["/GUARD:CF"]), "0000:c0017400");
    let _ = std::fs::remove_dir_all(&dir);
}

/// After an unresolved symbol's lines, link.exe hints at every symbol
/// defined under the same undecorated name, by decorated name: not for an
/// operator or an import.
#[test]
fn unresolved_symbols_are_hinted_at() {
    let dir = scratch("hints");
    let wanted = ["?f@@YAHXZ", "??0S@@QEAA@XZ", "g@8", "__imp_?f@@YAHXZ"];
    let mut symbols = vec![Symbol("main", 0, 1, 0x20, 2)];
    symbols.extend(wanted.map(|name| Symbol(name, 0, 0, 0, 2)));
    let main = coff(&[code(&[0xC3], &[], false)], &symbols);
    std::fs::write(dir.join("main.obj"), main).unwrap();
    let like = [
        Symbol("f", 0, 1, 0x20, 2),
        Symbol("?f@N@@YAHXZ", 0, 1, 0x20, 2),
        Symbol("?f@@YAHH@Z", 0, 1, 0x20, 2),
        Symbol("?f@@YAHD@Z", 0, 1, 0x20, 3),
        Symbol("??0S@@QEAA@H@Z", 0, 1, 0x20, 2),
        Symbol("g", 0, 1, 0x20, 2),
    ];
    let like = coff(&[code(&[0xC3], &[], false)], &like);
    std::fs::write(dir.join("like.obj"), like).unwrap();
    let lines = output_lines(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/DLL",
            "/NOENTRY",
            "/OPT:NOREF",
            "main.obj",
            "like.obj",
        ],
    );
    let lines: Vec<&str> = lines
        .iter()
        .map(|l| l.rsplit_once("error ").map_or(l.as_str(), |(_, said)| said))
        .collect();
    let hint = "  Defined symbols with similar names:";
    let after = |start: &str, n: usize| {
        let at = lines.iter().position(|l| l.contains(start)).unwrap();
        lines[at + 1..].iter().take(n).copied().collect::<Vec<_>>()
    };
    assert_eq!(
        after("symbol \"int __cdecl f(void)\" (?f@@YAHXZ)", 4),
        [
            hint,
            "    \"int __cdecl f(int)\" (?f@@YAHH@Z)",
            "    \"int __cdecl N::f(void)\" (?f@N@@YAHXZ)",
            "    f",
        ]
    );
    assert_eq!(after("symbol g@8", 2), [hint, "    g"]);
    for none in [
        "(??0S@@QEAA@XZ)",
        "symbol \"__declspec(dllimport) int __cdecl f(void)\" (__imp_?f@@YAHXZ)",
    ] {
        assert_ne!(after(none, 1), [hint], "{lines:?}");
    }
    assert!(
        lines.last().unwrap().contains("LNK1120: 4 undefined"),
        "{lines:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A COMDAT is associated with an earlier section; with itself, a later
/// one or none, LNK1243.
#[test]
fn an_associative_comdat_follows_its_parent() {
    let dir = scratch("associative-order");
    // (Each object in its own file: an object read stays mapped.)
    let link = |with: u16| {
        let mut parent = code(&[0xC3], &[], true);
        parent.comdat = Some((2, 0));
        let data = associative(".rdata", 0x4040_0040, &[1, 2, 3, 4], with);
        let last = code(&[0xC3], &[], false);
        let object = coff(&[parent, data, last], &[Symbol("f", 0, 1, 0x20, 2)]);
        let name = format!("a{with}.obj");
        std::fs::write(dir.join(&name), object).unwrap();
        output_lines(&dir, &["/NODEFAULTLIB", "/DLL", "/NOENTRY", &name])
    };
    assert!(link(1).is_empty());
    for with in [0, 2, 3, 9] {
        let lines = link(with);
        let said = format!(
            "a{with}.obj : fatal error LNK1243: the object is damaged: COMDAT section 0x2 goes with a later one, section 0x{with:X}"
        );
        assert!(
            lines.len() == 1 && lines[0].ends_with(&said),
            "{with}: {lines:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Exporting a deleting destructor is LNK4102, by the name it is exported
/// under.
#[test]
fn an_exported_deleting_destructor_is_warned_of() {
    let dir = scratch("export-deleting-destructor");
    let name = "??_GV@@UEAAPEAXI@Z";
    std::fs::write(dir.join("v.obj"), defining(name)).unwrap();
    let link = |export: &str| {
        let option = format!("/EXPORT:{export}");
        let lines = output_lines(
            &dir,
            &["/NODEFAULTLIB", "/DLL", "/NOENTRY", "v.obj", &option],
        );
        lines
            .into_iter()
            .filter(|l| l.contains("LNK"))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        link(name),
        [
            "LINK : warning LNK4102: 'public: virtual void * __ptr64 __cdecl V::`scalar deleting destructor'(unsigned int) __ptr64' is a deleting destructor: exporting it can make callers free memory from the wrong heap"
        ]
    );
    assert!(link(&format!("d={name}")).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

/// An ARM64 image that asks to be fixed is refused before anything else is
/// read; one that doesn't fit at its base, once it is laid out; and a file
/// that isn't a PDB is not written over.
#[test]
fn links_that_cannot_be_made_are_refused() {
    let dir = scratch("refused");
    let arm = coff_for(
        0xAA64,
        &[code(&[0xC0, 0x03, 0x5F, 0xD6], &[], false)],
        &[Symbol("f", 0, 1, 0x20, 2)],
    );
    std::fs::write(dir.join("arm.obj"), arm).unwrap();
    std::fs::write(dir.join("one.obj"), defining("f")).unwrap();
    let large = coff(
        &[code(&[0xC3; 0x1_0000], &[], false)],
        &[Symbol("f", 0, 1, 0x20, 2)],
    );
    std::fs::write(dir.join("large.obj"), large).unwrap();
    std::fs::write(dir.join("out.pdb"), "something of the user's").unwrap();
    let link = |words: &[&str]| {
        let base = ["/NODEFAULTLIB", "/DLL", "/NOENTRY"];
        output_lines(&dir, &[&base[..], words].concat())
    };
    assert_eq!(
        link(&["arm.obj", "missing.obj", "/FIXED"]),
        ["LINK : fatal error LNK1246: '/FIXED' can't be used with ARM64; remove '/FIXED'"]
    );
    assert!(link(&["one.obj", "/BASE:0xFFFFFFFFFFFF0000"]).is_empty());
    let lines = link(&["large.obj", "/BASE:0xFFFFFFFFFFFF0000"]);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].starts_with(
        "LINK : fatal error LNK1249: the image doesn't fit in the address space from base FFFFFFFFFFFF0000 with size 0x"
    ));
    let lines = link(&["one.obj", "/DEBUG"]);
    assert!(
        lines.len() == 1 && lines[0].contains("fatal error LNK1201: can't write the PDB"),
        "{lines:?}"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("out.pdb")).unwrap(),
        "something of the user's"
    );
    let _ = std::fs::remove_dir_all(&dir);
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

/// A damaged object is the error link.exe has for what is wrong with it,
/// and a name or section number that means nothing is never taken.
#[test]
fn damaged_objects_are_link_exes_errors() {
    let dir = scratch("damaged");
    let good = coff(
        &[code(&[0xC3; 8], &[(0, 2, 4)], false)],
        &[
            Symbol("f", 0, 1, 0x20, 2),
            Symbol("a_long_name", 1, 1, 0x20, 2),
        ],
    );
    let symbols = u32_at(&good, 8) as usize;
    let patched = |at: usize, bytes: &[u8]| {
        let mut o = good.clone();
        o[at..at + bytes.len()].copy_from_slice(bytes);
        o
    };
    let far = 0x1000_0000u32.to_le_bytes();
    let table = "fatal error LNK1235: the object's symbol table is damaged";
    let cases: Vec<(&str, Vec<u8>, String)> = vec![
        (
            "empty",
            Vec::new(),
            "LNK1136: not a file of a known kind, or a damaged one".to_owned(),
        ),
        (
            "short",
            good[..10].to_vec(),
            "LNK1107: the file is damaged: it ends before 0xA".to_owned(),
        ),
        (
            "contents",
            patched(20 + 20, &far),
            "LNK1107: the file is damaged: it ends before 0x10000008".to_owned(),
        ),
        (
            "relocations",
            patched(20 + 24, &far),
            "LNK1107: the file is damaged: it ends before 0x1000000A".to_owned(),
        ),
        ("symbols", patched(8, &far), table.to_owned()),
        (
            "section",
            patched(symbols + 18 * 2 + 12, &[9, 0]),
            table.to_owned(),
        ),
        (
            "name",
            patched(symbols + 18 * 3 + 4, &[0xFF]),
            table.to_owned(),
        ),
        ("section-name", patched(20, b"/999\0"), table.to_owned()),
    ];
    for (name, object, said) in cases {
        let file = format!("{name}.obj");
        std::fs::write(dir.join(&file), object).unwrap();
        let lines = output_lines(&dir, &["/NODEFAULTLIB", "/DLL", "/NOENTRY", &file]);
        assert!(
            lines.len() == 1 && lines[0].ends_with(&said),
            "{name}: {lines:?}"
        );
    }
    let missing = output_lines(&dir, &["/DLL", "/NOENTRY", "missing.lib"]);
    assert!(
        missing.len() == 1 && missing[0].contains("LNK1181"),
        "{missing:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A section `name` of eight bytes holding the address of symbol `symbol`.
fn pointer_section(name: &'static str, characteristics: u32, symbol: u32) -> Section {
    Section {
        name,
        characteristics,
        data: vec![0; 8],
        relocations: vec![(0, symbol, 1)], // ADDR64
        comdat: None,
    }
}

/// The RVAs of the image's base relocations that aren't padding.
fn relocated(image: &[u8]) -> Vec<u32> {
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

/// The diagnostics' lines, without what `/MERGE` says of attributes.
fn lines_but_merges(dir: &Path, words: &[&str]) -> Vec<String> {
    let mut lines = output_lines(dir, words);
    lines.retain(|l| !l.contains("LNK4254"));
    lines
}

/// Addresses in discardable sections have base relocations as any (a
/// driver's initialization data runs where it was loaded), and
/// `/DEBUGTYPE:FIXUP` lists them. A section named as DWARF's are is such a
/// section; `.debug` itself isn't in the image. A shared, writable one
/// with addresses is LNK4092.
#[test]
fn discardable_sections_have_base_relocations() {
    let dir = scratch("discardable-relocations");
    let function = 2 * 5; // (f: the first symbol after five sections'.)
    let obj = coff(
        &[
            code(&[0xC3; 16], &[], false),
            pointer_section("INITDATA", 0xC240_0040, function),
            pointer_section(".debug_info", 0x4240_0040, function),
            pointer_section(".debug", 0x4240_0040, function),
            pointer_section(".ptr", 0xC040_0040, function),
        ],
        &[Symbol("f", 0, 1, 0x20, 2)],
    );
    std::fs::write(dir.join("a.obj"), obj).unwrap();
    let base = [
        "/NODEFAULTLIB",
        "/ENTRY:f",
        "/SUBSYSTEM:CONSOLE",
        "/DEBUG",
        "/DEBUGTYPE:CV,FIXUP",
        "a.obj",
    ];
    let image = run(&dir, &base).expect("links");
    assert_eq!(
        section_characteristics(&image),
        [
            (".text".to_owned(), 0x6000_0020),
            (".rdata".to_owned(), 0x4000_0040),
            (".ptr".to_owned(), 0xC000_0040),
            ("INITDATA".to_owned(), 0xC200_0040),
            (".debug_i".to_owned(), 0x4200_0040),
            (".reloc".to_owned(), 0x4200_0040),
        ]
    );
    let pointers: Vec<u32> = sections(&image)[2..5].iter().map(|s| s.2).collect();
    assert_eq!(relocated(&image), pointers);
    let fixups = debug_stream(&dir.join("out.pdb"), 2).expect("the fixups");
    let listed: Vec<u32> = fixups
        .chunks(12)
        .filter(|e| u16_at(e, 0) == 1)
        .map(|e| u32_at(e, 4))
        .collect();
    let mut sorted = listed.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, pointers, "{listed:X?}");

    let words = [&base[..], &["/SECTION:INITDATA,RWS", "/SECTION:.ptr,RS"]].concat();
    assert_eq!(
        lines_but_merges(&dir, &words),
        [
            "LINK : warning LNK4223: section '.ptr' is to be shared (S) but not writable (W), so sharing it changes nothing",
            "LINK : warning LNK4092: section 'INITDATA' is shared and writable, but has addresses to relocate: processes loading the image at different bases would break each other's",
        ]
    );
    let fixed = [&words[..5], &["/FIXED", "/SECTION:INITDATA,RWS", "a.obj"]].concat();
    assert!(lines_but_merges(&dir, &fixed).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

/// In a code section, the padding after code is `int3`, after data merged
/// there zeros. BaseOfCode is the first section's address, whatever that
/// one holds.
#[test]
fn padding_in_code_is_by_what_it_follows() {
    let dir = scratch("code-padding");
    let section = |name, characteristics, byte| Section {
        name,
        characteristics,
        data: vec![byte],
        relocations: Vec::new(),
        comdat: None,
    };
    let obj = coff(
        &[
            section(".d", 0x4050_0040, 1),
            section(".text$a", 0x6050_0020, 0xC3),
            section(".text$b", 0x6050_0020, 0xC3),
            section(".data", 0xC050_0040, 1),
        ],
        &[Symbol("f", 0, 2, 0x20, 2)],
    );
    std::fs::write(dir.join("a.obj"), obj).unwrap();
    let base = [
        "/NODEFAULTLIB",
        "/ENTRY:f",
        "/SUBSYSTEM:CONSOLE",
        "a.obj",
        "/MERGE:.d=.text",
    ];
    let image = run(&dir, &base).expect("links");
    let mut expected = vec![0u8; 33];
    expected[0] = 1;
    expected[16..32].fill(0xCC);
    expected[16] = 0xC3;
    expected[32] = 0xC3;
    assert_eq!(at_rva(&image, 0x1000, 33), expected);

    let image = run(&dir, &[&base[..], &["/SECTION:.data,!P"]].concat()).expect("links");
    assert_eq!(sections(&image)[0].0, ".data");
    assert_eq!(u32_at(&image, optional_header(&image) + 20), 0x1000);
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
    run(dir, &["/NODEFAULTLIB", "/DLL", "/NOENTRY", &def, "g.obj"]).expect("links");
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
        let image = run(&dir, &[&base[..], options].concat()).expect("links");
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
            [config::Diagnostic::Warning(
                4075,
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

/// An address in a discardable section is right after a patch relink moves
/// the function it is of.
#[test]
fn a_patch_keeps_discardable_sections_addresses() {
    let dir = scratch("patch-discardable");
    let words = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/DEBUG",
        "/TURBONOP:incremental",
        "main.obj",
        "f.obj",
    ];
    // (After two sections' symbols, main and then f.)
    let main = coff(
        &[
            code(&[0xC3; 16], &[], false),
            pointer_section("INITDATA", 0xC240_0040, 5),
        ],
        &[Symbol("main", 0, 1, 0x20, 2), Symbol("f", 0, 0, 0x20, 2)],
    );
    std::fs::write(dir.join("main.obj"), main).unwrap();
    for (size, patched) in [(0x10, false), (0x1000, true)] {
        let mut body = vec![0x90; size];
        body[..3].copy_from_slice(&[0xB0, b'f', 0xB4]);
        let f = coff(&[code(&body, &[], false)], &[Symbol("f", 0, 1, 0x20, 2)]);
        std::fs::write(dir.join("f.obj"), f).unwrap();
        assert_eq!(patched_apart(&dir, &words), patched, "{size:#x}: patched");
        let image = std::fs::read(dir.join("out.img")).unwrap();
        let s = sections(&image);
        let data = s.iter().find(|s| s.0 == "INITDATA").expect("INITDATA");
        assert!(relocated(&image).contains(&data.2));
        let pointer = at_rva(&image, data.2, 8);
        let mut to = u32_at(pointer, 0) - 0x4000_0000;
        // (Through its stub, or not.)
        if at_rva(&image, to, 1) == [0xE9] {
            to = to + 5 + u32_at(at_rva(&image, to, 5), 1);
        }
        assert_eq!(at_rva(&image, to, 3), &body[..3], "{size:#x}");
        assert_eq!(at_rva(&image, to, size), body, "{size:#x}");
    }
}

/// An object's damaged debug information, as link.exe takes it: what comes
/// before the damage is in the PDB, with LNK4209; scopes that don't end end
/// the link (LNK1103).
#[test]
fn damaged_debug_information_is_said() {
    let dir = scratch("damaged-debug");
    let typedef = |name: &[u8; 4]| {
        let mut record = vec![10, 0, 0x08, 0x11, 0x74, 0, 0, 0];
        record.extend_from_slice(name);
        record
    };
    let link = |name: &str, sections: Vec<Section>| -> (Vec<String>, Vec<String>) {
        let mut all = vec![code(&[0xC3], &[], true)];
        all.extend(sections);
        let file = format!("{name}.obj");
        let object = coff(&all, &[Symbol("main", 0, 1, 0x20, 2)]);
        std::fs::write(dir.join(&file), object).unwrap();
        let _ = std::fs::remove_file(dir.join("out.pdb"));
        let lines = output_lines(&dir, &debug_link(&[&file]));
        let typedefs = std::fs::read(dir.join("out.pdb")).map_or(Vec::new(), |pdb| {
            let pdb = turbonop_pdb::Pdb::parse(&pdb).unwrap();
            turbonop_pdb_write::gsi::records(pdb.symbol_records())
                .filter(|r| u16_at(r, 2) == 0x1108)
                .map(|r| String::from_utf8_lossy(turbonop_pdb_write::gsi::name_of(r)).into_owned())
                .collect()
        });
        (lines, typedefs)
    };
    let symbols = |records: &[&[u8]]| debug_s(&[(0xF1, records.concat())], 1, &[]);
    let (one, two) = (typedef(b"one\0"), typedef(b"two\0"));
    let cut = [200, 0, 0x08, 0x11, 0x74, 0, 0, 0, b'n', b'o', 0, 0];
    let (said, typedefs) = link("record", vec![symbols(&[&one, &cut]), symbols(&[&two])]);
    assert!(
        said.len() == 1 && said[0].starts_with("record.obj : warning LNK4209: "),
        "{said:?}"
    );
    assert_eq!(typedefs, ["one", "two"]);
    let mut short = symbols(&[&one]);
    short.data.extend_from_slice(&[0xF1, 0, 0, 0, 50, 0, 0, 0]);
    let (said, typedefs) = link("subsection", vec![short]);
    assert!(said.len() == 1 && said[0].contains("LNK4209"), "{said:?}");
    assert_eq!(typedefs, ["one"]);
    let mut types = symbols(&[]);
    types.name = ".debug$T";
    types.data = vec![9, 0, 0, 0];
    let (said, typedefs) = link("types", vec![types, symbols(&[&one])]);
    assert!(said.len() == 1 && said[0].contains("LNK4209"), "{said:?}");
    assert!(typedefs.is_empty(), "{typedefs:?}");
    let end = [2, 0, 6, 0];
    // (With many types, still being written into the PDB when the link
    // ends: its temporary file is gone all the same.)
    let pointers = |n: u32| {
        (0..n).flat_map(|i| {
            let to = if i == 0 { 0x74 } else { 0x1000 + i - 1 };
            [0x1002_000A, to, 0x0001_000C]
                .map(u32::to_le_bytes)
                .concat()
        })
    };
    let mut types = symbols(&[]);
    types.name = ".debug$T";
    types.data = 4u32
        .to_le_bytes()
        .into_iter()
        .chain(pointers(200_000))
        .collect();
    let (said, _) = link("scopes", vec![types, symbols(&[&end])]);
    assert!(
        said.len() == 1 && said[0].starts_with("scopes.obj : fatal error LNK1103: "),
        "{said:?}"
    );
    let left: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.contains("tmp"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A name too long for a public symbol's record ends a link with a PDB, as
/// link.exe's does; a shorter one is warned about.
#[test]
fn very_long_names_are_said() {
    let dir = scratch("long-names");
    let link = |length: usize, words: &[&str]| -> Vec<String> {
        let file = format!("{length}.obj");
        let name: &'static str = Box::leak("x".repeat(length).into_boxed_str());
        let object = coff(
            &[code(&[0xC3, 0xC3], &[], false)],
            &[Symbol("main", 0, 1, 0x20, 2), Symbol(name, 1, 1, 0x20, 2)],
        );
        std::fs::write(dir.join(&file), object).unwrap();
        let lines = output_lines(&dir, &[words, &[&file]].concat());
        let code = |line: &String| line.split(": ").nth(1).unwrap_or_default().to_owned();
        lines.iter().map(code).collect()
    };
    let words = debug_link(&[]);
    assert!(link(0xF000, &words).is_empty());
    assert_eq!(link(0xF001, &words), ["warning LNK4318"]);
    assert_eq!(link(65_521, &words), ["warning LNK4318"]);
    let too_long = ["warning LNK4318", "fatal error LNK4319"];
    assert_eq!(link(65_522, &words), too_long);
    let without = ["/NODEFAULTLIB", "/ENTRY:main", "/SUBSYSTEM:CONSOLE"];
    assert!(link(70_000, &without).is_empty());
    // (Names that aren't a section's: an absolute, a common.)
    let long: &'static str = Box::leak("x".repeat(70_000).into_boxed_str());
    for (value, section) in [(5, -1), (8, 0)] {
        let object = coff(
            &[code(&[0xC3], &[], false)],
            &[
                Symbol("main", 0, 1, 0x20, 2),
                Symbol(long, value, section, 0, 2),
            ],
        );
        let file = format!("other{section}.obj");
        std::fs::write(dir.join(&file), object).unwrap();
        let lines = output_lines(&dir, &[&words[..], &[&file]].concat());
        let codes: Vec<&str> = lines.iter().filter_map(|l| l.split(": ").nth(1)).collect();
        assert_eq!(codes, too_long, "{section}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Inputs and options that can't be used, each with link.exe's code for it
/// and what it is about: the link ends there, but for LNK4286, a warning
/// (an import, by data, of a symbol that is in the image).
#[test]
fn what_cannot_be_used_is_said_with_its_code() {
    let dir = scratch("cannot-be-used");
    // (`.long`, named as a long name is, without a string table.)
    let unnamed = Section {
        name: "/4",
        characteristics: 0x4000_0040,
        data: vec![0; 4],
        relocations: Vec::new(),
        comdat: None,
    };
    let importing = Section {
        name: ".rdata",
        characteristics: 0x4000_0040,
        data: vec![0; 8],
        // (`ADDR64` to `__imp_f`, the first symbol after the section's.)
        relocations: vec![(0, 2, 1)],
        comdat: None,
    };
    write_all(
        &dir,
        &[
            ("f.obj", defining("f")),
            ("value.obj", with_directives("g", " /SUBSYSTEM:bogus")),
            ("missing.obj", with_directives("g", " /OUT")),
            ("long.obj", coff(&[unnamed], &[])),
            (
                "import.obj",
                coff(&[importing], &[Symbol("__imp_f", 0, 0, 0, 2)]),
            ),
            // (A .res file's first, empty, resource; then one without a
            // header.)
            (
                "bad.res",
                [
                    &[0, 0, 0, 0, 32, 0, 0, 0][..],
                    &[0xFF, 0xFF, 0, 0, 0xFF, 0xFF, 0, 0],
                    &[0; 32],
                ]
                .concat(),
            ),
            ("bad.manifest", b"not a manifest".to_vec()),
        ],
    );
    let manifest = format!("/MANIFESTINPUT:{}", input(&dir, "bad.manifest"));
    // (mt.exe, which merges manifests: not there, or failing.)
    let mt = std::process::Command::new("mt.exe").output().is_ok();
    let merge = if mt { 1327 } else { 1158 };
    let cases: [(&[&str], u32, bool); 7] = [
        (&["f.obj", "value.obj"], 1117, false),
        (&["f.obj", "missing.obj"], 1146, false),
        (&["f.obj", "long.obj"], 1328, false),
        (&["f.obj", "bad.res"], 1123, false),
        (&["f.obj", "/WHOLEARCHIVE:none"], 1356, false),
        (&["f.obj", "/MANIFEST:EMBED", &manifest], merge, false),
        (&["f.obj", "import.obj", "/OPT:NOREF"], 4286, true),
    ];
    for (words, code, written) in cases {
        let out = format!("/OUT:{}", input(&dir, "out.dll"));
        let base = ["/NODEFAULTLIB", "/DLL", "/NOENTRY", &out];
        let words: Vec<String> = (base.iter().chain(words)).map(|&w| w.to_owned()).collect();
        let outcome = link_outcome(&dir, &words);
        let codes: Vec<u32> = outcome.diagnostics.iter().map(|d| d.code).collect();
        assert_eq!(codes, [code], "{words:?}: {:?}", outcome.diagnostics);
        assert_eq!(outcome.written, written, "{words:?}");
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
        let image = run(&dir, &words).expect("links");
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

/// `/SECTION`'s `ALIGN=` places the section, the last given counting, with
/// LNK4226 past a page; less than the other sections' is LNK1137.
#[test]
fn a_section_is_aligned_as_asked() {
    let dir = scratch("section-align");
    std::fs::write(dir.join("a.obj"), sections_object()).unwrap();
    let link = |options: &[&str]| {
        let base = ["/NODEFAULTLIB", "/ENTRY:main", "/SUBSYSTEM:CONSOLE"];
        let (codes, image) = said(&dir, &[&base[..], options, &["a.obj"]].concat());
        let w = image.and_then(|d| sections(&d).into_iter().find(|s| s.0 == ".w"));
        (codes, w.map(|s| s.2))
    };
    let natural = link(&[]).1.unwrap();
    assert_ne!(natural % 0x1_0000, 0);
    assert_eq!(
        link(&["/SECTION:.w,,ALIGN=65536"]),
        (vec![4226], Some(0x1_0000))
    );
    assert_eq!(
        link(&["/SECTION:.w,RW,ALIGN=8192", "/SECTION:.w,,ALIGN=65536"]),
        (vec![4226, 4226], Some(0x1_0000))
    );
    assert_eq!(link(&["/SECTION:.w,,ALIGN=4096"]), (vec![], Some(natural)));
    assert_eq!(link(&["/SECTION:.w,,ALIGN=64"]), (vec![1137], None));
    assert_eq!(link(&["/SECTION:.none,,ALIGN=8192"]).0, [4039]);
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

/// With `/FUNCTIONPADMIN`, the padding before a group's first function is
/// counted from the end of what is before it, not from the group's start: the
/// function is at that start, or past the padding, aligned as it asks (not as
/// the largest of the group's).
#[test]
fn padding_before_a_group_counts_from_before_its_alignment() {
    // main: 0x1010 to 0x1024, and the group on 16: at 0x1030. 8 bytes past
    // main's end is before that; 16 bytes are past it.
    for (pad, first, second) in [
        ("/FUNCTIONPADMIN:8", "0001:00000030", "0001:00000040"),
        ("/FUNCTIONPADMIN:16", "0001:00000034", "0001:00000050"),
    ] {
        padded_group(pad, first, second);
    }
}

/// Links a group of two functions, on 4 and on 16, after `main`, with the
/// option `pad`: they are at `first` and `second` in the map.
fn padded_group(pad: &str, first: &str, second: &str) {
    let dir = scratch(&format!("padded-group-{first}").replace(':', "-"));
    let function = |name, characteristics, size| Section {
        name,
        characteristics,
        data: vec![0xC3; size],
        relocations: Vec::new(),
        comdat: None,
    };
    const ON_4: u32 = 0x6030_0020;
    const ON_16: u32 = 0x6050_0020;
    let sections = [
        function(".text$mn", ON_16, 0x14),
        function(".text$x", ON_4, 4),
        function(".text$x", ON_16, 4),
    ];
    let symbols = [
        Symbol("main", 0, 1, 0x20, 2),
        Symbol("first", 0, 2, 0x20, 2),
        Symbol("second", 0, 3, 0x20, 2),
    ];
    std::fs::write(dir.join("a.obj"), coff(&sections, &symbols)).unwrap();
    let out = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/OPT:NOREF",
        pad,
        "/DEBUG",
        "/MAP",
        "a.obj",
    ];
    let image = run(&dir, &out).expect("links");
    let group = coff_groups(&image).into_iter().find(|g| g.2 == ".text$x");
    assert_eq!(group.map(|g| g.0), Some(0x1030), "{pad}");
    let map = std::fs::read_to_string(dir.join("out.map")).unwrap();
    let place = |name: &str| {
        let line = map
            .lines()
            .find(|l| l.split_whitespace().nth(1) == Some(name));
        line.and_then(|l| l.split_whitespace().next())
            .map(str::to_owned)
    };
    assert_eq!(place("first").as_deref(), Some(first), "{pad}");
    assert_eq!(place("second").as_deref(), Some(second), "{pad}");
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
        let image = run(&dir, &words).expect("links");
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

/// `/FORCE` makes an image in spite of undefined symbols, but not of an
/// undefined entry point, which ends the link as without it.
#[test]
fn force_makes_no_image_without_the_entry_point() {
    let dir = scratch("force-entry");
    let calls = object(
        &[0xE8, 0, 0, 0, 0, 0xC3],
        &[(1, 1, 4)],
        &[Sym("main", 1), Sym("nope", 0)],
    );
    std::fs::write(dir.join("a.obj"), calls).unwrap();
    for force in ["/FORCE", "/FORCE:UNRESOLVED"] {
        let link = |entry| {
            run_with_warnings(
                &dir,
                &["/NODEFAULTLIB", "/SUBSYSTEM:CONSOLE", force, entry, "a.obj"],
            )
        };
        let (image, said) = link("/ENTRY:main");
        assert!(image.is_ok(), "{force}");
        assert!(said.contains(&4088), "{force}: {said:?}");
        let (image, said) = link("/ENTRY:nowhere");
        assert_eq!(image.unwrap_err(), [2001, 2019, 1120], "{force}");
        assert!(!said.contains(&4088), "{force}: {said:?}");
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

//! Patch relinks (`/TURBONOP:incremental`): programs made here are linked,
//! edited and linked again, and after each link the image is walked from
//! its entry point. Every call, pointer, base relocation, unwind entry and
//! public it reaches must be the program's.
//!
//! Each scenario runs as patches, and as pinned relinks with each also
//! done as a patch from the same state: where the pinned relink moves
//! nothing, the two must write the same.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use turbonop_linker::{args, config, link};

use crate::common::{at_rva, directory, n32, scratch, u32_at};

/// What a program's object defines.
#[derive(Clone)]
enum Item {
    /// A function of `size` bytes told by `id`: it calls `calls`, and takes
    /// the addresses of `takes`. With unwind information.
    Function {
        name: &'static str,
        id: u8,
        size: usize,
        calls: Vec<&'static str>,
        takes: Vec<&'static str>,
    },
    /// A variable told by `id`, with pointers to `to`.
    Data {
        name: &'static str,
        id: u8,
        to: Vec<&'static str>,
    },
    /// An uninitialized variable of `size` bytes.
    Uninitialized { name: &'static str, size: usize },
}

impl Item {
    fn name(&self) -> &'static str {
        match self {
            Item::Function { name, .. }
            | Item::Data { name, .. }
            | Item::Uninitialized { name, .. } => name,
        }
    }
}

fn function(
    name: &'static str,
    id: u8,
    size: usize,
    calls: &[&'static str],
    takes: &[&'static str],
) -> Item {
    Item::Function {
        name,
        id,
        size,
        calls: calls.to_vec(),
        takes: takes.to_vec(),
    }
}

fn data(name: &'static str, id: u8, to: &[&'static str]) -> Item {
    Item::Data {
        name,
        id,
        to: to.to_vec(),
    }
}

/// An input of a link: an object, or a library of objects.
#[derive(Clone)]
enum Input {
    Object(&'static str, Vec<Item>),
    Library(&'static str, Vec<(&'static str, Vec<Item>)>),
}

impl Input {
    fn file(&self) -> &'static str {
        match self {
            Input::Object(file, _) | Input::Library(file, _) => file,
        }
    }

    fn bytes(&self) -> Vec<u8> {
        match self {
            Input::Object(_, items) => object(items),
            Input::Library(_, members) => library(members),
        }
    }
}

type Program = Vec<Input>;

/// The item `name`, from the first input to define it (objects first).
fn find<'p>(program: &'p Program, name: &str) -> &'p Item {
    let objects = program.iter().filter_map(|i| match i {
        Input::Object(_, items) => Some(items),
        Input::Library(..) => None,
    });
    let members = program.iter().flat_map(|i| match i {
        Input::Object(..) => &[][..],
        Input::Library(_, members) => members,
    });
    objects
        .chain(members.map(|m| &m.1))
        .flatten()
        .find(|i| i.name() == name)
        .unwrap_or_else(|| panic!("{name}: not in the program"))
}

fn n16(n: usize) -> u16 {
    u16::try_from(n).unwrap()
}

const REL32: u16 = 4;
const ADDR64: u16 = 1;
const ADDR32NB: u16 = 3;

/// The bytes before a function's calls: `mov al, id`.
const PROLOG: usize = 2;
/// A call's bytes, and those of a `lea rax, [rip + x]`.
const CALL: usize = 5;
const LEA: usize = 7;
/// A variable's bytes before its pointers (its id first).
const DATA_HEADER: usize = 8;
/// A `.pdata` entry's size.
const ENTRY: usize = 12;

/// An x64 object of `items`, each in COMDATs of its own, as cl's /Gy /Gw.
fn object(items: &[Item]) -> Vec<u8> {
    struct Section {
        name: &'static [u8],
        characteristics: u32,
        data: Vec<u8>,
        /// The size of one without bytes.
        uninitialized: usize,
        /// (Offset, the symbol's name or the section's index, type.)
        relocations: Vec<(usize, Result<&'static str, usize>, u16)>,
        /// The section it goes with (counted from 1), or its own symbol.
        with: Result<&'static str, usize>,
    }
    let mut sections: Vec<Section> = Vec::new();
    for item in items {
        match item {
            Item::Function {
                name,
                id,
                size,
                calls,
                takes,
            } => {
                let mut code = vec![0xB0, *id];
                let mut relocations = Vec::new();
                for &c in calls {
                    relocations.push((code.len() + 1, Ok(c), REL32));
                    code.extend_from_slice(&[0xE8, 0, 0, 0, 0]);
                }
                for &t in takes {
                    relocations.push((code.len() + 3, Ok(t), REL32));
                    code.extend_from_slice(&[0x48, 0x8D, 0x05, 0, 0, 0, 0]);
                }
                assert!(code.len() < *size, "{name}");
                code.resize(*size - 1, 0x90);
                code.push(0xC3);
                let own = sections.len();
                sections.push(Section {
                    name: b".text$mn",
                    characteristics: 0x6050_1020,
                    data: code,
                    uninitialized: 0,
                    relocations,
                    with: Ok(name),
                });
                sections.push(Section {
                    name: b".xdata",
                    characteristics: 0x4030_1040,
                    data: vec![1, 0, 0, 0],
                    uninitialized: 0,
                    relocations: Vec::new(),
                    with: Err(own + 1),
                });
                let mut entry = vec![0; ENTRY];
                entry[4..8].copy_from_slice(&n32(*size).to_le_bytes());
                sections.push(Section {
                    name: b".pdata",
                    characteristics: 0x4030_1040,
                    data: entry,
                    uninitialized: 0,
                    relocations: vec![
                        (0, Ok(name), ADDR32NB),
                        (4, Ok(name), ADDR32NB),
                        (8, Err(own + 1), ADDR32NB),
                    ],
                    with: Err(own + 1),
                });
            }
            Item::Data { name, id, to } => {
                let mut bytes = vec![*id; DATA_HEADER];
                let mut relocations = Vec::new();
                for &t in to {
                    relocations.push((bytes.len(), Ok(t), ADDR64));
                    bytes.extend_from_slice(&[0; 8]);
                }
                sections.push(Section {
                    name: b".data",
                    characteristics: 0xC040_1040,
                    data: bytes,
                    uninitialized: 0,
                    relocations,
                    with: Ok(name),
                });
            }
            Item::Uninitialized { name, size } => sections.push(Section {
                name: b".bss",
                characteristics: 0xC040_1080,
                data: Vec::new(),
                uninitialized: *size,
                relocations: Vec::new(),
                with: Ok(name),
            }),
        }
    }
    // The symbols: each section's (and its auxiliary record), then the
    // names: those defined first.
    let mut names: Vec<(&str, usize)> = Vec::new();
    for (i, s) in sections.iter().enumerate() {
        if let Ok(name) = s.with {
            names.push((name, i + 1));
        }
    }
    for s in &sections {
        for r in &s.relocations {
            if let Ok(name) = r.1
                && !names.iter().any(|n| n.0 == name)
            {
                names.push((name, 0));
            }
        }
    }
    let first_name = 2 * sections.len();
    let symbol_of = |to: &Result<&str, usize>| match to {
        Ok(name) => first_name + names.iter().position(|n| n.0 == *name).unwrap(),
        Err(section) => 2 * section,
    };
    let mut symbols = Vec::new();
    for (i, s) in sections.iter().enumerate() {
        let mut name = s.name.to_vec();
        name.resize(8, 0);
        symbols.extend_from_slice(&name);
        symbols.extend_from_slice(&[0; 4]);
        symbols.extend_from_slice(&n16(i + 1).to_le_bytes());
        symbols.extend_from_slice(&[0, 0, 3, 1]);
        symbols.extend_from_slice(&n32(s.data.len() + s.uninitialized).to_le_bytes());
        symbols.extend_from_slice(&n16(s.relocations.len()).to_le_bytes());
        symbols.extend_from_slice(&[0; 6]);
        let (with, selection) = match s.with {
            Ok(_) => (0, 2),
            Err(section) => (section, 5),
        };
        symbols.extend_from_slice(&n16(with).to_le_bytes());
        symbols.extend_from_slice(&[selection, 0, 0, 0]);
    }
    for (name, section) in &names {
        assert!(name.len() <= 8, "{name}");
        let mut name = name.as_bytes().to_vec();
        name.resize(8, 0);
        symbols.extend_from_slice(&name);
        symbols.extend_from_slice(&[0; 4]);
        symbols.extend_from_slice(&n16(*section).to_le_bytes());
        symbols.extend_from_slice(&[0x20, 0, 2, 0]);
    }
    let start = 20 + 40 * sections.len();
    let (mut headers, mut body) = (Vec::new(), Vec::new());
    for s in &sections {
        let mut name = s.name.to_vec();
        name.resize(8, 0);
        headers.extend_from_slice(&name);
        let data_at = start + body.len();
        body.extend_from_slice(&s.data);
        let relocations_at = start + body.len();
        for (at, to, kind) in &s.relocations {
            body.extend_from_slice(&n32(*at).to_le_bytes());
            body.extend_from_slice(&n32(symbol_of(to)).to_le_bytes());
            body.extend_from_slice(&kind.to_le_bytes());
        }
        let size = s.data.len() + s.uninitialized;
        let data_at = if s.data.is_empty() { 0 } else { data_at };
        for v in [0, 0, size, data_at, relocations_at, 0] {
            headers.extend_from_slice(&n32(v).to_le_bytes());
        }
        headers.extend_from_slice(&n16(s.relocations.len()).to_le_bytes());
        headers.extend_from_slice(&[0; 2]);
        headers.extend_from_slice(&s.characteristics.to_le_bytes());
    }
    let mut o = 0x8664u16.to_le_bytes().to_vec();
    o.extend_from_slice(&n16(sections.len()).to_le_bytes());
    o.extend_from_slice(&[0; 4]);
    o.extend_from_slice(&n32(start + body.len()).to_le_bytes());
    o.extend_from_slice(&n32(first_name + names.len()).to_le_bytes());
    o.extend_from_slice(&[0; 4]);
    o.extend(headers);
    o.extend(body);
    o.extend(symbols);
    o.extend_from_slice(&4u32.to_le_bytes());
    o
}

/// A library of `members`, with the first linker member.
fn library(members: &[(&'static str, Vec<Item>)]) -> Vec<u8> {
    let header = |name: &str, size: usize| {
        format!("{name:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`\n", 0, 0, 0, 644).into_bytes()
    };
    let even = |v: &mut Vec<u8>| v.resize(v.len().next_multiple_of(2), b'\n');
    let mut names = Vec::new();
    let mut count = 0;
    for (_, items) in members {
        for i in items {
            names.extend_from_slice(i.name().as_bytes());
            names.push(0);
            count += 1;
        }
    }
    let index_size = 4 + 4 * count + names.len();
    let mut at = 8 + 60 + index_size.next_multiple_of(2);
    let mut index = n32(count).to_be_bytes().to_vec();
    let mut body = Vec::new();
    for (name, items) in members {
        for _ in items {
            index.extend_from_slice(&n32(at).to_be_bytes());
        }
        let bytes = object(items);
        let mut member = header(&format!("{name}/"), bytes.len());
        member.extend(bytes);
        even(&mut member);
        at += member.len();
        body.extend(member);
    }
    index.extend(names);
    let mut out = b"!<arch>\n".to_vec();
    out.extend(header("/", index_size));
    out.extend(index);
    even(&mut out);
    out.extend(body);
    out
}

/// An image, read.
struct Image {
    bytes: Vec<u8>,
    /// The sections: address, size, place in the file, size there.
    sections: Vec<(u32, u32, u32, u32)>,
    entry: u32,
    base: u64,
    /// The addresses with a base relocation.
    relocated: BTreeSet<u32>,
    /// The function table: begin, end, unwind information.
    functions: Vec<[u32; 3]>,
}

impl Image {
    fn read(path: &Path) -> Image {
        let bytes = std::fs::read(path).unwrap();
        let word =
            |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"));
        let pe = word(0x3C) as usize;
        let optional = pe + 24;
        let count = usize::from(bytes[pe + 6]);
        let table = optional + usize::from(bytes[pe + 20]);
        let sections = (0..count)
            .map(|i| table + 40 * i)
            .map(|h| (word(h + 12), word(h + 8), word(h + 20), word(h + 16)))
            .collect();
        let mut image = Image {
            sections,
            entry: word(optional + 16),
            base: u64::from(word(optional + 24)) | u64::from(word(optional + 28)) << 32,
            relocated: BTreeSet::new(),
            functions: Vec::new(),
            bytes: bytes.clone(),
        };
        let directory = |i: usize| (word(optional + 112 + 8 * i), word(optional + 116 + 8 * i));
        let (at, size) = directory(3);
        image.functions = (0..size / n32(ENTRY))
            .map(|i| [0, 4, 8].map(|o| image.word(at + n32(ENTRY) * i + o)))
            .collect();
        let (at, size) = directory(5);
        let mut block = at;
        while block < at + size {
            let (page, length) = (image.word(block), image.word(block + 4));
            assert!(length >= 8, "a block of base relocations of {length} bytes");
            for e in (block + 8..block + length).step_by(2) {
                let e = u16::from_le_bytes(image.at(e, 2).try_into().unwrap());
                match e >> 12 {
                    0 => {}
                    10 => assert!(
                        image.relocated.insert(page + u32::from(e & 0xFFF)),
                        "relocated twice: {page:#x} + {:#x}",
                        e & 0xFFF
                    ),
                    kind => panic!("a base relocation of type {kind}"),
                }
            }
            block += length;
        }
        image
    }

    fn at(&self, rva: u32, size: u32) -> &[u8] {
        let s = self
            .sections
            .iter()
            .find(|s| s.0 <= rva && rva + size <= s.0 + s.3)
            .unwrap_or_else(|| panic!("{rva:#x}: in no section"));
        let at = (s.2 + rva - s.0) as usize;
        &self.bytes[at..at + size as usize]
    }

    fn word(&self, rva: u32) -> u32 {
        u32::from_le_bytes(self.at(rva, 4).try_into().unwrap())
    }

    /// What the 32-bit displacement at `rva` leads to.
    fn relative(&self, rva: u32) -> u32 {
        (rva + 4).wrapping_add(self.word(rva))
    }

    /// The function `rva` leads to, by way of any stubs.
    fn through_stubs(&self, mut rva: u32) -> u32 {
        while self.at(rva, 1) == [0xE9] {
            rva = self.relative(rva + 1);
        }
        rva
    }
}

/// Checks that the image and PDB in `dir` are `program`'s, as far as `main`
/// reaches.
fn check(dir: &Path, program: &Program, context: &str) {
    let image = Image::read(&dir.join("out.exe"));
    let end = image.sections.iter().map(|s| s.2 + s.3).max();
    assert_eq!(
        end,
        Some(n32(image.bytes.len())),
        "{context}: the file's end"
    );
    let publics = publics(&dir.join("out.pdb"));
    for w in image.functions.windows(2) {
        assert!(
            w[0][1] <= w[1][0],
            "{context}: the function table: {:x?}, {:x?}",
            w[0],
            w[1]
        );
    }
    let mut placed: Vec<(&str, u32)> = Vec::new();
    let mut left = vec![("main", image.entry)];
    while let Some((name, at)) = left.pop() {
        let item = find(program, name);
        let at = match item {
            Item::Function { .. } => image.through_stubs(at),
            Item::Data { .. } | Item::Uninitialized { .. } => at,
        };
        if let Some(&(_, before)) = placed.iter().find(|p| p.0 == name) {
            assert_eq!(before, at, "{context}: {name} is in two places");
            continue;
        }
        placed.push((name, at));
        match item {
            Item::Function {
                id,
                size,
                calls,
                takes,
                ..
            } => {
                assert_eq!(image.at(at, n32(PROLOG)), [0xB0, *id], "{context}: {name}");
                let size = n32(*size);
                assert_eq!(image.at(at + size - 1, 1), [0xC3], "{context}: {name}");
                let mut next = at + n32(PROLOG);
                for &c in calls {
                    assert_eq!(image.at(next, 1), [0xE8], "{context}: {name}");
                    left.push((c, image.relative(next + 1)));
                    next += n32(CALL);
                }
                for &t in takes {
                    assert_eq!(image.at(next, 3), [0x48, 0x8D, 0x05], "{context}: {name}");
                    left.push((t, image.relative(next + 3)));
                    next += n32(LEA);
                }
                let entries: Vec<_> = image.functions.iter().filter(|f| f[0] == at).collect();
                assert_eq!(entries.len(), 1, "{context}: {name}'s entries");
                assert_eq!(entries[0][1], at + size, "{context}: {name}'s end");
                assert_eq!(
                    image.at(entries[0][2], 4),
                    [1, 0, 0, 0],
                    "{context}: {name}"
                );
            }
            Item::Data { id, to, .. } => {
                assert_eq!(
                    image.at(at, n32(DATA_HEADER)),
                    [*id; DATA_HEADER],
                    "{context}: {name}"
                );
                for (slot, &t) in (at + n32(DATA_HEADER)..).step_by(8).zip(to) {
                    assert!(
                        image.relocated.contains(&slot),
                        "{context}: {name}'s pointer to {t} isn't relocated"
                    );
                    let pointer = u64::from_le_bytes(image.at(slot, 8).try_into().unwrap());
                    left.push((t, u32::try_from(pointer - image.base).unwrap()));
                }
            }
            Item::Uninitialized { .. } => {}
        }
        let public: Vec<u32> = publics
            .iter()
            .filter(|p| p.0 == name)
            .map(|p| image.sections[usize::from(p.1) - 1].0 + p.2)
            .collect();
        assert_eq!(public, [at], "{context}: {name}'s publics");
    }
}

/// The PDB's publics: name, section (counted from 1), offset. Those its
/// index has: a relink may leave records no longer any symbol's between.
fn publics(path: &Path) -> Vec<(String, u16, u32)> {
    use turbonop_codeview::symbols::Symbol;
    let data = std::fs::read(path).unwrap();
    let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
    let records = pdb.symbol_records();
    let index = pdb.publics().unwrap();
    let parsed = index.address_map().iter().map(|at| {
        let record = turbonop_pdb::gsi::symbol_at(records, at.get()).unwrap();
        match record.parse() {
            Ok(Symbol::Public {
                offset,
                segment,
                name,
                ..
            }) => (String::from_utf8_lossy(name).into_owned(), segment, offset),
            _ => panic!("the publics' index has another record"),
        }
    });
    parsed.collect()
}

const CHILD: &str = "relinked_programs::link_in_a_process_of_its_own";

/// Set for the child to relink pinned (see [`How`]).
const PINNED: &str = "TURBONOP_RELINKS_PINNED";

/// The link of [`linked`]'s command line, in its process.
#[test]
#[ignore = "the other tests' links, each in a process of its own"]
fn link_in_a_process_of_its_own() {
    let Ok(words) = std::env::var("TURBONOP_RELINKS_WORDS") else {
        return;
    };
    let words = words.lines().map(str::to_owned);
    let words = args::command_line(words, None, None, &|p| std::fs::read(p)).unwrap();
    let mut config = config::parse(&words, &mut Vec::new());
    // (Not by its option: a relink patches only what the same options made.)
    if std::env::var_os(PINNED).is_some() {
        config.turbonop.patch = Some(false);
    }
    let outcome = link::link(config);
    for d in outcome.diagnostics.iter().filter(|d| d.is_error()) {
        println!("error LNK{}: {}", d.number(), d.message);
    }
    println!("linked");
}

/// Links `program`'s files in `dir` (in a process of its own, as the linker
/// keeps its inputs mapped until it ends): what the linker said.
fn linked(dir: &Path, program: &Program, options: &[&str], how: How, context: &str) -> String {
    let mut words: Vec<String> = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/DEBUG",
        "/TURBONOP:incremental",
        "/OUT:out.exe",
    ]
    .iter()
    .chain(options)
    .map(|&w| w.to_owned())
    .collect();
    words.extend(program.iter().map(|i| i.file().to_owned()));
    let mut child = std::process::Command::new(std::env::current_exe().unwrap());
    if how == How::Pinned {
        child.env(PINNED, "1");
    }
    let child = child
        .args(["--exact", CHILD, "--ignored", "--nocapture"])
        .env("TURBONOP_RELINKS_WORDS", words.join("\n"))
        .current_dir(dir)
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&[child.stdout, child.stderr].concat()).into_owned();
    assert!(
        said.contains("linked") && !said.contains("error LNK"),
        "{context}: {said}"
    );
    said
}

/// How a relink that can be a patch is done.
#[derive(Clone, Copy, PartialEq, Eq)]
enum How {
    Patch,
    /// In full, but everything kept where it was.
    Pinned,
}

/// What a relink is to be.
#[derive(Clone, Copy)]
enum Expect {
    /// A patch.
    Patch,
    /// Not a patch, the reason having these words.
    Full(&'static str),
}

/// A copy of the directory `dir` beside it (`what` in its name), its files'
/// times kept (a relink goes by them).
fn copied(dir: &Path, what: &str) -> PathBuf {
    let mut name = dir.file_name().unwrap().to_owned();
    name.push(format!("-{what}"));
    let copy = dir.with_file_name(name);
    let _ = std::fs::remove_dir_all(&copy);
    std::fs::create_dir_all(&copy).unwrap();
    for entry in std::fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let to = copy.join(entry.file_name());
        std::fs::copy(entry.path(), &to).unwrap();
        let file = std::fs::File::options().write(true).open(to).unwrap();
        let modified = entry.metadata().unwrap().modified().unwrap();
        file.set_modified(modified).unwrap();
    }
    copy
}

/// The image in `dir`, but for what two links of the same program differ
/// in: its time stamps, and its CodeView record's GUID.
fn image_but_for_its_link(dir: &Path) -> Vec<u8> {
    let mut image = std::fs::read(dir.join("out.exe")).unwrap();
    let header = u32_at(&image, 0x3C) as usize;
    let mut varying = Vec::new();
    varying.push(header + 8..header + 12);
    let (rva, size) = directory(&image, 6);
    let offset = |rva: u32| {
        let at = at_rva(&image, rva, 1).as_ptr();
        at.addr() - image.as_ptr().addr()
    };
    for at in (offset(rva)..).step_by(28).take(size as usize / 28) {
        varying.push(at + 4..at + 8);
        if u32_at(&image, at + 12) == 2 {
            let record = offset(u32_at(&image, at + 20));
            varying.push(record + 4..record + 20);
        }
    }
    for range in varying {
        image[range].fill(0);
    }
    image
}

fn assert_same_image(a: &Path, b: &Path, context: &str) {
    let (a, b) = (image_but_for_its_link(a), image_but_for_its_link(b));
    assert_eq!(a.len(), b.len(), "{context}: the images' sizes");
    let differ = a.iter().zip(&b).position(|(x, y)| x != y);
    assert_eq!(differ, None, "{context}: where the images differ");
}

/// The PDBs in `a` and `b` are the same, stream by stream (but for the
/// information stream's signature and GUID).
fn assert_same_pdb(a: &Path, b: &Path, context: &str) {
    const INFORMATION: usize = 1;
    const SIGNATURE: std::ops::Range<usize> = 4..8;
    const GUID: std::ops::Range<usize> = 12..28;
    let streams = |dir: &Path| -> Vec<Option<Vec<u8>>> {
        let data = std::fs::read(dir.join("out.pdb")).unwrap();
        let msf = turbonop_pdb::Msf::parse(&data).unwrap();
        let mut streams: Vec<_> = (0..n32(msf.stream_count()))
            .map(|i| msf.stream(i).ok().map(|s| s.to_vec()))
            .collect();
        let information = streams[INFORMATION].as_mut().unwrap();
        information[SIGNATURE].fill(0);
        information[GUID].fill(0);
        streams
    };
    let (a, b) = (streams(a), streams(b));
    assert_eq!(a.len(), b.len(), "{context}: the PDBs' streams");
    for (i, (a, b)) in a.iter().zip(&b).enumerate() {
        assert!(a == b, "{context}: the PDBs' stream {i} differs");
    }
}

/// Links `first`, then each of `steps` (what the edit is, the program after
/// it, what its relink is to be), checking each image. Returns how many
/// patches were compared with the pinned relink.
fn scenario(name: &str, first: &Program, steps: &[(&str, Program, Expect)]) -> usize {
    scenario_paged(name, None, first, steps)
}

/// [`scenario`], each link with `/PDBPAGESIZE:` `page_size` (if given),
/// and each PDB checked to have blocks of that size.
fn scenario_paged(
    name: &str,
    page_size: Option<u32>,
    first: &Program,
    steps: &[(&str, Program, Expect)],
) -> usize {
    let mut compared = 0;
    let page_option = page_size.map(|n| format!("/PDBPAGESIZE:{n}"));
    let block_size = page_size.unwrap_or(4096);
    for (mode, reference) in [
        ("patch", "/OPT:NOREF"),
        ("both", "/OPT:NOREF"),
        ("ref", "/OPT:REF"),
    ] {
        let options: Vec<&str> = [reference]
            .into_iter()
            .chain(page_option.as_deref())
            .collect();
        let options = &options[..];
        let paged = |dir: &Path, context: &str| {
            let pdb = std::fs::read(dir.join("out.pdb")).unwrap();
            assert_eq!(
                u32_at(&pdb, 32),
                block_size,
                "{context}: the PDB's block size"
            );
            assert_eq!(
                pdb.len() % block_size as usize,
                0,
                "{context}: the PDB's length"
            );
        };
        let dir = scratch(&format!("{name}-{mode}"));
        // (Files of ten seconds ago: ones whose times a relink trusts.)
        let then = std::time::SystemTime::now() - std::time::Duration::from_secs(10);
        for i in first {
            let path = dir.join(i.file());
            std::fs::write(&path, i.bytes()).unwrap();
            let file = std::fs::File::options().write(true).open(path).unwrap();
            file.set_modified(then).unwrap();
        }
        let context = format!("{name} ({mode}), the first link");
        linked(&dir, first, options, How::Patch, &context);
        check(&dir, first, &context);
        paged(&dir, &context);
        for (edit, program, expect) in steps {
            let context = format!("{name} ({mode}), {edit}");
            for i in program {
                let (path, bytes) = (dir.join(i.file()), i.bytes());
                if std::fs::read(&path).ok().as_ref() != Some(&bytes) {
                    std::fs::write(&path, bytes).unwrap();
                }
            }
            let last = (mode == "both").then(|| copied(&dir, "last"));
            let said = linked(&dir, program, options, How::Patch, &context);
            check(&dir, program, &context);
            paged(&dir, &context);
            // (The same relink from the same state, pinned: in the same
            // directory, which the image and the PDB name.)
            if let Some(last) = last {
                let patched = copied(&dir, "patched");
                std::fs::remove_dir_all(&dir).unwrap();
                std::fs::rename(&last, &dir).unwrap();
                let pinned_said = linked(&dir, program, options, How::Pinned, &context);
                check(&dir, program, &context);
                paged(&dir, &context);
                // (What moves goes elsewhere in a patch than in a pinned
                // relink: a section's tail, not a section of its own.)
                if pinned_said.contains("incremental patch: yes") {
                    assert!(
                        said.contains("incremental patch: done"),
                        "{context}: {said}"
                    );
                    assert_same_image(&patched, &dir, &context);
                    assert_same_pdb(&patched, &dir, &context);
                    compared += 1;
                }
                std::fs::remove_dir_all(&patched).unwrap();
            }
            match (mode, expect) {
                ("patch", Expect::Patch) => {
                    assert!(
                        said.contains("incremental patch: done"),
                        "{context}: {said}"
                    );
                }
                ("patch", Expect::Full(why)) => {
                    let line = said.lines().find(|l| l.contains("patch: not done"));
                    assert!(
                        line.is_some_and(|l| l.contains(why)),
                        "{context}: not for {why:?}: {said}"
                    );
                }
                _ => {}
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    compared
}

/// A program of two objects, a table of pointers, and a library of two
/// members, one of them used.
fn program() -> Program {
    vec![
        Input::Object(
            "main.obj",
            vec![
                function("main", 1, 48, &["one", "two"], &["table"]),
                function("local", 2, 32, &[], &[]),
            ],
        ),
        Input::Object(
            "a.obj",
            vec![
                function("one", 3, 64, &["three"], &["value"]),
                data("value", 4, &[]),
                data("table", 5, &["one", "two", "value"]),
            ],
        ),
        Input::Object("b.obj", vec![function("two", 6, 40, &["one"], &[])]),
        Input::Library(
            "c.lib",
            vec![
                ("three.obj", vec![function("three", 7, 32, &[], &[])]),
                ("four.obj", vec![function("four", 8, 32, &[], &[])]),
            ],
        ),
    ]
}

/// `program` with the file `file`'s items (an object's) edited by `edit`.
fn edited(program: &Program, file: &str, edit: impl FnOnce(&mut Vec<Item>)) -> Program {
    let mut program = program.clone();
    let items = program.iter_mut().find_map(|i| match i {
        Input::Object(f, items) if *f == file => Some(items),
        _ => None,
    });
    edit(items.expect("an object"));
    program
}

#[test]
fn a_function_changed_grown_and_moved() {
    let first = program();
    let changed = edited(&first, "a.obj", |i| {
        i[0] = function("one", 13, 64, &["three"], &["value"]);
    });
    let grown = edited(&changed, "a.obj", |i| {
        i[0] = function("one", 23, 900, &["three", "two"], &["value", "table"]);
    });
    let shrunk = edited(&grown, "a.obj", |i| {
        i[0] = function("one", 33, 32, &[], &["value"]);
    });
    let compared = scenario(
        "function",
        &first,
        &[
            ("changed", changed, Expect::Patch),
            ("grown", grown, Expect::Patch),
            ("shrunk", shrunk, Expect::Patch),
        ],
    );
    assert!(compared > 0, "no patch was one a pinned relink could be");
}

#[test]
fn functions_and_data_added_and_removed() {
    let first = program();
    let added = edited(&first, "a.obj", |i| {
        i[0] = function("one", 3, 64, &["three", "new"], &["value"]);
        i.push(function("new", 9, 100, &["two"], &["fresh"]));
        i.push(data("fresh", 10, &["new", "value"]));
    });
    let table = edited(&added, "a.obj", |i| {
        i[2] = data("table", 5, &["one", "two", "value", "fresh", "new"]);
    });
    let removed = edited(&table, "a.obj", |i| {
        i[2] = data("table", 5, &["one"]);
        i[0] = function("one", 3, 64, &["three"], &["value"]);
        i.truncate(3);
    });
    scenario(
        "items",
        &first,
        &[
            ("added", added.clone(), Expect::Patch),
            ("removed", first.clone(), Expect::Patch),
            (
                "added again",
                added,
                Expect::Full("a name added that the last image defines"),
            ),
            (
                "in the table",
                table,
                Expect::Full("its base relocations moved"),
            ),
            (
                "out of it",
                removed,
                Expect::Full("its base relocations moved"),
            ),
        ],
    );
}

/// Uninitialized data removed: that the file has no bytes of, and that
/// starts in its section's last page in the file and goes on past it, where
/// the next sections' bytes are (as far as the base relocations': each
/// section has 64 KB of room).
#[test]
fn uninitialized_data_removed() {
    let first = program();
    let with = |names: &[&'static str]| {
        edited(&first, "b.obj", |i| {
            i[0] = function("two", 6, 40, &["one"], names);
            i.extend(names.iter().map(|name| Item::Uninitialized {
                name,
                size: 0x18000,
            }));
        })
    };
    scenario(
        "uninitialized",
        &with(&["first", "second"]),
        &[
            ("that without bytes", with(&["first"]), Expect::Patch),
            ("that with some", with(&[]), Expect::Patch),
        ],
    );
}

#[test]
fn objects_added_and_removed() {
    let first = program();
    let mut with = edited(&first, "b.obj", |i| {
        i[0] = function("two", 6, 40, &["one", "five"], &[]);
    });
    with.insert(
        3,
        Input::Object(
            "d.obj",
            vec![
                function("five", 11, 80, &["one"], &["six"]),
                data("six", 12, &["five"]),
            ],
        ),
    );
    scenario(
        "objects",
        &first,
        &[
            ("added", with.clone(), Expect::Patch),
            ("removed", first.clone(), Expect::Patch),
            // (The last image's names are still those of before.)
            (
                "added again",
                with,
                Expect::Full("a name added that the last image defines"),
            ),
        ],
    );
}

#[test]
fn library_members_changed_and_taken() {
    let first = program();
    let library = |three: Item, four: Item| {
        Input::Library(
            "c.lib",
            vec![("three.obj", vec![three]), ("four.obj", vec![four])],
        )
    };
    let mut changed = first.clone();
    changed[3] = library(
        function("three", 17, 32, &[], &[]),
        function("four", 8, 32, &[], &[]),
    );
    let mut grown = first.clone();
    grown[3] = library(
        function("three", 27, 700, &["one"], &["table"]),
        function("four", 8, 32, &[], &[]),
    );
    let taken = edited(&grown, "b.obj", |i| {
        i[0] = function("two", 6, 40, &["one", "four"], &[]);
    });
    scenario(
        "library",
        &first,
        &[
            ("changed", changed, Expect::Patch),
            ("grown", grown, Expect::Patch),
            (
                "another taken",
                taken,
                Expect::Full("a reference to what the last image hadn't"),
            ),
        ],
    );
}

#[test]
fn library_members_taken_and_left() {
    let first = program();
    // (`four` called, then `three` not: its member is no longer taken.)
    let both = edited(&first, "b.obj", |i| {
        i[0] = function("two", 6, 40, &["one", "four"], &[]);
    });
    let neither = edited(&both, "a.obj", |i| {
        i[0] = function("one", 3, 64, &[], &["value"]);
    });
    // (A member the program doesn't take, changed.)
    let mut unused = first.clone();
    unused[3] = Input::Library(
        "c.lib",
        vec![
            ("three.obj", vec![function("three", 7, 32, &[], &[])]),
            ("four.obj", vec![function("four", 18, 50, &[], &[])]),
        ],
    );
    scenario(
        "members",
        &both,
        &[
            ("three left", neither, Expect::Patch),
            (
                "three taken again",
                both.clone(),
                Expect::Full("a reference to what the last image hadn't"),
            ),
            ("four left", first.clone(), Expect::Patch),
            ("four changed, not taken", unused, Expect::Patch),
        ],
    );
}

#[test]
fn several_objects_changed_at_once() {
    let first = program();
    let a = edited(&first, "a.obj", |i| {
        i[0] = function("one", 3, 300, &["three", "extra"], &["value"]);
        i[1] = data("value", 14, &["two"]);
        i.push(function("extra", 15, 32, &[], &[]));
    });
    let b = edited(&a, "b.obj", |i| {
        i[0] = function("two", 16, 500, &["one", "extra"], &["table"]);
    });
    let all = edited(&b, "main.obj", |i| {
        i[0] = function("main", 21, 48, &["two", "local", "extra"], &["value"]);
        i[1] = function("local", 22, 32, &["one"], &[]);
    });
    // (The last object's functions in another order.)
    let reordered = edited(&all, "main.obj", |i| i.swap(0, 1));
    scenario(
        "several",
        &first,
        &[
            (
                "two objects",
                b,
                Expect::Full("a reference to what the last image hadn't"),
            ),
            ("the entry point", all, Expect::Patch),
            ("reordered", reordered, Expect::Patch),
        ],
    );
}

/// An inline function: a copy in each object that calls it, the first's
/// kept.
#[test]
fn copies_of_an_inline_function_lost_and_gained() {
    let inline = || function("inl", 30, 40, &["two"], &["value"]);
    let with = |program: &Program| {
        let a = edited(program, "a.obj", |i| {
            i[0] = function("one", 3, 64, &["three", "inl"], &["value"]);
            i.push(inline());
        });
        edited(&a, "b.obj", |i| {
            i[0] = function("two", 6, 40, &["one"], &["inl"]);
            i.push(inline());
        })
    };
    let first = with(&program());
    // (A third object with a copy, then without one, then gone.)
    let mut third = first.clone();
    third.insert(
        3,
        Input::Object(
            "d.obj",
            vec![function("five", 11, 80, &["inl"], &[]), inline()],
        ),
    );
    let without = edited(&third, "d.obj", |i| {
        i[0] = function("five", 12, 80, &["one"], &[]);
        i.truncate(1);
    });
    // (The kept copy's object without it: the next one's is the function.)
    let lost = edited(&first, "a.obj", |i| {
        i[0] = function("one", 3, 64, &["three"], &["value"]);
        i.truncate(3);
    });
    // (Every copy changed at once, as by an edited header.)
    let changed = [("a.obj", 3), ("b.obj", 1)]
        .iter()
        .fold(first.clone(), |p, &(file, at)| {
            edited(&p, file, |i| {
                i[at] = function("inl", 31, 90, &["one"], &["table"]);
            })
        });
    // (And an object with the kept copy removed altogether.)
    let mut gone = first.clone();
    gone.remove(1);
    let gone = edited(&gone, "b.obj", |i| {
        i.push(function("one", 3, 64, &["inl"], &["value"]));
        i.push(data("value", 4, &[]));
        i.push(data("table", 5, &["one", "two", "value"]));
    });
    scenario(
        "inline",
        &first,
        &[
            ("a third copy", third, Expect::Patch),
            (
                "without one",
                without,
                Expect::Full("a name removed that another object refers to or defines"),
            ),
            ("the object gone", first.clone(), Expect::Patch),
            (
                "the kept copy lost",
                lost,
                Expect::Full("a name removed that another object refers to or defines"),
            ),
            (
                "gained again",
                first.clone(),
                Expect::Full("a name added that the last image defines"),
            ),
            ("every copy changed", changed, Expect::Patch),
            (
                "the kept copy's object gone",
                gone,
                Expect::Full("a name added that the last image defines"),
            ),
        ],
    );
    // (The object that has the kept copy removed: the next one's takes
    // its place.)
    let mut before = first.clone();
    before.insert(
        1,
        Input::Object(
            "d.obj",
            vec![function("five", 11, 80, &["inl"], &[]), inline()],
        ),
    );
    scenario(
        "takeover",
        &before,
        &[("its object removed", first, Expect::Patch)],
    );
}

/// Relinks at every `/PDBPAGESIZE` link.exe takes: patched and pinned
/// relinks update the last PDB in blocks of its size, and a patch writes
/// what the pinned relink does.
#[test]
fn relinks_at_every_pdb_page_size() {
    for size in [4096, 8192, 16384, 32768] {
        let first = program();
        let changed = edited(&first, "a.obj", |i| {
            i[0] = function("one", 13, 64, &["three"], &["value"]);
        });
        let grown = edited(&changed, "a.obj", |i| {
            i[0] = function("one", 23, 900, &["three", "two"], &["value", "table"]);
            i.push(function("new", 9, 100, &["two"], &["value"]));
        });
        let compared = scenario_paged(
            &format!("paged-{size}"),
            Some(size),
            &first,
            &[
                ("changed", changed, Expect::Patch),
                ("grown", grown, Expect::Patch),
            ],
        );
        assert!(
            compared > 0,
            "{size}: no patch was one a pinned relink could be"
        );
    }
}

/// A relink after `/PDBPAGESIZE` changed: the last PDB, of the other block
/// size, written anew in blocks of the new one (not a patch).
#[test]
fn relinks_after_the_pdb_page_size_changed() {
    let dir = scratch("relink-page-size-changed");
    let then = std::time::SystemTime::now() - std::time::Duration::from_secs(10);
    let first = program();
    for i in &first {
        let path = dir.join(i.file());
        std::fs::write(&path, i.bytes()).unwrap();
        let file = std::fs::File::options().write(true).open(path).unwrap();
        file.set_modified(then).unwrap();
    }
    let changed = edited(&first, "a.obj", |i| {
        i[0] = function("one", 13, 64, &["three"], &["value"]);
    });
    let mut program = &first;
    let mut last = None;
    for size in [4096u32, 32768, 8192, 8192, 16384, 4096] {
        let context = format!("relinked at {size}");
        let option = format!("/PDBPAGESIZE:{size}");
        // (Each link but the first with a.obj edited: a relink that could
        // be a patch, but for the page size.)
        program = if std::ptr::eq(program, &first) {
            &changed
        } else {
            &first
        };
        for i in program {
            std::fs::write(dir.join(i.file()), i.bytes()).unwrap();
        }
        let said = linked(&dir, program, &[&option], How::Patch, &context);
        check(&dir, program, &context);
        // (A patch only of a PDB of the same block size.)
        if last.is_some() {
            let patched = said.contains("incremental patch: done");
            assert_eq!(patched, last == Some(size), "{context}: {said}");
        }
        last = Some(size);
        let pdb = std::fs::read(dir.join("out.pdb")).unwrap();
        assert_eq!(u32_at(&pdb, 32), size, "{context}");
        assert_eq!(pdb.len() % size as usize, 0, "{context}");
        let msf = turbonop_pdb::Msf::parse(&pdb).unwrap();
        assert_eq!(msf.block_size(), size, "{context}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

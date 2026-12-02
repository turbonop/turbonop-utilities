//! `AnyImage` over ELF, Mach-O, and WebAssembly files, against what
//! `llvm-readobj --sections` says of each (the `*.readobj.txt` beside them
//! in `testdata`): every section's name, address, size, and file offset,
//! and the file's architecture.

#![allow(clippy::cast_possible_truncation, reason = "small test files")]

use turbonop_image::{AnyImage, Arch, FileType, Format, ImageView, SectionFlags};

/// A section as `llvm-readobj` lists it.
#[derive(Debug, Default)]
struct Listed {
    index: Option<usize>,
    name: String,
    kind: String,
    address: u64,
    size: u64,
    offset: u64,
    align: u64,
    flags: Vec<String>,
}

fn number(s: &str) -> u64 {
    let s = s.trim();
    match s.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16).unwrap(),
        None => s.parse().unwrap(),
    }
}

/// The file's `Arch:` and its sections.
fn listing(text: &str) -> (String, Vec<Listed>) {
    let mut arch = String::new();
    let mut out = Vec::new();
    let mut cur: Option<Listed> = None;
    let mut in_flags = false;
    for line in text.lines() {
        let t = line.trim();
        if let Some(a) = t.strip_prefix("Arch: ") {
            arch = a.to_string();
        }
        if line == "  Section {" {
            cur = Some(Listed::default());
            continue;
        }
        let Some(c) = cur.as_mut() else { continue };
        if line == "  }" {
            out.push(cur.take().unwrap());
            continue;
        }
        if in_flags {
            if t == "]" {
                in_flags = false;
            } else if let Some(f) = t.split_whitespace().next() {
                c.flags.push(f.to_string());
            }
            continue;
        }
        // (Only the section's own fields: its symbols and relocations,
        // where listed, are indented further.)
        if !line.starts_with("    ") || line.starts_with("     ") {
            continue;
        }
        let Some((key, value)) = t.split_once(':') else {
            if t.starts_with("Flags [") || t.starts_with("Attributes [") {
                in_flags = !t.ends_with(']');
            }
            continue;
        };
        let value = value.trim();
        match key {
            "Index" => c.index = Some(number(value) as usize),
            // `Name: .text (28)`, `Name: __text (5F 5F ...)`.
            "Name" => {
                c.name = match value.rfind(" (") {
                    Some(i) => value[..i].to_string(),
                    None if value.starts_with('(') => String::new(),
                    None => value.to_string(),
                }
            }
            "Type" => c.kind = value.to_string(),
            "Address" => c.address = number(value),
            "Size" => c.size = number(value),
            "Offset" => c.offset = number(value),
            "AddressAlignment" => c.align = number(value),
            _ => {}
        }
    }
    (arch, out)
}

fn arch_of(readobj: &str) -> Arch {
    match readobj {
        "x86_64" => Arch::X64,
        "i386" => Arch::X86,
        "aarch64" | "aarch64_be" => Arch::Arm64,
        "arm" | "armeb" => Arch::Arm,
        "wasm32" => Arch::Wasm32,
        a => panic!("arch {a}"),
    }
}

fn load(dir: &str, name: &str) -> (Vec<u8>, String) {
    let base = format!(
        "{}/../../../testdata/{dir}/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let data = std::fs::read(&base).unwrap_or_else(|e| panic!("{base}: {e}"));
    let text = std::fs::read_to_string(format!("{base}.readobj.txt")).unwrap();
    (data, text)
}

const ELF: &[&str] = &[
    "program-aarch64-linux-gnu",
    "program-aarch64-linux-gnu.o",
    "program-aarch64_be-linux-gnu",
    "program-aarch64_be-linux-gnu.o",
    "program-armeb-linux-gnueabi",
    "program-armeb-linux-gnueabi.o",
    "program-i386-linux-gnu",
    "program-i386-linux-gnu.o",
    "program-stripped",
    "program-x86_64-linux-gnu",
    "program-x86_64-linux-gnu.o",
    "program.so",
];

#[test]
fn elf_sections_are_readobjs() {
    for name in ELF {
        let (data, text) = load("elf", name);
        let (arch, listed) = listing(&text);
        let image = AnyImage::parse(&data).unwrap();
        assert_eq!(image.format(), Format::Elf, "{name}");
        assert_eq!(image.arch(), arch_of(&arch), "{name}");
        let object = name.ends_with(".o");
        assert_eq!(
            image.kind(),
            if object {
                FileType::Object
            } else {
                FileType::Linked
            }
        );
        assert_eq!(image.image_base(), 0);
        let sections = image.sections();
        // (`AnyImage` leaves out the null section.)
        let listed: Vec<&Listed> = listed.iter().filter(|l| l.index != Some(0)).collect();
        assert_eq!(sections.len(), listed.len(), "{name}");
        // An object's sections where a linker would lay them out: its
        // allocated ones in order, from a page in, each at its alignment
        // (its listing's addresses all 0); others at 0.
        let mut next = turbonop_elf_object::OBJECT_BASE;
        for (s, l) in sections.iter().zip(&listed) {
            let address = if !object {
                l.address
            } else if l.flags.iter().any(|f| f == "SHF_ALLOC") {
                let at = next.next_multiple_of(l.align.max(1));
                next = at + l.size;
                at
            } else {
                0
            };
            let what = format!("{name} {}", l.name);
            // (Counted from 0 among `AnyImage`'s sections: the header index
            // less the null section.)
            assert_eq!(Some(s.index + 1), l.index, "{what}");
            assert_eq!(String::from_utf8_lossy(s.name), l.name, "{what}");
            assert_eq!(s.address, address, "{what}");
            assert_eq!(s.file_offset, l.offset, "{what}");
            let nobits = l.kind.starts_with("SHT_NOBITS");
            assert_eq!(s.file_size, if nobits { 0 } else { l.size }, "{what}");
            let alloc = l.flags.iter().any(|f| f == "SHF_ALLOC");
            assert_eq!(
                s.vm_size,
                if alloc || object { l.size } else { 0 },
                "{what}"
            );
            let has = |f: &str| l.flags.iter().any(|x| x == f);
            assert_eq!(
                s.flags.contains(SectionFlags::CODE),
                has("SHF_EXECINSTR"),
                "{what}"
            );
            assert_eq!(
                s.flags.contains(SectionFlags::WRITE),
                has("SHF_WRITE"),
                "{what}"
            );
            assert_eq!(s.flags.contains(SectionFlags::NOT_LOADED), !alloc, "{what}");
            assert_eq!(s.flags.contains(SectionFlags::ZERO_FILL), nobits, "{what}");
            // What the file says is there, is there.
            if alloc && !nobits && l.size > 0 && !object {
                let bytes = image.bytes_at(s.address, l.size).expect(&what);
                let at = l.offset as usize;
                assert_eq!(bytes, &data[at..at + l.size as usize], "{what}");
            }
        }
    }
}

const MACHO: &[&str] = &[
    "libsecond-arm64.dylib",
    "program-arm64",
    "program-arm64.o",
    "program-x86_64",
    "program-x86_64.o",
];

#[test]
fn macho_sections_are_readobjs() {
    for name in MACHO {
        let (data, text) = load("macho", name);
        let (arch, listed) = listing(&text);
        let image = AnyImage::parse(&data).unwrap();
        assert_eq!(image.format(), Format::MachO, "{name}");
        assert_eq!(image.arch(), arch_of(&arch), "{name}");
        let object = name.ends_with(".o");
        assert_eq!(
            image.kind(),
            if object {
                FileType::Object
            } else {
                FileType::Linked
            }
        );
        let sections = image.sections();
        assert_eq!(sections.len(), listed.len(), "{name}");
        for (s, l) in sections.iter().zip(&listed) {
            let what = format!("{name} {}", l.name);
            assert_eq!(Some(s.index), l.index, "{what}");
            assert_eq!(String::from_utf8_lossy(s.name), l.name, "{what}");
            assert_eq!((s.address, s.vm_size), (l.address, l.size), "{what}");
            assert_eq!(s.file_offset, l.offset, "{what}");
            let zero = l.kind.contains("ZeroFill");
            assert_eq!(s.flags.contains(SectionFlags::ZERO_FILL), zero, "{what}");
            assert_eq!(s.file_size, if zero { 0 } else { l.size }, "{what}");
            let code = l.flags.iter().any(|f| f.ends_with("Instructions"));
            assert_eq!(s.flags.contains(SectionFlags::CODE), code, "{what}");
            if !zero && l.size > 0 {
                let bytes = image.bytes_at(s.address, l.size).expect(&what);
                let at = l.offset as usize;
                assert_eq!(bytes, &data[at..at + l.size as usize], "{what}");
            }
        }
        // Linked images name their dSYM by UUID.
        if !object {
            assert!(
                matches!(image.debug_ids()[..], [turbonop_image::DebugId::Uuid(_)]),
                "{name}"
            );
        }
    }
}

#[test]
fn wasm_sections_are_readobjs() {
    let (data, text) = load("wasm", "module.wasm");
    let (arch, listed) = listing(&text);
    let image = AnyImage::parse(&data).unwrap();
    assert_eq!(image.format(), Format::Wasm);
    assert_eq!(image.arch(), arch_of(&arch));
    assert_eq!(image.kind(), FileType::Linked);
    let all = image.sections();
    // The file's sections, as readobj lists them; then its data segments,
    // in linear memory (see `wasm_data_in_linear_memory`).
    assert!(all.len() > listed.len());
    let (sections, segments) = all.split_at(listed.len());
    for s in segments {
        assert!(s.address >= turbonop_image::WASM_MEMORY, "{s:?}");
        assert!(s.flags.contains(SectionFlags::DATA), "{s:?}");
    }
    for (s, l) in sections.iter().zip(&listed) {
        assert_eq!(s.file_size, l.size, "{l:?}");
        if l.kind.starts_with("CUSTOM") {
            // (readobj's offset is where a custom section's name starts;
            // its data follows the name.)
            let at = s.file_offset as usize;
            assert_eq!(&data[at - s.name.len()..at], s.name, "{l:?}");
            assert_eq!(s.file_offset - l.offset, s.name.len() as u64 + 1, "{l:?}");
        } else {
            assert_eq!(s.file_offset, l.offset, "{l:?}");
        }
        let code = l.kind.starts_with("CODE");
        assert_eq!(s.flags.contains(SectionFlags::CODE), code, "{l:?}");
        // Only code has addresses: offsets into the code section.
        assert_eq!(s.address, 0);
        assert_eq!(s.vm_size, if code { l.size } else { 0 }, "{l:?}");
        if code {
            let at = l.offset as usize;
            assert_eq!(
                image.bytes_at(0, l.size),
                Some(&data[at..at + l.size as usize])
            );
            assert_eq!(image.bytes_at(1, l.size), None);
        }
    }
}

#[test]
fn elf_debug_identities() {
    let (data, _) = load("elf", "program-x86_64-linux-gnu");
    let image = AnyImage::parse(&data).unwrap();
    let ids = image.debug_ids();
    assert!(matches!(ids[..], [turbonop_image::DebugId::BuildId(id)] if id.len() == 20));
    // A stripped program links its debug file by name and CRC (and keeps
    // its build ID).
    let read = |name: &str| {
        std::fs::read(format!(
            "{}/../../../testdata/elf/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    };
    let linked = read("program-linked");
    let image = AnyImage::parse(&linked).unwrap();
    let ids = image.debug_ids();
    assert!(matches!(ids[0], turbonop_image::DebugId::BuildId(_)));
    let link = ids.iter().find_map(|id| match *id {
        turbonop_image::DebugId::DebugLink { path, crc } => Some((path, crc)),
        _ => None,
    });
    let (path, crc) = link.expect("a debug link");
    assert_eq!(path, b"program-split.debug");
    assert_eq!(
        crc,
        Some(turbonop_core::crc32::checksum(&read("program-split.debug")))
    );
}

/// A universal file parses as the image of the architecture chosen
/// (`AnyImage::parse_with`'s `SliceChoice`), else the host's, else the
/// first; one without the architecture chosen is refused.
#[test]
fn universal_files_parse_as_the_image_chosen() {
    use turbonop_macho::SliceChoice;
    let data = std::fs::read(format!(
        "{}/../../../testdata/macho/program-universal",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let arch_of = |i: &AnyImage<'_>| {
        let h = i.macho().unwrap().header();
        h.cputype.arch_name(h.cpusubtype)
    };
    // The default: the host's (both of the fixture's are x86_64 and arm64).
    let image = AnyImage::parse(&data).unwrap();
    let host = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x86_64"
    };
    assert_eq!(arch_of(&image), host);
    assert_eq!(
        arch_of(&AnyImage::parse_with(&data, SliceChoice::Host).unwrap()),
        host
    );
    for want in ["arm64", "x86_64"] {
        let choice = SliceChoice::named(want).unwrap();
        assert_eq!(arch_of(&AnyImage::parse_with(&data, choice).unwrap()), want);
    }
    let e = AnyImage::parse_with(&data, SliceChoice::named("i386").unwrap()).unwrap_err();
    assert_eq!(e.kind, turbonop_core::ErrorKind::Unsupported);
    assert_eq!(SliceChoice::named("no-such-arch"), None);
    assert!(SliceChoice::names().any(|n| n == "arm64e"));
    assert_eq!(SliceChoice::Host.key(), 0);
    // Each of its images parses.
    for a in turbonop_macho::fat_archs(&data).unwrap() {
        let at = a.offset as usize;
        let image = AnyImage::parse(&data[at..at + a.size as usize]).unwrap();
        assert_eq!(image.format(), Format::MachO);
    }
}

#[test]
fn truncated_and_corrupt_files_do_not_panic() {
    for (dir, name) in [
        ("elf", "program-x86_64-linux-gnu"),
        ("elf", "program-aarch64_be-linux-gnu.o"),
        ("macho", "program-arm64"),
        ("macho", "program-x86_64.o"),
        ("wasm", "module.wasm"),
    ] {
        let (data, _) = load(dir, name);
        let exercise = |d: &[u8]| {
            if let Ok(i) = AnyImage::parse(d) {
                let _ = (i.sections(), i.debug_ids(), i.arch(), i.kind());
                let _ = i.bytes_at(0x1000, 16);
            }
        };
        for len in (0..data.len()).step_by(7) {
            exercise(&data[..len]);
        }
        // Every byte of the headers, flipped to each of a few values.
        let mut d = data.clone();
        for at in 0..d.len().min(0x400) {
            let was = d[at];
            for v in [0, 0xFF, was ^ 0x80] {
                d[at] = v;
                exercise(&d);
            }
            d[at] = was;
        }
    }
}

/// The relocations llvm-readobj lists (RELR decoded): offset, type name.
fn listed_relocations(text: &str) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("Section (") {
            inside = true;
        } else if t == "}" {
            inside = false;
        } else if inside {
            let f: Vec<&str> = t.split_whitespace().collect();
            if f.len() >= 2 {
                out.push((number(f[0]), f[1].to_string()));
            }
        }
    }
    out
}

/// GOT entries: each (address, value).
type Entries = Vec<(u64, u64)>;

/// llvm-readobj's MIPS GOT (`--arch-specific`): each local entry's
/// (address, initial value), and each global entry's (address, value).
fn listed_mips_got(text: &str) -> (Entries, Entries) {
    let (mut local, mut global) = (Vec::new(), Vec::new());
    let mut block = "";
    let mut address = 0;
    for line in text.lines() {
        let t = line.trim();
        if let Some(name) = t.strip_suffix(" entries [") {
            block = if name == "Local" || name == "Global" {
                name
            } else {
                ""
            };
        } else if t == "]" {
            block = "";
        } else if let Some(a) = t.strip_prefix("Address: ") {
            address = number(a);
        } else if let Some(v) = t.strip_prefix("Initial: ")
            && block == "Local"
        {
            local.push((address, number(v)));
        } else if let Some(v) = t.strip_prefix("Value: ")
            && block == "Global"
        {
            global.push((address, number(v)));
        }
    }
    (local, global)
}

/// MIPS's dynamic pointers (tools/elf/relr.c, consumer.c, and locals.c in
/// a shared object, 32- and 64-bit): each `R_MIPS_REL32`'s slot, holding
/// one of relr.c's objects; the GOT's local entries (the reserved two
/// left out), which the loader relocates; and its global ones, its
/// symbols' addresses; as readobj lists them.
#[test]
fn mips_pointer_slots() {
    for (name, width) in [("relr-mipsel.so", 4), ("relr-mips64el.so", 8)] {
        let (data, text) = load("elf", name);
        let image = AnyImage::parse(&data).unwrap();
        let slots = image.pointer_slots();
        assert!(slots.iter().all(|s| s.width == width), "{name}");
        let at = |addr: u64| slots.iter().find(|s| s.address == addr);
        let relocations = listed_relocations(&text);
        assert_eq!(relocations.len(), 9, "{name}");
        let elf = image.elf().unwrap();
        let named = |n: &[u8]| {
            elf.symbols()
                .into_iter()
                .find(|s| s.name == n)
                .unwrap()
                .value
        };
        let objects = [
            named(b"a"),
            named(b"b"),
            named(b"c"),
            named(b"f"),
            named(b"far"),
        ];
        let pointed: Vec<usize> = relocations
            .iter()
            .map(|&(addr, _)| {
                let target = at(addr)
                    .unwrap_or_else(|| panic!("{name} {addr:#x}"))
                    .target;
                objects.iter().position(|&o| Some(o) == target).unwrap()
            })
            .collect();
        // table (a b c a _ b c), handlers (f f), far (c). (consumer.c
        // reaches `table` and `far` through the GOT's global entries.)
        assert_eq!(pointed, [0, 1, 2, 0, 1, 2, 3, 3, 2], "{name}");
        let (local, global) = listed_mips_got(&text);
        assert_eq!(local.len(), 4, "{name}");
        for (addr, value) in local.into_iter().chain(global.iter().copied()) {
            let s = at(addr).unwrap_or_else(|| panic!("{name} {addr:#x}"));
            assert_eq!(s.target, Some(value), "{name} {addr:#x}");
        }
        assert_eq!(
            global.iter().map(|g| g.1).collect::<Vec<_>>(),
            [named(b"table"), named(b"far")],
            "{name}"
        );
        // (Nothing else: the reserved entries aren't slots.)
        assert_eq!(slots.len(), 9 + 4 + 2, "{name}");
    }
}

/// Pointer slots: RELR and RELA builds of the same object (tools/elf/relr.c)
/// hold the same pointers, each to one of its objects; readobj lists
/// them.
#[test]
fn elf_pointer_slots() {
    let mut targets = Vec::new();
    for name in ["relr.so", "relr-rela.so"] {
        let (data, text) = load("elf", name);
        let image = AnyImage::parse(&data).unwrap();
        let slots = image.pointer_slots();
        let want: Vec<u64> = listed_relocations(&text)
            .into_iter()
            .filter(|(_, k)| k == "R_X86_64_RELATIVE")
            .map(|(a, _)| a)
            .collect();
        assert_eq!(
            slots.iter().map(|s| s.address).collect::<Vec<_>>(),
            want,
            "{name}"
        );
        assert_eq!(want.len(), 9, "{name}");
        assert!(slots.iter().all(|s| s.width == 8));
        // Each points to a, b, c, or f (its symbols).
        let elf = image.elf().unwrap();
        let named = |n: &[u8]| {
            elf.symbols()
                .into_iter()
                .find(|s| s.name == n)
                .unwrap()
                .value
        };
        let objects = [named(b"a"), named(b"b"), named(b"c"), named(b"f")];
        let pointed: Vec<usize> = slots
            .iter()
            .map(|s| objects.iter().position(|&o| Some(o) == s.target).unwrap())
            .collect();
        targets.push(pointed);
        // The dynamic table says where the RELR table is.
        let dynamic = image.elf_image().unwrap().dynamic();
        let relr = dynamic
            .iter()
            .any(|d| d.tag == turbonop_elf::DynamicTag::RELR);
        assert_eq!(relr, name == "relr.so");
    }
    // The same pointers, packed or not: table (a b c a _ b c), handlers
    // (f f), far (c).
    assert_eq!(targets[0], targets[1]);
    assert_eq!(targets[0], [0, 1, 2, 0, 1, 2, 3, 3, 2]);
}

#[test]
fn pointer_slots_of_other_files() {
    // A shared object's GOT and PLT entries: its own symbols' addresses.
    let (data, _) = load("elf", "program.so");
    let image = AnyImage::parse(&data).unwrap();
    let slots = image.pointer_slots();
    assert!(!slots.is_empty());
    let elf = image.elf().unwrap();
    let compute = elf
        .symbols()
        .into_iter()
        .find(|s| s.name == b"compute")
        .unwrap()
        .value;
    assert!(slots.iter().any(|s| s.target == Some(compute)));
    // A static executable has none; an object, none (the linker's).
    for name in ["program-x86_64-linux-gnu", "program-x86_64-linux-gnu.o"] {
        let (data, _) = load("elf", name);
        assert!(
            AnyImage::parse(&data).unwrap().pointer_slots().is_empty(),
            "{name}"
        );
    }
    // PE: the base relocations, each holding an address in the image.
    let data = std::fs::read(format!(
        "{}/../../../testdata/types/types.exe",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let image = AnyImage::parse(&data).unwrap();
    let slots = image.pointer_slots();
    assert!(slots.len() > 10);
    let end = image
        .sections()
        .iter()
        .filter_map(turbonop_image::Section::end)
        .max()
        .unwrap();
    // Its base relocations' slots hold its own addresses; its import
    // address tables' hold other modules' (none known), each an import.
    assert!(slots.iter().all(|s| s.width == 8));
    let imports = image.import_slots();
    assert!(!imports.is_empty());
    for s in &slots {
        let import = imports.iter().any(|i| i.address == s.address);
        assert!(
            if import {
                s.target.is_none()
            } else {
                s.target.is_some_and(|t| t < end)
            },
            "{s:?}"
        );
    }
}

/// The slots each format's loader fills with other modules' addresses,
/// named: PE's import address tables (by DLL), ELF's GOT and PLT entries
/// (by symbol), Mach-O's binds (by dylib).
#[test]
fn import_slots_of_every_format() {
    use turbonop_image::Imported;
    let read = |p: &str| {
        std::fs::read(format!(
            "{}/../../../testdata/{p}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    };
    let data = read("types/types.exe");
    let pe = AnyImage::parse(&data).unwrap().import_slots();
    assert!(
        pe.iter().any(|s| s
            .library
            .is_some_and(|l| l.eq_ignore_ascii_case(b"KERNEL32.dll"))
            && !s.delayed),
        "{pe:?}"
    );
    let data = read("elf/consumer.so");
    let elf = AnyImage::parse(&data).unwrap().import_slots();
    assert!(
        elf.iter()
            .all(|s| s.library.is_none() && matches!(s.imported, Imported::Name(_))),
        "{elf:?}"
    );
    assert!(!elf.is_empty());
    // (Chained fixups, and the older bind opcodes, alike.)
    for name in [
        "macho/pointers-arm64.dylib",
        "macho/pointers-arm64-opcodes.dylib",
    ] {
        let data = read(name);
        let macho = AnyImage::parse(&data).unwrap().import_slots();
        assert_eq!(macho.len(), 1, "{name}: {macho:?}");
        assert_eq!(macho[0].imported, Imported::Name(b"_imported"), "{name}");
        assert!(macho[0].qualified_name().ends_with("_imported"), "{name}");
    }
}

/// Android's packed relocations (APS2), and the same unpacked: the slots
/// and what they hold as llvm-readobj's decoding says. (The two are laid
/// out apart: their relocation sections differ in size.)
#[test]
fn android_packed_relocations() {
    for name in ["relr-android.so", "relr-android-rela.so"] {
        let (data, text) = load("elf", name);
        let image = AnyImage::parse(&data).unwrap();
        // readobj: `0x304C0 R_AARCH64_RELATIVE - 0x30740`.
        let want: Vec<(u64, u64)> = text
            .lines()
            .filter(|l| l.contains("R_AARCH64_RELATIVE"))
            .map(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                (number(f[0]), number(f[3]))
            })
            .collect();
        assert_eq!(want.len(), 9, "{name}");
        let slots: Vec<(u64, u64)> = image
            .pointer_slots()
            .iter()
            .map(|s| (s.address, s.target.unwrap()))
            .collect();
        assert_eq!(slots, want, "{name}");
    }
    // Damaged: an APS2 stream cut anywhere, or overwritten.
    let (clean, _) = load("elf", "relr-android.so");
    let elf = turbonop_elf::Elf::parse(&clean).unwrap();
    let s = elf
        .sections()
        .iter()
        .find(|s| s.kind == turbonop_elf::SectionType::ANDROID_RELA)
        .unwrap();
    let mut d = clean.clone();
    for at in s.offset as usize..(s.offset + s.size) as usize {
        let was = d[at];
        for v in [0x00, 0x7F, 0xFF] {
            d[at] = v;
            if let Ok(i) = AnyImage::parse(&d) {
                let _ = i.pointer_slots();
            }
        }
        d[at] = was;
    }
}

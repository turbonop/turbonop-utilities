//! `AnyImage` over real binaries (SizeBench's test binaries, in `testdata`) and
//! over synthetic and malformed input.

use turbonop_core::ErrorKind;
use turbonop_image::{AnyImage, Arch, DebugId, FileType, Format, ImageView, SectionFlags};

fn testdata(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../../../testdata/sizebench/bin/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

#[test]
fn x64_dll() {
    let data = testdata("PEParser.Tests.Dllx64.dll");
    let image = AnyImage::parse(&data).unwrap();
    assert_eq!(image.format(), Format::Pe);
    assert_eq!(image.kind(), FileType::Linked);
    assert_eq!(image.arch(), Arch::X64);
    assert_eq!(image.image_base(), 0x1_8000_0000);
    assert_eq!(image.section_alignment(), Some(0x1000));
    assert_eq!(image.file_alignment(), Some(0x200));

    // Expected values are SizeBench's (testdata/sizebench/oracle).
    let sections = image.sections();
    let names: Vec<&[u8]> = sections.iter().map(|s| s.name).collect();
    assert_eq!(
        names,
        [
            &b".text"[..],
            b".rdata",
            b".data",
            b".pdata",
            b".gfids",
            b".rsrc",
            b".reloc"
        ]
    );
    let text = &sections[0];
    assert_eq!(text.index, 0);
    assert_eq!(
        (text.address, text.vm_size, text.file_size),
        (0x1000, 9270, 9728)
    );
    assert_eq!(text.raw_flags, 0x6000_0020);
    assert!(
        text.flags
            .contains(SectionFlags::CODE | SectionFlags::EXECUTE | SectionFlags::READ)
    );
    assert!(!text.flags.contains(SectionFlags::WRITE));
    let data_section = &sections[2];
    assert_eq!(
        (
            data_section.address,
            data_section.vm_size,
            data_section.file_size
        ),
        (0x6000, 1768, 512)
    );
    assert!(
        data_section
            .flags
            .contains(SectionFlags::WRITE | SectionFlags::DATA)
    );
    let reloc = &sections[6];
    assert_eq!((reloc.address, reloc.vm_size), (0xED000, 60));
    assert!(reloc.flags.contains(SectionFlags::NOT_LOADED));

    // Sections are laid out in the file in order.
    for pair in sections.windows(2) {
        assert!(pair[0].file_offset + pair[0].file_size <= pair[1].file_offset);
        assert!(pair[0].end().unwrap() <= pair[1].address);
    }
}

#[test]
fn debug_id_matches_pdb_reference() {
    let data = testdata("PEParser.Tests.Dllx64.dll");
    let image = AnyImage::parse(&data).unwrap();
    let ids = image.debug_ids();
    assert_eq!(ids.len(), 1);
    match ids[0] {
        DebugId::Pdb { age, path, .. } => {
            assert!(age >= 1);
            assert!(path.ends_with(b"PEParser.Tests.Dllx64.pdb"), "{path:?}");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn bytes_at() {
    let data = testdata("PEParser.Tests.Dllx64.dll");
    let image = AnyImage::parse(&data).unwrap();
    let text = image.sections()[0];
    let bytes = image.bytes_at(text.address, 16).unwrap();
    let offset = usize::try_from(text.file_offset).unwrap();
    assert_eq!(bytes, &data[offset..offset + 16]);
    // The headers are mapped at address 0.
    assert_eq!(image.bytes_at(0, 2), Some(&b"MZ"[..]));
    // The zero-fill tail of .data has no file bytes.
    let data_section = image.sections()[2];
    assert_eq!(
        image.bytes_at(data_section.address + data_section.file_size, 1),
        None
    );
    // Ranges must not run past their section's file data.
    assert_eq!(image.bytes_at(text.address, text.file_size + 1), None);
    // Out-of-range addresses and lengths.
    assert_eq!(image.bytes_at(u64::MAX, 1), None);
    assert_eq!(image.bytes_at(text.address, u64::MAX), None);
    assert_eq!(image.bytes_at(0x10_0000_0000, 1), None);
}

#[test]
fn architectures() {
    for (name, arch, pointer) in [
        ("PEParser.Tests.Dllx86.dll", Arch::X86, 4),
        ("PEParser.Tests.Dllarm32.dll", Arch::Arm, 4),
        ("PEParser.Tests.Dllx64.dll", Arch::X64, 8),
    ] {
        let data = testdata(name);
        let image = AnyImage::parse(&data).unwrap();
        assert_eq!(image.arch(), arch, "{name}");
        assert_eq!(image.arch().pointer_size(), Some(pointer), "{name}");
    }
}

#[test]
fn custom_alignment() {
    // Linked with /ALIGN:512 (and the default /FILEALIGN:512).
    let data = testdata("SizeBenchV2.AnalysisEngine.Tests.Dllx64CustomAlign.dll");
    let image = AnyImage::parse(&data).unwrap();
    assert_eq!(image.section_alignment(), Some(0x200));
    assert_eq!(image.file_alignment(), Some(0x200));
    let text = image.sections()[0];
    assert_eq!(
        (text.address, text.vm_size, text.file_size),
        (0x400, 6253, 6656)
    );
}

/// A COFF object with a `.text` section holding `code` and a `.bss`
/// section of `bss` bytes.
fn object(machine: u16, code: &[u8], bss: u32) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&machine.to_le_bytes());
    b.extend_from_slice(&2u16.to_le_bytes()); // sections
    b.extend_from_slice(&0u32.to_le_bytes()); // time stamp
    b.extend_from_slice(&0u32.to_le_bytes()); // symbol table
    b.extend_from_slice(&0u32.to_le_bytes()); // symbols
    b.extend_from_slice(&0u16.to_le_bytes()); // optional header size
    b.extend_from_slice(&0u16.to_le_bytes()); // characteristics
    let data_offset = 20 + 2 * 40;
    let section = |b: &mut Vec<u8>, name: &[u8; 8], size: u32, ptr: u32, flags: u32| {
        b.extend_from_slice(name);
        b.extend_from_slice(&[0; 8]); // virtual size, address
        b.extend_from_slice(&size.to_le_bytes());
        b.extend_from_slice(&ptr.to_le_bytes());
        b.extend_from_slice(&[0; 12]); // relocations, line numbers, counts
        b.extend_from_slice(&flags.to_le_bytes());
    };
    let code_len = u32::try_from(code.len()).unwrap();
    section(&mut b, b".text\0\0\0", code_len, data_offset, 0x6050_1020);
    section(&mut b, b".bss\0\0\0\0", bss, 0, 0xC030_0080);
    b.extend_from_slice(code);
    b
}

#[test]
fn coff_object() {
    let data = object(0x8664, &[0xC3], 64);
    let image = AnyImage::parse(&data).unwrap();
    assert_eq!(image.format(), Format::Coff);
    assert_eq!(image.kind(), FileType::Object);
    assert_eq!(image.arch(), Arch::X64);
    assert_eq!(image.image_base(), 0);
    assert_eq!(image.section_alignment(), None);
    assert_eq!(image.file_alignment(), None);
    assert!(image.debug_ids().is_empty());
    let sections = image.sections();
    assert_eq!(sections.len(), 2);
    assert_eq!(sections[0].name, b".text");
    // (Laid out as a linker would: from a page in, each section at its
    // alignment.)
    assert_eq!(
        (
            sections[0].address,
            sections[0].vm_size,
            sections[0].file_size
        ),
        (0x1000, 1, 1)
    );
    assert_eq!(sections[0].file_offset, 100);
    assert!(
        sections[0]
            .flags
            .contains(SectionFlags::COMDAT | SectionFlags::CODE)
    );
    assert_eq!(sections[1].name, b".bss");
    assert_eq!((sections[1].vm_size, sections[1].file_size), (64, 0));
    assert!(sections[1].address > 0x1000);
    assert!(sections[1].flags.contains(SectionFlags::ZERO_FILL));
    // Its bytes where it is laid out; none before, nor in zero-fill.
    assert_eq!(image.bytes_at(0x1000, 1), Some(&[0xC3][..]));
    assert_eq!(image.bytes_at(0, 1), None);
    assert_eq!(image.bytes_at(sections[1].address, 1), None);
}

#[test]
fn rejects_unknown_formats() {
    assert_eq!(AnyImage::parse(b"").unwrap_err().kind, ErrorKind::Truncated);
    assert_eq!(
        AnyImage::parse(b"M").unwrap_err().kind,
        ErrorKind::Truncated
    );
    // An ELF header, cut short.
    assert_eq!(
        AnyImage::parse(b"\x7FELF\x02\x01\x01").unwrap_err().kind,
        ErrorKind::Truncated
    );
    assert_eq!(
        AnyImage::parse(&[0; 64]).unwrap_err().kind,
        ErrorKind::BadMagic
    );
    assert_eq!(
        AnyImage::parse(&[0x34, 0x12, 0, 0]).unwrap_err().kind,
        ErrorKind::BadMagic
    );
}

#[test]
fn truncated_inputs_are_errors_not_panics() {
    let data = testdata("PEParser.Tests.Dllx64.dll");
    // Every prefix of the headers, and of a COFF object, fails cleanly or
    // parses; nothing panics.
    for len in 0..0x400 {
        let _ = AnyImage::parse(&data[..len]).map(|i| (i.sections().len(), i.debug_ids()));
    }
    let obj = object(0x14C, &[0x90; 8], 0);
    for len in 0..obj.len() {
        let _ = AnyImage::parse(&obj[..len]).map(|i| i.sections().len());
    }
    // A header that claims many sections, cut short.
    let mut short = obj.clone();
    short[2..4].copy_from_slice(&0xFFFEu16.to_le_bytes());
    assert!(AnyImage::parse(&short).is_err());
}

#[test]
fn corrupted_images_do_not_panic() {
    let data = testdata("PEParser.Tests.Dllx64.dll");
    // Flip each byte of the headers in turn; every accessor must survive.
    let headers = 0x400.min(data.len());
    let mut copy = data.clone();
    for i in 0..headers {
        for value in [0x00, 0xFF, copy[i] ^ 0x80] {
            let original = copy[i];
            copy[i] = value;
            if let Ok(image) = AnyImage::parse(&copy) {
                for s in image.sections() {
                    let _ = image.bytes_at(s.address, s.file_size.min(64));
                }
                let _ = image.debug_ids();
                let _ = (image.arch(), image.image_base(), image.section_alignment());
            }
            copy[i] = original;
        }
    }
}

fn fixture(path: &str) -> Vec<u8> {
    let path = format!("{}/../../../testdata/{path}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// Every format's own symbols alike: code or data by their sections where
/// the format doesn't say, sized to the next symbol where it records no
/// size, and WebAssembly's exports global.
#[test]
fn symbols_of_every_format() {
    use turbonop_image::{SymbolKind, SymbolSource};
    // Mach-O: no kinds or sizes of its own.
    let data = fixture("linkopts/macho-plain");
    let image = AnyImage::parse(&data).unwrap();
    let syms = image.symbols();
    let by = |name: &[u8]| syms.iter().find(|s| s.name == name).unwrap();
    let add = by(b"_add_a");
    assert_eq!(add.kind, SymbolKind::Function);
    assert!(!add.size_recorded);
    assert_eq!(add.size, Some(by(b"_add_b").address - add.address));
    assert_eq!(by(b"_table1").kind, SymbolKind::Data);
    // PE: its exports, by their sections.
    let data = fixture("xref/xref-x64.exe");
    let image = AnyImage::parse(&data).unwrap();
    let syms = image.symbols();
    let e = syms.iter().find(|s| s.name == b"exported_twice").unwrap();
    assert_eq!(
        (e.kind, e.source),
        (SymbolKind::Function, SymbolSource::Exported)
    );
    assert!(e.size.is_some_and(|n| n > 0));
    // ELF: as its symbol table records them.
    let data = fixture("linkopts/funcs-plain");
    let image = AnyImage::parse(&data).unwrap();
    let syms = image.symbols();
    let add = syms.iter().find(|s| s.name == b"add_a").unwrap();
    assert!(add.size_recorded && add.kind == SymbolKind::Function);
    // WebAssembly: exported functions are global, by their export names
    // too.
    let data = fixture("wasm/module.wasm");
    let image = AnyImage::parse(&data).unwrap();
    let syms = image.symbols();
    assert!(
        syms.iter().any(|s| s.global
            && s.source == SymbolSource::Exported
            && s.kind == SymbolKind::Function),
        "{syms:?}"
    );
}

/// Separate debug files (objcopy --only-keep-debug's) are debug files,
/// as a dSYM's DWARF file is: an ELF image's, and a MinGW PE image's;
/// their images are linked.
#[test]
fn debug_files() {
    for (file, kind) in [
        ("elf/program-split.debug", FileType::Debug),
        ("mingw/program.debug", FileType::Debug),
        ("mingw/program.exe", FileType::Linked),
        ("mingw/program-stripped.exe", FileType::Linked),
        ("linkopts/funcs-plain", FileType::Linked),
    ] {
        let data = fixture(file);
        assert_eq!(AnyImage::parse(&data).unwrap().kind(), kind, "{file}");
    }
}

/// A WebAssembly module's data (testdata/wasm/data.wasm, from
/// tools/wasm/data.c): each active segment a section in linear memory, at
/// `WASM_MEMORY`, named as the `name` section names it (`.rodata`
/// read-only), its bytes there; exported globals' addresses, data symbols;
/// and addresses shown, and pointers' bases, as linear memory's.
#[test]
fn wasm_data_in_linear_memory() {
    use turbonop_image::{SymbolKind, SymbolSource, WASM_MEMORY};
    let data = fixture("wasm/data.wasm");
    let image = AnyImage::parse(&data).unwrap();
    let sections = image.sections();
    let segment = |name: &[u8]| {
        sections
            .iter()
            .find(|s| s.name == name && s.address >= WASM_MEMORY)
            .unwrap_or_else(|| panic!("{}", String::from_utf8_lossy(name)))
    };
    let rodata = segment(b".rodata");
    assert_eq!(
        (rodata.address, rodata.vm_size),
        (WASM_MEMORY + 0x10000, 0xb9)
    );
    assert!(!rodata.flags.contains(SectionFlags::WRITE));
    assert!(rodata.flags.contains(SectionFlags::DATA));
    let rw = segment(b".data");
    assert_eq!((rw.address, rw.vm_size), (WASM_MEMORY + 0x100bc, 4));
    assert!(rw.flags.contains(SectionFlags::WRITE));
    // (Code still at its section's offsets.)
    assert!(
        sections
            .iter()
            .any(|s| s.flags.contains(SectionFlags::CODE) && s.address == 0)
    );
    // primes[0..2] = {2, 3}; counter = 42.
    assert_eq!(
        image.bytes_at(WASM_MEMORY + 0x10000, 8),
        Some(&[2, 0, 0, 0, 3, 0, 0, 0][..])
    );
    assert_eq!(
        image.bytes_at(WASM_MEMORY + 0x100bc, 4),
        Some(&[42, 0, 0, 0][..])
    );
    // (Past a segment's end, or between segments: none.)
    assert_eq!(image.bytes_at(WASM_MEMORY + 0x100bc, 5), None);
    assert_eq!(image.bytes_at(WASM_MEMORY + 0x20000, 1), None);
    let syms = image.symbols();
    let counter = syms.iter().find(|s| s.name == b"counter").unwrap();
    assert_eq!(
        (counter.address, counter.kind, counter.source),
        (
            WASM_MEMORY + 0x100bc,
            SymbolKind::Data,
            SymbolSource::Exported
        )
    );
    assert_eq!(image.shown_address(WASM_MEMORY + 0x100bc), 0x100bc);
    assert_eq!(image.shown_address(0x40), 0x40);
    assert_eq!(
        0x100bc_u64.wrapping_sub(image.pointer_base()),
        counter.address
    );
}

#[test]
fn macho_object_sections_name_their_segments() {
    use turbonop_image::ImageView;
    let data = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../testdata/llvm-bitcode/embed-macho.o"),
    )
    .unwrap();
    let image = AnyImage::parse(&data).unwrap();
    assert_eq!(image.kind(), FileType::Object);
    // (An object's one segment is unnamed; its sections say theirs.)
    assert!(image.sections().iter().all(|s| !s.segment.is_empty()));
}

/// Bitcode's symbols are those llvm-nm lists: a function's or variable's
/// name, and whether other modules see it.
#[test]
fn bitcode_symbols_are_llvm_nms() {
    use turbonop_image::ImageView;
    let read = |name: &str| {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        std::fs::read(dir.join("../../../testdata/llvm-bitcode").join(name)).unwrap()
    };
    for (name, prefix) in [
        ("kinds.bc", ""),
        ("kinds-thin.bc", ""),
        ("shapes-linux.bc", ""),
        ("shapes-windows.bc", ""),
        ("every.bc", ""),
        ("embed-darwin.bc", "_"),
    ] {
        let data = read(name);
        let nm = String::from_utf8(read(&format!("{name}.nm.txt"))).unwrap();
        let theirs: std::collections::BTreeMap<&str, bool> = nm
            .lines()
            .filter_map(|l| l.split_once(' '))
            // (Undefined; and what assembly defines, which no part of the
            // module but the text does.)
            .filter(|(kind, name)| !matches!(*kind, "U" | "w") && *name != "module_asm_symbol")
            .map(|(kind, name)| {
                let is_global = kind.starts_with(|c: char| c.is_ascii_uppercase());
                (name.strip_prefix(prefix).unwrap(), is_global)
            })
            .collect();
        let image = AnyImage::parse(&data).unwrap();
        assert_eq!(image.kind(), FileType::Object);
        let symbols = image.symbols();
        for s in &symbols {
            let end = s.address + s.size.unwrap();
            assert!(end > s.address && end <= data.len() as u64);
        }
        let mine: std::collections::BTreeMap<&str, bool> = symbols
            .iter()
            .map(|s| (std::str::from_utf8(s.name).unwrap(), s.global))
            .collect();
        for (symbol, is_global) in &theirs {
            assert_eq!(mine.get(symbol), Some(is_global), "{name}: {symbol}");
        }
        // (llvm-nm lists no private symbols, no `llvm.` ones, and what is
        // `available_externally` as undefined.)
        for (symbol, is_global) in &mine {
            let is_listed = theirs.contains_key(symbol);
            assert!(
                is_listed || !is_global || symbol.starts_with("llvm.") || nm.contains(symbol),
                "{name}: {symbol}"
            );
        }
        let sections = image.sections();
        let all: u64 = sections.iter().map(|s| s.file_size).sum();
        assert_eq!(all, data.len() as u64, "{name}");
    }
}

/// A `/bigobj` object is read as the regular one of the same source is.
#[test]
fn a_bigobj_object() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../testdata/coff/");
    let read = |name: &str| std::fs::read(format!("{dir}{name}")).unwrap();
    let (regular, big) = (read("objects.obj"), read("objects-big.obj"));
    let (regular, big) = (AnyImage::parse(&regular), AnyImage::parse(&big));
    let (regular, big) = (regular.unwrap(), big.unwrap());
    assert!(big.coff_object().unwrap().is_bigobj());
    assert_eq!((big.format(), big.kind()), (Format::Coff, FileType::Object));
    assert_eq!(big.arch(), Arch::X64);
    let functions = |image: &AnyImage<'_>| {
        let mut names: Vec<Vec<u8>> = image
            .symbols()
            .iter()
            .filter(|s| s.kind == turbonop_image::SymbolKind::Function)
            .map(|s| s.name.to_vec())
            .collect();
        names.sort_unstable();
        names
    };
    assert!(!functions(&big).is_empty());
    assert_eq!(functions(&big), functions(&regular));
}

/// A static library's objects are laid out one after another: what each has
/// by itself, the library has, moved by its base.
#[test]
fn a_static_library_is_its_objects() {
    for (file, format, objects, others) in [
        ("coff/objects.lib", Format::Coff, 2, 0),
        ("elf/program.a", Format::Elf, 1, 1),
        ("macho/libprogram-arm64.a", Format::MachO, 2, 0),
        ("macho/libprogram-universal.a", Format::MachO, 2, 0),
    ] {
        let data = fixture(file);
        let image = AnyImage::parse(&data).unwrap();
        assert_eq!((image.format(), image.kind()), (format, FileType::Object));
        let library = image.static_library().unwrap();
        assert_eq!(library.members().len(), objects, "{file}");
        // (One for another instruction set is said to be.)
        assert_eq!(library.unread().len(), others, "{file}");
        assert!(library.unread().iter().all(|u| u.other.is_some()));
        let mut sections = image.sections().iter();
        let mut symbols = image.symbols().into_iter();
        let mut end = 0;
        for (i, m) in library.members().iter().enumerate() {
            assert!(m.base >= end && m.base > 0, "{file}");
            end = m.base + m.image.extent().unwrap().1;
            for own in m.image.sections() {
                let there = sections.next().unwrap();
                assert_eq!(there.name, own.name);
                assert_eq!(there.address, m.in_library(own.address));
                assert_eq!(image.section_data(there), m.image.section_data(own));
                if !m.image.is_laid_out(own) || own.file_size == 0 {
                    continue;
                }
                assert!(image.is_laid_out(there));
                assert_eq!(library.member_at(there.address), Some(i));
                let len = own.file_size.min(own.vm_size);
                let bytes = image.bytes_at(there.address, len).unwrap();
                assert_eq!(Some(bytes), m.image.bytes_at(own.address, len));
                let offset = image.address_to_offset(there.address);
                assert_eq!(offset, Some(there.file_offset), "{file}");
            }
            for own in m.image.symbols() {
                let there = symbols.next().unwrap();
                assert_eq!(there.name, own.name);
                assert_eq!(there.address, m.in_library(own.address));
            }
        }
        assert!(sections.next().is_none() && symbols.next().is_none());
        assert_eq!(image.extent(), Some((0, end)));
    }
}

/// A library of nothing that is an object (an import library's) is said to
/// be one; one within another, or in a universal file in one, isn't read,
/// however deep they go.
#[test]
fn a_library_without_objects() {
    let data = fixture("coff/archives/def-exports.lib");
    let imports = AnyImage::parse(&data);
    // (Its descriptors are objects.)
    assert!(imports.unwrap().static_library().unwrap().unread().len() > 1);
    let mut nested = b"!<arch>\n".to_vec();
    for _ in 0..3 {
        let mut outer = b"!<arch>\n".to_vec();
        let header = format!("{:<48}{:<10}`\n", "inner/", nested.len());
        outer.extend_from_slice(header.as_bytes());
        outer.extend_from_slice(&nested);
        nested = outer;
        let error = AnyImage::parse(&nested).unwrap_err();
        assert_eq!(error.what, turbonop_image::STATIC_LIBRARY);
    }
}

/// An object's symbols are where its sections are laid out, whichever its
/// format, and a Mach-O object's first section, at 0, is one of them.
#[test]
fn an_objects_symbols_are_in_its_sections() {
    for file in [
        "coff/objects.obj",
        "elf/program-x86_64-linux-gnu.o",
        "elf/program-riscv64-linux-gnu.o",
        "elf/program-thumb-linux-gnueabihf.o",
        "four-formats/waste-count.macho.o",
    ] {
        let data = fixture(file);
        let image = AnyImage::parse(&data).unwrap();
        let symbols = image.symbols();
        assert!(symbols.len() > 3, "{file}");
        let mut functions = 0;
        for s in &symbols {
            let within = |x: &&turbonop_image::Section<'_>| {
                image.is_laid_out(x) && s.address >= x.address && s.address <= x.address + x.vm_size
            };
            let mut sections = image.sections().iter().filter(within);
            let name = String::from_utf8_lossy(s.name);
            if s.kind == turbonop_image::SymbolKind::Function {
                assert!(
                    sections.any(|x| x.flags.contains(SectionFlags::CODE)),
                    "{file}: {name} at {:#x}",
                    s.address
                );
                functions += 1;
            } else {
                assert!(sections.next().is_some(), "{file}: {name}");
            }
        }
        assert!(functions > 1, "{file}");
    }
}

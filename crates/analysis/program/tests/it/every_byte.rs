//! What `size` says of every byte of the fixtures: each is charged once,
//! whatever the format and the source, and to the object the linker's map
//! says it is from.

use std::path::{Path, PathBuf};

use turbonop_program::maps::{Counting, Files, maps_of};
use turbonop_size::rangemap::RangeMap;
use turbonop_size::sources::{Maps, Source};

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata")
        .join(name)
}

/// That `map` labels each byte `base` labels, and nothing else (a range map's
/// ranges never overlap, so then it labels each once).
fn assert_labels_all(map: &RangeMap, base: &RangeMap, what: &str) {
    assert_eq!(map.total(), base.total(), "{what}");
    for b in base.iter() {
        assert!(map.covers(b.start, b.end), "{what}: {b:x?}");
    }
}

fn check(path: &Path, maps: &Maps) {
    let len = std::fs::metadata(path).unwrap().len();
    let name = path.display();
    assert_eq!(maps.file_size, len, "{name}");
    assert_eq!(maps.base.file.total(), len, "{name}");
    assert!(maps.base.file.covers(0, len), "{name}");
    for (k, (source, _)) in maps.sources.iter().enumerate() {
        for vm in [false, true] {
            let base = if vm { &maps.base.vm } else { &maps.base.file };
            let what = format!("{name} {} vm={vm}", source.name());
            assert_labels_all(&maps.counted(k, vm), base, &what);
        }
        // The first bytes are the file's header's, and no one's code: not a
        // dropped function's either, which DWARF puts at address 0. (ELF,
        // Mach-O, and WebAssembly, whose reports absorb padding.)
        if maps.absorb_padding && matches!(source, Source::CompileUnits | Source::Inlines) {
            let counted = maps.counted(k, false);
            if let Some(e) = counted.get(0) {
                let label = maps.labels.name(e.label);
                assert!(label.starts_with('['), "{name} {}: {label}", source.name());
            }
        }
    }
}

/// Every byte of a file, and of the memory it is loaded to, is charged
/// exactly once by every source: the totals are the file's and the image's.
#[test]
fn every_byte_is_charged_once() {
    let (mut read, mut all) = (0, 0);
    for folder in [
        "elf",
        "macho",
        "wasm",
        "four-formats",
        "sizebench/bin",
        "coff",
        "rust",
        "mingw",
        "clr",
        "arm32",
        "dex",
        "java",
        "java/main/fixture",
        "llvm-bitcode",
    ] {
        let mut paths: Vec<PathBuf> = std::fs::read_dir(testdata(folder))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.is_file())
            .collect();
        paths.sort();
        let mut here = 0;
        for path in paths {
            // (Listings, debug files, and sources are here too; and an image
            // may have no debug information for the sources that need it.)
            let files = Files::of(&path);
            let slice = Default::default();
            let maps = maps_of(&files, Source::ALL, Counting::default(), slice);
            all += usize::from(maps.is_ok());
            let maps =
                maps.or_else(|_| maps_of(&files, &[Source::Sections], Counting::default(), slice));
            if let Ok(maps) = maps {
                check(&path, &maps);
                here += 1;
            }
        }
        assert!(here > 0, "{folder}");
        read += here;
    }
    assert!(read > 150 && all > 150, "{read}, {all} by every source");
}

/// Where lld says each object's bytes are: (address, end, object's file).
/// What the linker makes itself is left out.
fn elf_link_map(text: &str) -> Vec<(u64, u64, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        // (Address, load address, size, alignment, then `file.o:(section)`.)
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [address, _, size, _, input] = fields[..] else {
            continue;
        };
        // (Sections that aren't loaded have offsets for addresses.)
        let Some((object, section)) = input.split_once(":(") else {
            continue;
        };
        if section.starts_with(".debug_") {
            continue;
        }
        let (Ok(at), Ok(size)) = (
            u64::from_str_radix(address, 16),
            u64::from_str_radix(size, 16),
        ) else {
            continue;
        };
        if at > 0 && !object.starts_with('<') {
            out.push((at, at + size, object.to_string()));
        }
    }
    out
}

/// The same of ld64.lld's map.
fn macho_link_map(text: &str) -> Vec<(u64, u64, String)> {
    let mut objects = Vec::new();
    let mut out = Vec::new();
    for line in text.lines() {
        let number = |s: &str| u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok();
        if let Some((_, rest)) = line.split_once('\t') {
            if let Some((size, rest)) = rest.split_once('\t')
                && let Some((file, _)) = rest.strip_prefix('[').and_then(|r| r.split_once(']'))
                && let (Some(at), Some(size)) =
                    (line.split('\t').next().and_then(number), number(size))
                && let Ok(file) = file.trim().parse::<usize>()
            {
                out.push((at, at + size, file));
            }
        } else if let Some((_, name)) = line.strip_prefix('[').and_then(|l| l.split_once("] ")) {
            objects.push(name.to_string());
        }
    }
    out.into_iter()
        .filter(|&(_, _, file)| file > 0)
        .map(|(at, end, file)| (at, end, objects[file].clone()))
        .collect()
}

/// `compileunits` against the linker's own map: no byte is given to a unit
/// whose object it isn't from, and nearly every byte is given to its unit.
/// (Bloaty gives shop.cpp shapes.cpp's vtables, 104 bytes.)
#[test]
fn compile_units_are_the_linkers_objects() {
    type Read = fn(&str) -> Vec<(u64, u64, String)>;
    let cases = [
        ("shop.elf", elf_link_map as Read, 8),
        ("shop.macho", macho_link_map as Read, 144),
    ];
    for (name, read, may_miss) in cases {
        let path = testdata(&format!("four-formats/{name}"));
        let text = std::fs::read_to_string(testdata(&format!("four-formats/{name}.map.txt")));
        let truth = read(&text.unwrap());
        let dwarf = testdata("four-formats/shop.macho.dwarf");
        let files = Files {
            debug_file: name.ends_with("macho").then_some(dwarf.as_path()),
            ..Files::of(&path)
        };
        let maps = maps_of(
            &files,
            &[Source::CompileUnits],
            Counting::default(),
            Default::default(),
        )
        .unwrap();
        let units = maps.counted(0, true);
        let (mut right, mut missed) = (0, 0);
        for (start, end, object) in truth {
            let unit = if object.contains("shapes") {
                "shapes.cpp"
            } else {
                "shop.cpp"
            };
            for e in units.overlapping(start, end) {
                let size = e.end.min(end) - e.start.max(start);
                let label = maps.labels.name(e.label);
                if label.starts_with('[') {
                    missed += size;
                } else {
                    assert_eq!(label, unit, "{name} {start:#x} of {object}");
                    right += size;
                }
            }
        }
        assert!(right > 7_500, "{name}: {right}");
        assert!(missed <= may_miss, "{name}: {missed} bytes of no unit");
    }
}

/// Each function's exception data is the object's that GNU ld's map says it
/// is from, in the program's model and in `compileunits`: all of it but what
/// functions share (`.eh_frame`'s two CIEs, 56 bytes).
#[test]
fn exception_data_is_the_linkers_objects() {
    let path = testdata("linkopts/gnu-bfd-eh");
    let text = std::fs::read_to_string(testdata("linkopts/gnu-bfd-eh.map")).unwrap();
    let link = turbonop_linkmap::unix::parse(&text).unwrap();
    let opened = turbonop_program::Opened::open(&path, None).unwrap();
    let program = opened.program().unwrap();
    let model = program.model().unwrap();
    let maps = maps_of(
        &Files::of(&path),
        &[Source::CompileUnits],
        Counting::default(),
        Default::default(),
    )
    .unwrap();
    let units = maps.counted(0, true);
    // The object that the map has `address` from.
    let object = |address: u64| {
        let at = |p: &&turbonop_linkmap::unix::Piece| {
            p.address <= address && address < p.address + p.size
        };
        link.files[link.pieces.iter().find(at).unwrap().file].clone()
    };
    let named = |name: &str| {
        let is = |s: &turbonop_program_model::Section| s.name == name;
        u32::try_from(model.sections.iter().position(is).unwrap()).unwrap()
    };
    // Each compiland's object, by its code.
    let code = named(".text");
    let of_code: Vec<(u32, String)> = model
        .pieces
        .iter()
        .filter(|p| p.section == code)
        .map(|p| (p.compiland, object(p.range.addr)))
        .collect();
    for (section, size) in [(".eh_frame", 0x158 - 56), (".gcc_except_table", 0x18)] {
        let section = named(section);
        let mut found = 0;
        for p in model.pieces.iter().filter(|p| p.section == section) {
            let from = object(p.range.addr);
            assert_eq!(object(p.range.end() - 1), from);
            let own = of_code.iter().filter(|c| c.0 == p.compiland);
            assert!(own.clone().count() > 0 && own.clone().all(|c| c.1 == from));
            let unit = units.get(p.range.addr).unwrap();
            assert!(unit.end >= p.range.end());
            let compiland = &model.compilands[p.compiland as usize];
            assert_eq!(maps.labels.name(unit.label), compiland.name);
            found += p.range.len;
        }
        assert_eq!(found, size);
    }
}

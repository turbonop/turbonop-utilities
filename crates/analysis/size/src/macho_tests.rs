//! The Mach-O sources on the fixtures in testdata/macho: every source
//! labels every byte the base does, and segments, sections, link-edit
//! tables, symbols, and architectures get what the file says they span.

use std::path::PathBuf;
use turbonop_hash::Map as HashMap;

use super::*;
use crate::rangemap::sweep;
use crate::sources::UNMAPPED;
use turbonop_archive::{Archive, MemberKind};

fn fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata/macho")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

const FILES: &[&str] = &[
    "program-arm64",
    "program-x86_64",
    "program-arm64.o",
    "program-x86_64.o",
    "libsecond-arm64.dylib",
    "libsecond-x86_64.dylib",
    "program-universal",
    "libprogram-arm64.a",
    "libprogram-x86_64.a",
    "libprogram-universal.a",
    "refs-x86_64",
    "refs-arm64",
];

const SOURCES: &[Source] = &[
    Source::Segments,
    Source::Sections,
    Source::Symbols,
    Source::FullSymbols,
    Source::Archs,
    Source::InputFiles,
    Source::CompileUnits,
];

fn totals(maps: &Maps, k: usize) -> (HashMap<String, u64>, HashMap<String, u64>) {
    let map = &maps.sources[k].1;
    let mut out = (HashMap::default(), HashMap::default());
    for (domain, base, m) in [
        (&mut out.0, &maps.base.vm, &map.vm),
        (&mut out.1, &maps.base.file, &map.file),
    ] {
        sweep(&[base, m], |s, e, labels| {
            let name = labels[1]
                .map_or("<none>", |l| maps.labels.name(l))
                .to_string();
            *domain.entry(name).or_default() += e - s;
        });
    }
    out
}

fn get(t: &HashMap<String, u64>, k: &str) -> u64 {
    t.get(k).copied().unwrap_or(0)
}

#[test]
fn every_source_labels_every_byte() {
    for f in FILES {
        let data = fixture(f);
        assert!(is_macho_input(&data), "{f}");
        let maps = maps(&data, f, SOURCES).unwrap();
        assert_eq!(maps.base.file.total(), data.len() as u64, "{f}");
        for (k, (source, _)) in maps.sources.iter().enumerate() {
            let (vm, file) = totals(&maps, k);
            assert_eq!(get(&vm, "<none>"), 0, "{f} {source:?}");
            assert_eq!(get(&file, "<none>"), 0, "{f} {source:?}");
            assert_eq!(
                file.values().sum::<u64>(),
                data.len() as u64,
                "{f} {source:?}"
            );
        }
    }
    assert!(!is_macho_input(b"\x7fELF\x02\x01\x01\0"));
    assert!(maps(b"\xcf\xfa\xed\xfe", "x", &[Source::Sections]).is_err());
}

#[test]
fn segments_sections_and_tables() {
    for f in ["program-arm64", "program-x86_64", "libsecond-arm64.dylib"] {
        let data = fixture(f);
        let m = MachO::parse(&data).unwrap();
        let maps = maps(&data, f, &[Source::Segments, Source::Sections]).unwrap();
        let (seg_vm, seg_file) = totals(&maps, 0);
        for s in m.segments() {
            let name = String::from_utf8_lossy(s.name).into_owned();
            if s.maxprot == vm_protection::VM_PROT_NONE {
                assert_eq!(get(&seg_vm, &name), 0, "{f} {name}");
                continue;
            }
            assert_eq!(get(&seg_vm, &name), s.vmsize, "{f} {name}");
            assert_eq!(get(&seg_file, &name), s.filesize, "{f} {name}");
        }
        // The headers are in __TEXT, all of them.
        assert_eq!(get(&seg_file, MACHO_HEADERS), 0, "{f}");
        let (sec_vm, sec_file) = totals(&maps, 1);
        for s in m.sections() {
            let name = format!(
                "{},{}",
                String::from_utf8_lossy(s.segname),
                String::from_utf8_lossy(s.sectname)
            );
            assert_eq!(get(&sec_vm, &name), s.size, "{f} {name}");
            assert_eq!(get(&sec_file, &name), s.file_size(), "{f} {name}");
        }
        let st = m.symtab().unwrap();
        assert_eq!(
            get(&sec_file, "Symbol Table"),
            u64::from(st.nsyms) * 16,
            "{f}"
        );
        assert_eq!(get(&sec_file, "String Table"), u64::from(st.strsize), "{f}");
        let cmds: u64 = m.load_commands().iter().map(|c| u64::from(c.size)).sum();
        assert_eq!(get(&sec_file, MACHO_HEADERS), m.header().size + cmds, "{f}");
        for c in m.load_commands() {
            let name = match c.cmd {
                LoadCommandType::CODE_SIGNATURE => "Code Signature",
                LoadCommandType::FUNCTION_STARTS => "Function Start Addresses",
                LoadCommandType::DYLD_CHAINED_FIXUPS => "Chained Fixups",
                LoadCommandType::DYLD_EXPORTS_TRIE => "Exports Trie",
                _ => continue,
            };
            let (_, size) = m.linkedit_data(c).unwrap();
            assert_eq!(get(&sec_file, name), u64::from(size), "{f} {name}");
        }
    }
}

#[test]
fn symbols_run_to_the_next() {
    let data = fixture("program-arm64");
    let m = MachO::parse(&data).unwrap();
    let maps = maps(&data, "p", &[Source::Symbols, Source::RawSymbols]).unwrap();
    let (vm, file) = totals(&maps, 0);
    let syms: Vec<_> = m
        .symbols()
        .into_iter()
        .filter(|s| !s.is_stab() && s.n_value != 0)
        .collect();
    let compute = syms.iter().find(|s| s.name == b"_compute").unwrap();
    let next = syms
        .iter()
        .map(|s| s.n_value)
        .filter(|&a| a > compute.n_value)
        .min()
        .unwrap();
    // Its code, its symbol table entry, and its name (in __LINKEDIT,
    // which is mapped: memory too).
    let tables = 16 + b"_compute\0".len() as u64;
    assert_eq!(get(&vm, "_compute"), next - compute.n_value + tables);
    assert_eq!(get(&file, "_compute"), next - compute.n_value + tables);
    // The 4 KiB zero-fill buffer: memory only, plus its table entries.
    assert!(get(&vm, "_buffer") >= 4096);
    let (raw, _) = totals(&maps, 1);
    assert_eq!(raw.get("_compute"), vm.get("_compute"));
}

#[test]
fn universal_files_by_arch() {
    let data = fixture("program-universal");
    let archs = turbonop_macho::fat_archs(&data).unwrap();
    let maps = maps(&data, "u", &[Source::Archs, Source::Segments]).unwrap();
    let (_, file) = totals(&maps, 0);
    for (a, name) in archs.iter().zip(["x86_64", "arm64"]) {
        assert_eq!(get(&file, name), a.size, "{name}");
    }
    // Thin files are one architecture.
    let thin = fixture("program-x86_64");
    let maps = super::maps(&thin, "t", &[Source::Archs]).unwrap();
    let (_, file) = totals(&maps, 0);
    assert_eq!(get(&file, "x86_64"), thin.len() as u64);
}

/// Each image of a universal file is charged as if it were alone, whichever
/// is at its own addresses (they are the same in both); around them there are
/// the header and what aligns them.
/// All of an image's memory is its architecture's, zero fill too: as an
/// ELF file's is.
#[test]
fn an_images_memory_is_its_architectures() {
    for (name, archs) in [
        ("program-arm64", &["arm64"][..]),
        ("program-universal", &["arm64", "x86_64"]),
        ("libprogram-universal.a", &["arm64", "x86_64"]),
    ] {
        let data = fixture(name);
        let maps = maps(&data, name, &[Source::Archs]).unwrap();
        let (memory, _) = totals(&maps, 0);
        let mut named: Vec<&str> = memory.keys().map(String::as_str).collect();
        named.sort_unstable();
        assert_eq!(named, archs, "{name}");
        assert_eq!(memory.values().sum::<u64>(), maps.base.vm.total(), "{name}");
    }
}

#[test]
fn universal_files_are_their_images() {
    let data = fixture("program-universal");
    let archs = turbonop_macho::fat_archs(&data).unwrap();
    assert_eq!(archs.len(), 2);
    let sources = [Source::Sections, Source::RawSymbols, Source::Segments];
    let none = Crates::default();
    for own in &archs {
        let slice = SliceChoice::Architecture(own.cputype, own.cpusubtype);
        let whole = maps_with_debug(&data, "u", &sources, None, &none, slice).unwrap();
        for k in 0..sources.len() {
            let (mut vm, mut file) = totals(&whole, k);
            for a in &archs {
                let image = &data[a.offset as usize..(a.offset + a.size) as usize];
                let alone = maps(image, "a", &sources).unwrap();
                let (alone_vm, alone_file) = totals(&alone, k);
                for (rest, part) in [(&mut vm, alone_vm), (&mut file, alone_file)] {
                    for (name, size) in part {
                        *rest.get_mut(&name).unwrap() -= size;
                    }
                }
                // At its own addresses.
                if a.offset == own.offset {
                    for e in alone.sources[k].1.vm.iter() {
                        let label = whole.sources[k].1.vm.get(e.start).map(|w| w.label);
                        let name = label.map(|l| whole.labels.name(l));
                        assert_eq!(name, Some(alone.labels.name(e.label)));
                    }
                }
            }
            vm.retain(|_, n| *n > 0);
            file.retain(|_, n| *n > 0);
            assert!(vm.is_empty(), "{k}: {vm:?}");
            let header = turbonop_macho::fat_header_size(&data);
            assert_eq!(file.remove(MACHO_HEADERS), Some(header), "{k}");
            let images: u64 = archs.iter().map(|a| a.size).sum();
            let between = data.len() as u64 - images - header;
            assert_eq!(file.remove(UNMAPPED), Some(between), "{k}");
            assert!(file.is_empty(), "{k}: {file:?}");
        }
    }
}

/// The members of a static library, as `llvm-ar tv` lists them.
fn ar_members(listing: &str) -> Vec<(String, u64)> {
    listing
        .lines()
        .map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f[f.len() - 1].to_string(), f[2].parse().unwrap())
        })
        .collect()
}

/// A static library: its members by name (each its own bytes, as llvm-ar
/// lists them), the archive's headers and symbol table, and the members'
/// sections and symbols as in the objects themselves.
#[test]
fn static_libraries() {
    let data = fixture("libprogram-arm64.a");
    assert!(is_macho_input(&data));
    let listing = String::from_utf8(fixture("libprogram-arm64.a.members.txt")).unwrap();
    let members = ar_members(&listing);
    assert_eq!(members.len(), 2);
    let sources = [Source::ArMembers, Source::Sections, Source::Symbols];
    let maps = maps(&data, "lib.a", &sources).unwrap();
    let (vm, file) = totals(&maps, 0);
    let ar = Archive::parse(&data).unwrap();
    let mut overhead = 8;
    let mut symdef = 0;
    for m in ar.members() {
        overhead +=
            m.data_offset - m.header_offset + (m.end() - m.data_offset - m.data.len() as u64);
        if m.kind == MemberKind::SymbolTable {
            symdef += m.data.len() as u64;
        }
    }
    for (name, size) in &members {
        assert_eq!(get(&file, name), *size, "{name}");
    }
    assert_eq!(get(&file, AR_HEADERS), overhead);
    // (All of it is the members': also the memory between their sections.)
    assert_eq!(get(&vm, "lib.a"), 0);
    assert_eq!(get(&file, "lib.a"), 0);
    assert!(symdef > 0);
    assert_eq!(get(&file, AR_SYMBOLS), symdef);
    assert_eq!(
        members.iter().map(|m| m.1).sum::<u64>() + overhead + symdef,
        data.len() as u64
    );

    // The program object's member has what the object alone has.
    let object = fixture("program-arm64.o");
    let alone = super::maps(&object, "o", &sources).unwrap();
    let m = MachO::parse(&object).unwrap();
    let text: u64 = m.sections().iter().map(|s| s.size).sum();
    assert!(get(&vm, "program-arm64.o") >= text);
    let (ar_sec_vm, _) = totals(&maps, 1);
    let (o_sec_vm, _) = totals(&alone, 1);
    for (name, size) in &o_sec_vm {
        if name.starts_with('[') {
            continue;
        }
        // The other member has some of the same sections.
        assert!(get(&ar_sec_vm, name) >= *size, "{name}");
    }
    let (ar_sym_vm, ar_sym_file) = totals(&maps, 2);
    let (o_sym_vm, o_sym_file) = totals(&alone, 2);
    for name in [
        "_compute",
        "_start",
        "__tlv_bootstrap",
        "_buffer",
        "_counter",
    ] {
        assert!(get(&o_sym_vm, name) > 0, "{name}");
        assert_eq!(get(&ar_sym_vm, name), get(&o_sym_vm, name), "{name}");
        assert_eq!(get(&ar_sym_file, name), get(&o_sym_file, name), "{name}");
    }
    // Neither DWARF source reads an archive's unrelocated objects.
    let maps = super::maps(&data, "lib.a", &[Source::CompileUnits]).unwrap();
    let (_, file) = totals(&maps, 0);
    assert!(
        file.keys()
            .all(|k| k.starts_with('[') || !k.ends_with(".c")),
        "{file:?}"
    );
}

/// A universal static library: each architecture's archive, and its
/// members.
#[test]
fn universal_static_libraries() {
    let data = fixture("libprogram-universal.a");
    let archs = turbonop_macho::fat_archs(&data).unwrap();
    let maps = maps(&data, "u.a", &[Source::Archs, Source::ArMembers]).unwrap();
    let (_, file) = totals(&maps, 0);
    let mut names: Vec<String> = Vec::new();
    for a in &archs {
        let name = a.cputype.arch_name(a.cpusubtype);
        assert_eq!(get(&file, &name), a.size, "{name}");
        names.push(name);
    }
    names.sort();
    assert_eq!(names, ["arm64", "x86_64"]);
    let (_, members) = totals(&maps, 1);
    for name in [
        "program-arm64.o",
        "second-arm64.o",
        "program-x86_64.o",
        "second-x86_64.o",
    ] {
        assert!(get(&members, name) > 0, "{name}");
    }
}

/// An object's first function is at address 0: it is a symbol all the
/// same (bloaty drops it), and it, not the assembler's `ltmp0` label at
/// the same address, gets the bytes.
#[test]
fn symbols_at_zero_in_objects() {
    let data = fixture("program-arm64.o");
    let m = MachO::parse(&data).unwrap();
    let first = m
        .symbols()
        .into_iter()
        .find(|s| s.is_section_defined() && !s.is_stab() && s.n_value == 0 && s.name[0] == b'_')
        .expect("a symbol at 0");
    let name = String::from_utf8_lossy(first.name).into_owned();
    let maps = maps(&data, "o", &[Source::RawSymbols]).unwrap();
    let (vm, _) = totals(&maps, 0);
    assert!(get(&vm, &name) > 0, "{name}");
    assert_eq!(get(&vm, "ltmp0"), 0);
}

/// Truncated and corrupted inputs give errors or maps, never panics.
#[test]
fn hostile_inputs() {
    for f in [
        "program-x86_64",
        "program-universal",
        "libprogram-universal.a",
    ] {
        let clean = fixture(f);
        let step = (clean.len() / 400).max(1);
        for n in (0..clean.len()).step_by(step) {
            let _ = maps(&clean[..n], f, SOURCES);
        }
        // Corrupt the headers and load commands thoroughly.
        for i in (0..1536.min(clean.len())).step_by(5) {
            for v in [0x00, 0xFF] {
                let mut d = clean.clone();
                d[i] = v;
                if let Ok(m) = maps(&d, f, SOURCES) {
                    assert!(m.base.file.covers(0, d.len() as u64));
                }
            }
        }
    }
}

/// `compileunits` from a dSYM's DWARF (matched by UUID, also within a
/// universal file), and from an object's own `__DWARF`.
#[test]
fn compile_units_from_debug_files() {
    let unit_at = |maps: &Maps, addr: u64| {
        maps.sources[0]
            .1
            .vm
            .get(addr)
            .map(|e| maps.labels.name(e.label).to_string())
    };
    for arch in ["arm64", "x86_64"] {
        let data = fixture(&format!("program-{arch}"));
        let dwarf = fixture(&format!("program-{arch}.dwarf"));
        let m = MachO::parse(&data).unwrap();
        let maps = maps_with_debug(
            &data,
            "p",
            &[Source::CompileUnits],
            Some(&dwarf),
            &Crates::default(),
            SliceChoice::default(),
        )
        .unwrap();
        for (sym, unit) in [
            ("_compute", "program.c"),
            ("_start", "program.c"),
            ("_counter", "program.c"),
            ("_second_sum", "second.c"),
            ("_second_table", "second.c"),
        ] {
            let s = m
                .symbols()
                .into_iter()
                .find(|s| s.name == sym.as_bytes() && !s.is_stab())
                .unwrap();
            let got = unit_at(&maps, s.n_value).unwrap_or_default();
            assert!(got.ends_with(unit), "{arch} {sym}: {got}");
        }
        // The DWARF is not in the file: none of its bytes are charged, and
        // every byte is still labeled.
        let (_, file) = totals(&maps, 0);
        assert_eq!(file.values().sum::<u64>(), data.len() as u64);
        // Without the debug file: only the fallbacks.
        let plain = maps_with_debug(
            &data,
            "p",
            &[Source::CompileUnits],
            None,
            &Crates::default(),
            SliceChoice::default(),
        )
        .unwrap();
        assert!(totals(&plain, 0).0.keys().all(|k| k.starts_with('[')));
        // Another image's debug information is not used.
        let other = fixture(if arch == "arm64" {
            "program-x86_64.dwarf"
        } else {
            "program-arm64.dwarf"
        });
        let wrong = maps_with_debug(
            &data,
            "p",
            &[Source::CompileUnits],
            Some(&other),
            &Crates::default(),
            SliceChoice::default(),
        )
        .unwrap();
        assert!(
            totals(&wrong, 0).0.keys().all(|k| k.starts_with('[')),
            "{arch}"
        );
    }
    // A universal file: each slice finds its own DWARF in a universal
    // debug file... or the one thin file that matches.
    let fat = fixture("program-universal");
    let dwarf = fixture("program-arm64.dwarf");
    let maps = maps_with_debug(
        &fat,
        "u",
        &[Source::CompileUnits],
        Some(&dwarf),
        &Crates::default(),
        SliceChoice::default(),
    )
    .unwrap();
    assert!(totals(&maps, 0).0.contains_key("program.c"));
    // An object's own DWARF: its code and its debug sections, to the unit.
    let data = fixture("program-x86_64.o");
    let m = MachO::parse(&data).unwrap();
    let maps = super::maps(&data, "o", &[Source::CompileUnits]).unwrap();
    let compute = m
        .symbols()
        .into_iter()
        .find(|s| s.name == b"_compute")
        .unwrap();
    assert_eq!(
        unit_at(&maps, compute.n_value).as_deref(),
        Some("program.c")
    );
    let (_, file) = totals(&maps, 0);
    assert_eq!(get(&file, "[__DWARF,__debug_info]"), 0);
    assert!(get(&file, "program.c") > 1000);
}

/// A symbol's table entry and name are the compile unit's that has the
/// symbol's address. A table that the debug information doesn't place is no
/// unit's, though one's code refers to it: any object may define it.
#[test]
fn compile_units_have_their_symbols_entries() {
    let data = fixture("../four-formats/shop.macho");
    let mut dwarf = fixture("../four-formats/shop.macho.dwarf");
    let m = MachO::parse(&data).unwrap();
    // (Debug information that doesn't say where this table is.)
    let name = b"__ZN4shop11price_tableE";
    let prices = m.symbols().iter().find(|s| s.name == name).unwrap().n_value;
    let places: Vec<usize> = dwarf
        .windows(8)
        .enumerate()
        .filter(|(_, w)| *w == prices.to_le_bytes())
        .map(|(at, _)| at)
        .collect();
    assert!(!places.is_empty());
    for at in places {
        dwarf[at..at + 8].fill(0);
    }
    let maps = maps_with_debug(
        &data,
        "s",
        &[Source::CompileUnits],
        Some(&dwarf),
        &Crates::default(),
        SliceChoice::default(),
    )
    .unwrap();
    let map = &maps.sources[0].1;
    let table = m.symtab().unwrap();
    let of_prices = map.vm.get(prices).map(|e| maps.labels.name(e.label));
    assert_eq!(of_prices, Some("[__TEXT,__const]"));
    let mut with_unit = 0;
    for s in m.symbols().iter().filter(|s| is_defined(s)) {
        let owner = map.vm.get(s.n_value).map(|e| maps.labels.name(e.label));
        if owner.is_none_or(|o| o.starts_with('[')) {
            continue;
        }
        with_unit += 1;
        let entry = u64::from(table.symoff) + s.index as u64 * m.nlist_size();
        let got = map.file.get(entry).map(|e| maps.labels.name(e.label));
        assert_eq!(got, owner, "{}", String::from_utf8_lossy(s.name));
    }
    assert!(with_unit > 10, "{with_unit}");
}

/// `inlines`: data with a symbol is no line's, whichever refers to it.
#[test]
fn named_data_is_no_lines() {
    let data = fixture("../four-formats/shop.macho");
    let dwarf = fixture("../four-formats/shop.macho.dwarf");
    let m = MachO::parse(&data).unwrap();
    let maps = maps_with_debug(
        &data,
        "s",
        &[Source::Inlines],
        Some(&dwarf),
        &Crates::default(),
        SliceChoice::default(),
    )
    .unwrap();
    let map = &maps.sources[0].1;
    let owner = |address: u64| map.vm.get(address).map(|e| maps.labels.name(e.label));
    let of = |name: &[u8]| {
        let symbols = m.symbols();
        let s = symbols.iter().find(|s| s.name == name).unwrap();
        owner(s.n_value).unwrap_or_default()
    };
    for name in [&b"__ZN4shop11price_tableE"[..], b"__ZN4shop7scratchE"] {
        assert!(of(name).starts_with('['), "{}", of(name));
    }
    assert!(!of(b"_run").starts_with('['), "{}", of(b"_run"));
}

/// An object has one unnamed segment: its sections go by the segments they
/// are for, and the assembler's labels are no symbols.
#[test]
fn objects_segments_and_labels() {
    let data = fixture("program-arm64.o");
    let m = MachO::parse(&data).unwrap();
    let maps = maps(&data, "o", &[Source::Segments, Source::RawSymbols]).unwrap();
    let (vm, file) = totals(&maps, 0);
    assert_eq!(get(&vm, "") + get(&file, ""), 0);
    for name in [&b"__TEXT"[..], b"__DATA", b"__DWARF"] {
        let size: u64 = m
            .sections()
            .iter()
            .filter(|s| s.segname == name)
            .map(|s| s.size)
            .sum();
        assert!(size > 0);
        let name = String::from_utf8_lossy(name).into_owned();
        // (Its padding too, as every report has it.)
        assert!(
            (size..size + 8).contains(&get(&vm, &name)),
            "{name}: {size} {vm:?}"
        );
    }
    assert!(m.symbols().iter().any(|s| s.name.starts_with(b"ltmp")));
    let (vm, file) = totals(&maps, 1);
    assert!(
        !vm.keys().chain(file.keys()).any(|k| k.starts_with("ltmp")),
        "{vm:?} {file:?}"
    );
}

/// Data no symbol covers goes to the first code symbol (in symbol table
/// order) that refers to it, as llvm-objdump finds the references; ours are
/// the same. Every byte of the fixture's literals and constants then
/// belongs to a function (bloaty reads none of this for Mach-O).
#[test]
fn referenced_data_goes_to_the_first_referrer() {
    for a in ["x86_64", "arm64"] {
        let name = format!("refs-{a}");
        let data = fixture(&name);
        let listing = String::from_utf8(fixture(&format!("{name}.objdump.txt"))).unwrap();
        let oracle = crate::oracle::objdump_references(&listing);
        let m = MachO::parse(&data).unwrap();
        let arch = if a == "x86_64" {
            turbonop_listing::disasm::Arch::X64
        } else {
            turbonop_listing::disasm::Arch::Arm64
        };
        let sections = m.sections();
        let ext = extents(&m);
        let covered = |t: u64| ext.iter().any(|(s, e)| t >= s.n_value && t < *e);
        let mut first: Vec<(u64, String)> = Vec::new();
        for (s, end) in &ext {
            let sec = sections
                .iter()
                .find(|x| s.n_value >= x.addr && s.n_value - x.addr < x.size)
                .unwrap();
            if sec.sectname != b"__text" {
                continue;
            }
            let fname = String::from_utf8_lossy(s.name).into_owned();
            let want = &oracle.iter().find(|(n, _)| *n == fname).unwrap().1;
            let at = (u64::from(sec.offset) + s.n_value - sec.addr) as usize;
            let code = &data[at..at + (end - s.n_value) as usize];
            let mut ours = Vec::new();
            turbonop_listing::disasm::references(arch, true, code, s.n_value, &mut ours);
            let ours: Vec<u64> = ours.iter().map(|r| r.to).collect();
            assert_eq!(&ours, want, "{name} {fname}");
            for &t in want {
                if !covered(t) && !first.iter().any(|f| f.0 == t) {
                    first.push((t, fname.clone()));
                }
            }
        }
        assert!(first.len() >= 4, "{name}: {first:x?}");
        let maps = maps(&data, &name, &[Source::RawSymbols]).unwrap();
        let map = &maps.sources[0].1;
        for (t, f) in &first {
            let got = map.vm.get(*t).map(|e| maps.labels.name(e.label));
            assert_eq!(got, Some(f.as_str()), "{name} {t:#x}");
        }
        for sect in [&b"__cstring"[..], b"__const"] {
            let s = sections.iter().find(|s| s.sectname == sect).unwrap();
            assert!(map.vm.covers(s.addr, s.addr + s.size), "{name}");
            let owners: Vec<String> = map
                .vm
                .overlapping(s.addr, s.addr + s.size)
                .map(|e| maps.labels.name(e.label).to_string())
                .collect();
            assert!(
                owners.iter().all(|o| !o.starts_with('[')),
                "{name}: {owners:?}"
            );
            if sect == b"__cstring" {
                assert!(owners.iter().any(|o| o == "_shared_first"));
                assert!(!owners.iter().any(|o| o == "_shared_second"));
            }
        }
    }
}

/// Each program stripped, with what it was as its debug file: every byte of
/// its memory is whose it was.
#[test]
fn a_debug_files_symbols_are_as_good_as_its_own() {
    for name in [
        "program-arm64",
        "program-x86_64",
        "refs-arm64",
        "refs-x86_64",
        "../vtables/itanium.macho",
    ] {
        let whole = fixture(name);
        let m = MachO::parse(&whole).unwrap();
        // (Its symbol table made one of no symbols: `nsyms`.)
        let symtab = m
            .load_commands()
            .iter()
            .find(|c| c.cmd == LoadCommandType::SYMTAB)
            .unwrap();
        let at = symtab.offset as usize + 12;
        let mut stripped = whole.clone();
        stripped[at..at + 4].fill(0);
        let sources = [Source::Symbols, Source::CompileUnits, Source::Inlines];
        let of = |data: &[u8], debug| -> Vec<Vec<(u64, u64, String)>> {
            let maps = maps_with_debug(
                data,
                "s",
                &sources,
                debug,
                &Crates::default(),
                SliceChoice::default(),
            )
            .unwrap();
            assert!(!maps.inferred, "{name}");
            // (The symbol table is mapped too, in the link-edit segment.)
            let named = |(_, map): &(Source, crate::rangemap::DualMap)| {
                map.vm
                    .iter()
                    .map(|e| (e.start, e.end, maps.labels.name(e.label).to_string()))
                    .filter(|(start, _, _)| *start < linkedit(&m))
                    .collect()
            };
            maps.sources.iter().map(named).collect()
        };
        let (expected, got) = (of(&whole, None), of(&stripped, Some(&whole)));
        for ((source, expected), got) in sources.iter().zip(&expected).zip(&got) {
            assert_eq!(expected, got, "{name} {source:?}");
        }
    }
}

/// Where the link-edit segment is in memory.
fn linkedit(m: &MachO<'_>) -> u64 {
    let segment = m.segments().iter().find(|s| s.name == b"__LINKEDIT");
    segment.map_or(u64::MAX, |s| s.vmaddr)
}

/// The headers are loaded with the segment they are in, the ones before that
/// segment's own command too.
#[test]
fn headers_are_the_same_in_memory() {
    for name in ["program-arm64", "refs-x86_64", "libsecond-arm64.dylib"] {
        let data = fixture(name);
        let maps = maps(&data, name, SOURCES).unwrap();
        for (k, (source, map)) in maps.sources.iter().enumerate() {
            let (memory, file) = totals(&maps, k);
            assert_eq!(
                get(&memory, MACHO_HEADERS),
                get(&file, MACHO_HEADERS),
                "{name} {source:?}"
            );
            let first = map.file.get(0).unwrap();
            let text = map.vm.get(first.other.unwrap()).unwrap();
            assert_eq!(first.label, text.label, "{name} {source:?}");
            if *source == Source::Segments {
                assert_eq!(maps.labels.name(first.label), "__TEXT", "{name}");
            }
        }
    }
}

/// A dSYM has its image's sections, but not their contents: they have none
/// of its bytes, whatever offset they give.
#[test]
fn a_dsyms_sections_have_no_bytes() {
    let data = fixture("../four-formats/shop.macho.dwarf");
    let maps = maps(&data, "d", &[Source::Sections, Source::Symbols]).unwrap();
    let (memory, file) = totals(&maps, 0);
    assert!(get(&memory, "__TEXT,__text") > 0);
    assert_eq!(get(&file, "__TEXT,__text"), 0);
    assert!(get(&file, "__DWARF,__debug_info") > 0);
    // (Its symbol table's entries are the symbols' all the same.)
    let m = MachO::parse(&data).unwrap();
    let entries = m.symtab().unwrap().symoff.into()..;
    let (_, map) = &maps.sources[1];
    for e in map.file.iter() {
        let name = maps.labels.name(e.label);
        assert!(
            name.starts_with('[') || entries.contains(&e.start),
            "{name}"
        );
    }
}

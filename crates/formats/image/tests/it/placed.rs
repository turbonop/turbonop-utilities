//! Objects with their relocations applied (`turbonop-object-placed`),
//! compared with what ld.lld made of them, linked with every section where it
//! is laid out here (`tools/alike/build.py`).

use turbonop_image::{AnyImage, ImageView as _, ReferenceKind, SectionFlags};

fn directory() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/alike/objects")
}

/// The relocations of `object`, by address, laid out.
fn relocations(image: &AnyImage<'_>) -> Vec<(u64, String)> {
    let AnyImage::ElfObject(o) = image else {
        return Vec::new();
    };
    let elf = o.file().elf();
    let machine = elf.header().machine;
    let mut out = Vec::new();
    for s in elf.sections() {
        let Some(&at) = o.section_addresses().get(s.info as usize) else {
            continue;
        };
        if at == 0 {
            continue;
        }
        for r in elf.relocations_in(s) {
            // (PowerPC's are at a halfword of their instruction.)
            let halves = [turbonop_elf::Machine::PPC, turbonop_elf::Machine::PPC64];
            let place = (at + r.offset) & !(3 * u64::from(halves.contains(&machine)));
            out.push((
                place,
                turbonop_elf::relocation_name(machine, r.kind).unwrap_or_default(),
            ));
        }
    }
    out.sort();
    out
}

/// Whether what `relocation` puts in place is each linker's to choose: which
/// entry of the global offset table is whose, and where 64-bit PowerPC's
/// table of contents is (`REL16`: how far its pointer is); and whether a call
/// by a register is made one by name.
fn linkers_choice(relocation: &str) -> bool {
    [
        "GOT",
        "CALL16",
        "PCREL_LO12",
        "PPC64_REL16",
        "PPC64_TOC",
        "MIPS_JALR",
    ]
    .iter()
    .any(|n| relocation.contains(n))
}

#[test]
fn as_a_linker_places_them() {
    let mut compared = 0;
    let mut wrong = String::new();
    for entry in std::fs::read_dir(directory().join("placed")).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_stem().unwrap().to_string_lossy().into_owned();
        let object = std::fs::read(directory().join(format!("{name}.o"))).unwrap();
        let linked = std::fs::read(&path).unwrap();
        let object = AnyImage::parse(&object).unwrap();
        let linked = AnyImage::parse(&linked).unwrap();
        let relocations = relocations(&object);
        let file = object.placed_file().unwrap();
        let placed = AnyImage::parse(&file).unwrap();
        for s in placed.sections() {
            if s.flags.contains(SectionFlags::NOT_LOADED)
                || s.file_size == 0
                || s.name == b".ARM.exidx"
                || s.name == b".reginfo"
                || s.name.starts_with(b".MIPS")
            {
                continue;
            }
            let ours = placed.bytes_at(s.address, s.vm_size).unwrap();
            let theirs = linked.bytes_at(s.address, s.vm_size).unwrap_or_else(|| {
                panic!(
                    "{name}: {} isn't at {:#x}",
                    String::from_utf8_lossy(s.name),
                    s.address
                )
            });
            compared += ours.len();
            for (at, (a, b)) in (s.address..).zip(ours.iter().zip(theirs)) {
                // (A function of 64-bit PowerPC's is entered 8 bytes on by its
                // own object's calls: past what finds its table of contents.)
                let local = |r: &(u64, String)| r.1 == "R_PPC64_REL24" && b.wrapping_sub(*a) == 8;
                if a == b
                    || relocations[..relocations.partition_point(|r| r.0 <= at)]
                        .last()
                        .is_some_and(local)
                {
                    continue;
                }
                let end = relocations.partition_point(|r| r.0 <= at);
                let place = relocations[..end].last().map_or(0, |r| r.0);
                let mut here = relocations[..end].iter().rev().take_while(|r| r.0 == place);
                if !here.any(|(_, name)| linkers_choice(name)) {
                    let here: Vec<_> = relocations[..end].iter().filter(|r| r.0 == place).collect();
                    wrong += &format!("{name}: {at:#x}: {a:02x}, not {b:02x}: {here:?}\n");
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong}");
    assert!(compared > 10_000, "{compared}");
}

#[test]
fn undefined_symbols() {
    for entry in std::fs::read_dir(directory()).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "o") {
            continue;
        }
        let data = std::fs::read(&path).unwrap();
        let image = AnyImage::parse(&data).unwrap();
        let placement = image.placement().unwrap();
        let named = |name: &[u8]| {
            let mut all = placement.symbols.iter();
            all.find(|s| s.name.strip_prefix(b"_").unwrap_or(s.name) == name)
                .unwrap_or_else(|| panic!("{}: {name:?}", path.display()))
                .address
        };
        for name in [&b"outside"[..], b"elsewhere"] {
            let address = named(name);
            assert!(
                placement
                    .references
                    .iter()
                    .any(|r| r.symbol == Some(address)),
                "{}",
                path.display()
            );
        }
        // The table of functions: three words of data, each the address of
        // code (its low bit set, if it is T32).
        let slots = image.pointer_slots();
        let code = |at: u64| {
            let mut sections = image.sections().iter();
            sections.any(|s| s.flags.contains(SectionFlags::CODE) && s.contains(at & !1))
        };
        let functions = slots.iter().filter(|s| s.target.is_some_and(code));
        assert!(functions.count() >= 3, "{}: {slots:x?}", path.display());
        assert!(
            placement
                .references
                .iter()
                .all(|r| r.kind != ReferenceKind::Other),
            "{}",
            path.display()
        );
    }
}

/// Objects whose every part is damaged in turn are placed without a panic.
#[test]
fn damaged_objects_do_not_panic() {
    for name in [
        "a32-v5",
        "arm64",
        "coff-t32",
        "coff-x64",
        "macho-arm64",
        "macho-x64",
        "mips",
        "mips64el",
        "ppc64le-p10",
        "riscv64",
        "x86",
    ] {
        let whole = std::fs::read(directory().join(format!("{name}.o"))).unwrap();
        for i in 0..whole.len() {
            for value in [0xFF, 0x7F] {
                let mut data = whole.clone();
                data[i] = value;
                // (Not each alone: more goes wrong together.)
                if let Some(b) = data.get_mut(i + 7) {
                    *b ^= 0x80;
                }
                let Ok(image) = AnyImage::parse(&data) else {
                    continue;
                };
                let Some(file) = image.placed_file() else {
                    continue;
                };
                if let Ok(placed) = image.placed_in(&file) {
                    let _ = (placed.pointer_slots(), placed.import_slots());
                }
            }
        }
    }
}

//! The integration tests, as one binary (one link, not one per file): the
//! common view of every object in testdata against its format's reader.

use turbonop_global_alloc as _;

use std::path::{Path, PathBuf};

use turbonop_object::{
    Binding, Definition, ObjectFormat, ObjectView, RelocationTarget, SectionIndex, SectionKind,
};
use turbonop_object_any::{AnyObject, Visit};

fn testdata() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata")
}

/// Every `.o` and `.obj` file under testdata.
fn objects() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut dirs = vec![testdata()];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                dirs.push(p);
            } else if p.extension().is_some_and(|x| x == "o" || x == "obj") {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

/// What the view of `data` says, checked against the format's reader.
fn check(path: &Path, data: &[u8]) -> Option<ObjectFormat> {
    let object = AnyObject::parse(data).ok()?;
    let name = path.display();
    let sections: Vec<_> = object.sections().collect();
    assert_eq!(sections.len(), object.section_count(), "{name}");
    for s in &sections {
        assert_eq!(object.section(s.index).as_ref(), Some(s), "{name}");
        if let Some((at, len)) = s.file_range {
            assert!(at + len <= data.len() as u64, "{name}: {:?}", s.name);
        }
        assert!(s.alignment.is_power_of_two(), "{name}");
    }
    let symbols: Vec<_> = object.symbols().collect();
    // Against the formats' own readers: every symbol, in order.
    match &object {
        AnyObject::Coff(o) => {
            let table = o.symbols().unwrap().unwrap();
            let names: Vec<_> = table
                .iter()
                .map(|s| table.name(&s).unwrap_or_default())
                .collect();
            assert_eq!(
                symbols.iter().map(|s| s.name).collect::<Vec<_>>(),
                names,
                "{name}"
            );
            for (v, s) in symbols.iter().zip(table.iter()) {
                assert_eq!(v.index, s.index, "{name}");
                assert_eq!(
                    v.binding != Binding::Local,
                    matches!(
                        s.storage_class,
                        turbonop_coff::StorageClass::EXTERNAL
                            | turbonop_coff::StorageClass::WEAK_EXTERNAL
                    ),
                    "{name}"
                );
            }
        }
        AnyObject::Elf(o) => {
            let all = o.symbols();
            assert_eq!(symbols.len(), all.len().saturating_sub(1), "{name}");
            for (v, s) in symbols.iter().zip(all.iter().skip(1)) {
                assert_eq!(
                    (v.index, v.name, v.value, v.size),
                    (s.index, s.name, s.value, s.size)
                );
                assert_eq!(
                    v.definition == Definition::Undefined,
                    s.shndx == turbonop_elf::section_index::UNDEF,
                    "{name}"
                );
            }
        }
        AnyObject::MachO(o) => {
            let all = o.macho().symbols();
            assert_eq!(symbols.len(), all.len(), "{name}");
            for (v, s) in symbols.iter().zip(&all) {
                assert_eq!((v.index, v.name, v.value), (s.index, s.name, s.n_value));
                assert_eq!(
                    matches!(v.definition, Definition::Section(_)),
                    s.is_section_defined(),
                    "{name}"
                );
            }
        }
    }
    // What symbols and relocations refer to is there.
    let indexes: std::collections::HashSet<usize> = symbols.iter().map(|s| s.index).collect();
    for s in &symbols {
        if let Definition::Section(i) = s.definition {
            assert!(object.section(i).is_some(), "{name}: {:?} in {i:?}", s.name);
        }
    }
    let mut relocated = 0usize;
    for s in &sections {
        for r in object.relocations(s.index) {
            relocated += 1;
            match r.target {
                RelocationTarget::Symbol(i) => assert!(indexes.contains(&i), "{name}: {i}"),
                RelocationTarget::Section(i) => assert!(object.section(i).is_some(), "{name}"),
                RelocationTarget::Address(_) | RelocationTarget::None => {}
            }
        }
    }
    let relocations_read: usize = match &object {
        AnyObject::Coff(o) => o.sections().iter().map(|h| o.relocations(h).len()).sum(),
        AnyObject::Elf(o) => o
            .sections()
            .iter()
            .filter(|s| {
                matches!(
                    s.kind,
                    turbonop_elf::SectionType::REL | turbonop_elf::SectionType::RELA
                ) && s.info != 0
            })
            .map(|s| o.relocations_in(s).len())
            .sum(),
        AnyObject::MachO(o) => o.sections().iter().map(|s| o.relocations(s).len()).sum(),
    };
    assert_eq!(relocated, relocations_read, "{name}");
    // Groups: of COMDAT sections, each in one.
    let groups = object.groups();
    let mut grouped = std::collections::HashSet::new();
    for g in &groups {
        assert!(!g.members.is_empty(), "{name}");
        for m in &g.members {
            assert!(object.section(*m).is_some(), "{name}");
            assert!(grouped.insert(*m), "{name}: {m:?} in two groups");
        }
    }
    match &object {
        AnyObject::Coff(o) => {
            // (Every COMDAT section is a group's, its leader's or an
            // associated one.)
            let comdat = o
                .sections()
                .iter()
                .enumerate()
                .filter(|(_, h)| {
                    h.characteristics.get() & turbonop_coff::section_characteristics::LNK_COMDAT
                        != 0
                })
                .map(|(i, _)| SectionIndex(u32::try_from(i + 1).unwrap()))
                .collect::<std::collections::HashSet<_>>();
            assert!(grouped.is_subset(&comdat), "{name}");
        }
        AnyObject::Elf(o) => assert_eq!(
            groups.len(),
            o.groups()
                .iter()
                .filter(|g| g.flags & turbonop_elf::group_flags::COMDAT != 0)
                .count(),
            "{name}"
        ),
        AnyObject::MachO(_) => assert!(groups.is_empty(), "{name}"),
    }
    Some(object.format())
}

#[test]
fn every_object_in_testdata() {
    let mut seen = [0usize; 3];
    for path in objects() {
        let data = std::fs::read(&path).unwrap();
        match check(&path, &data) {
            Some(ObjectFormat::Coff) => seen[0] += 1,
            Some(ObjectFormat::Elf) => seen[1] += 1,
            Some(ObjectFormat::MachO) => seen[2] += 1,
            // (Bitcode, LTCG and import objects, WebAssembly: not here.)
            None => {}
        }
    }
    assert!(seen.iter().all(|&n| n > 0), "{seen:?}");
}

/// How many sections hold code.
struct CodeSections;

impl<'d> Visit<'d> for CodeSections {
    type Output = usize;
    fn visit<O: ObjectView<'d>>(self, object: &O) -> usize {
        object
            .sections()
            .filter(|s| s.kind == SectionKind::Code)
            .count()
    }
}

#[test]
fn visit_and_dispatch_agree() {
    for path in objects() {
        let data = std::fs::read(&path).unwrap();
        let Ok(object) = AnyObject::parse(&data) else {
            continue;
        };
        let direct = object
            .sections()
            .filter(|s| s.kind == SectionKind::Code)
            .count();
        assert_eq!(object.visit(CodeSections), direct, "{}", path.display());
    }
}

#[test]
fn not_objects() {
    assert!(AnyObject::parse(b"").is_err());
    assert!(AnyObject::parse(b"MZ\x90\x00").is_err());
    assert!(AnyObject::parse(b"\x7fELF").is_err());
    // An image is not an object.
    let image = std::fs::read(testdata().join("macho/libsecond-arm64.dylib")).ok();
    if let Some(image) = image {
        assert!(AnyObject::parse(&image).is_err());
    }
}

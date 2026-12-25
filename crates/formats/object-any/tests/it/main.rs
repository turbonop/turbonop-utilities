//! The integration tests, as one binary (one link, not one per file): the
//! common view of every object in testdata against its format's reader.

use turbonop_global_alloc as _;

use std::path::{Path, PathBuf};

use turbonop_object::{
    Binding, Definition, ObjectFormat, ObjectView, RelocationTarget, SectionKind, SectionNumber,
    WeakSearch,
};
use turbonop_object_any::{AnyObject, Visit};

fn testdata() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata")
}

/// Every `.o`, `.obj`, and `.bc` file under testdata.
fn objects() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut dirs = vec![testdata()];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                dirs.push(p);
            } else if p
                .extension()
                .is_some_and(|x| x == "o" || x == "obj" || x == "bc")
            {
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
        assert_eq!(object.section(s.number).as_ref(), Some(s), "{name}");
        if let Some(contents) = s.contents {
            assert!(contents.len() as u64 <= s.size, "{name}: {:?}", s.name);
            assert!(data.as_ptr_range().contains(&contents.as_ptr()) || contents.is_empty());
        }
        assert!(s.alignment.is_power_of_two(), "{name}");
    }
    let symbols: Vec<_> = object.symbols().collect();
    // The external ones: the others but the locals.
    let external: Vec<_> = object.external_symbols().collect();
    let nonlocal: Vec<_> = symbols
        .iter()
        .filter(|s| s.binding != Binding::Local)
        .copied()
        .collect();
    assert_eq!(external, nonlocal, "{}", path.display());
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
                // (A weak external's record, as its first auxiliary record
                // says.)
                let weak = s.storage_class == turbonop_coff::StorageClass::WEAK_EXTERNAL;
                let record = s.aux().next().filter(|_| weak).map(|a| {
                    (
                        u32::from_le_bytes(a[..4].try_into().unwrap()) as usize,
                        u32::from_le_bytes(a[4..8].try_into().unwrap()),
                    )
                });
                assert_eq!(
                    v.weak_external.map(|w| (
                        w.default,
                        match w.search {
                            WeakSearch::NoLibrary => 1,
                            WeakSearch::Library => 2,
                            WeakSearch::Alias => 3,
                            WeakSearch::AntiDependency => 4,
                            WeakSearch::Other(n) => n,
                        }
                    )),
                    record,
                    "{name}"
                );
                assert!(!v.format_specific, "{name}");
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
                if s.xindex && s.shndx != 0 {
                    assert_eq!(
                        v.definition,
                        Definition::Section(SectionNumber(s.shndx)),
                        "{name}"
                    );
                }
                assert_eq!(
                    v.format_specific,
                    o.machine().is_format_specific(s.name),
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
        AnyObject::Bitcode(o) => {
            use turbonop_llvm_bitcode::symtab::flags;
            let all = o.symtab().symbols();
            assert_eq!(symbols.len(), all.len(), "{name}");
            for (v, s) in symbols.iter().zip(&all) {
                assert_eq!(v.name, s.name, "{name}");
                assert_eq!(v.binding != Binding::Local, s.has(flags::GLOBAL), "{name}");
                assert_eq!(
                    v.definition == Definition::Undefined,
                    s.has(flags::UNDEFINED),
                    "{name}"
                );
                assert_eq!(v.format_specific, s.has(flags::FORMAT_SPECIFIC), "{name}");
            }
            assert_eq!(object.section_count(), 0, "{name}");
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
        for r in object.relocations(s.number) {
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
        AnyObject::Elf(o) => {
            o
            .sections()
            .iter()
            .filter(|s| {
                matches!(
                    s.kind,
                    turbonop_elf::SectionType::REL | turbonop_elf::SectionType::RELA
                ) && s.info != 0
            })
            .map(|s| o.relocations_in(s).len())
            .sum::<usize>()
            // (And CREL's.)
            + o.sections()
                .iter()
                .filter(|s| s.kind == turbonop_elf::SectionType::CREL && s.info != 0)
                .filter_map(|s| {
                    let class = o.elf().header().class;
                    turbonop_elf_object::decode_crel(o.section_data(s), class)
                })
                .map(|(entries, _)| entries.len())
                .sum::<usize>()
        }
        AnyObject::MachO(o) => o.sections().iter().map(|s| o.relocations(s).len()).sum(),
        AnyObject::Bitcode(_) => 0,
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
                .map(|(i, _)| SectionNumber(u32::try_from(i + 1).unwrap()))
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
        AnyObject::MachO(_) | AnyObject::Bitcode(_) => assert!(groups.is_empty(), "{name}"),
    }
    Some(object.format())
}

#[test]
fn every_object_in_testdata() {
    let mut seen = [0usize; 4];
    for path in objects() {
        let data = std::fs::read(&path).unwrap();
        match check(&path, &data) {
            Some(ObjectFormat::Coff) => seen[0] += 1,
            Some(ObjectFormat::Elf) => seen[1] += 1,
            Some(ObjectFormat::MachO) => seen[2] += 1,
            Some(ObjectFormat::Bitcode) => seen[3] += 1,
            // (LTCG and import objects, WebAssembly: not here.)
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

/// The view of `a`, a model, says what the view of `b`, the object read in
/// place, says: the same sections (the contents of those the model holds
/// as bytes), symbols, relocations, and groups.
fn same<'m, 'd>(
    name: &str,
    a: &impl ObjectView<'m>,
    b: &impl ObjectView<'d>,
    decoded: impl Fn(SectionNumber) -> bool,
) {
    assert_eq!(
        (
            a.format(),
            a.machine(),
            a.arch(),
            a.endian(),
            a.section_count()
        ),
        (
            b.format(),
            b.machine(),
            b.arch(),
            b.endian(),
            b.section_count()
        ),
        "{name}"
    );
    for (x, y) in a.sections().zip(b.sections()) {
        let fields = |s: &turbonop_object::ObjectSection<'_>| {
            (
                s.number,
                s.name.to_vec(),
                s.segment.to_vec(),
                s.alignment,
                s.kind,
                s.flags,
            )
        };
        assert_eq!(fields(&x), fields(&y), "{name}");
        if !decoded(x.number) {
            assert_eq!(x.size, y.size, "{name}: {:?}", x.name);
            assert_eq!(
                x.contents.unwrap_or_default(),
                y.contents.unwrap_or_default(),
                "{name}: {:?}",
                x.name
            );
        }
        assert_eq!(
            a.relocations(x.number),
            b.relocations(y.number),
            "{name}: {:?}",
            x.name
        );
    }
    let symbols = |s: turbonop_object::ObjectSymbol<'_>| {
        (
            s.index,
            s.name.to_vec(),
            s.binding,
            s.definition,
            s.kind,
            s.value,
            s.size,
            s.hidden,
            s.weak_external,
            s.format_specific,
        )
    };
    assert!(
        a.symbols().map(symbols).eq(b.symbols().map(symbols)),
        "{name}: symbols"
    );
    let lto = |l: Option<turbonop_core::Result<Vec<turbonop_object::ObjectSymbol<'_>>>>| {
        l.map(|r| r.map(|v| v.into_iter().map(symbols).collect::<Vec<_>>()))
    };
    assert_eq!(
        lto(a.lto_symbols()),
        lto(b.lto_symbols()),
        "{name}: LTO symbols"
    );
    let groups = |g: turbonop_object::Group<'_>| (g.signature.to_vec(), g.members, g.selection);
    assert!(
        a.groups()
            .into_iter()
            .map(groups)
            .eq(b.groups().into_iter().map(groups)),
        "{name}: groups"
    );
}

#[test]
fn models_say_what_their_files_say() {
    let mut seen = [0usize; 3];
    for path in objects() {
        let data = std::fs::read(&path).unwrap();
        let name = path.display().to_string();
        match AnyObject::parse(&data) {
            Ok(AnyObject::Coff(file)) => {
                let Ok(model) = turbonop_coff_object::Object::parse(&data) else {
                    continue;
                };
                same(&name, &&model, &file, |_| false);
                seen[0] += 1;
            }
            Ok(AnyObject::Elf(file)) => {
                let Ok(model) = turbonop_elf_object::Object::parse(&data) else {
                    continue;
                };
                // (Its decoded tables' sizes are their entries' as written,
                // and they hold no bytes.)
                let decoded = |i: SectionNumber| {
                    !matches!(
                        model.sections[i.0 as usize].data,
                        turbonop_elf_object::Data::Bytes(_) | turbonop_elf_object::Data::NoBits
                    )
                };
                same(&name, &&model, &file, decoded);
                seen[1] += 1;
            }
            Ok(AnyObject::MachO(file)) => {
                let Ok(model) = turbonop_macho_object::Object::parse(&data) else {
                    continue;
                };
                same(&name, &&model, &file, |_| false);
                seen[2] += 1;
            }
            // (Bitcode has no model here.)
            Ok(AnyObject::Bitcode(_)) | Err(_) => {}
        }
    }
    assert!(seen.iter().all(|&n| n > 0), "{seen:?}");
}

#[test]
fn models_dispatch_as_files_do() {
    let mut seen = 0;
    for path in objects() {
        let data = std::fs::read(&path).unwrap();
        let Ok(file) = AnyObject::parse(&data) else {
            continue;
        };
        // (Bitcode has no model; nor has an object its model can't read.)
        let Ok(model) = turbonop_object_any::AnyModel::parse(&data) else {
            continue;
        };
        assert_eq!(
            model.visit(CodeSections),
            file.visit(CodeSections),
            "{}",
            path.display()
        );
        // Written again unchanged, the model's file reads the same.
        let again = model.write().unwrap();
        let reread = AnyObject::parse(&again).unwrap();
        assert_eq!(reread.visit(CodeSections), file.visit(CodeSections));
        seen += 1;
    }
    assert!(seen > 100, "{seen}");
}

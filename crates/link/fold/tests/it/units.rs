use std::borrow::Cow;
use std::collections::HashMap;
use turbonop_coff::Machine;
use turbonop_coff::{ComdatSelection, StorageClass};
use turbonop_coff_object::{Aux, Object, SectionData, SectionId, SectionNumber, SymbolId};
use turbonop_coff_object::{File, Name, Section, Symbol};
use turbonop_fold::coff::rewrite::Unfoldable;
use turbonop_fold::coff::rewrite::units::*;

fn fixture(rel: &str) -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../testdata/coff")
            .join(rel),
    )
    .unwrap()
}

fn object(data: &[u8]) -> Object<'_> {
    match File::parse(data).unwrap() {
        File::Object(o) => o,
        File::Opaque { .. } => panic!("not a COFF object"),
    }
}

/// Each unit's first external name, and its identity.
fn identities(f: &Facts) -> HashMap<Vec<u8>, u128> {
    f.units
        .iter()
        .filter_map(|u| u.externals.first().map(|n| (n.to_vec(), u.identity)))
        .collect()
}

#[test]
fn units_of_a_gy_object() {
    let data = fixture("objects.obj");
    let o = object(&data);
    let f = find(&o).unwrap();
    assert!(!f.units.is_empty());
    let mut seen = vec![false; o.sections.len()];
    for u in &f.units {
        assert_eq!(u.sections[0], u.leader, "the leader first");
        assert!(matches!(
            u.selection,
            ComdatSelection::ANY
                | ComdatSelection::SAME_SIZE
                | ComdatSelection::EXACT_MATCH
                | ComdatSelection::LARGEST
        ));
        for s in &u.sections {
            assert!(!seen[s.index()], "a section in two units");
            seen[s.index()] = true;
        }
        // Every symbol it lists is defined in one of its sections.
        for id in &u.symbols {
            let sec = o.symbols[id.index()].section.id().unwrap();
            assert!(u.sections.contains(&sec));
        }
    }
    // A function's .pdata and .xdata are in its unit.
    let with_pdata = f
        .units
        .iter()
        .filter(|u| {
            u.sections
                .iter()
                .any(|s| o.sections[s.index()].name.as_bytes() == b".pdata")
        })
        .count();
    assert!(with_pdata > 0);
    // /Gy functions with external linkage are NODUPLICATES: never units.
    for (i, s) in o.symbols.iter().enumerate() {
        if let Aux::Section(d) = &s.aux
            && d.selection == ComdatSelection::NODUPLICATES
        {
            let id = s.section.id().unwrap();
            assert!(
                !seen[id.index()],
                "symbol {i}'s NODUPLICATES section is in a unit"
            );
        }
    }
}

#[test]
fn the_same_code_has_the_same_identity_in_either_format() {
    let a = fixture("objects.obj");
    let b = fixture("objects-big.obj");
    let (oa, ob) = (object(&a), object(&b));
    assert_ne!(oa.format, ob.format);
    let (fa, fb) = (find(&oa).unwrap(), find(&ob).unwrap());
    let (ia, ib) = (identities(&fa), identities(&fb));
    let common: Vec<_> = ia.keys().filter(|k| ib.contains_key(*k)).collect();
    assert!(common.len() > 5);
    for k in common {
        assert_eq!(ia[k], ib[k], "{}", String::from_utf8_lossy(k));
    }
}

#[test]
fn weak_externals_with_external_defaults_fold() {
    // objects.obj's vftables refer to ??_E, a weak external whose default
    // is ??_G: neither the vftable nor ??_G is held back by it.
    let data = fixture("objects.obj");
    let o = object(&data);
    let f = find(&o).unwrap();
    for u in &f.units {
        assert_ne!(u.unfoldable, Some(Unfoldable::WeakExternalReference));
        if u.externals.iter().any(|n| n.starts_with(b"??_G")) {
            assert_ne!(
                u.unfoldable,
                Some(Unfoldable::ReferencedLocally),
                "{:?}",
                u.detail
            );
        }
    }
}

const COMDAT: u32 = 0x1000;
const CODE: u32 = 0x6050_0020;

/// An object with a COMDAT function `f` (selection `ANY`) and whatever
/// `extra` adds.
fn with_comdat(extra: impl FnOnce(&mut Object<'static>, SectionId, SymbolId)) -> Vec<u8> {
    let mut o = Object::new(turbonop_coff_object::Format::Regular, Machine::AMD64);
    let text = o.push_section(Section::new(
        Name::new(b".text$mn".to_vec()),
        CODE | COMDAT,
        SectionData::Bytes(Cow::Owned(vec![0xC3; 16])),
    ));
    let mut ss = Symbol::new(
        Name::new(b".text$mn".to_vec()),
        0,
        SectionNumber::Section(text),
        0,
        StorageClass::STATIC,
    );
    ss.aux = Aux::Section(turbonop_coff_object::SectionDefinition {
        selection: ComdatSelection::ANY,
        ..Default::default()
    });
    o.push_symbol(ss);
    let f = o.push_symbol(Symbol::new(
        Name::new(b"f".to_vec()),
        0,
        SectionNumber::Section(text),
        0x20,
        StorageClass::EXTERNAL,
    ));
    extra(&mut o, text, f);
    o.sync_section_definitions();
    o.write().unwrap()
}

#[test]
fn a_local_symbol_referred_to_from_outside_holds_a_unit_back() {
    let data = with_comdat(|o, text, _| {
        let label = o.push_symbol(Symbol::new(
            Name::new(b"$LN1".to_vec()),
            4,
            SectionNumber::Section(text),
            0,
            StorageClass::LABEL,
        ));
        let mut data = Section::new(
            Name::new(b".data".to_vec()),
            0xC030_0040,
            SectionData::Bytes(Cow::Owned(vec![0; 8])),
        );
        data.relocations.push(turbonop_coff_object::Relocation {
            offset: 0,
            symbol: label,
            kind: 1,
        });
        o.push_section(data);
    });
    let o = object(&data);
    let f = find(&o).unwrap();
    assert_eq!(f.units.len(), 1);
    assert_eq!(f.units[0].unfoldable, Some(Unfoldable::ReferencedLocally));
}

#[test]
fn a_reference_to_a_local_outside_holds_a_unit_back() {
    let data = with_comdat(|o, text, _| {
        let rdata = o.push_section(Section::new(
            Name::new(b".rdata".to_vec()),
            0x4030_0040,
            SectionData::Bytes(Cow::Owned(vec![1; 8])),
        ));
        let local = o.push_symbol(Symbol::new(
            Name::new(b"$SG1".to_vec()),
            0,
            SectionNumber::Section(rdata),
            0,
            StorageClass::STATIC,
        ));
        o.sections[text.index()]
            .relocations
            .push(turbonop_coff_object::Relocation {
                offset: 0,
                symbol: local,
                kind: 4,
            });
    });
    let f = find(&object(&data)).unwrap();
    assert_eq!(f.units[0].unfoldable, Some(Unfoldable::LocalReference));
}

#[test]
fn a_local_comdat_is_internal_linkage() {
    let data = with_comdat(|o, _, f| {
        o.symbols[f.index()].storage_class = StorageClass::STATIC;
    });
    let f = find(&object(&data)).unwrap();
    assert_eq!(f.units[0].unfoldable, Some(Unfoldable::InternalLinkage));
}

#[test]
fn unknown_sections_pass_the_member_through() {
    let data = with_comdat(|o, _, _| {
        o.push_section(Section::new(
            Name::new(b".weird".to_vec()),
            0x4000_0040,
            SectionData::Bytes(Cow::Owned(vec![0; 4])),
        ));
    });
    assert_eq!(
        find(&object(&data)).unwrap_err(),
        Unfoldable::UnknownSection
    );
}

#[test]
fn identity_ignores_local_names_but_not_code() {
    let label = |name: &'static [u8]| {
        move |o: &mut Object<'static>, text: SectionId, _| {
            o.push_symbol(Symbol::new(
                Name::new(name.to_vec()),
                4,
                SectionNumber::Section(text),
                0,
                StorageClass::LABEL,
            ));
        }
    };
    let a = with_comdat(label(b"$LN5"));
    let b = with_comdat(label(b"$LN7"));
    let ia = find(&object(&a)).unwrap().units[0].identity;
    let ib = find(&object(&b)).unwrap().units[0].identity;
    assert_eq!(ia, ib, "labels named differently are the same code");
    let c = with_comdat(|o, text, _| {
        if let SectionData::Bytes(b) = &mut o.sections[text.index()].data {
            b.to_mut()[0] = 0x90;
        }
    });
    let ic = find(&object(&c)).unwrap().units[0].identity;
    assert_ne!(ia, ic);
}

#[test]
fn side_effects_and_directives() {
    let data = with_comdat(|o, _, _| {
        o.push_section(Section::new(
            Name::new(b".CRT$XCU".to_vec()),
            0x4030_0040,
            SectionData::Bytes(Cow::Owned(vec![0; 8])),
        ));
        o.push_section(Section::new(
            Name::new(b".drectve".to_vec()),
            0x0010_0A00,
            SectionData::Bytes(Cow::Owned(
                b" /FAILIFMISMATCH:\"_MSC_VER=1900\" /INCLUDE:__@@_PchSym_x".to_vec(),
            )),
        ));
    });
    let f = find(&object(&data)).unwrap();
    assert!(f.side_effects, "a non-COMDAT .CRT$XCU");
    assert_eq!(
        f.mismatches,
        [b"/FAILIFMISMATCH:\"_MSC_VER=1900\"".to_vec()]
    );
    // The PCH symbol's /INCLUDE alone isn't a side effect.
    let data = with_comdat(|o, _, _| {
        o.push_section(Section::new(
            Name::new(b".drectve".to_vec()),
            0x0010_0A00,
            SectionData::Bytes(Cow::Owned(b" /INCLUDE:__@@_PchSym_x".to_vec())),
        ));
    });
    assert!(!find(&object(&data)).unwrap().side_effects);
}

#[test]
fn a_unit_with_an_initializer_entry_stays() {
    // An inline variable's dynamic initializer: a COMDAT .CRT$XCU section
    // associative to the variable's section, pointing at the initializer.
    let data = with_comdat(|o, text, f| {
        let crt = o.push_section(Section::new(
            Name::new(b".CRT$XCU".to_vec()),
            0x4030_0040 | COMDAT,
            SectionData::Bytes(Cow::Owned(vec![0; 8])),
        ));
        let mut ss = Symbol::new(
            Name::new(b".CRT$XCU".to_vec()),
            0,
            SectionNumber::Section(crt),
            0,
            StorageClass::STATIC,
        );
        ss.aux = Aux::Section(turbonop_coff_object::SectionDefinition {
            selection: ComdatSelection::ASSOCIATIVE,
            number: Some(text),
            ..Default::default()
        });
        o.push_symbol(ss);
        o.sections[crt.index()]
            .relocations
            .push(turbonop_coff_object::Relocation {
                offset: 0,
                symbol: f,
                kind: 1,
            });
    });
    let f = find(&object(&data)).unwrap();
    assert!(!f.side_effects, "a COMDAT .CRT$XCU isn't the member's own");
    assert_eq!(f.units.len(), 1);
    assert_eq!(f.units[0].sections.len(), 2, "the entry is the unit's");
    assert_eq!(f.units[0].unfoldable, Some(Unfoldable::Initializer));
}

// ---- Declared sections (`--sections`).

use turbonop_fold::{SectionDeclaration, Sections};

fn declared(text: &str) -> Vec<SectionDeclaration> {
    turbonop_fold::sections::parse(text).unwrap()
}

/// `find_with`, with `declarations` (and `--locals=keep`).
fn find_declared<'a>(
    o: &Object<'a>,
    declarations: &[SectionDeclaration],
) -> Result<Facts<'a>, Unfoldable> {
    find_with(
        o,
        Mode {
            sections: Sections::new(declarations),
            ..Mode::default()
        },
    )
}

const DATA: u32 = 0x4030_0040;

/// A non-COMDAT data section of `name` with `bytes` bytes.
fn plain(o: &mut Object<'static>, name: &[u8], bytes: usize) -> SectionId {
    o.push_section(Section::new(
        Name::new(name.to_vec()),
        DATA,
        SectionData::Bytes(Cow::Owned(vec![0; bytes])),
    ))
}

/// A COMDAT section of `name` associative to `leader`.
fn associative(o: &mut Object<'static>, name: &[u8], leader: SectionId) -> SectionId {
    let s = o.push_section(Section::new(
        Name::new(name.to_vec()),
        DATA | COMDAT,
        SectionData::Bytes(Cow::Owned(vec![0; 8])),
    ));
    let mut ss = Symbol::new(
        Name::new(name.to_vec()),
        0,
        SectionNumber::Section(s),
        0,
        StorageClass::STATIC,
    );
    ss.aux = Aux::Section(turbonop_coff_object::SectionDefinition {
        selection: ComdatSelection::ASSOCIATIVE,
        number: Some(leader),
        ..Default::default()
    });
    o.push_symbol(ss);
    s
}

#[test]
fn a_declared_data_section_lets_its_member_fold() {
    let data = with_comdat(|o, _, _| {
        plain(o, b".mydata", 8);
    });
    let o = object(&data);
    assert_eq!(find(&o).unwrap_err(), Unfoldable::UnknownSection);
    let f = find_declared(&o, &declared(".mydata:data")).unwrap();
    assert!(!f.side_effects, "data isn't a side effect");
    assert_eq!(f.units.len(), 1);
    assert_eq!(f.units[0].unfoldable, None);
    // Its identity is the same as without the section: the section isn't
    // the unit's.
    let bare = with_comdat(|_, _, _| {});
    assert_eq!(
        f.units[0].identity,
        find(&object(&bare)).unwrap().units[0].identity
    );
    // Declared initializers, the same section gives the member side
    // effects, as a non-COMDAT .CRT$XCU does; empty, it gives none.
    let f = find_declared(&o, &declared(".mydata:initializers")).unwrap();
    assert!(f.side_effects);
    assert_eq!(f.units[0].unfoldable, None);
    let empty = with_comdat(|o, _, _| {
        plain(o, b".mydata", 0);
    });
    let f = find_declared(&object(&empty), &declared(".mydata:initializers")).unwrap();
    assert!(!f.side_effects);
}

#[test]
fn patterns_wildcards_and_case() {
    // The user's own `.CRT$`-like vectors: `.myinit$a`, `$m`, `$z`.
    let data = with_comdat(|o, _, _| {
        plain(o, b".myinit$a", 8);
        plain(o, b".myinit$m", 8);
        plain(o, b".myinit$z", 8);
    });
    let o = object(&data);
    let f = find_declared(&o, &declared(".myinit$*:initializers")).unwrap();
    assert!(f.side_effects);
    // Each name must be declared.
    for partial in [".myinit$a:initializers", ".myinit$a:data,.myinit$m:data"] {
        assert_eq!(
            find_declared(&o, &declared(partial)).unwrap_err(),
            Unfoldable::UnknownSection,
            "{partial}"
        );
    }
    let all = declared(".myinit$a:data,.myinit$m:data,.myinit$z:data");
    assert!(!find_declared(&o, &all).unwrap().side_effects);
    // The last declaration that matches decides.
    let f = find_declared(&o, &declared(".myinit$*:initializers,.myinit$*:data")).unwrap();
    assert!(!f.side_effects);
    // Names are case-sensitive.
    for other in [
        ".MYINIT$*:data",
        ".Myinit$*:data",
        ".myinit:data",
        ".myinit$:data",
    ] {
        assert_eq!(
            find_declared(&o, &declared(other)).unwrap_err(),
            Unfoldable::UnknownSection,
            "{other}"
        );
    }
    // The names turbolib knows keep their rules: a .CRT$XCU declared data
    // is still an initializer.
    let crt = with_comdat(|o, _, _| {
        plain(o, b".CRT$XCU", 8);
    });
    let f = find_declared(&object(&crt), &declared(".CRT$*:data")).unwrap();
    assert!(f.side_effects);
}

#[test]
fn long_names_are_matched_by_the_name_they_stand_for() {
    const LONG: &[u8] = b".my_long_custom_section$b";
    let data = with_comdat(|o, _, _| {
        plain(o, LONG, 8);
    });
    // The writer put the name in the string table: the header has `/<n>`.
    let raw = turbonop_coff_object::ObjectFile::parse(&data).unwrap();
    let header = raw
        .sections()
        .iter()
        .find(|s| raw.section_name(s) == LONG)
        .unwrap();
    assert_eq!(header.raw_name()[0], b'/');
    let o = object(&data);
    assert_eq!(o.sections.last().unwrap().name.as_bytes(), LONG);
    assert_eq!(find(&o).unwrap_err(), Unfoldable::UnknownSection);
    for d in [
        ".my_long_custom_section$b:data",
        ".my_long*:data",
        ".my_long_custom_section$*:data",
    ] {
        assert!(find_declared(&o, &declared(d)).is_ok(), "{d}");
    }
    assert!(find_declared(&o, &declared(".my_long_custom_section:data")).is_err());
    // (The name field's `/<offset>` isn't the name.)
    let field = String::from_utf8_lossy(header.raw_name())
        .trim_end_matches('\0')
        .to_string();
    assert!(find_declared(&o, &declared(&format!("{field}:data"))).is_err());
}

#[test]
fn a_comdat_in_a_declared_data_section_is_a_unit() {
    let data = with_comdat(|o, _, _| {
        let s = o.push_section(Section::new(
            Name::new(b".mytable$r".to_vec()),
            DATA | COMDAT,
            SectionData::Bytes(Cow::Owned(vec![7; 16])),
        ));
        let mut ss = Symbol::new(
            Name::new(b".mytable$r".to_vec()),
            0,
            SectionNumber::Section(s),
            0,
            StorageClass::STATIC,
        );
        ss.aux = Aux::Section(turbonop_coff_object::SectionDefinition {
            selection: ComdatSelection::ANY,
            ..Default::default()
        });
        o.push_symbol(ss);
        o.push_symbol(Symbol::new(
            Name::new(b"table".to_vec()),
            0,
            SectionNumber::Section(s),
            0,
            StorageClass::EXTERNAL,
        ));
    });
    let o = object(&data);
    let table = |f: &Facts<'_>| -> Option<Unfoldable> {
        let u = f
            .units
            .iter()
            .find(|u| u.externals.iter().any(|n| &**n == b"table"))
            .unwrap();
        assert_eq!(o.sections[u.leader.index()].name.as_bytes(), b".mytable$r");
        u.unfoldable
    };
    let f = find_declared(&o, &declared(".mytable$*:data")).unwrap();
    assert_eq!(f.units.len(), 2);
    assert_eq!(table(&f), None);
    // Declared initializers, the COMDAT stays: moved, its entry would take
    // the synthesized member's place in the order.
    let f = find_declared(&o, &declared(".mytable$*:initializers")).unwrap();
    assert!(!f.side_effects, "a COMDAT isn't the member's own");
    assert_eq!(table(&f), Some(Unfoldable::Initializer));
}

/// `with_comdat`'s `f` with a `.mymeta` section associative to it that
/// points at it (as `.pdata` does), whose fifth byte is `byte`.
fn with_meta(byte: u8) -> Vec<u8> {
    with_comdat(|o, text, f| {
        let meta = associative(o, b".mymeta", text);
        if let SectionData::Bytes(b) = &mut o.sections[meta.index()].data {
            b.to_mut()[4] = byte;
        }
        o.sections[meta.index()]
            .relocations
            .push(turbonop_coff_object::Relocation {
                offset: 0,
                symbol: f,
                kind: 3,
            });
    })
}

#[test]
fn an_associative_comdat_in_a_declared_section_moves_with_its_leader() {
    let data = with_meta(0);
    let o = object(&data);
    assert_eq!(find(&o).unwrap_err(), Unfoldable::UnknownSection);
    let f = find_declared(&o, &declared(".mymeta:data")).unwrap();
    assert_eq!(f.units.len(), 1);
    let u = &f.units[0];
    assert_eq!(u.sections.len(), 2, "the section is its leader's unit's");
    assert_eq!(
        o.sections[u.sections[1].index()].name.as_bytes(),
        b".mymeta"
    );
    assert_eq!(u.unfoldable, None);
    // Its bytes are part of the unit's identity, as any non-debug
    // section's are.
    let other = with_meta(1);
    let g = find_declared(&object(&other), &declared(".mymeta:data")).unwrap();
    assert_ne!(u.identity, g.units[0].identity);
    // Declared initializers, it holds the unit back.
    let f = find_declared(&o, &declared(".mymeta:initializers")).unwrap();
    assert_eq!(f.units[0].unfoldable, Some(Unfoldable::Initializer));
    assert!(!f.side_effects);
}

#[test]
fn declared_sections_keep_the_reference_checks() {
    // A declared data section outside COMDATs that points at a unit's
    // local label holds the unit back, as `.data` would.
    let data = with_comdat(|o, text, _| {
        let label = o.push_symbol(Symbol::new(
            Name::new(b"$LN1".to_vec()),
            4,
            SectionNumber::Section(text),
            0,
            StorageClass::LABEL,
        ));
        let s = plain(o, b".mydata", 8);
        o.sections[s.index()]
            .relocations
            .push(turbonop_coff_object::Relocation {
                offset: 0,
                symbol: label,
                kind: 1,
            });
    });
    let f = find_declared(&object(&data), &declared(".mydata:data")).unwrap();
    assert_eq!(f.units[0].unfoldable, Some(Unfoldable::ReferencedLocally));
    // A unit referring to a local of a declared section outside it.
    let data = with_comdat(|o, text, _| {
        let s = plain(o, b".mydata", 8);
        let local = o.push_symbol(Symbol::new(
            Name::new(b"$local".to_vec()),
            0,
            SectionNumber::Section(s),
            0,
            StorageClass::STATIC,
        ));
        o.sections[text.index()]
            .relocations
            .push(turbonop_coff_object::Relocation {
                offset: 0,
                symbol: local,
                kind: 4,
            });
    });
    let f = find_declared(&object(&data), &declared(".mydata:data")).unwrap();
    assert_eq!(f.units[0].unfoldable, Some(Unfoldable::LocalReference));
}

#[test]
fn the_unknown_sections_of_a_member() {
    let data = with_comdat(|o, _, _| {
        plain(o, b".b", 8);
        plain(o, b".a", 8);
        plain(o, b".b", 8);
        plain(o, b".rdata", 8);
    });
    let o = object(&data);
    let names = |d: &str| -> Vec<Vec<u8>> {
        unknown_sections(&o, Sections::new(&declared(d)))
            .iter()
            .map(|n| n.to_vec())
            .collect()
    };
    assert_eq!(names(".z:data"), [b".b".to_vec(), b".a".to_vec()]);
    assert_eq!(names(".a:data"), [b".b".to_vec()]);
    assert!(names(".a:data,.b:initializers").is_empty());
    assert!(registration(b".CRT$XCU", Sections::NONE));
    assert!(!registration(b".a", Sections::NONE));
    assert!(registration(
        b".a",
        Sections::new(&declared(".a:initializers"))
    ));
    assert!(!registration(b".a", Sections::new(&declared(".a:data"))));
}

#[test]
fn the_analyzer_reads_declared_sections() {
    use turbonop_fold::coff::member::read_with;
    let data = with_comdat(|o, _, _| {
        plain(o, b".myinit$a", 8);
        plain(o, b".mydata", 8);
    });
    let m = read_with(&data, Sections::NONE);
    assert!(!m.side_effects);
    assert_eq!(m.unknown_sections.len(), 2);
    let d = declared(".myinit$*:initializers,.mydata:data");
    let m = read_with(&data, Sections::new(&d));
    assert!(m.side_effects);
    assert!(m.unknown_sections.is_empty());
}

//! Declared sections (`--sections`), the report of the sections that keep
//! members from folding, and `--pull=relaxed`'s report of the index
//! entries synthesized members take.

use super::gathered as rewrite;
use super::*;
use crate::sections::{SectionDeclaration, Sections, parse};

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

fn inputs<'a>(members: &[(&'a [u8], &'a [u8])]) -> Vec<Input<'a>> {
    members
        .iter()
        .map(|&(name, data)| Input { name, data })
        .collect()
}

const PRESERVE: Options = Options {
    pull: Pull::Preserve,
    min_saving: 0,
    ..Options::DEFAULT
};
const RELAXED: Options = Options {
    pull: Pull::Relaxed,
    min_saving: 0,
    ..Options::DEFAULT
};

/// `options` with `declared`, and the unknown sections' report.
fn with<'a>(options: Options<'static>, declared: &'a [SectionDeclaration]) -> Options<'a> {
    Options {
        sections: Sections::new(declared),
        unknown_sections: true,
        ..options
    }
}

const DATA: u32 = 0x4030_0040;
const COMDAT: u32 = 0x1000;

/// A name that `objects.obj` and `objects-big.obj` both define in a unit
/// that folds (a vftable or inline function). (Relaxed: under Preserve,
/// two copies fold nothing, the first definer keeping its own.)
fn folding_name() -> Vec<u8> {
    let (a, b) = (fixture("objects.obj"), fixture("objects-big.obj"));
    let out = rewrite(&inputs(&[(b"a.obj", &a), (b"b.obj", &b)]), RELAXED);
    let synth = out.members.iter().find(|m| m.synthesized).unwrap();
    let o = object(&synth.data);
    o.symbols
        .iter()
        .find(|s| {
            s.is_external()
                && s.section.id().is_some()
                && !s.name.as_bytes().starts_with(b"__turbolib")
        })
        .map(|s| s.name.as_bytes().to_vec())
        .unwrap()
}

/// `data` with a non-COMDAT section of each of `plain`'s names, and, for
/// each of `associated`'s names, a COMDAT section associative to the
/// section defining `leader`, pointing at it.
fn with_sections(data: &[u8], plain: &[&[u8]], leader: &[u8], associated: &[&[u8]]) -> Vec<u8> {
    let mut o = object(data).into_owned();
    for name in plain {
        o.push_section(Section::new(
            Name::new(name.to_vec()),
            DATA,
            SectionData::Bytes(Cow::Owned(vec![1; 8])),
        ));
    }
    let target = o
        .symbols
        .iter()
        .position(|s| s.name.as_bytes() == leader && s.section.id().is_some())
        .unwrap();
    let text = o.symbols[target].section.id().unwrap();
    for name in associated {
        let mut s = Section::new(
            Name::new(name.to_vec()),
            DATA | COMDAT,
            SectionData::Bytes(Cow::Owned(vec![2; 8])),
        );
        s.relocations.push(turbonop_coff_object::Relocation {
            offset: 0,
            symbol: SymbolId(target as u32),
            // (IMAGE_REL_AMD64_ADDR64 or I386_DIR32: a pointer either way.)
            kind: if o.machine == Machine::I386 { 6 } else { 1 },
        });
        let id = o.push_section(s);
        let mut ss = Symbol::new(
            Name::new(name.to_vec()),
            0,
            SectionNumber::Section(id),
            0,
            StorageClass::STATIC,
        );
        ss.aux = Aux::Section(SectionDefinition {
            selection: ComdatSelection::ASSOCIATIVE,
            number: Some(text),
            ..Default::default()
        });
        o.push_symbol(ss);
    }
    o.sync_section_definitions();
    o.write().unwrap()
}

/// The sections of `data` named `name`, and whether each is a COMDAT.
fn sections_named(data: &[u8], name: &[u8]) -> Vec<bool> {
    object(data)
        .sections
        .iter()
        .filter(|s| s.name.as_bytes() == name)
        .map(|s| s.characteristics & COMDAT != 0)
        .collect()
}

#[test]
fn declared_data_sections_fold_and_associative_ones_move() {
    let leader = folding_name();
    let (a, b) = (fixture("objects.obj"), fixture("objects-big.obj"));
    let a = with_sections(&a, &[b".mydata"], &leader, &[b".mymeta$x"]);
    let b = with_sections(&b, &[b".mydata"], &leader, &[b".mymeta$x"]);
    // (A third member, a.obj's copy: under preserve, a.obj, the first
    // definer, keeps its copies, and the other two fold.)
    let c = a.clone();
    let i = inputs(&[(b"a.obj", &a), (b"b.obj", &b), (b"c.obj", &c)]);

    // Undeclared: every member passes through, and the report says why.
    let out = rewrite(&i, with(PRESERVE, &[]));
    let r = &out.report;
    assert_eq!(r.groups, 0);
    assert_eq!(r.passed_through[&Unfoldable::UnknownSection], 3);
    let names: Vec<&[u8]> = r.unknown_sections.iter().map(|u| &u.name[..]).collect();
    assert_eq!(names.len(), 2);
    assert!(names.contains(&&b".mydata"[..]) && names.contains(&&b".mymeta$x"[..]));
    for u in &r.unknown_sections {
        assert_eq!((u.members, u.alone), (3, 0), "{u:?}");
        assert!(u.bytes > 0, "{u:?}");
    }
    // What a declaration would let fold is what it does fold: of each
    // group's three copies, a's stays (its first definer's), b's and c's
    // move, and the synthesized member holds one: one copy saved.
    let declared = parse(".mydata:data,.mymeta$*:data").unwrap();
    let folded = rewrite(&i, with(PRESERVE, &declared));
    let f = &folded.report;
    assert!(f.groups > 0, "{f:?}");
    assert!(!f.passed_through.contains_key(&Unfoldable::UnknownSection));
    assert!(f.unknown_sections.is_empty());
    assert_eq!(r.unknown_sections[0].bytes, f.removed_bytes / 2);

    // The associative section moved with its leader, into the synthesized
    // member, from b and c; a kept its unit, and the section with it. The
    // plain one stayed in each member, as all non-COMDAT data does.
    let synth = folded.members.iter().find(|m| m.synthesized).unwrap();
    assert_eq!(sections_named(&synth.data, b".mymeta$x"), [true]);
    assert!(sections_named(&synth.data, b".mydata").is_empty());
    for m in folded.members.iter().filter(|m| !m.synthesized) {
        assert_eq!(sections_named(&m.data, b".mydata"), [false]);
        let kept = if &*m.name == b"a.obj" {
            &[true][..]
        } else {
            &[]
        };
        assert_eq!(sections_named(&m.data, b".mymeta$x"), kept);
    }

    // Declaring only one of the two names folds nothing, and says which
    // is left.
    let partial = parse(".mydata:data").unwrap();
    let r = rewrite(&i, with(PRESERVE, &partial)).report;
    assert_eq!(r.groups, 0);
    assert_eq!(r.unknown_sections.len(), 1);
    assert_eq!(r.unknown_sections[0].name, b".mymeta$x");
    assert_eq!(r.unknown_sections[0].alone, 3);
}

#[test]
fn declared_initializers_keep_their_order() {
    let leader = folding_name();
    let (a, b) = (fixture("objects.obj"), fixture("objects-big.obj"));
    // The unit holding `leader` has an entry in `.myinit$m`.
    let a = with_sections(&a, &[], &leader, &[b".myinit$m"]);
    let b = with_sections(&b, &[], &leader, &[b".myinit$m"]);
    // (Three members: under preserve, a.obj keeps its copies, the first
    // definer's, and the other two fold.)
    let c = a.clone();
    let i = inputs(&[(b"a.obj", &a), (b"b.obj", &b), (b"c.obj", &c)]);
    let as_data = parse(".myinit$*:data").unwrap();
    let as_initializers = parse(".myinit$*:initializers").unwrap();
    let data = rewrite(&i, with(PRESERVE, &as_data));
    let init = rewrite(&i, with(PRESERVE, &as_initializers));
    // As data, the unit moves; as initializers, it stays in each member,
    // where its entry is in its object's order, and the rest folds.
    let in_synth = |out: &Output<'_>| -> usize {
        out.members
            .iter()
            .filter(|m| m.synthesized)
            .map(|m| sections_named(&m.data, b".myinit$m").len())
            .sum()
    };
    assert_eq!(in_synth(&data), 1);
    assert_eq!(in_synth(&init), 0);
    assert!(init.report.groups > 0);
    assert_eq!(init.report.groups + 1, data.report.groups);
    assert_eq!(init.report.not_folded[&Unfoldable::Initializer], 3);
    for m in init.members.iter().filter(|m| !m.synthesized) {
        assert_eq!(sections_named(&m.data, b".myinit$m"), [true]);
    }

    // A non-COMDAT section declared initializers is a side effect, which
    // doesn't keep its member's groups from folding under preserve (the
    // index is the original's: its first definer keeps its copies, the
    // others alias them), as under relaxed, where the index entries taken
    // from it are reported.
    let a2 = with_sections(&fixture("objects.obj"), &[b".myinit$a"], &leader, &[]);
    let b2 = fixture("objects-big.obj");
    let c2 = fixture("objects.obj");
    let i = inputs(&[(b"a.obj", &a2), (b"b.obj", &b2), (b"c.obj", &c2)]);
    let r = rewrite(&i, with(PRESERVE, &as_initializers)).report;
    assert!(r.groups > 0);
    assert_eq!(
        r.groups,
        rewrite(&i, with(PRESERVE, &as_data)).report.groups
    );
    let r = rewrite(&i, with(RELAXED, &as_initializers)).report;
    assert_eq!(r.index_changes.with_side_effects.len(), 1);
    let r = rewrite(&i, with(RELAXED, &as_data)).report;
    assert!(r.index_changes.with_side_effects.is_empty());
}

#[test]
fn relaxed_reports_the_index_entries_synthesized_members_take() {
    let (a, b) = (fixture("objects.obj"), fixture("objects-big.obj"));
    // a.obj with a dynamic initializer, first: the index names it for
    // every name the two define.
    let mut o = object(&a).into_owned();
    o.push_section(Section::new(
        Name::new(b".CRT$XCU".to_vec()),
        DATA,
        SectionData::Bytes(Cow::Owned(vec![0; 8])),
    ));
    let a = o.write().unwrap();
    let i = inputs(&[(b"a.obj", &a), (b"b.obj", &b)]);
    let out = rewrite(&i, RELAXED);
    let x = &out.report.index_changes;
    assert!(out.report.groups > 0);
    // Each folded group's names: here one each.
    assert_eq!(x.names, out.report.groups);
    assert_eq!(x.members, 1, "a.obj, the first definer of all of them");
    assert_eq!(x.with_side_effects.len(), 1);
    let e = &x.with_side_effects[0];
    assert_eq!((e.member, e.passed_through), (0, None));
    assert_eq!(e.names.len() as u64, x.names);
    // The synthesized member defines each of them, first in the archive.
    let synth = object(&out.members[0].data);
    assert!(out.members[0].synthesized);
    for n in &e.names {
        assert!(
            synth
                .symbols
                .iter()
                .any(|s| s.name.as_bytes() == &n[..] && s.section.id().is_some())
        );
    }
    // b.obj first, the index named it, which has no side effects.
    let i = inputs(&[(b"b.obj", &b), (b"a.obj", &a)]);
    let x = rewrite(&i, RELAXED).report.index_changes;
    assert_eq!(x.members, 1);
    assert!(x.with_side_effects.is_empty());
    // Under preserve, nothing changes, and nothing is reported.
    let i = inputs(&[(b"b.obj", &b), (b"a.obj", &a)]);
    assert_eq!(
        rewrite(&i, PRESERVE).report.index_changes,
        IndexChanges::default()
    );
}

#[test]
fn relaxed_lists_passed_through_definers_but_import_objects() {
    let (a, b) = (fixture("objects.obj"), fixture("objects-big.obj"));
    let leader = folding_name();
    // A first member passed through for its unknown section, defining the
    // names the others fold: its side effects are unread.
    let c = with_sections(&a, &[b".unknown"], &leader, &[]);
    let i = inputs(&[(b"c.obj", &c), (b"a.obj", &a), (b"b.obj", &b)]);
    let out = rewrite(&i, with(RELAXED, &[]));
    let x = &out.report.index_changes;
    assert!(out.report.groups > 0);
    assert_eq!(x.with_side_effects.len(), 1);
    assert_eq!(x.with_side_effects[0].member, 0);
    assert_eq!(
        x.with_side_effects[0].passed_through,
        Some(Unfoldable::UnknownSection)
    );
    assert_eq!(out.report.unknown_sections.len(), 1);
    assert_eq!(out.report.unknown_sections[0].name, b".unknown");
    // (Its copies fold with the others: all of its units' bytes but the
    // ones with one copy.)
    assert!(out.report.unknown_sections[0].bytes > 0);
}

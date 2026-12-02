use super::gathered as rewrite;
use super::*;
use std::collections::{HashMap, HashSet};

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

/// External definitions in each of `datas`, by name.
fn defined(datas: &[&[u8]]) -> HashMap<Vec<u8>, Vec<usize>> {
    let mut out: HashMap<Vec<u8>, Vec<usize>> = HashMap::new();
    for (i, d) in datas.iter().enumerate() {
        for s in &object(d).symbols {
            if s.is_external() && s.section != SectionNumber::Undefined {
                out.entry(s.name.as_bytes().to_vec()).or_default().push(i);
            }
        }
    }
    out
}

fn undefined(data: &[u8]) -> HashSet<Vec<u8>> {
    object(data)
        .symbols
        .iter()
        .filter(|s| s.section == SectionNumber::Undefined && s.is_external())
        .map(|s| s.name.as_bytes().to_vec())
        .collect()
}

/// Two members with the same code (objects.obj in both formats).
fn pair() -> (Vec<u8>, Vec<u8>) {
    (fixture("objects.obj"), fixture("objects-big.obj"))
}

/// Three members with the same code: [`pair`], and objects.obj again (to
/// be named otherwise). Under Preserve, the first keeps its copies (the
/// index names it for their names) and the other two fold.
fn trio() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let (a, b) = pair();
    (a.clone(), b, a)
}

fn inputs<'a>(members: &[(&'a [u8], &'a [u8])]) -> Vec<Input<'a>> {
    members
        .iter()
        .map(|&(name, data)| Input { name, data })
        .collect()
}

const RELAXED: Options = Options {
    pull: Pull::Relaxed,
    min_saving: 0,
    max_members: None,
    fold: crate::Fold::Identical,
    locals: crate::Locals::Keep,
    odr: false,
    precomp: crate::coff::rewrite::Precomp::None,
    ..Options::DEFAULT
};
const PRESERVE: Options = Options {
    pull: Pull::Preserve,
    min_saving: 0,
    max_members: None,
    fold: crate::Fold::Identical,
    locals: crate::Locals::Keep,
    odr: false,
    precomp: crate::coff::rewrite::Precomp::None,
    ..Options::DEFAULT
};

/// Rewritten and synthesized members are their bytes and holes: gathered,
/// they are objects (the same as `gathered` gives), and their symbols for
/// the archive index read from the bytes alone are those of the gathered
/// objects.
#[test]
fn members_with_holes() {
    use turbonop_archive::coff::Tool;
    use turbonop_archive::coff::symbols::{member_symbols, object_symbols};
    use turbonop_coff_object::ObjectFile;
    let (a, b, c) = trio();
    for options in [PRESERVE, RELAXED] {
        let i = inputs(&[(b"a.obj", &a), (b"b.obj", &b), (b"c.obj", &c)]);
        let out = super::rewrite(&i, options);
        let whole = rewrite(&i, options);
        let mut holes = 0;
        for (m, w) in out.members.iter().zip(&whole.members) {
            assert_eq!(m.file(), w.data);
            assert_eq!(m.len(), w.data.len());
            holes += m.holes.len();
            let Some(at) = m.symbol_table else {
                assert!(m.holes.is_empty());
                continue;
            };
            assert!(m.holes.windows(2).all(|h| h[0].0 + h[0].1.len() <= h[1].0));
            for tool in [Tool::LibExe, Tool::LlvmLib] {
                let file = m.file();
                assert_eq!(
                    object_symbols(&ObjectFile::parse_at(&m.data, at).unwrap(), tool, false)
                        .unwrap(),
                    member_symbols(&file, tool, false).unwrap()
                );
            }
        }
        assert!(holes > 0);
    }
}

/// The size of the `lib.exe /Brepro` archive of `members` (as turbolib
/// writes it: under Preserve, each synthesized member indexed for its
/// anchor alone).
fn archive_size(members: &[OutputMember<'_>]) -> u64 {
    use turbonop_archive::Fields;
    use turbonop_archive::coff::symbols::member_symbols;
    use turbonop_archive::coff::{
        Index, Layout, MemberHeader, MemberSymbol, SizeLimit, Style, Tool,
    };
    let files: Vec<Vec<u8>> = members.iter().map(|m| m.file().into_owned()).collect();
    let symbols = members.iter().zip(&files).map(|(m, f)| {
        let mut s = member_symbols(f, Tool::LibExe, false).unwrap_or_default();
        if let Some(names) = &m.index_only {
            s.symbols = names
                .iter()
                .map(|n| MemberSymbol::defined(n.as_slice()))
                .collect();
        }
        s
    });
    let index = Index::build((0u32..).zip(symbols), Tool::LibExe, false);
    let fields = Fields::new(b"-1", b"", b"", b"100666").unwrap();
    let headers: Vec<MemberHeader<'_>> = members
        .iter()
        .map(|m| MemberHeader {
            name: &m.name,
            fields,
            size: m.len() as u64,
        })
        .collect();
    Layout::new(&headers, &index, Style::LibExeBrepro, SizeLimit::FourGiB)
        .unwrap()
        .size()
}

/// The fixtures' sets of members that fold together, with their names.
fn fixture_sets() -> Vec<Vec<(Vec<u8>, Vec<u8>)>> {
    let set = |names: &[&str]| -> Vec<(Vec<u8>, Vec<u8>)> {
        names
            .iter()
            .map(|n| {
                (
                    n.rsplit('/').next().unwrap().as_bytes().to_vec(),
                    fixture(n),
                )
            })
            .collect()
    };
    // (objects.obj a second time, named otherwise: under Preserve, the
    // first member keeps its copies, and two copies of each would fold
    // nothing.)
    let mut objects = set(&["objects.obj", "objects-big.obj"]);
    objects.push((b"objects-copy.obj".to_vec(), fixture("objects.obj")));
    vec![
        objects,
        set(&[
            "fold/msvc-a.obj",
            "fold/msvc-b.obj",
            "fold/msvc-c.obj",
            "fold/msvc-d.obj",
        ]),
        set(&[
            "fold/clang-a.obj",
            "fold/clang-b.obj",
            "fold/clang-c.obj",
            "fold/clang-d.obj",
        ]),
        set(&["fold/msvc-pch.obj", "fold/msvc-u1.obj", "fold/msvc-u2.obj"]),
        set(&[
            "loose/msvc-od-a.obj",
            "loose/msvc-od-b.obj",
            "loose/msvc-od-c.obj",
        ]),
        set(&[
            "loose/msvc-o2-a.obj",
            "loose/msvc-o2-b.obj",
            "loose/msvc-o2-c.obj",
        ]),
        set(&[
            "loose/msvc-odnogy-a.obj",
            "loose/msvc-odnogy-b.obj",
            "loose/msvc-odnogy-c.obj",
        ]),
        set(&[
            "loose/clang-od-a.obj",
            "loose/clang-od-b.obj",
            "loose/clang-od-c.obj",
        ]),
    ]
}

fn set_inputs(set: &[(Vec<u8>, Vec<u8>)]) -> Vec<Input<'_>> {
    set.iter()
        .map(|(n, d)| Input { name: n, data: d })
        .collect()
}

fn unfolded(i: &[Input<'_>]) -> u64 {
    archive_size(&i.iter().map(super::passed_through).collect::<Vec<_>>())
}

/// `--min-saving`'s accounting against the real sizes: on every fixture
/// set, in both modes, the net saving counted for the members made (each
/// one's lower bound, summed) is at most what the library saves, as
/// `lib.exe /Brepro` lays it out; and with one synthesized member, close
/// to it (the bound charges in full what it can't know exactly: the
/// aliases' default, padding, an EC index entry, a fresh layout).
#[test]
fn the_net_saving_is_at_most_the_librarys() {
    let mut checked = 0;
    for set in fixture_sets() {
        let i = set_inputs(&set);
        let unfolded = unfolded(&i);
        for options in [PRESERVE, RELAXED] {
            // Every member that saves anything, net, made.
            let out = rewrite(
                &i,
                Options {
                    min_saving: 1,
                    ..options
                },
            );
            let r = &out.report;
            if r.synthesized == 0 {
                continue;
            }
            let saved = unfolded as i64 - archive_size(&out.members) as i64;
            let name = String::from_utf8_lossy(&set[0].0).into_owned();
            assert!(
                r.net_saving <= saved,
                "{name}: counted {} > {saved} saved",
                r.net_saving
            );
            if r.synthesized == 1 {
                assert!(
                    saved - r.net_saving < 200,
                    "{name}: {saved} {}",
                    r.net_saving
                );
            }
            checked += 1;
        }
    }
    // (Under Preserve, a set whose copies come in twos folds nothing: the
    // first definer keeps its copy, and the other is left alone.)
    assert!(checked >= 6, "{checked}");
}

/// `--min-saving`: a synthesized member is made exactly when its net
/// saving (its lower bound, `cost::Bounds::net`) is at least the minimum;
/// one that isn't leaves its groups' copies where they were.
#[test]
fn a_synthesized_member_that_saves_too_little_isnt_made() {
    let (a, b, c) = trio();
    let i = inputs(&[(b"a.obj", &a), (b"b.obj", &b), (b"c.obj", &c)]);
    let all = rewrite(&i, PRESERVE);
    let r = &all.report;
    assert_eq!(r.synthesized, 1);
    // Two copies of each group move (the first member keeps its own): each
    // group saves one copy.
    assert_eq!(r.copies_removed, 2 * r.groups);
    let gross = r.removed_bytes / 2;
    assert!(gross > 0);

    // The net saving, counted with any minimum.
    let counted = rewrite(
        &i,
        Options {
            min_saving: 1,
            ..PRESERVE
        },
    );
    let net = counted.report.net_saving;
    assert!(net > 0, "{net} {gross}");

    // Exactly the net saving: made, the same bytes as with no minimum.
    let at = rewrite(
        &i,
        Options {
            min_saving: net as u64,
            ..PRESERVE
        },
    );
    assert_eq!(at.report.synthesized, 1);
    assert_eq!(at.report.net_saving, net);
    assert_eq!(at.members.len(), all.members.len());
    for (x, y) in at.members.iter().zip(&all.members) {
        assert_eq!(x.data, y.data);
        assert_eq!(x.name, y.name);
    }
    assert!(!at.report.not_folded.contains_key(&Unfoldable::SmallMember));
    assert_eq!(at.report.small_members, 0);

    // One byte more: nothing folds, and the members are the inputs.
    let above = rewrite(
        &i,
        Options {
            min_saving: net as u64 + 1,
            ..PRESERVE
        },
    );
    let q = &above.report;
    assert_eq!(q.synthesized, 0);
    assert_eq!((q.small_members, q.small_members_measured), (1, 1));
    assert_eq!((q.groups, q.copies_removed, q.removed_bytes), (0, 0, 0));
    assert_eq!(q.rewritten, 0);
    assert_eq!(q.net_saving, 0);
    assert_eq!(q.not_folded[&Unfoldable::SmallMember], r.copies_removed);
    assert_eq!(q.not_folded_bytes[&Unfoldable::SmallMember], gross);
    assert_eq!(above.members.len(), 3);
    assert_eq!(&*above.members[0].data, &a[..]);
    assert_eq!(&*above.members[1].data, &b[..]);
    assert_eq!(&*above.members[2].data, &c[..]);

    // Far above anything it could save: not even made to be measured.
    let far = rewrite(
        &i,
        Options {
            min_saving: 1 << 30,
            ..PRESERVE
        },
    );
    let f = &far.report;
    assert_eq!((f.small_members, f.small_members_measured), (1, 0));
    assert_eq!(f.synthesized, 0);
}

/// A synthesized member not made, among several: the others keep their
/// names, anchors, and bytes, which don't depend on which members are made
/// (only on the library and the set of members each is for), so the
/// members kept are the same bytes as without the accounting.
#[test]
fn members_after_one_not_made_keep_their_names_and_bytes() {
    let mut checked = 0;
    for set in fixture_sets() {
        let i = set_inputs(&set);
        for options in [PRESERVE, RELAXED] {
            let all = rewrite(&i, options);
            let n = all.report.synthesized;
            if n < 2 {
                continue;
            }
            let counted = rewrite(
                &i,
                Options {
                    min_saving: 1,
                    ..options
                },
            );
            // Each member's net saving, from the minimums at which it stops
            // being made: the minimum just above the smallest one drops the
            // first member that saves the least.
            let synthesized = |o: &Output<'_>| -> Vec<Vec<u8>> {
                o.members
                    .iter()
                    .filter(|m| m.synthesized)
                    .map(|m| m.name.to_vec())
                    .collect()
            };
            let mut min = 1u64;
            let mut last = counted;
            loop {
                let names = synthesized(&last);
                for m in last.members.iter().filter(|m| m.synthesized) {
                    let name = String::from_utf8_lossy(&m.name);
                    assert!(name.starts_with("turbolib0-"), "{name}");
                    let same = all
                        .members
                        .iter()
                        .find(|a| a.name == m.name)
                        .unwrap_or_else(|| panic!("{name} is made without the accounting"));
                    assert!(
                        same.data == m.data && same.holes == m.holes,
                        "{name}: the same bytes"
                    );
                }
                if names.is_empty() {
                    break;
                }
                // Raise the minimum until a member drops.
                let before = names.len();
                let mut next = last;
                while synthesized(&next).len() == before {
                    min = min * 2 + 1;
                    next = rewrite(
                        &i,
                        Options {
                            min_saving: min,
                            ..options
                        },
                    );
                }
                checked += 1;
                assert_eq!(next.report.remade, 0, "nothing named otherwise");
                last = next;
            }
        }
    }
    let _ = checked;
}

#[test]
fn identical_copies_fold_into_one_synthesized_member() {
    let (a, b, c) = trio();
    let i = inputs(&[(b"a.obj", &a), (b"b.obj", &b), (b"c.obj", &c)]);
    let out = rewrite(&i, PRESERVE);
    let r = &out.report;
    assert!(r.groups > 0, "{r:?}");
    // The first member keeps its copies (the index names it for their
    // names); the other two give theirs up.
    assert_eq!(r.copies_removed, 2 * r.groups);
    assert_eq!(r.rewritten, 2);
    assert_eq!(r.synthesized, 1, "one member set: b.obj and c.obj");
    assert!(r.bytes_out < r.bytes_in);
    assert_eq!(out.members.len(), 4);
    assert_eq!(&*out.members[0].name, b"a.obj");
    assert_eq!(
        &*out.members[0].data,
        &a[..],
        "the first definer, unchanged"
    );
    assert_eq!(&*out.members[1].name, b"b.obj");
    assert_eq!(&*out.members[2].name, b"c.obj");
    assert!(out.members[3].synthesized, "synthesized members last");
    // Under Relaxed, first, and every copy moves.
    let relaxed = rewrite(&i, RELAXED);
    assert!(relaxed.members[0].synthesized);
    assert_eq!(relaxed.report.copies_removed, 3 * relaxed.report.groups);

    // Every name defined before is defined after, and a folded one only in
    // the synthesized member and the first definer.
    let before = defined(&[&a, &b, &c]);
    let datas: Vec<&[u8]> = out.members.iter().map(|m| &*m.data).collect();
    let after = defined(&datas);
    for name in before.keys() {
        assert!(
            after.contains_key(name),
            "{}",
            String::from_utf8_lossy(name)
        );
    }
    for (name, members) in &after {
        if members.contains(&3) && !name.starts_with(b"__turbolib$anchor$") {
            assert_eq!(
                members,
                &[0, 3],
                "{} folded once",
                String::from_utf8_lossy(name)
            );
        }
    }
    // Each member that gave copies up refers to the synthesized member's
    // anchor.
    let synth = object(&out.members[3].data);
    let anchor: Vec<u8> = synth
        .symbols
        .iter()
        .find(|s| s.name.as_bytes().starts_with(b"__turbolib$anchor$"))
        .map(|s| s.name.as_bytes().to_vec())
        .expect("an anchor");
    for m in &out.members[1..3] {
        assert!(undefined(&m.data).contains(&anchor));
    }
    for m in &out.members {
        assert_eq!(object(&m.data).machine, Machine::AMD64);
    }
}

/// A member that gave up copies names its anchors before any other external
/// or weak external record (link.exe's load order: see `anchors_first`),
/// and its weak externals' defaults and relocations survive the insertion.
#[test]
fn anchors_come_before_every_other_external_record() {
    let (a, b, c) = trio();
    let out = rewrite(
        &inputs(&[(b"a.obj", &a), (b"b.obj", &b), (b"c.obj", &c)]),
        PRESERVE,
    );
    // (The first member keeps its copies: no anchors.)
    for (m, original) in out.members[1..3].iter().zip([&b, &c]) {
        let o = object(&m.data);
        let is_anchor = |s: &Symbol<'_>| s.name.as_bytes().starts_with(b"__turbolib$anchor$");
        let external =
            |s: &Symbol<'_>| s.is_external() || s.storage_class == StorageClass::WEAK_EXTERNAL;
        let anchors: Vec<usize> = (0..o.symbols.len())
            .filter(|&i| is_anchor(&o.symbols[i]))
            .collect();
        assert!(!anchors.is_empty());
        let first = o.symbols.iter().position(external).unwrap();
        assert_eq!(anchors, (first..first + anchors.len()).collect::<Vec<_>>());
        // What precedes the anchors is what preceded the first external.
        let before = object(original);
        let lead = before.symbols.iter().position(external).unwrap();
        assert_eq!(first, lead);
        // Each alias still names the default; each relocation, a symbol.
        let mut aliases = 0;
        for s in &o.symbols {
            if let Aux::WeakExternal(w) = &s.aux
                && w.search == weak_search::ALIAS
            {
                aliases += 1;
                assert_eq!(o.symbols[w.tag.index()].name.as_bytes(), b"__ImageBase");
            }
        }
        assert!(aliases > 0);
        for sec in &o.sections {
            for r in &sec.relocations {
                assert!(!is_anchor(&o.symbols[r.symbol.index()]));
            }
        }
    }
}

#[test]
fn the_output_is_the_same_every_time() {
    let (a, b) = pair();
    let i = inputs(&[(b"a.obj", &a), (b"b.obj", &b)]);
    let x = rewrite(&i, PRESERVE);
    let y = rewrite(&i, PRESERVE);
    assert_eq!(x.members.len(), y.members.len());
    for (m, n) in x.members.iter().zip(&y.members) {
        assert_eq!(m.data, n.data);
    }
}

#[test]
fn a_single_member_is_left_alone() {
    let a = fixture("objects.obj");
    let out = rewrite(&inputs(&[(b"a.obj", &a)]), PRESERVE);
    assert_eq!(out.report.groups, 0);
    assert_eq!(out.members.len(), 1);
    assert!(matches!(out.members[0].data, Cow::Borrowed(_)));
}

/// `data` with a non-COMDAT `.CRT$XCU` section: a member with side effects.
fn with_initializer(data: &[u8]) -> Vec<u8> {
    let mut o = object(data).into_owned();
    o.push_section(Section::new(
        Name::new(b".CRT$XCU".to_vec()),
        0x4030_0040,
        SectionData::Bytes(Cow::Owned(vec![0; 8])),
    ));
    o.write().unwrap()
}

/// A member for [`index_of`]: its name, bytes, and the names the index
/// lists for it if not those it defines.
type Indexed<'a> = (&'a [u8], Vec<u8>, Option<Vec<Vec<u8>>>);

/// The archive index `lib.exe` builds for `members` (each name to its
/// first member in archive order), with each synthesized member listed
/// for its [`OutputMember::index_only`] names, as turbolib writes it: each
/// name, and its member's name.
fn index_of(members: &[Indexed<'_>]) -> HashMap<Vec<u8>, Vec<u8>> {
    use turbonop_archive::coff::Tool;
    use turbonop_archive::coff::symbols::member_symbols;
    let mut out = HashMap::new();
    for (name, data, only) in members {
        let listed: Vec<Vec<u8>> = match only {
            Some(names) => names.clone(),
            None => member_symbols(data, Tool::LibExe, false)
                .unwrap()
                .symbols
                .iter()
                .map(|s| s.name.to_vec())
                .collect(),
        };
        for n in listed {
            out.entry(n).or_insert_with(|| name.to_vec());
        }
    }
    out
}

/// Groups fold under preserve whatever their first definer does when
/// loaded (side effects included): the first definer keeps its copies,
/// every other member that gave a name up keeps it defined, as an alias,
/// and the index sends every name of the original to the member it sent it
/// to, so a link that loaded a member for one of them still does.
#[test]
fn preserve_folds_groups_whose_first_definer_has_side_effects_and_keeps_the_index() {
    let (a, b, c) = trio();
    let a = with_initializer(&a);
    for order in [[0, 1, 2], [1, 0, 2], [1, 2, 0]] {
        let named: [(&[u8], &[u8]); 3] = [(b"a.obj", &a), (b"b.obj", &b), (b"c.obj", &c)];
        let i = inputs(&order.map(|k| named[k]));
        let out = rewrite(&i, PRESERVE);
        assert!(out.report.groups > 0, "{order:?}");
        // As many groups as relaxed, which folds regardless.
        assert_eq!(out.report.groups, rewrite(&i, RELAXED).report.groups);
        let before: Vec<Indexed<'_>> = i.iter().map(|m| (m.name, m.data.to_vec(), None)).collect();
        let after: Vec<Indexed<'_>> = out
            .members
            .iter()
            .map(|m| (&m.name[..], m.data.to_vec(), m.index_only.clone()))
            .collect();
        let (before, after) = (index_of(&before), index_of(&after));
        for (n, m) in &before {
            assert_eq!(
                after.get(n),
                Some(m),
                "{order:?}: {}",
                String::from_utf8_lossy(n)
            );
        }
        // The first definer keeps its copies, unchanged; the others' moved
        // names are aliases of the default.
        assert_eq!(&*out.members[0].data, i[0].data, "{order:?}");
        let is_alias = |s: &Symbol<'_>| {
            s.storage_class == turbonop_coff::StorageClass::WEAK_EXTERNAL
                && matches!(s.aux, Aux::WeakExternal(w) if w.search == turbonop_coff::weak_search::ALIAS)
        };
        for m in &out.members[1..3] {
            assert!(object(&m.data).symbols.iter().any(is_alias), "{order:?}");
        }
    }
}

#[test]
fn preserve_holds_back_names_defined_differently_elsewhere() {
    let (a, b, d) = trio();
    let three = inputs(&[(b"a.obj", &a), (b"b.obj", &b), (b"d.obj", &d)]);
    let folded = rewrite(&three, PRESERVE).report.groups;
    assert!(folded > 0);
    // A fourth member defining one of the folded names differently: a copy
    // of a.obj with one COMDAT's first code byte changed.
    let mut o = object(&a).into_owned();
    let text = o
        .sections
        .iter()
        .position(|s| {
            s.name.as_bytes().starts_with(b".text")
                && s.characteristics & 0x1000 != 0
                && s.size() > 0
        })
        .unwrap();
    if let SectionData::Bytes(bytes) = &mut o.sections[text].data {
        bytes.to_mut()[0] ^= 0xFF;
    }
    let c = o.write().unwrap();
    // Wherever the different copy is, its name stays: which copy a link
    // keeps depends on which members it loads, and in what order. (First,
    // it is the first definer of the others too, which keeps its copies:
    // the other three fold.)
    for order in [
        [
            (&b"a.obj"[..], &a),
            (b"b.obj", &b),
            (b"d.obj", &d),
            (b"c.obj", &c),
        ],
        [
            (&b"c.obj"[..], &c),
            (b"a.obj", &a),
            (b"b.obj", &b),
            (b"d.obj", &d),
        ],
    ] {
        let four = inputs(&order.map(|(n, d)| (n, d.as_slice())));
        let preserve = rewrite(&four, PRESERVE);
        assert!(
            preserve
                .report
                .not_folded
                .contains_key(&Unfoldable::OtherDefinitions)
        );
        assert_eq!(preserve.report.groups, folded - 1);
        // Relaxed folds the identical copies anyway.
        assert_eq!(rewrite(&four, RELAXED).report.groups, folded);
    }
}

#[test]
fn preserve_folds_copies_whose_environments_alone_differ() {
    let (a, b, d) = trio();
    let folded = rewrite(
        &inputs(&[(b"d.obj", &d), (b"a.obj", &a), (b"b.obj", &b)]),
        PRESERVE,
    )
    .report
    .groups;
    assert!(folded > 0);
    // In d.obj's place, a member with the same code but another
    // /FAILIFMISMATCH: its copies are another environment's, alone there,
    // but the same code, so the other two still fold (and it, the first
    // definer, keeps its copies, as d.obj did).
    let mut o = object(&a).into_owned();
    o.push_section(Section::new(
        Name::new(b".drectve".to_vec()),
        0x0010_0A00,
        SectionData::Bytes(Cow::Owned(b" /FAILIFMISMATCH:\"x=1\"".to_vec())),
    ));
    let c = o.write().unwrap();
    let three = inputs(&[(b"c.obj", &c), (b"a.obj", &a), (b"b.obj", &b)]);
    assert_eq!(rewrite(&three, PRESERVE).report.groups, folded);
}

#[test]
fn passed_through_members_are_unchanged() {
    let (a, b, c) = trio();
    let imports = fixture("imports.lib");
    let archive = turbonop_archive::Archive::parse(&imports).unwrap();
    let import = archive
        .files()
        .find(|m| turbonop_coff_object::import_object::ImportObject::is_import_object(m.data))
        .unwrap();
    let ltcg = fixture("ltcg.obj");
    let out = rewrite(
        &inputs(&[
            (b"i.obj", import.data),
            (b"a.obj", &a),
            (b"l.obj", &ltcg),
            (b"b.obj", &b),
            (b"c.obj", &c),
        ]),
        PRESERVE,
    );
    assert_eq!(out.report.passed_through[&Unfoldable::Import], 1);
    assert_eq!(out.report.passed_through[&Unfoldable::Ltcg], 1);
    assert_eq!(&*out.members[0].data, import.data);
    assert_eq!(&*out.members[2].data, &ltcg[..]);
    assert!(out.report.groups > 0);
}

/// `--max-members`: on every fixture set, in both modes, at each limit,
/// at most that many synthesized members are made; each holds only
/// COMDATs that every member anchoring it defined before (so a link that
/// loads it through any of them gets nothing that member didn't bring);
/// every name is still defined; and a member that anchors no synthesized
/// member defining a name it defined keeps its own copy. Some fixtures
/// fold partially (some copies kept) at the small limits.
#[test]
fn max_members_folds_only_within_the_givers() {
    use super::budget::MaxMembers;
    const ANCHOR: &[u8] = b"__turbolib$anchor$";
    let mut partial = 0;
    let mut checked = 0;
    for set in fixture_sets() {
        let i = set_inputs(&set);
        let datas: Vec<&[u8]> = i.iter().map(|x| x.data).collect();
        let before = defined(&datas);
        for options in [PRESERVE, RELAXED] {
            let unlimited = rewrite(&i, options).report.synthesized;
            for limit in [0, 1, 2, 3, 100] {
                let out = rewrite(
                    &i,
                    Options {
                        max_members: Some(MaxMembers::Count(limit)),
                        ..options
                    },
                );
                let name = String::from_utf8_lossy(&set[0].0).into_owned();
                let synthesized: Vec<&OutputMember<'_>> =
                    out.members.iter().filter(|m| m.synthesized).collect();
                assert!(synthesized.len() as u64 <= limit, "{name} {limit}");
                assert!(synthesized.len() as u64 <= unlimited.max(limit), "{name}");
                let b = out.report.budget.expect("a budget's report");
                partial += b.kept_copies;
                // Each synthesized member's anchor and the names it defines.
                let mut held: Vec<(Vec<u8>, Vec<Vec<u8>>)> = Vec::new();
                for s in &synthesized {
                    let file = s.file();
                    let o = object(&file);
                    let defs: Vec<&[u8]> = o
                        .symbols
                        .iter()
                        .filter(|y| y.is_external() && y.section != SectionNumber::Undefined)
                        .map(|y| y.name.as_bytes())
                        .collect();
                    let anchor = *defs.iter().find(|n| n.starts_with(ANCHOR)).unwrap();
                    let mut anchored = 0;
                    for m in out.members.iter().filter(|m| !m.synthesized) {
                        if !undefined(&m.file()).contains(anchor) {
                            continue;
                        }
                        anchored += 1;
                        let k = i.iter().position(|x| x.name == &*m.name).unwrap();
                        for d in defs.iter().filter(|n| !n.starts_with(b"__turbolib$")) {
                            assert!(
                                before.get(*d).is_some_and(|v| v.contains(&k)),
                                "{name} {limit}: {} anchors a member defining {} it didn't",
                                String::from_utf8_lossy(&m.name),
                                String::from_utf8_lossy(d)
                            );
                        }
                    }
                    assert!(anchored >= 2, "{name} {limit}: {anchored} givers");
                    held.push((anchor.to_vec(), defs.iter().map(|d| d.to_vec()).collect()));
                }
                // Each name a member defined: defined by it still, or by a
                // synthesized member it anchors.
                for m in out.members.iter().filter(|m| !m.synthesized) {
                    let k = i.iter().position(|x| x.name == &*m.name).unwrap();
                    let file = m.file();
                    let own = defined(&[&file]);
                    let refs = undefined(&file);
                    for (n, v) in &before {
                        if !v.contains(&k) || own.contains_key(n) {
                            continue;
                        }
                        assert!(
                            held.iter().any(|(a, d)| refs.contains(a) && d.contains(n)),
                            "{name} {limit}: {} lost {}",
                            String::from_utf8_lossy(&m.name),
                            String::from_utf8_lossy(n)
                        );
                    }
                }
                let after = defined(
                    &out.members
                        .iter()
                        .map(|m| m.file().into_owned())
                        .collect::<Vec<_>>()
                        .iter()
                        .map(Vec::as_slice)
                        .collect::<Vec<_>>(),
                );
                for n in before.keys() {
                    assert!(after.contains_key(n), "{name} {limit}");
                }
                checked += 1;
            }
        }
    }
    assert!(checked >= 40, "{checked}");
    assert!(partial > 0, "no fixture folded partially");
}

/// `--max-members=auto` on the fixtures: a cap of 0% folds nothing (the
/// members are the inputs); a minimum above anything a member saves makes
/// nothing; a cap above the library's candidate sets leaves room unused
/// (no more members than sets); and each setting gives the same bytes on
/// one thread and on all of them.
#[test]
fn max_members_auto() {
    use super::budget::{Auto, MaxMembers};
    let auto = |min_bytes, cap_percent| {
        Some(MaxMembers::Auto(Auto {
            min_bytes,
            cap_percent,
        }))
    };
    let mut roomy = 0;
    for set in fixture_sets() {
        let i = set_inputs(&set);
        for options in [PRESERVE, RELAXED] {
            let with = |max_members| {
                rewrite(
                    &i,
                    Options {
                        max_members,
                        ..options
                    },
                )
            };
            // A cap of 0%: nothing.
            let none = with(auto(0, Some(0)));
            assert_eq!(none.report.synthesized, 0);
            assert_eq!(none.report.copies_removed, 0);
            for (o, x) in none.members.iter().zip(&i) {
                assert_eq!(&*o.file(), x.data);
            }
            assert_eq!(with(auto(1 << 40, None)).report.synthesized, 0);
            // Far more room than sets: no more members than sets.
            let big = with(auto(0, Some(10_000)));
            let b = big.report.budget.unwrap();
            assert!(b.limit > b.before);
            assert!(b.chosen <= b.before.max(b.candidates));
            assert!(big.report.synthesized <= b.limit);
            if b.before > 0 {
                roomy += 1;
            }
            // Every cut is a prefix of one curve.
            let unlimited = with(auto(0, None)).report.budget.unwrap();
            let some = with(auto(0, Some(20))).report.budget.unwrap();
            assert_eq!(unlimited.curve, some.curve);
            assert!(some.chosen <= unlimited.chosen);
            // The same bytes on one thread as on all.
            for m in [
                auto(0, Some(5)),
                auto(0, Some(30)),
                auto(1024, Some(50)),
                auto(0, None),
                Some(MaxMembers::Auto(Auto::DEFAULT)),
            ] {
                turbonop_par::set_limit(1);
                let one = with(m);
                turbonop_par::set_limit(0);
                let all = with(m);
                assert_eq!(one.members.len(), all.members.len());
                for (x, y) in one.members.iter().zip(&all.members) {
                    assert_eq!(x.name, y.name);
                    assert_eq!(x.file(), y.file());
                }
                assert!(all.report.synthesized <= m.unwrap().limit(i.len()) as u64);
            }
        }
    }
    assert!(roomy > 4, "{roomy}");
}
